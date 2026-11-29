"""Avisos urgentes por WhatsApp (Cloud API de Meta) y por webhook firmado."""
import hashlib
import hmac
import io
import json
import socket
import time
from datetime import timedelta
from unittest import mock
from urllib import error as url_error

from django.contrib.auth import get_user_model
from django.contrib.auth.models import Permission
from django.test import TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from . import chat_alerts, chat_webhook, chat_whatsapp
from .models import AuditEvent, ChatChannel, ChatNotice, Client, StaffAccess, UrgentAlert, WhatsAppSettings
from .test_chat_alerts import _Env, _Response

TOKEN = 'EAAG' + 'x' * 120
PHONE_ID = '123456789012345'


def graph_ok(ident='wamid.HBgLMzQ2'):
    return _Response(200, json.dumps({'messaging_product': 'whatsapp', 'contacts': [{'wa_id': '34600111222'}],
                                      'messages': [{'id': ident}]}).encode())


def graph_error(status, code):
    return url_error.HTTPError('https://graph.facebook.com/oculto', status, 'error', {},
                               io.BytesIO(json.dumps({'error': {'message': 'texto crudo de Meta', 'code': code}}).encode()))


def public_dns(host, port, type=0):
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('93.184.215.14', port))]


class Base(_Env, TestCase):
    def setUp(self):
        super().setUp()
        self.company = Client.objects.create(name='Talleres Ejemplo', code='te', urgent_alerts_enabled=True,
                                             urgent_email='it@te.test')
        self.now = timezone.now()
        WhatsAppSettings.objects.create(pk=1, phone_number_id=PHONE_ID, encrypted_token=chat_alerts.encrypt_target(TOKEN),
                                        service_name='Centro SOC de Ejemplo')

    def alert(self, uid='u1', **extra):
        values = dict(client=self.company, event_uid=uid * 8, fingerprint='f-' + uid, kind='security_allowed',
                      observed_at=self.now - timedelta(minutes=2), asset_name='SRV-NAS', site_name='Palma',
                      destination_ip='10.0.0.5', external_ip='203.0.113.9', action='allowed', recipient='it@te.test',
                      signature='ET WEB http://malo.test/x\nsegunda línea')
        values.update(extra)
        return UrgentAlert.objects.create(**values)

    def whatsapp(self, numbers=('+34600111222',)):
        return ChatChannel.objects.create(client=self.company, kind='whatsapp', enabled=True,
                                          enabled_at=self.now - timedelta(minutes=10),
                                          encrypted_target=chat_alerts.encrypt_target(json.dumps(list(numbers))))

    def webhook(self, url='https://hooks.example.com/soc?x=1', secret='whsec_prueba'):
        return ChatChannel.objects.create(client=self.company, kind='webhook', enabled=True,
                                          enabled_at=self.now - timedelta(minutes=10),
                                          encrypted_target=chat_alerts.encrypt_target(url),
                                          encrypted_secret=chat_alerts.encrypt_target(secret))


class WhatsAppTests(Base):
    def test_numbers_are_normalised_for_spain_and_limited(self):
        self.assertEqual(chat_whatsapp.parse_recipients('600 111 222, 0034611222333\n+351912345678; 600111222'),
                         ['+34600111222', '+34611222333', '+351912345678'])
        for bad in ('12345', 'hola', ','.join(f'+3460011122{i}' for i in range(6))):
            with self.subTest(bad=bad), self.assertRaises(chat_alerts.ChatConfigurationError):
                chat_whatsapp.parse_recipients(bad)
        self.assertEqual(chat_whatsapp.mask('+34600111222'), '+34 6•• ••• 222')

    def test_alert_goes_with_the_approved_template_and_safe_variables(self):
        self.whatsapp()
        self.alert()
        with mock.patch.object(chat_whatsapp, '_open', return_value=graph_ok()) as opened:
            self.assertEqual(chat_alerts.deliver_pending(self.now), 1)
        request = opened.call_args.args[0]
        self.assertEqual(request.full_url, f'https://graph.facebook.com/v23.0/{PHONE_ID}/messages')
        self.assertEqual(request.get_header('Authorization'), f'Bearer {TOKEN}')
        body = json.loads(request.data)
        self.assertEqual((body['to'], body['template']['name'], body['template']['language']['code']),
                         ('34600111222', 'aviso_urgente_soc', 'es'))
        params = [p['text'] for p in body['template']['components'][0]['parameters']]
        self.assertEqual(len(params), 6)
        self.assertEqual(params[:2], ['Centro SOC de Ejemplo', 'Talleres Ejemplo · Palma'])
        for value in params:
            self.assertNotIn('\n', value)
            self.assertNotIn('    ', value)
            self.assertLessEqual(len(value), chat_whatsapp.PARAM_MAX)
        notice = ChatNotice.objects.get()
        self.assertEqual((notice.status, notice.provider_id), ('accepted', 'wamid.HBgLMzQ2'))
        self.assertEqual(notice.delivered_to, [chat_whatsapp.fingerprint('+34600111222')])
        self.assertNotIn('600111222', json.dumps(notice.delivered_to))

    def test_a_retry_does_not_write_again_to_numbers_that_already_accepted(self):
        self.whatsapp(('+34600111222', '+34611222333'))
        self.alert()
        with mock.patch.object(chat_whatsapp, '_open', side_effect=[graph_ok('wamid.1'), graph_error(400, 131026)]):
            chat_alerts.deliver_pending(self.now)
        notice = ChatNotice.objects.get()
        self.assertEqual(notice.status, 'failed')
        self.assertIn('+34 6•• ••• 333', notice.last_error)
        self.assertNotIn('texto crudo', notice.last_error)
        self.assertEqual(len(notice.delivered_to), 1)
        ChatNotice.objects.update(next_retry_at=None)
        with mock.patch.object(chat_whatsapp, '_open', return_value=graph_ok('wamid.2')) as opened:
            chat_alerts.deliver_pending(self.now)
        self.assertEqual(opened.call_count, 1)
        self.assertEqual(json.loads(opened.call_args.args[0].data)['to'], '34611222333')
        notice.refresh_from_db()
        self.assertEqual((notice.status, len(notice.delivered_to)), ('accepted', 2))

    def test_cut_connections_stay_uncertain_and_token_errors_explain_without_the_token(self):
        self.whatsapp()
        self.alert()
        with mock.patch.object(chat_whatsapp, '_open', side_effect=url_error.URLError('timeout')):
            chat_alerts.deliver_pending(self.now)
        self.assertEqual(ChatNotice.objects.get().status, 'uncertain')
        self.alert('u2')
        with mock.patch.object(chat_whatsapp, '_open', side_effect=graph_error(401, 190)):
            chat_alerts.deliver_pending(self.now)
        notice = ChatNotice.objects.get(alert__event_uid='u2' * 8)
        self.assertEqual(notice.status, 'failed')
        self.assertIn('token de WhatsApp', notice.last_error)
        self.assertNotIn(TOKEN, notice.last_error)

    def test_without_the_service_number_nothing_is_sent(self):
        WhatsAppSettings.objects.all().delete()
        self.whatsapp()
        self.alert()
        with mock.patch.object(chat_whatsapp, '_open') as opened:
            chat_alerts.deliver_pending(self.now)
        opened.assert_not_called()
        self.assertIn('número de WhatsApp del servicio', ChatNotice.objects.get().last_error)


class WebhookTests(Base):
    def test_url_rules_block_internal_or_unsafe_targets(self):
        for bad in ('http://hooks.example.com/x', 'https://user:pw@hooks.example.com/', 'https://10.0.0.5/x',
                    'https://127.0.0.1/', 'https://[::1]/', 'https://hooks.example.com:22/', 'https://169.254.169.254/'):
            with self.subTest(bad=bad), self.assertRaises(chat_alerts.ChatConfigurationError):
                chat_webhook.validate_url(bad)
        self.assertEqual(chat_webhook.validate_url('https://hooks.example.com:8443/a'), 'https://hooks.example.com:8443/a')
        internal = [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('192.168.1.10', 443))]
        with mock.patch('socket.getaddrinfo', return_value=internal), self.assertRaises(chat_alerts.ChatConfigurationError):
            chat_webhook.resolve('interno.example.com', 443)

    def test_alert_is_signed_and_sent_to_the_checked_address(self):
        self.webhook()
        alert = self.alert()
        sent = {}

        def request(host, port, address, path, body, headers, timeout):
            sent.update(host=host, port=port, address=address, path=path, body=body, headers=headers)
            return 202, None
        with mock.patch('socket.getaddrinfo', side_effect=public_dns), \
                mock.patch.object(chat_webhook, '_request', side_effect=request):
            self.assertEqual(chat_alerts.deliver_pending(self.now), 1)
        self.assertEqual((sent['host'], sent['address'], sent['path']), ('hooks.example.com', '93.184.215.14', '/soc?x=1'))
        headers = sent['headers']
        expected = 'sha256=' + hmac.new(b'whsec_prueba', f"{headers['X-SOC-Timestamp']}.".encode() + sent['body'],
                                        hashlib.sha256).hexdigest()
        self.assertEqual(headers['X-SOC-Signature'], expected)
        self.assertEqual((headers['X-SOC-Event'], headers['X-SOC-Delivery']), ('urgent_alert', 'alert-' + alert.event_uid[:32]))
        payload = json.loads(sent['body'])
        self.assertEqual((payload['type'], payload['client'], payload['site']), ('urgent_alert', 'Talleres Ejemplo', 'Palma'))
        self.assertNotIn('http://malo', json.dumps(payload))  # URL desactivadas, como en el chat
        self.assertEqual(ChatNotice.objects.get().status, 'accepted')

    def test_status_codes_keep_their_meaning(self):
        self.webhook()
        cases = [(500, 'uncertain'), (410, 'failed'), (429, 'failed'), (302, 'failed')]
        for index, (status, expected) in enumerate(cases):
            self.alert(f'c{index}')
            with mock.patch('socket.getaddrinfo', side_effect=public_dns), \
                    mock.patch.object(chat_webhook, '_request', return_value=(status, 30 if status == 429 else None)):
                chat_alerts.deliver_pending(self.now)
            notice = ChatNotice.objects.get(alert__event_uid=f'c{index}' * 8)
            with self.subTest(status=status):
                self.assertEqual(notice.status, expected)
        retry = ChatNotice.objects.get(alert__event_uid='c2' * 8)
        self.assertAlmostEqual((retry.next_retry_at - self.now).total_seconds(), 30, delta=1)

    def test_a_name_that_now_resolves_inside_is_not_contacted(self):
        self.webhook()
        self.alert()
        internal = [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('10.1.2.3', 443))]
        with mock.patch('socket.getaddrinfo', return_value=internal), mock.patch.object(chat_webhook, '_request') as request:
            chat_alerts.deliver_pending(self.now)
        request.assert_not_called()
        self.assertIn('dirección interna', ChatNotice.objects.get().last_error)


@override_settings(SECURE_SSL_REDIRECT=False, SOC_MFA_REQUIRED=False)
class PageTests(Base):
    def login(self, perms=('change_client',), all_clients=True):
        user = get_user_model().objects.create_user('gestor' + str(time.time_ns()))
        access = StaffAccess.objects.create(user=user, role='manager', all_clients=all_clients)
        if not all_clients:
            access.clients.add(self.company)
        for codename in perms:
            user.user_permissions.add(Permission.objects.get(codename=codename))
        self.client.force_login(user)
        session = self.client.session
        session.update({'soc_mfa_user': user.pk, 'soc_mfa_at': time.time()})
        session.save()
        return user

    def test_whatsapp_numbers_need_consent_are_stored_encrypted_and_shown_masked(self):
        self.login()
        url = reverse('client_chat_channels', args=[self.company.pk])
        response = self.client.post(url, {'kind': 'whatsapp', 'action': 'save', 'numbers': '600 111 222'})
        self.assertContains(response, 'exige que el destinatario haya aceptado')
        self.client.post(url, {'kind': 'whatsapp', 'action': 'save', 'numbers': '600 111 222', 'consent': 'on'})
        channel = ChatChannel.objects.get(kind='whatsapp')
        self.assertNotIn('600111222', channel.encrypted_target)
        page = self.client.get(url)
        self.assertContains(page, '+34 6•• ••• 222')
        self.assertNotContains(page, '600111222')
        self.assertNotContains(page, 'id="id_label"')  # cada formulario con sus propios id
        with mock.patch.object(chat_whatsapp, '_open', return_value=graph_ok()):
            self.client.post(url, {'kind': 'whatsapp', 'action': 'test'})
        self.client.post(url, {'kind': 'whatsapp', 'action': 'enable'})
        self.assertTrue(ChatChannel.objects.get(kind='whatsapp').enabled)

    def test_webhook_secret_is_shown_only_once_and_can_be_rotated(self):
        self.login()
        url = reverse('client_chat_channels', args=[self.company.pk])
        self.client.post(url, {'kind': 'webhook', 'action': 'save', 'url': 'https://hooks.example.com/soc'})
        channel = ChatChannel.objects.get(kind='webhook')
        secret = chat_alerts.decrypt_target(channel.encrypted_secret)
        self.assertTrue(secret.startswith('whsec_'))
        self.assertContains(self.client.get(url), secret)
        self.assertNotContains(self.client.get(url), secret)
        self.client.post(url, {'kind': 'webhook', 'action': 'rotate_secret'})
        channel.refresh_from_db()
        self.assertNotEqual(chat_alerts.decrypt_target(channel.encrypted_secret), secret)
        self.assertFalse(channel.enabled)
        events = json.dumps(list(AuditEvent.objects.values_list('details', flat=True)))
        self.assertNotIn(secret, events)
        self.assertNotIn('hooks.example.com', events)

    def test_whatsapp_settings_need_global_access_keep_the_token_hidden_and_check_with_meta(self):
        url = reverse('whatsapp_settings')
        self.login(perms=('manage_connections',), all_clients=False)
        self.assertEqual(self.client.get(url).status_code, 403)
        self.login(perms=('manage_connections',))
        page = self.client.get(url)
        self.assertContains(page, 'aviso_urgente_soc')
        self.assertNotContains(page, TOKEN)
        self.client.post(url, {'action': 'save', 'phone_number_id': '999888777666', 'token': '',
                               'template_name': 'aviso_urgente_soc', 'language': 'es', 'api_version': 'v23.0',
                               'service_name': 'Centro SOC de Ejemplo'})
        cfg = WhatsAppSettings.objects.get()
        self.assertEqual(cfg.phone_number_id, '999888777666')
        self.assertEqual(chat_alerts.decrypt_target(cfg.encrypted_token), TOKEN)  # se conserva si no se pega otro
        meta = _Response(200, json.dumps({'display_phone_number': '+34 971 000 000', 'verified_name': 'Ejemplo'}).encode())
        with mock.patch.object(chat_whatsapp, '_open', return_value=meta) as opened:
            self.client.post(url, {'action': 'check'})
        self.assertEqual(opened.call_args.args[0].get_method(), 'GET')
        cfg.refresh_from_db()
        self.assertEqual((cfg.last_check_ok, cfg.display_number, cfg.verified_name), (True, '+34 971 000 000', 'Ejemplo'))


class PinnedConnectionTests(Base):
    def test_connects_to_the_checked_address_and_verifies_the_certificate_by_name(self):
        context = mock.Mock()
        conn = chat_webhook._PinnedHTTPSConnection('hooks.example.com', 443, '93.184.215.14', timeout=5, context=context)
        with mock.patch('socket.create_connection', return_value='sock') as create:
            conn.connect()
        create.assert_called_once_with(('93.184.215.14', 443), 5)
        context.wrap_socket.assert_called_once_with('sock', server_hostname='hooks.example.com')
