"""Asistente de IA local (M6). El modelo se simula con un servidor HTTP en 127.0.0.1 que imita la API de Ollama."""
import json
import os
import threading
import time
from unittest import mock
from http.server import BaseHTTPRequestHandler, HTTPServer

from django.contrib.auth import get_user_model
from django.contrib.auth.models import Permission
from django.test import TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from . import assistant
from .models import (AssistantDraft, AssistantSettings, Client, CustomerPublication, Incident, IncidentUpdate, StaffAccess,
                     Tenant)


class FakeOllama(BaseHTTPRequestHandler):
    requests = []
    status = 200
    answer = 'Borrador: se detectó tráfico hacia una IP de la lista; no hay prueba de compromiso.'

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        FakeOllama.requests.append((self.path, body))
        FakeOllama.authorization = self.headers.get('Authorization')
        if FakeOllama.status != 200:
            self.send_response(FakeOllama.status)
            self.end_headers()
            return
        data = json.dumps({'message': {'role': 'assistant', 'content': FakeOllama.answer}, 'eval_count': 40,
                           'eval_duration': 4_000_000_000}).encode()
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


def login(test, user):
    test.client.force_login(user)
    session = test.client.session
    session.update({'soc_mfa_user': user.pk, 'soc_mfa_at': time.time()})
    session.save()
    return user


@override_settings(SECURE_SSL_REDIRECT=False, SOC_MFA_REQUIRED=False)
class AssistantTests(TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.server = HTTPServer(('127.0.0.1', 0), FakeOllama)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        super().tearDownClass()

    def setUp(self):
        FakeOllama.requests, FakeOllama.status = [], 200
        self.row = AssistantSettings.objects.create(enabled=True, url=f'http://127.0.0.1:{self.server.server_port}', model='qwen2.5:7b')
        self.company = Client.objects.create(name='Talleres Ejemplo', code='talleres')
        self.other = Client.objects.create(name='Clinica Beta', code='clinica')
        self.incident = Incident.objects.create(client=self.company, title='Conexión a una IP de ransomware', severity='high',
                                                description='Equipo PC-CONTA conecta con 45.155.205.7. password=Sup3rSecreta')
        IncidentUpdate.objects.create(incident=self.incident, text='Nota interna: el gerente no quiere que se sepa.')
        Incident.objects.create(client=self.other, title='Caso de otro cliente', description='Secreto de Clinica Beta')
        self.analyst = get_user_model().objects.create_user('lucia', email='l@example.test')
        StaffAccess.objects.create(user=self.analyst, role='manager', all_clients=True)
        self.analyst.user_permissions.add(*Permission.objects.filter(codename__in=('change_incident', 'view_incident', 'manage_operations')))

    def test_only_local_addresses_are_accepted(self):
        self.assertEqual(assistant.validate_url('http://127.0.0.1:11434/'), 'http://127.0.0.1:11434')
        assistant.validate_url('http://10.0.0.5:11434')
        for bad in ('http://8.8.8.8:11434', 'http://usuario:clave@127.0.0.1:11434', 'ftp://127.0.0.1', 'http://0.0.0.0:11434'):
            with self.assertRaises(assistant.AssistantError):
                assistant.validate_url(bad)

    def test_context_is_one_incident_without_secrets_and_customer_gets_only_publishable(self):
        internal = assistant.context(self.incident, 'summary')
        self.assertIn('PC-CONTA', internal)
        self.assertIn('Nota interna', internal)
        self.assertIn('password=[tachado]', internal)
        self.assertNotIn('Sup3rSecreta', internal)
        self.assertNotIn('Clinica Beta', internal)
        customer = assistant.context(self.incident, 'customer')
        for hidden in ('Nota interna', '45.155.205.7', 'Sup3rSecreta'):
            self.assertNotIn(hidden, customer)
        self.assertIn('[tachado]', assistant.redact('Authorization: Bearer abcdefghijklmnop whsec_1234567890abcdef'))
        self.assertNotIn('abcdefghijklmnop', assistant.redact('Authorization: Bearer abcdefghijklmnop'))

    def test_queue_draft_and_human_decisions(self):
        draft = assistant.request_draft(self.incident, 'summary', self.analyst)
        self.assertIsNone(assistant.request_draft(self.incident, 'summary', self.analyst))  # uno a la vez
        self.assertIn('ready', assistant.process())
        draft.refresh_from_db()
        self.assertEqual((draft.status, draft.model, draft.context_chars > 0), ('ready', 'qwen2.5:7b', True))
        path, body = FakeOllama.requests[-1]
        self.assertEqual((path, body['model'], body['stream']), ('/api/chat', 'qwen2.5:7b', False))
        self.assertIn('no afirmes que hubo compromiso', body['messages'][0]['content'].lower())
        self.assertIn('Conexión a una IP de ransomware', body['messages'][1]['content'])
        target = assistant.accept(draft, self.analyst, 'Resumen revisado por la analista.')
        self.assertIn('#seguimiento', target)
        self.assertTrue(IncidentUpdate.objects.filter(incident=self.incident, text__contains='revisado por lucia').exists())
        with self.assertRaises(assistant.AssistantError):
            assistant.accept(draft, self.analyst, 'otra vez')
        # Borrador para el cliente: crea una publicación sin publicar.
        customer = assistant.request_draft(self.incident, 'customer', self.analyst)
        assistant.process()
        customer.refresh_from_db()
        target = assistant.accept(customer, self.analyst, '')
        publication = CustomerPublication.objects.get(incident=self.incident)
        self.assertEqual((publication.visible, publication.summary), (False, FakeOllama.answer))
        self.assertIn(f'?edit={publication.pk}', target)

    def test_failures_and_measurement(self):
        FakeOllama.status = 404
        draft = assistant.request_draft(self.incident, 'next_steps', self.analyst)
        assistant.process()
        draft.refresh_from_db()
        self.assertEqual(draft.status, 'failed')
        self.assertIn('ollama pull', draft.error)
        FakeOllama.status = 200
        AssistantSettings.objects.update(test_requested_at=timezone.now())
        self.assertIn('10.0 tokens/s', assistant.process())
        self.row.refresh_from_db()
        self.assertEqual((self.row.test_tokens_per_second, self.row.test_requested_at, self.row.test_error), (10.0, None, ''))
        AssistantSettings.objects.update(enabled=False)
        self.assertEqual(assistant.process(), 'Asistente desactivado.')

    def test_own_external_server_needs_https_and_a_key(self):
        with self.assertRaises(assistant.AssistantError):
            assistant.validate_url('http://45.155.205.20:11434', remote=True)
        self.assertEqual(assistant.validate_url('https://ia.example.test/', remote=True), 'https://ia.example.test')
        AssistantSettings.objects.update(remote=True, url='https://ia.example.test')
        self.row.refresh_from_db()
        with self.assertRaises(assistant.AssistantError) as caught:
            assistant.chat(self.row, [{'role': 'user', 'content': 'hola'}])
        self.assertIn('clave', str(caught.exception))
        # La clave viaja como Bearer (aquí contra el servidor local de prueba, sin el modo externo).
        from cryptography.fernet import Fernet
        with mock.patch.dict(os.environ, {'SOC_PORTAL_MAIL_KEY': Fernet.generate_key().decode()}):
            from .chat_alerts import encrypt_target
            AssistantSettings.objects.update(remote=False, url=f'http://127.0.0.1:{self.server.server_port}',
                                             encrypted_token=encrypt_target('clave-del-proxy'))
            self.row.refresh_from_db()
            assistant.chat(self.row, [{'role': 'user', 'content': 'hola'}])
            self.assertEqual(FakeOllama.authorization, 'Bearer clave-del-proxy')

    def test_settings_page_external_mode(self):
        admin = get_user_model().objects.create_superuser('admin', 'a@example.test', 'x')
        StaffAccess.objects.create(user=admin, role='manager', all_clients=True)
        login(self, admin)
        from cryptography.fernet import Fernet
        with mock.patch.dict(os.environ, {'SOC_PORTAL_MAIL_KEY': Fernet.generate_key().decode()}):
            response = self.client.post(reverse('assistant_settings'), {'action': 'save', 'url': 'https://ia.example.test',
                                                                        'model': 'qwen2.5:7b', 'remote': 'on', 'enabled': 'on'}, follow=True)
            self.assertContains(response, 'necesita una clave')
            self.client.post(reverse('assistant_settings'), {'action': 'save', 'url': 'https://ia.example.test', 'model': 'qwen2.5:7b',
                                                             'remote': 'on', 'enabled': 'on', 'token': 'clave-del-proxy'})
            row = AssistantSettings.objects.get()
            self.assertEqual((row.remote, row.url), (True, 'https://ia.example.test'))
            self.assertNotIn('clave-del-proxy', row.encrypted_token)
            self.assertNotContains(self.client.get(reverse('assistant_settings')), 'clave-del-proxy')
            response = self.client.post(reverse('assistant_settings'), {'action': 'save', 'url': 'https://45.155.205.9', 'model': 'x'}, follow=True)
            self.assertContains(response, 'pública se rechaza')  # sin el modo externo, una IP pública no vale

    def test_pages(self):
        login(self, self.analyst)
        detail = self.client.get(reverse('incident_detail', args=[self.incident.pk]))
        self.assertContains(detail, 'Asistente de IA')
        self.client.post(reverse('incident_assistant', args=[self.incident.pk]), {'action': 'request', 'kind': 'summary'})
        self.assertEqual(AssistantDraft.objects.filter(status='pending').count(), 1)
        # Los ajustes son de la plataforma: otra empresa no entra.
        acme = Tenant.objects.create(name='Acme', slug='acme')
        other = get_user_model().objects.create_user('externo', email='e@acme.test')
        StaffAccess.objects.create(user=other, role='manager', all_clients=True, tenant=acme)
        other.user_permissions.add(*Permission.objects.filter(codename__in=('manage_security', 'change_incident')))
        login(self, other)
        self.assertEqual(self.client.get(reverse('assistant_settings')).status_code, 403)
        AssistantSettings.objects.update(enabled=False)
        login(self, self.analyst)
        self.assertNotContains(self.client.get(reverse('incident_detail', args=[self.incident.pk])), 'id="asistente"')
