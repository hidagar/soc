"""El canal HTTPS no se ofrece con Wazuh 5 (M22, entrega 22.4, decidido el 17/12/2026).

El motor privado depende de binarios de Wazuh 4, y Wazuh 5 descarta lo que no clasifica y no admite identificadores
fijos en el indexador: no hay entrega confirmada sin duplicar (invariante 6). Con Wazuh 5 el receptor rechaza los
lotes con 503 (el reenviador los conserva), no se preparan canales nuevos y Salud del SOC lo avisa. Con Wazuh 4 todo
sigue igual.
"""
import json
import time
import uuid
from pathlib import Path
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.contrib.auth.models import Permission
from django.test import Client as Browser, TestCase, override_settings
from django.urls import reverse

from .models import Client, Device, OperationalIssue, SecureLogChannel, SecureLogReceipt, Site, StaffAccess
from .secure_logs import prepare
from .security import decrypt

ROOT = Path(__file__).resolve().parent.parent


@override_settings(SECURE_SSL_REDIRECT=False, SOC_MFA_REQUIRED=False, SOC_PUBLIC_ORIGIN='https://soc.ibred.es')
class HttpsChannelWazuh5Tests(TestCase):
    def setUp(self):
        customer = Client.objects.create(name='A', code='a')
        self.device = Device.objects.create(name='Firewall', vendor='opnsense',
                                            site=Site.objects.create(client=customer, name='Oficina', code='office'))
        admin = get_user_model().objects.create_user('manager')
        StaffAccess.objects.create(user=admin, role='manager', all_clients=True)
        admin.user_permissions.add(*Permission.objects.filter(codename__in=['manage_security', 'manage_connections', 'change_device']))
        self.client.force_login(admin)
        session = self.client.session
        session.update({'soc_mfa_user': admin.pk, 'soc_mfa_at': time.time()})
        session.save()
        self.setup_url = reverse('secure_log_setup', args=[self.device.pk])

    def channel(self):
        row = prepare(self.device)
        row.receiver_ready = True
        row.save(update_fields=['receiver_ready'])
        return row, reverse('secure_log_ingest', args=[row.pk]), 'Bearer ' + decrypt(row.encrypted_token)

    def send(self, url, auth):
        body = json.dumps({'batch_id': str(uuid.uuid4()), 'messages': ['<13>Dec 17 12:00:00 fw app: normal activity']})
        return Browser().post(url, body, content_type='application/json', secure=True, HTTP_AUTHORIZATION=auth)

    def test_wazuh4_keeps_the_channel(self):
        _, url, auth = self.channel()
        self.assertEqual(self.send(url, auth).status_code, 202)
        self.assertNotContains(self.client.get(self.setup_url), 'no está disponible con Wazuh 5')

    @override_settings(SOC_WAZUH_VERSION=5)
    def test_wazuh5_rejects_batches_without_storing_them(self):
        channel, url, auth = self.channel()
        response = self.send(url, auth)
        self.assertEqual(response.status_code, 503)  # el reenviador conserva el lote; no se pierde
        self.assertIn('retain the local batch', response.json()['error'])
        self.assertFalse(SecureLogReceipt.objects.exists())
        self.assertEqual(self.send(url, 'Bearer otra').status_code, 401)  # la credencial se sigue comprobando antes

    @override_settings(SOC_WAZUH_VERSION=5)
    def test_wazuh5_does_not_prepare_or_reopen_channels_but_can_disable_them(self):
        page = self.client.get(self.setup_url)
        self.assertContains(page, 'no está disponible con Wazuh 5')
        self.assertNotContains(page, 'value="prepare"')
        self.client.post(self.setup_url, {'action': 'prepare'})
        self.assertFalse(SecureLogChannel.objects.exists())
        channel, _, _ = self.channel()
        token = channel.token_hash
        page = self.client.get(self.setup_url)
        for hidden in ('value="download"', 'value="verify"', 'value="rotate"'):
            self.assertNotContains(page, hidden)  # nada que el servidor vaya a rechazar
        self.assertContains(page, 'value="disable"')
        for action in ('rotate', 'download', 'verify'):
            response = self.client.post(self.setup_url, {'action': action})
            self.assertEqual(response.status_code, 302, action)  # ni ZIP con clave ni cambio de verificación
        channel.refresh_from_db()
        self.assertEqual(channel.token_hash, token)
        self.client.post(self.setup_url, {'action': 'disable'})
        channel.refresh_from_db()
        self.assertFalse(channel.enabled)

    @override_settings(SOC_WAZUH_VERSION=5)
    def test_wazuh5_skips_delivery_and_reports_enabled_channels(self):
        from .background_jobs import execute
        self.channel()
        with patch('core.log_delivery.deliver_due') as legacy, patch('core.wazuh_delivery.run_cycle') as native:
            self.assertEqual(execute('transport'), 0)
        legacy.assert_not_called()
        native.assert_not_called()
        from .background_jobs import check_health
        check_health()
        self.assertTrue(OperationalIssue.objects.filter(key=f'device:{self.device.pk}:https-wazuh5', active=True).exists())
        SecureLogChannel.objects.update(enabled=False)
        check_health()
        self.assertFalse(OperationalIssue.objects.filter(key=f'device:{self.device.pk}:https-wazuh5', active=True).exists())

    def test_the_private_engine_installer_refuses_wazuh5(self):
        script = (ROOT / 'deploy' / 'wazuh' / 'install_https_engine.sh').read_text()
        self.assertIn('if [[ -d /etc/wazuh-manager ]]; then', script)
        self.assertLess(script.index('/etc/wazuh-manager'), script.index('provision_pipeline'))

    @override_settings(SOC_WAZUH_VERSION=5)
    def test_wazuh5_health_does_not_require_the_private_engine(self):
        from .operations import platform_health
        checked = []

        def run(command, **kwargs):
            checked.append(command[-1])
            from subprocess import CompletedProcess
            return CompletedProcess(command, 0)
        with patch('core.operations.subprocess.run', side_effect=run), \
                patch('shutil.disk_usage', return_value=type('U', (), {'free': 50, 'total': 100})()):
            platform_health()
        self.assertIn('wazuh-manager', checked)
        self.assertNotIn('soc-wazuh-https', checked)
        self.assertNotIn('soc-wazuh-https-db', checked)
