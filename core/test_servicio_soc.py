"""M23, entrega S.1: estado deseado firmado, servicio del SOC de la VM de Wazuh e informe (sin red ni root)."""
import hashlib
import json
import subprocess
import tempfile
import time
from datetime import timedelta
from pathlib import Path
from unittest import mock

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
from django.core.management import call_command
from django.core.management.base import CommandError
from django.test import SimpleTestCase, TestCase, override_settings
from django.utils import timezone

from core import servicio_soc, wazuh5_syslog, wazuh_node
from core.models import Client, Device, ExportConfiguration, OperationalIssue, Site, WazuhNodeReport

TOKEN = 'token-del-servicio-' + 'x' * 24
TOKEN_SHA = hashlib.sha256(TOKEN.encode()).hexdigest()


def now_ms():
    return int(time.time() * 1000)


def signed(document, key):
    text = json.dumps(document, separators=(',', ':'))
    import base64
    return json.dumps({'documento': text, 'firma': base64.b64encode(key.sign(text.encode())).decode()}).encode()


class ServiceValidationTests(SimpleTestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        self.public = self.key.public_key()

    def document(self, **changes):
        document = {'formato': 1, 'emitido_ms': now_ms(), 'acciones': {'emisores': {'ips': ['198.51.100.10'], 'puerto': 5514}}}
        document.update(changes)
        return document

    def test_a_signed_state_is_accepted(self):
        state = servicio_soc.validate(servicio_soc.verify(signed(self.document(), self.key), self.public))
        self.assertEqual(state['acciones']['emisores'], {'ips': ['198.51.100.10'], 'puerto': 5514})

    def test_an_unsigned_or_altered_state_is_rejected(self):
        other = Ed25519PrivateKey.generate()
        with self.assertRaisesMessage(servicio_soc.Rejected, 'firma no válida'):
            servicio_soc.verify(signed(self.document(), other), self.public)
        envelope = json.loads(signed(self.document(), self.key))
        envelope['documento'] = envelope['documento'].replace('198.51.100.10', '198.51.100.66')
        with self.assertRaisesMessage(servicio_soc.Rejected, 'firma no válida'):
            servicio_soc.verify(json.dumps(envelope).encode(), self.public)
        for raw in (b'no es json', b'{"documento": "{}"}', json.dumps({'documento': '{}', 'firma': 'no-base64!'}).encode()):
            with self.assertRaisesMessage(servicio_soc.Rejected, 'mal formado'):
                servicio_soc.verify(raw, self.public)

    def test_an_action_outside_the_closed_list_rejects_the_whole_state(self):
        document = self.document()
        document['acciones']['ejecutar'] = {'orden': 'systemctl stop wazuh-manager'}
        with self.assertRaisesMessage(servicio_soc.Rejected, 'fuera de la lista cerrada'):
            servicio_soc.validate(document)

    def test_malformed_actions_and_formats_are_rejected(self):
        bad = [
            self.document(formato=2),
            self.document(emitido_ms=True),
            {**self.document(), 'extra': 1},
            self.document(acciones={'emisores': {'ips': ['198.51.100.10'], 'puerto': True}}),
            self.document(acciones={'emisores': {'ips': ['127.0.0.1'], 'puerto': 5514}}),
            self.document(acciones={'emisores': {'ips': ['2001:db8::1'], 'puerto': 5514}}),
            self.document(acciones={'emisores': {'ips': ['198.51.100.10; reboot'], 'puerto': 5514}}),
            self.document(acciones={'emisores': {'ips': ['198.51.100.10'], 'puerto': 5514, 'ruta': '/etc/passwd'}}),
            self.document(acciones=['emisores']),
        ]
        for document in bad:
            with self.subTest(document=document), self.assertRaises(servicio_soc.Rejected):
                servicio_soc.validate(document)

    def test_stale_future_or_older_states_are_not_applied(self):
        current = now_ms()
        for issued, message in ((current - 11 * 60 * 1000, 'caducado'), (current + 3 * 60 * 1000, 'fecha futura')):
            with self.assertRaisesMessage(servicio_soc.Rejected, message):
                servicio_soc.validate(self.document(emitido_ms=issued), now_ms=current)
        with self.assertRaisesMessage(servicio_soc.Rejected, 'más antiguo que el último aplicado'):
            servicio_soc.validate(self.document(emitido_ms=current - 1000), last_issued_ms=current, now_ms=current)
        servicio_soc.validate(self.document(emitido_ms=current), last_issued_ms=current, now_ms=current)  # el mismo, sí

    def test_one_failing_action_does_not_report_success(self):
        state = {'emitido_ms': 1, 'acciones': {'emisores': {'ips': [], 'puerto': 5514}}}
        known = servicio_soc.apply(state, {'emisores': mock.Mock(side_effect=wazuh5_syslog.ApplyError('rsyslog no está activo'))})
        self.assertEqual(known, {'emisores': {'ok': False, 'mensaje': 'rsyslog no está activo'}})
        # Un fallo inesperado no lleva al informe su texto (podría traer salida cruda): mensaje fijo.
        unknown = servicio_soc.apply(state, {'emisores': mock.Mock(side_effect=OSError('salida cruda de un comando'))})
        self.assertEqual(unknown['emisores'], {'ok': False, 'mensaje': servicio_soc.GENERIC_ERROR})


class FakeChannel:
    def __init__(self, raw=None, error=None):
        self.raw, self.error, self.reports = raw, error, []

    def state(self):
        if self.error:
            raise self.error
        return self.raw

    def report(self, payload):
        self.reports.append(json.loads(json.dumps(payload)))


class ServiceRunTests(SimpleTestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        self.work = Path(tempfile.mkdtemp())
        self.config = servicio_soc.Config({'SOC_NODO_PORTAL_URL': 'https://10.20.0.10:8443', 'SOC_NODO_ESTADO_DIR': str(self.work)})

    def state(self, issued=None, ips=('198.51.100.10',)):
        return signed({'formato': 1, 'emitido_ms': issued or now_ms(),
                       'acciones': {'emisores': {'ips': list(ips), 'puerto': 5514}}}, self.key)

    def test_without_the_portal_nothing_is_applied_and_the_error_is_kept(self):
        handler = mock.Mock()
        with self.assertRaises(SystemExit):
            servicio_soc.run_once(self.config, FakeChannel(error=OSError('sin ruta')), self.key.public_key(),
                                  handlers={'emisores': handler})
        handler.assert_not_called()
        self.assertIn('El portal no responde', (self.work / 'ultimo-error.json').read_text())
        import urllib.error
        refused = urllib.error.HTTPError('https://10.20.0.10:8443/nodo/estado/', 401, 'no autorizado', {}, None)
        with self.assertRaises(SystemExit):
            servicio_soc.run_once(self.config, FakeChannel(error=refused), self.key.public_key(), handlers={'emisores': handler})
        self.assertIn('rechazó la petición (HTTP 401)', (self.work / 'ultimo-error.json').read_text())

    def test_a_rejected_state_is_reported_without_applying(self):
        handler = mock.Mock()
        channel = FakeChannel(self.state())
        report = servicio_soc.run_once(self.config, channel, Ed25519PrivateKey.generate().public_key(), handlers={'emisores': handler})
        handler.assert_not_called()
        self.assertEqual(report, {'formato': 1, 'emitido_ms': None, 'rechazo': 'Estado deseado con firma no válida.', 'acciones': {}})
        self.assertEqual(channel.reports, [report])
        self.assertFalse((self.work / 'aplicado.json').exists())

    def test_an_applied_state_is_reported_and_a_replayed_older_one_is_refused(self):
        handler = mock.Mock(return_value={'ok': True, 'mensaje': 'rsyslog admite 1 emisores.', 'ips': ['198.51.100.10']})
        issued = now_ms()
        report = servicio_soc.run_once(self.config, FakeChannel(self.state(issued)), self.key.public_key(),
                                       handlers={'emisores': handler})
        self.assertEqual(report['emitido_ms'], issued)
        self.assertTrue(report['acciones']['emisores']['ok'])
        self.assertEqual(json.loads((self.work / 'aplicado.json').read_text())['emitido_ms'], issued)
        old = servicio_soc.run_once(self.config, FakeChannel(self.state(issued - 5000)), self.key.public_key(),
                                    handlers={'emisores': handler})
        self.assertIn('más antiguo', old['rechazo'])
        self.assertEqual(handler.call_count, 1)

    def test_applying_the_same_state_twice_changes_nothing(self):
        config = self.work / '60-soc-remoto.conf'
        agent = self.work / 'ossec.conf'
        agent.write_text('<ossec_config>\n' + wazuh5_syslog.AGENT_LOCALFILE + '</ossec_config>\n')
        calls = []

        def run(command, **kwargs):
            calls.append(command)
            return subprocess.CompletedProcess(command, 0, 'active\n', '')
        with mock.patch.object(wazuh5_syslog, 'CONFIG', str(config)), mock.patch.object(wazuh5_syslog, 'AGENT_CONFIG', agent), \
                mock.patch('core.wazuh5_syslog.subprocess.run', side_effect=run), mock.patch('core.wazuh5_syslog.os.chown'):
            for _ in range(2):
                report = servicio_soc.run_once(self.config, FakeChannel(self.state()), self.key.public_key())
                self.assertEqual(report['acciones']['emisores']['ips'], ['198.51.100.10'])
        self.assertEqual(len([c for c in calls if c[-2:] == ['restart', 'rsyslog']]), 1)
        self.assertEqual(wazuh5_syslog.sources_in(config.read_text()), {'198.51.100.10'})


@override_settings(SOC_WAZUH_VERSION=5, SOC_WAZUH_REMOTE=True, SOC_NODE_TOKEN_SHA256=TOKEN_SHA)
class PortalChannelTests(TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        path = Path(tempfile.mkdtemp()) / 'nodo-firma.key'
        path.write_bytes(self.key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
        patcher = override_settings(SOC_NODE_SIGNING_KEY=str(path))
        patcher.enable()
        self.addCleanup(patcher.disable)
        company = Client.objects.create(name='Talleres Ejemplo', code='talleres')
        site = Site.objects.create(client=company, name='Palma', code='palma')
        device = Device.objects.create(site=site, name='FW-Palma', vendor='opnsense')
        self.config = ExportConfiguration.objects.create(device=device, source_ip='198.51.100.10', status='configured')
        other = Device.objects.create(site=site, name='FW-Inca', vendor='opnsense')
        self.other = ExportConfiguration.objects.create(device=other, source_ip='198.51.100.11', status='configured')
        Device.objects.create(site=site, name='FW-Pendiente', vendor='opnsense')

    def get_state(self, token=TOKEN):
        return self.client.get('/nodo/estado/', HTTP_AUTHORIZATION='Bearer ' + token, secure=True)

    def post_report(self, payload, token=TOKEN):
        return self.client.post('/nodo/informe/', json.dumps(payload), content_type='application/json',
                                HTTP_AUTHORIZATION='Bearer ' + token, secure=True)

    def test_the_channel_does_not_exist_in_a_single_machine(self):
        with override_settings(SOC_WAZUH_REMOTE=False):
            self.assertEqual(self.get_state().status_code, 404)
            self.assertEqual(self.post_report({}).status_code, 404)

    def test_the_state_needs_the_service_token(self):
        self.assertEqual(self.get_state('otro-token-' + 'y' * 20).status_code, 401)
        self.assertEqual(self.client.get('/nodo/estado/', secure=True).status_code, 401)
        self.assertEqual(self.post_report({}, 'otro-token-' + 'y' * 20).status_code, 401)

    def test_the_signed_state_lists_the_registered_senders(self):
        response = self.get_state()
        self.assertEqual(response.status_code, 200)
        self.assertIn('no-store', response['Cache-Control'])
        state = servicio_soc.validate(servicio_soc.verify(response.content, self.key.public_key()))
        self.assertEqual(state['acciones']['emisores'], {'ips': ['198.51.100.10', '198.51.100.11'], 'puerto': 5514})

    def test_reports_are_validated_and_kept_seven_days(self):
        for payload in ({'formato': 1, 'emitido_ms': 1, 'rechazo': '', 'acciones': {'ejecutar': {'ok': True, 'mensaje': ''}}},
                        {'formato': 1, 'emitido_ms': 1, 'rechazo': '', 'acciones': {'emisores': {'ok': 'sí', 'mensaje': ''}}},
                        {'formato': 1, 'emitido_ms': 1, 'rechazo': '', 'acciones': {'emisores': {'ok': True, 'mensaje': '', 'salida': 'x'}}},
                        {'formato': 1, 'emitido_ms': 1, 'rechazo': 'firma', 'acciones': {'emisores': {'ok': True, 'mensaje': ''}}},
                        {'formato': 1, 'emitido_ms': 1, 'rechazo': '', 'acciones': {'emisores': {'ok': True, 'mensaje': '', 'ips': ['x']}}},
                        {'formato': 1, 'acciones': {}}):
            with self.subTest(payload=payload):
                self.assertEqual(self.post_report(payload).status_code, 400)
        self.assertFalse(WazuhNodeReport.objects.exists())
        WazuhNodeReport.objects.create(received_at=timezone.now() - timedelta(days=8))
        response = self.post_report({'formato': 1, 'emitido_ms': now_ms(), 'rechazo': '',
                                     'acciones': {'emisores': {'ok': True, 'mensaje': 'ok\x1b[31m', 'ips': ['198.51.100.10']}}})
        self.assertEqual(response.status_code, 200)
        row = WazuhNodeReport.objects.get()
        self.assertTrue(row.ok)
        self.assertEqual(row.actions['emisores']['mensaje'], 'ok [31m')

    def end_to_end(self, handler):
        """El servicio contra las vistas reales del portal: firma, aplicación simulada e informe."""
        test = self

        class Channel:
            def state(self):
                return test.get_state().content

            def report(self, payload):
                test.assertEqual(test.post_report(payload).status_code, 200)
        config = servicio_soc.Config({'SOC_NODO_PORTAL_URL': 'https://10.20.0.10:8443', 'SOC_NODO_ESTADO_DIR': tempfile.mkdtemp()})
        quiet = {name: (lambda spec, context, name=name: {'ok': True, 'mensaje': name})
                 for name in servicio_soc.ACTIONS if name != 'emisores'}
        return servicio_soc.run_once(config, Channel(), self.key.public_key(), handlers={'emisores': handler, **quiet})

    def run_sync(self):
        with mock.patch('core.management.commands.sync_wazuh_sources.os.geteuid', return_value=0), \
                mock.patch('core.management.commands.sync_wazuh_sources.apply_rsyslog') as local, \
                mock.patch('core.source_ownership.synchronize'), \
                mock.patch('core.onboarding_verification.verify_pending_onboardings', return_value=0):
            try:
                call_command('sync_wazuh_sources', stdout=open('/dev/null', 'w'))
            finally:
                local.assert_not_called()  # con dos máquinas el portal no toca rsyslog

    def test_the_receiver_is_ready_only_for_the_senders_the_wazuh_vm_confirms(self):
        with self.assertRaisesMessage(CommandError, 'no ha confirmado'):
            self.run_sync()
        self.assertFalse(ExportConfiguration.objects.filter(receiver_ready=True).exists())
        # El servicio solo confirma lo que rsyslog admite de verdad tras aplicar: aquí, una de las dos IP.
        self.end_to_end(lambda spec, context: {'ok': True, 'mensaje': 'aplicado', 'ips': ['198.51.100.10']})
        self.run_sync()
        self.config.refresh_from_db()
        self.other.refresh_from_db()
        self.assertTrue(self.config.receiver_ready)
        self.assertFalse(self.other.receiver_ready)

    def test_a_failed_rejected_or_old_report_confirms_nothing(self):
        self.end_to_end(lambda spec, context: {'ok': False, 'mensaje': 'rsyslog no está activo'})
        with self.assertRaises(CommandError):
            self.run_sync()
        WazuhNodeReport.objects.create(ok=True, actions={'emisores': {'ok': True, 'mensaje': '', 'ips': ['198.51.100.10']}},
                                       received_at=timezone.now() - timedelta(minutes=11))
        WazuhNodeReport.objects.filter(ok=False).delete()
        with self.assertRaises(CommandError):
            self.run_sync()
        WazuhNodeReport.objects.create(rejected='Estado deseado con firma no válida.')
        with self.assertRaises(CommandError):
            self.run_sync()
        self.assertFalse(ExportConfiguration.objects.filter(receiver_ready=True).exists())

    def test_health_warns_without_a_recent_report_and_on_rejections(self):
        wazuh_node.health()
        issue = OperationalIssue.objects.get(key=wazuh_node.HEALTH_KEY, active=True)
        self.assertEqual(issue.severity, 'critical')
        self.assertIsNone(issue.client_id)  # de plataforma: ninguna empresa lo ve
        WazuhNodeReport.objects.create(rejected='Estado deseado con firma no válida.')
        wazuh_node.health()
        self.assertIn('rechazó', OperationalIssue.objects.get(key=wazuh_node.HEALTH_KEY, active=True).title)
        self.end_to_end(lambda spec, context: {'ok': False, 'mensaje': 'rsyslog no está activo'})
        wazuh_node.health()
        self.assertIn('rsyslog no está activo', OperationalIssue.objects.get(key=wazuh_node.HEALTH_KEY, active=True).details)
        self.end_to_end(lambda spec, context: {'ok': True, 'mensaje': 'aplicado', 'ips': ['198.51.100.10']})
        wazuh_node.health()
        self.assertFalse(OperationalIssue.objects.filter(key=wazuh_node.HEALTH_KEY, active=True).exists())
