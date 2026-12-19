"""M23, S.1 tercera parte (a): contenido propio, seguridad del SSO y lo de cada cliente por el servicio del SOC de la VM
de Wazuh. Sin red ni root: el indexador y el panel se sustituyen."""
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
from datetime import timedelta
from pathlib import Path
from unittest import mock

from django.conf import settings
from django.test import SimpleTestCase, TestCase, override_settings
from django.utils import timezone

from core import servicio_soc, wazuh5_content, wazuh_clientes, wazuh_node, wazuh_scoped
from core.background_jobs import wazuh5_content_health
from core.models import Client, Device, OperationalIssue, SecurityEvidence, Site, WazuhNodeReport, WorkerState

ROOT = Path(settings.BASE_DIR)


def now_ms():
    return int(time.time() * 1000)


class InstallListTests(SimpleTestCase):
    def test_the_wazuh_vm_install_list_is_enough_and_does_not_bring_django(self):
        """Lo que copia instalar_servicio_soc.sh, solo, en un directorio vacío: todo se importa sin Django."""
        script = (ROOT / 'deploy/wazuh5/nodo/instalar_servicio_soc.sh').read_text()
        files = re.search(r'^MODULOS="([^"]+)"', script, re.M).group(1).split()
        work = Path(tempfile.mkdtemp())
        for name in files:
            (work / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(ROOT / name, work / name)
        code = '''
import sys
sys.path.insert(0, '.')  # la unidad lo ejecuta con `python3 -m` desde /srv/soc-nodo
from core import servicio_soc, wazuh5_syslog, vpn_sistema, dns_sistema, wazuh5_loader, wazuh5_sso, wazuh_clientes, wazuh_isolation
from core import snapshot_indexador, recovery_components, usuarios_indexador, copia_cifrada
from core import wazuh5_content, wazuh_api, wazuh5_agentes
assert '<agent_config os="Windows">' in wazuh5_agentes.group_config()  # las plantillas de los grupos van con el código
wazuh_clientes.load('sync_wazuh_dashboards'); wazuh_clientes.load('soc_dashboard_design')
assert not [m for m in sys.modules if m == 'django' or m.startswith('django.')], 'Django importado'
print(wazuh5_content.digest())
'''
        result = subprocess.run([sys.executable, '-I', '-c', code], cwd=work, capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr[-2000:])
        self.assertEqual(result.stdout.strip(), wazuh5_content.digest(), 'la VM calcula la misma huella del contenido')


class SchemaTests(SimpleTestCase):
    def item(self, **changes):
        item = {'id': 7, 'nombre': 'Talleres Ejemplo', 'marca': 'ib-red', 'logo': 'https://soc.example.test/static/logo.png',
                'origen': 'https://soc.example.test'}
        item.update(changes)
        return item

    def test_clients_carry_only_plain_text_and_https_addresses(self):
        servicio_soc._check_clientes({'clientes': [self.item()]})
        for change in ({'nombre': 'Talleres\n### Otro'}, {'nombre': ''}, {'marca': 'x' * 101}, {'id': 0}, {'id': True},
                       {'logo': 'https://soc.example.test/logo.png)![x](https://evil.test'}, {'logo': 'http://soc.example.test/l.png'},
                       {'origen': 'https://soc.example.test/cliente'}, {'origen': 'https://u:p@soc.example.test'}):
            with self.subTest(change=change), self.assertRaises(servicio_soc.Rejected):
                servicio_soc._check_clientes({'clientes': [self.item(**change)]})
        with self.assertRaises(servicio_soc.Rejected):
            servicio_soc._check_clientes({'clientes': [self.item(), self.item(nombre='Otro')]})

    def test_sso_takes_only_the_portal_public_key_and_content_only_a_digest(self):
        from cryptography.hazmat.primitives.asymmetric import ec
        from core import jwt_soc
        pem = jwt_soc.public_pem(ec.generate_private_key(ec.SECP256R1()))
        self.assertEqual(servicio_soc.SCHEMAS['sso']({'clave_jwt': pem}), {'clave_jwt': pem})
        for spec in ({}, {'proxies': '.*'}, {'clave_jwt': pem, 'proxies': '.*'}, {'clave_jwt': 'no es una clave'}, None, []):
            with self.subTest(spec=spec), self.assertRaises(servicio_soc.Rejected):
                servicio_soc.SCHEMAS['sso'](spec)
        with self.assertRaises(servicio_soc.Rejected):
            servicio_soc._check_contenido({'sha256': 'x' * 64})


class ServiceContentAndSsoTests(SimpleTestCase):
    def setUp(self):
        self.context = servicio_soc.Context(None, tempfile.mkdtemp(), now_ms())
        self.spec = {'sha256': wazuh5_content.digest()}

    def test_another_version_of_the_content_is_not_applied(self):
        with mock.patch('core.wazuh5_loader.problems') as problems, \
                self.assertRaisesMessage(servicio_soc.ServiceError, 'no es el de la versión del portal'):
            servicio_soc._contenido({'sha256': 'a' * 64}, self.context)
        problems.assert_not_called()

    def test_missing_content_is_applied_and_checked_every_thirty_minutes(self):
        with mock.patch('core.wazuh5_loader.problems', side_effect=[['Falta la integración soc-unifi.'], []]) as problems, \
                mock.patch('core.wazuh5_loader.apply', return_value=['integración soc-unifi']) as apply:
            result = servicio_soc._contenido(self.spec, self.context)
            self.assertEqual((result['ok'], result['cambios'], result['problemas']), (True, ['integración soc-unifi'], []))
            self.context.now_ms += 10 * 60 * 1000
            self.assertEqual(servicio_soc._contenido(self.spec, self.context), result)  # en caché
        self.assertEqual((problems.call_count, apply.call_count), (2, 1))
        self.context.now_ms += 25 * 60 * 1000
        with mock.patch('core.wazuh5_loader.problems', return_value=[]) as problems:
            servicio_soc._contenido(self.spec, self.context)
        problems.assert_called_once()

    def test_indexer_messages_never_reach_the_report(self):
        raw = 'Content Manager: {"error": "detalle interno del indexador"}'
        with mock.patch('core.wazuh5_loader.problems', side_effect=RuntimeError(raw)), \
                self.assertRaises(servicio_soc.ServiceError) as caught:
            servicio_soc._contenido(self.spec, self.context)
        self.assertNotIn('detalle interno', str(caught.exception))
        result = servicio_soc.apply({'acciones': {'contenido': self.spec}}, context=self.context)
        self.assertNotIn('detalle interno', json.dumps(result))

    def test_sso_security_is_applied_and_loaded_only_when_something_differs(self):
        from cryptography.hazmat.primitives.asymmetric import ec
        from core import jwt_soc
        portal = jwt_soc.public_pem(ec.generate_private_key(ec.SECP256R1()))
        key_file = Path(tempfile.mkdtemp()) / 'jwt-verificacion.key'
        jwt_soc.ensure_key(key_file)
        env = {'SOC_WAZUH_JWT_KEY': str(key_file), 'SOC_WAZUH_JWT_ISSUER': jwt_soc.VERIFY_ISSUER}
        with mock.patch.dict('os.environ', env), \
                mock.patch('core.wazuh5_sso.problems', side_effect=[['Falta el rol soc_portal_scoped o es distinto.'], []]), \
                mock.patch('core.wazuh5_sso.apply', return_value=['rol soc_portal_scoped']), \
                mock.patch('core.wazuh5_sso.load_config', return_value=True) as load:
            result = servicio_soc._sso({'clave_jwt': portal}, self.context)
        self.assertTrue(result['ok'])
        self.assertEqual(result['cambios'], ['rol soc_portal_scoped', 'configuración de seguridad'])
        host, keys = load.call_args[0]
        self.assertEqual(host, '127.0.0.1')
        self.assertEqual(keys[jwt_soc.PORTAL_ISSUER], portal)
        self.assertEqual(keys[jwt_soc.VERIFY_ISSUER], jwt_soc.public_pem(jwt_soc.load_private(key_file)), 'la de esta VM, no la del portal')
        with mock.patch.dict('os.environ', {**env, 'SOC_WAZUH_JWT_ISSUER': jwt_soc.PORTAL_ISSUER}), \
                self.assertRaisesMessage(servicio_soc.ServiceError, 'centro-soc-verificacion'):
            servicio_soc._sso({'clave_jwt': portal}, self.context)


class ServiceClientTests(SimpleTestCase):
    def setUp(self):
        self.context = servicio_soc.Context(None, tempfile.mkdtemp(), now_ms())
        self.clients = [{'id': i, 'nombre': f'Cliente {i}', 'marca': 'ib-red', 'logo': 'https://soc.example.test/l.png',
                         'origen': 'https://soc.example.test'} for i in range(1, 6)]
        self.calls = []

    def provision(self, client_id, description, api, on_created=None, objects=None, verify=None):
        self.calls.append((client_id, description, objects is not None))
        if client_id == 3:
            raise urllib.error.URLError('indexador caído')
        if client_id == 1 and on_created:
            on_created()
        verify(client_id)
        return client_id == 1

    def run_clients(self):
        with mock.patch('core.wazuh_clientes.provision', side_effect=self.provision), \
                mock.patch('core.wazuh_isolation.verify_isolation') as verify:
            result = servicio_soc._clientes({'clientes': self.clients}, self.context)
        return result, verify

    def test_three_clients_per_run_each_every_five_minutes_with_their_brand(self):
        result, verify = self.run_clients()
        self.assertEqual([c[0] for c in self.calls], [1, 2, 3])
        self.assertEqual(self.calls[0][1], 'ib-red · cliente 1')
        self.assertTrue(all(call[2] for call in self.calls), 'objetos del tenant en la primera vez')
        verify.assert_any_call(1, 5)
        self.assertEqual(set(result['listos']), {'1', '2'})
        self.assertEqual(result['fallos'], [3])
        self.assertEqual(set(result['indices_nuevos']), {'1'})
        self.assertFalse(result['ok'])
        self.context.now_ms += 60 * 1000
        self.calls.clear()
        self.run_clients()
        self.assertEqual([c[0] for c in self.calls], [4, 5])
        self.context.now_ms += 5 * 60 * 1000
        self.calls.clear()
        self.run_clients()
        self.assertEqual([c[0] for c in self.calls], [1, 2, 3])
        self.assertFalse(self.calls[0][2], 'sin cambio de nombre no se rehacen los objetos')


@override_settings(SOC_WAZUH_VERSION=5, SOC_WAZUH_REMOTE=True)
class PortalTests(TestCase):
    def setUp(self):
        self.company = Client.objects.create(name='Talleres   Ejemplo', code='talleres')
        self.other = Client.objects.create(name='Otra', code='otra')
        Client.objects.create(name='Inactiva', code='inactiva', active=False)

    def report(self, item, received=None):
        values = wazuh_node.parse_report({'formato': 1, 'emitido_ms': now_ms(), 'rechazo': '', 'acciones': item})
        return WazuhNodeReport.objects.create(received_at=received or timezone.now(), **values)

    def test_the_state_carries_the_content_digest_and_active_clients_with_their_brand(self):
        state = servicio_soc.validate(json.loads(json.dumps(wazuh_node.desired_state())))
        actions = state['acciones']
        self.assertEqual(actions['contenido'], {'sha256': wazuh5_content.digest()})
        self.assertNotIn('sso', actions, 'sin la clave del JWT del portal no se pide el SSO')
        clients = {c['id']: c for c in actions['clientes']['clientes']}
        self.assertEqual(set(clients), {self.company.pk, self.other.pk})
        self.assertEqual(clients[self.company.pk]['nombre'], 'Talleres Ejemplo')
        self.assertTrue(clients[self.company.pk]['origen'].startswith('https://'))

    def test_a_client_with_invalid_branding_is_left_out_instead_of_rejecting_everything(self):
        logos = iter(['https://soc.example.test/logo de prueba.png', 'https://soc.example.test/logo.png'])
        with mock.patch('core.branding.dashboard_logo_url', side_effect=lambda: next(logos)):
            clients = wazuh_node.clients_spec()['clientes']
        self.assertEqual([c['id'] for c in clients], [self.other.pk], 'el cliente con un logo no válido se deja fuera')
        servicio_soc._check_clientes({'clientes': clients})

    def test_client_readiness_comes_from_the_report(self):
        wazuh_scoped.synchronize()
        self.assertFalse(wazuh_scoped.binding_ready(self.company.pk))
        verified = now_ms()
        self.report({'clientes': {'ok': False, 'mensaje': '', 'listos': {str(self.company.pk): verified},
                                  'fallos': [self.other.pk], 'indices_nuevos': {}}})
        # Con dos máquinas, la proyección se publica con el usuario limitado (S.2), nunca con el certificado de administración.
        with mock.patch.object(wazuh_scoped, 'admin_request') as admin, mock.patch.object(wazuh_scoped, 'bulk_publish') as publish, \
                mock.patch.object(wazuh_scoped, 'projection_request', return_value=b'{}') as projection:
            wazuh_scoped.synchronize()
        admin.assert_not_called()
        publish.assert_not_called()  # sin evidencias que publicar
        self.assertIn(f'soc-customer-{self.company.pk}-events/_delete_by_query', projection.call_args[0][0])
        self.assertTrue(wazuh_scoped.binding_ready(self.company.pk))
        self.assertFalse(wazuh_scoped.binding_ready(self.other.pk))
        WorkerState.objects.filter(pk=f'wazuh-customer-{self.company.pk}').update(
            last_success_at=timezone.now() - timedelta(minutes=16))
        WazuhNodeReport.objects.all().delete()
        wazuh_scoped.synchronize()
        self.assertFalse(wazuh_scoped.binding_ready(self.company.pk), 'sin informe, la verificación caduca')

    def test_a_new_index_republishes_the_projection_once(self):
        device = Device.objects.create(site=Site.objects.create(client=self.company, name='S', code='s'), name='FW', vendor='opnsense')
        evidence = SecurityEvidence.objects.create(uid='a' * 64, device=device, observed_at=timezone.now(), engine='suricata',
                                                   signature='Firma', client_scope_id=self.company.pk, wazuh_published_at=timezone.now())
        created = now_ms()
        item = {'clientes': {'ok': True, 'mensaje': '', 'listos': {}, 'fallos': [], 'indices_nuevos': {str(self.company.pk): created}}}
        self.report(item)
        wazuh_scoped.synchronize()
        evidence.refresh_from_db()
        self.assertIsNone(evidence.wazuh_published_at)
        SecurityEvidence.objects.filter(pk=evidence.pk).update(wazuh_published_at=timezone.now())
        wazuh_scoped.synchronize()  # el mismo informe otra vez
        evidence.refresh_from_db()
        self.assertIsNotNone(evidence.wazuh_published_at)

    def test_content_health_reads_the_report_without_the_admin_certificate(self):
        with mock.patch('core.wazuh5_loader.problems') as local:
            wazuh5_content_health(timezone.now())
            issue = OperationalIssue.objects.get(key='platform:wazuh5-content', active=True)
            self.assertIn('sin dato', issue.details)
            WorkerState.objects.filter(pk='wazuh5-content').delete()
            self.report({'contenido': {'ok': False, 'mensaje': 'Contenido propio incompleto.',
                                       'problemas': ['Falta el detector activo de soc-unifi.'], 'cambios': [],
                                       'comprobado_ms': now_ms()}})
            wazuh5_content_health(timezone.now())
            self.assertIn('soc-unifi', OperationalIssue.objects.get(key='platform:wazuh5-content', active=True).details)
            WorkerState.objects.filter(pk='wazuh5-content').delete()
            self.report({'contenido': {'ok': True, 'mensaje': 'ok', 'problemas': [], 'cambios': [], 'comprobado_ms': now_ms()}},
                        received=timezone.now() + timedelta(seconds=1))
            wazuh5_content_health(timezone.now() + timedelta(seconds=2))
        local.assert_not_called()
        self.assertFalse(OperationalIssue.objects.filter(key='platform:wazuh5-content', active=True).exists())

    def test_report_fields_for_the_new_actions_are_closed(self):
        for item in ({'clientes': {'ok': True, 'mensaje': '', 'listos': {'uno': 1}}},
                     {'clientes': {'ok': True, 'mensaje': '', 'fallos': [0]}},
                     {'contenido': {'ok': True, 'mensaje': '', 'salida': 'texto crudo'}},
                     {'sso': {'ok': True, 'mensaje': '', 'problemas': 'no es una lista'}}):
            with self.subTest(item=item), self.assertRaises(servicio_soc.Rejected):
                wazuh_node.parse_report({'formato': 1, 'emitido_ms': 1, 'rechazo': '', 'acciones': item})


class SharedNamesTests(SimpleTestCase):
    def test_single_machine_and_service_use_the_same_names_and_role(self):
        self.assertIs(wazuh_scoped.names, wazuh_clientes.names)
        self.assertEqual(wazuh_scoped.role_definition(7), wazuh_clientes.role_definition(7))
        self.assertEqual(hashlib.sha256(json.dumps(wazuh_scoped.MAPPING, sort_keys=True).encode()).hexdigest(),
                         hashlib.sha256(json.dumps(wazuh_clientes.MAPPING, sort_keys=True).encode()).hexdigest())
