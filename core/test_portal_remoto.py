"""M23, S.2 (a): el portal lee el indexador de la VM de Wazuh por la red privada y publica la proyección de los clientes con
un usuario limitado, sin el certificado de administración. Las credenciales se crean con su hash bcrypt y solo el hash
viaja a la VM de Wazuh. Sin red ni root."""
import importlib
import json
import os
import re
import tempfile
import urllib.error
from pathlib import Path
from unittest import mock

import bcrypt
from django.conf import settings
from django.core.management import call_command
from django.core.management.base import CommandError
from django.test import SimpleTestCase, TestCase, override_settings

from core import credenciales_indexador, servicio_soc, usuarios_indexador, wazuh_node, wazuh_scoped
from core.models import OperationalIssue

ROOT = Path(settings.BASE_DIR)


def ca_de_prueba():
    """CA autofirmada de prueba: las pruebas no dependen de la CA de un indexador instalado (en la CI no hay)."""
    from datetime import datetime, timedelta, timezone as dt
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'CA de prueba')])
    now = datetime.now(dt.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now).not_valid_after(now + timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True).sign(key, hashes.SHA256()))
    path = Path(tempfile.mkdtemp()) / 'indexer-ca.pem'
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return str(path)


class CredentialFiles(SimpleTestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.reader, self.projection = self.dir / 'indexer-reader.json', self.dir / 'indexer-projection.json'
        self.jwt_key, self.api_file = self.dir / 'wazuh-jwt.key', self.dir / 'wazuh-api.json'
        for patcher in (mock.patch.dict(os.environ, {'SOC_INDEXER_READER_FILE': str(self.reader),
                                                     'SOC_INDEXER_PROJECTION_FILE': str(self.projection),
                                                     'SOC_WAZUH_API_FILE': str(self.api_file)}),
                        mock.patch('grp.getgrnam', return_value=mock.Mock(gr_gid=os.getgid())),
                        mock.patch('core.credenciales_indexador.os.chown'), mock.patch('core.jwt_soc.os.chown')):
            patcher.start()
            self.addCleanup(patcher.stop)
        settings_patch = override_settings(SOC_WAZUH_JWT_KEY=str(self.jwt_key))
        settings_patch.enable()
        self.addCleanup(settings_patch.disable)


class CredentialsTests(CredentialFiles):
    def test_ensure_creates_the_projection_user_and_hashes_without_changing_passwords(self):
        self.reader.write_text(json.dumps({'username': 'soc_portal_reader', 'password': 'contraseña-existente-del-lector'}))
        done = dict((p.name, a) for p, a in credenciales_indexador.ensure())
        self.assertEqual(done, {'indexer-reader.json': 'hash añadido', 'indexer-projection.json': 'creado', 'wazuh-jwt.key': 'creada',
                                'wazuh-api.json': 'creado'})
        self.assertEqual(oct(self.api_file.stat().st_mode & 0o777), '0o640', 'el usuario del portal en la API de Wazuh')
        self.assertEqual(oct(self.jwt_key.stat().st_mode & 0o777), '0o640', 'la clave del JWT del SSO, para el portal')
        reader = json.loads(self.reader.read_text())
        self.assertEqual(reader['password'], 'contraseña-existente-del-lector', 'no cambia la contraseña')
        self.assertTrue(bcrypt.checkpw(reader['password'].encode(), reader['hash'].encode()))
        projection = json.loads(self.projection.read_text())
        self.assertEqual(projection['username'], 'soc_portal_projection')
        self.assertGreaterEqual(len(projection['password']), 30)
        self.assertEqual(oct(self.projection.stat().st_mode & 0o777), '0o640')
        before = (self.reader.read_text(), self.projection.read_text())
        self.assertEqual({a for _, a in credenciales_indexador.ensure()}, {'sin cambios'})
        self.assertEqual((self.reader.read_text(), self.projection.read_text()), before)
        self.assertEqual(credenciales_indexador.problems(), [])
        self.assertEqual(set(credenciales_indexador.hashes()), {'lector', 'proyeccion'})

    def test_a_reader_of_another_user_is_not_touched_and_is_reported(self):
        self.reader.write_text(json.dumps({'username': 'lector_antiguo', 'password': 'x' * 30}))
        before = self.reader.read_text()
        credenciales_indexador.ensure()
        self.assertEqual(self.reader.read_text(), before)
        self.assertTrue(any('lector_antiguo' in p for p in credenciales_indexador.problems()))
        self.assertNotIn('lector', credenciales_indexador.hashes())

    def test_the_command_needs_root_to_write_and_never_prints_secrets(self):
        with self.assertRaisesMessage(CommandError, 'Faltan credenciales'):
            call_command('nodo_credenciales', '--comprobar', stdout=open(os.devnull, 'w'))
        with mock.patch('core.management.commands.nodo_credenciales.os.geteuid', return_value=1000), \
                self.assertRaisesMessage(CommandError, 'root'):
            call_command('nodo_credenciales', '--aplicar')
        import io
        out = io.StringIO()
        with mock.patch('core.management.commands.nodo_credenciales.os.geteuid', return_value=0):
            call_command('nodo_credenciales', '--aplicar', stdout=out)
        data = json.loads(self.projection.read_text())
        self.assertNotIn(data['password'], out.getvalue())
        self.assertNotIn(data['hash'], out.getvalue())
        self.assertNotIn(json.loads(self.api_file.read_text())['password'], out.getvalue())


class ServiceUsersTests(SimpleTestCase):
    HASH = bcrypt.hashpw(b'prueba', bcrypt.gensalt(10)).decode()

    def test_only_the_two_known_users_and_bcrypt_hashes(self):
        servicio_soc._check_usuarios({'lector': self.HASH, 'proyeccion': self.HASH})
        for spec in ({}, {'admin': self.HASH}, {'lector': 'contraseña-en-claro'}, {'lector': self.HASH + '\n'}, None):
            with self.subTest(spec=spec), self.assertRaises(servicio_soc.Rejected):
                servicio_soc._check_usuarios(spec)

    def api(self, roles=None):
        calls, stored = [], {'roles': dict(roles or {}), 'rolesmapping': {}}

        def api(path, payload=None, method=None):
            calls.append((path, payload, method))
            kind, _, name = path.rpartition('/')
            kind = kind.rsplit('/', 1)[-1]
            if method == 'PUT':
                if kind in stored:
                    stored[kind][name] = payload
                return {}
            if kind in stored:
                if name not in stored[kind]:
                    raise urllib.error.HTTPError(path, 404, 'Not Found', {}, None)
                return {name: stored[kind][name]}
            return {}
        return api, calls

    def test_users_get_the_hash_their_fixed_role_and_mapping(self):
        api, calls = self.api()
        changed = usuarios_indexador.apply({'lector': self.HASH, 'proyeccion': self.HASH}, api)
        self.assertEqual(changed, ['rol soc_portal_reader', 'asignación de soc_portal_reader',
                                   'rol soc_portal_projection', 'asignación de soc_portal_projection'])
        users = [c for c in calls if '/internalusers/' in c[0]]
        self.assertEqual([c[0].rsplit('/', 1)[1] for c in users], ['soc_portal_reader', 'soc_portal_projection'])
        self.assertEqual(users[0][1]['hash'], self.HASH)
        self.assertNotIn('password', users[0][1])
        projection = next(c[1] for c in calls if c[0].endswith('roles/soc_portal_projection') and c[2] == 'PUT')
        self.assertEqual(projection['index_permissions'][0]['index_patterns'], ['soc-customer-*-events'])
        self.assertNotIn('read', projection['index_permissions'][0]['allowed_actions'])
        self.assertNotIn('indices:admin/create', json.dumps(projection))

    def test_the_reader_mapping_keeps_the_sso_backend_role_and_the_projection_mapping_is_exact(self):
        api, calls = self.api()
        stored = {'soc_portal_reader': {'backend_roles': ['soc_portal_reader'], 'users': [], 'hosts': []},
                  'soc_portal_projection': {'backend_roles': ['soc_portal_scoped'], 'users': ['soc_portal_projection'], 'hosts': []}}

        def with_mappings(path, payload=None, method=None):
            name = path.rsplit('/', 1)[1]
            if '/rolesmapping/' in path:
                if method == 'PUT':
                    stored[name] = payload
                    return {}
                return {name: stored[name]}
            return api(path, payload, method)
        usuarios_indexador.apply({'lector': self.HASH, 'proyeccion': self.HASH}, with_mappings)
        self.assertEqual(stored['soc_portal_reader'], {'backend_roles': ['soc_portal_reader'], 'users': ['soc_portal_reader'], 'hosts': []},
                         'el rol de fondo del SSO se conserva')
        self.assertEqual(stored['soc_portal_projection'], {'backend_roles': [], 'users': ['soc_portal_projection'], 'hosts': []},
                         'ninguna sesión del SSO escribe con la proyección')
        self.assertLess(servicio_soc.ACTIONS.index('usuarios'), servicio_soc.ACTIONS.index('sso'))

    def test_a_wider_role_than_requested_is_never_accepted(self):
        wider = json.loads(json.dumps(usuarios_indexador.ROLES['soc_portal_projection']))
        wider['index_permissions'][0]['index_patterns'] = ['*']
        api, _ = self.api()

        def stubborn(path, payload=None, method=None):  # el indexador no guarda lo pedido
            if path.endswith('roles/soc_portal_projection') and method != 'PUT':
                return {'soc_portal_projection': wider}
            return api(path, payload, method)
        with self.assertRaisesMessage(ValueError, 'Role verification failed'):
            usuarios_indexador.apply({'proyeccion': self.HASH}, stubborn)

    def test_the_service_action_has_a_fixed_message_and_no_hashes_in_the_report(self):
        context = servicio_soc.Context(None, tempfile.mkdtemp())
        spec = {'lector': self.HASH, 'proyeccion': self.HASH}
        with mock.patch('core.usuarios_indexador.apply', side_effect=urllib.error.URLError('detalle')):
            result = servicio_soc.apply({'acciones': {'usuarios': spec}}, context=context)
        self.assertEqual(result['usuarios']['mensaje'], 'No se pudieron crear o comprobar los usuarios del portal en el indexador.')
        with mock.patch('core.usuarios_indexador.apply', return_value=[]) as applied:
            result = servicio_soc._usuarios(spec, context)
            servicio_soc._usuarios(spec, context)
        applied.assert_called_once()  # cada 30 minutos o al cambiar un hash
        self.assertNotIn(self.HASH, json.dumps(servicio_soc.check_result('usuarios', result)))

    def test_the_reader_role_is_the_same_as_the_single_machine_script(self):
        script = (ROOT / 'deploy/wazuh/crear_lector_indexador.sh').read_text()
        role = json.loads(re.search(r"roles/\$NAME\" -H 'Content-Type: application/json' \\\n\s+-d '([^']+)'", script).group(1))
        self.assertEqual(role['index_permissions'], usuarios_indexador.ROLES['soc_portal_reader']['index_permissions'])


class ReaderUrlTests(SimpleTestCase):
    def test_the_reader_uses_the_private_address_with_tls_verified(self):
        from core import reporting
        with mock.patch.dict(os.environ, {'SOC_INDEXER_URL': 'https://10.20.0.20:9200/'}):
            importlib.reload(reporting)
        self.addCleanup(importlib.reload, reporting)
        patcher = mock.patch.dict(os.environ, {'SOC_INDEXER_CA': ca_de_prueba()})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.assertEqual(reporting.INDEXER_URL, 'https://10.20.0.20:9200/wazuh-alerts-*/_search')
        seen = {}

        def https_open(handler, request):
            seen.update(url=request.full_url, verify=handler._context.verify_mode, hostname=handler._context.check_hostname)
            raise urllib.error.URLError('sin red en la prueba')
        with mock.patch('urllib.request.HTTPSHandler.https_open', autospec=True, side_effect=https_open), \
                self.assertRaises(urllib.error.URLError):
            reporting._search({}, 'Basic x', index='wazuh-events-v5-*')
        import ssl
        self.assertEqual(seen, {'url': 'https://10.20.0.20:9200/wazuh-events-v5-*/_search', 'verify': ssl.CERT_REQUIRED, 'hostname': True})
        opener = reporting.indexer_opener()
        from core.mail_delivery import _NoRedirect
        self.assertTrue(any(isinstance(h, _NoRedirect) for h in opener.handlers), 'sin redirecciones: no reenvía la credencial')
        self.assertFalse(any(isinstance(h, urllib.request.ProxyHandler) and h.proxies for h in opener.handlers), 'sin proxy')


@override_settings(SOC_WAZUH_VERSION=5, SOC_WAZUH_REMOTE=True)
class PortalTests(CredentialFiles, TestCase):
    def test_only_the_hashes_travel_in_the_state(self):
        self.assertNotIn('usuarios', wazuh_node.desired_state()['acciones'], 'sin credenciales, no se pide nada')
        credenciales_indexador.ensure()
        state = json.dumps(wazuh_node.desired_state())
        for path in (self.reader, self.projection):
            data = json.loads(path.read_text())
            self.assertIn(data['hash'], state)
            self.assertNotIn(data['password'], state)
        servicio_soc.validate(json.loads(state))

    def test_the_projection_is_written_with_the_limited_user_never_the_admin_certificate(self):
        credenciales_indexador.ensure()
        seen = {}

        def https_open(handler, request):
            seen.update(url=request.full_url, auth=request.get_header('Authorization'))
            response = mock.MagicMock()
            response.__enter__.return_value.read.return_value = b'{"deleted": 0, "failures": []}'
            return response
        with mock.patch.dict(os.environ, {'SOC_INDEXER_CA': ca_de_prueba()}), \
                mock.patch('core.reporting.INDEXER_BASE', 'https://10.20.0.20:9200'), \
                mock.patch('urllib.request.OpenerDirector.open', autospec=True,
                           side_effect=lambda director, request, timeout=None: https_open(None, request)), \
                mock.patch('ssl.SSLContext.load_cert_chain', side_effect=AssertionError('certificado de administración')):
            wazuh_scoped.projection_request('/soc-customer-7-events/_delete_by_query', b'{}')
        data = json.loads(self.projection.read_text())
        import base64
        self.assertEqual(seen['url'], 'https://10.20.0.20:9200/soc-customer-7-events/_delete_by_query')
        self.assertEqual(base64.b64decode(seen['auth'].split()[1]).decode(), f"soc_portal_projection:{data['password']}")

    def test_missing_credentials_raise_a_platform_warning(self):
        wazuh_node.health()
        issue = OperationalIssue.objects.get(key=wazuh_node.CREDENTIALS_HEALTH, active=True)
        self.assertIn('nodo_credenciales', issue.details)
        self.assertIsNone(issue.client_id)
        credenciales_indexador.ensure()
        wazuh_node.health()
        self.assertFalse(OperationalIssue.objects.filter(key=wazuh_node.CREDENTIALS_HEALTH, active=True).exists())
