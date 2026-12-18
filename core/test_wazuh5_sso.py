"""SSO del panel con Wazuh 5 (M22, entrega 22.6; JWT desde M23, S.6).

Probado en el laboratorio de Wazuh 5.0.0 de punta a punta: con `wazuh5_sso` aplicado (roles por la API y la
configuración con securityadmin.sh) y la instancia SSO del panel de `deploy/wazuh5/sso`, `verify_isolation` del
cliente 990 pasa completa (datos, denegaciones, objetos de su espacio, espacio global denegado y escrituras
denegadas), y unas cabeceras de identidad sin proxy interno reciben 401.
"""
import copy
import json
import re
import subprocess
from pathlib import Path
from unittest import mock

from django.core.management import call_command
from django.core.management.base import CommandError
from django.test import SimpleTestCase, override_settings

from . import wazuh5_sso

ROOT = Path(__file__).resolve().parent.parent
DEFAULT = json.loads((Path(__file__).parent / 'fixtures' / 'wazuh5' / 'seguridad-por-defecto.json').read_text())['config']


class FakeSecurity:
    def __init__(self, config=None, roles=None, mappings=None):
        self.config = copy.deepcopy(config or DEFAULT)
        self.roles = roles if roles is not None else {'soc_portal_reader': {}, 'all_access': {}}
        self.mappings = mappings if mappings is not None else {'soc_portal_reader': {'users': ['soc_portal_reader'], 'backend_roles': []}}
        self.writes = []

    def __call__(self, path, payload=None, method=None):
        name = path.rsplit('/', 1)[1]
        if method == 'PUT':
            self.writes.append((path, payload))
            if '/roles/' in path:
                self.roles[name] = payload
            elif '/rolesmapping/' in path:
                self.mappings[name] = payload
            else:
                raise AssertionError('La configuración de seguridad no se cambia por la API: ' + path)
            return {}
        if path.endswith('securityconfig'):
            return {'config': self.config}
        if path.endswith('rolesmapping'):
            return self.mappings
        return self.roles


def jwt_keys():
    from cryptography.hazmat.primitives.asymmetric import ec
    from . import jwt_soc
    return {jwt_soc.PORTAL_ISSUER: jwt_soc.public_pem(ec.generate_private_key(ec.SECP256R1())),
            jwt_soc.VERIFY_ISSUER: jwt_soc.public_pem(ec.generate_private_key(ec.SECP256R1()))}


def ready_roles():
    return {'soc_portal_reader': {}, **{name: copy.deepcopy(role) for name, role in wazuh5_sso.ROLES.items()}}


class SsoSecurityTests(SimpleTestCase):
    def test_the_desired_config_uses_jwt_and_disables_the_proxy(self):
        keys = jwt_keys()
        want = wazuh5_sso.desired_config(DEFAULT, keys)['dynamic']
        self.assertFalse(want['authc']['proxy_auth_domain']['http_enabled'], 'unas cabeceras ya no bastan')
        portal = want['authc']['soc_jwt_portal']
        self.assertEqual((portal['http_enabled'], portal['http_authenticator']['type'], portal['authentication_backend']['type']),
                         (True, 'jwt', 'noop'))
        config = portal['http_authenticator']['config']
        self.assertEqual((config['signing_key'], config['required_issuer'], config['roles_key'], config['jwt_header']),
                         (keys['centro-soc-portal'], 'centro-soc-portal', 'roles', 'Authorization'))
        self.assertEqual(want['authc']['soc_jwt_verificacion']['http_authenticator']['config']['required_issuer'], 'centro-soc-verificacion')
        self.assertTrue(want['kibana']['multitenancy_enabled'])
        self.assertEqual(want['authc']['basic_internal_auth_domain'], DEFAULT['dynamic']['authc']['basic_internal_auth_domain'])  # intacto
        self.assertEqual(wazuh5_sso.config_problems(wazuh5_sso.desired_config(DEFAULT, keys), keys), [])
        self.assertGreaterEqual(len(wazuh5_sso.config_problems(DEFAULT, keys)), 3)
        # Una clave retirada deja de valer: su dominio se borra.
        only_portal = {'centro-soc-portal': keys['centro-soc-portal']}
        self.assertNotIn('soc_jwt_verificacion', wazuh5_sso.desired_config(wazuh5_sso.desired_config(DEFAULT, keys), only_portal)['dynamic']['authc'])
        self.assertIn('Hay un dominio JWT del SOC con una clave retirada.',
                      wazuh5_sso.config_problems(wazuh5_sso.desired_config(DEFAULT, keys), only_portal))
        for bad in ({}, {'otro-emisor': keys['centro-soc-portal']}, {'centro-soc-portal': 'no es una clave'}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                wazuh5_sso.desired_config(DEFAULT, bad)

    def test_apply_creates_roles_and_mappings_through_the_api_but_never_the_config(self):
        fake = FakeSecurity()
        keys = jwt_keys()
        with mock.patch.object(wazuh5_sso, '_api', fake):
            self.assertEqual(wazuh5_sso.apply(), ['rol soc_portal_scoped', 'rol soc_portal_global', 'asignación de soc_portal_scoped',
                                                  'asignación de soc_portal_global'])
            self.assertEqual(wazuh5_sso.apply(), [])  # repetirlo no cambia nada
            self.assertEqual(wazuh5_sso.problems(keys), wazuh5_sso.config_problems(DEFAULT, keys))  # falta solo la configuración
        self.assertEqual(fake.roles['soc_portal_scoped'], {'cluster_permissions': ['cluster_composite_ops_ro'], 'index_permissions': [],
                                                           'tenant_permissions': []})  # marca sin datos: los da el rol del cliente
        self.assertEqual(fake.mappings['soc_portal_reader'], {'users': ['soc_portal_reader'], 'backend_roles': []}, 'el lector no cambia')

    def test_the_global_role_reads_wazuh_and_the_global_space_but_no_client_space(self):
        role = wazuh5_sso.GLOBAL_ROLE_DEFINITION
        self.assertEqual(role['tenant_permissions'], [{'tenant_patterns': ['global_tenant'], 'allowed_actions': ['kibana_all_read']}])
        pattern = role['index_permissions'][1]['index_patterns'][0]
        expression = re.compile(pattern.strip('/'))
        self.assertTrue(expression.fullmatch('.kibana') and expression.fullmatch('.kibana_1'))
        self.assertFalse(expression.fullmatch('.kibana_1539083495_soccustomer990_1'), 'el espacio de un cliente no')
        self.assertFalse(any('soc-customer' in p for perm in role['index_permissions'] for p in perm['index_patterns']))
        self.assertTrue(all(perm['allowed_actions'] == ['read'] for perm in role['index_permissions']))

    def test_problems_lists_every_missing_piece(self):
        keys = jwt_keys()
        ready = FakeSecurity(config=wazuh5_sso.desired_config(DEFAULT, keys), roles=ready_roles(), mappings=dict(wazuh5_sso.MAPPINGS))
        with mock.patch.object(wazuh5_sso, '_api', ready):
            self.assertEqual(wazuh5_sso.problems(keys), [])
        broken = ready_roles()
        broken['soc_portal_scoped']['index_permissions'] = [{'index_patterns': ['*'], 'allowed_actions': ['read']}]
        with mock.patch.object(wazuh5_sso, '_api', FakeSecurity(config=ready.config, roles=broken, mappings=ready.mappings)):
            self.assertEqual(wazuh5_sso.problems(keys), ['Falta el rol soc_portal_scoped o es distinto.'])
        enabled = copy.deepcopy(ready.config)
        enabled['dynamic']['authc']['proxy_auth_domain']['http_enabled'] = True
        with mock.patch.object(wazuh5_sso, '_api', FakeSecurity(config=enabled, roles=ready_roles(), mappings=ready.mappings)):
            self.assertIn('La autenticación por proxy sigue activa: unas cabeceras bastarían para entrar.', wazuh5_sso.problems(keys))

    def test_the_config_is_loaded_with_securityadmin_verifying_the_hostname(self):
        calls = []
        keys = jwt_keys()

        def run(command, **kwargs):
            calls.append(command)
            loaded = json.loads(Path(command[command.index('-f') + 1]).read_text())
            self.assertEqual(loaded['_meta'], {'type': 'config', 'config_version': 2})
            self.assertTrue(loaded['config']['dynamic']['kibana']['multitenancy_enabled'])
            self.assertEqual(loaded['config']['dynamic']['authc']['soc_jwt_portal']['http_authenticator']['config']['signing_key'],
                             keys['centro-soc-portal'])
            return subprocess.CompletedProcess(command, 0, 'Done with success', '')
        with mock.patch.object(wazuh5_sso, '_api', FakeSecurity()), mock.patch('subprocess.run', side_effect=run):
            self.assertTrue(wazuh5_sso.load_config('indexer.example.test', keys))
        command = calls[0]
        self.assertEqual(command[command.index('-h') + 1], 'indexer.example.test')
        self.assertNotIn('-nhnv', command)  # sin desactivar la verificación (invariante 9)
        self.assertEqual(command[command.index('-t') + 1], 'config')
        with mock.patch.object(wazuh5_sso, '_api', FakeSecurity()), \
                mock.patch('subprocess.run', return_value=subprocess.CompletedProcess([], 1, 'ERR', '')), \
                self.assertRaisesMessage(RuntimeError, 'securityadmin no cargó'):
            wazuh5_sso.load_config('indexer.example.test', keys)
        with mock.patch.object(wazuh5_sso, '_api', FakeSecurity(config=wazuh5_sso.desired_config(DEFAULT, keys))), \
                mock.patch('subprocess.run', side_effect=AssertionError('no debe ejecutar')):
            self.assertFalse(wazuh5_sso.load_config('indexer.example.test', keys))

    @override_settings(SOC_WAZUH_VERSION=5)
    def test_the_command_needs_root(self):
        with mock.patch('core.management.commands.wazuh5_sso.os.geteuid', return_value=1000), self.assertRaisesMessage(CommandError, 'root'):
            call_command('wazuh5_sso', '--comprobar')

    def test_the_dashboard_template_matches_nginx_and_the_isolation_check(self):
        template = (ROOT / 'deploy' / 'wazuh5' / 'sso' / 'opensearch_dashboards_sso.yml.example').read_text()
        settings = dict(re.findall(r'^([A-Za-z_.]+):\s*(.+)$', template, re.M))
        self.assertEqual((settings['server.host'], settings['server.port'], settings['server.basePath']), ('127.0.0.1', '5602', '"/wazuh"'))
        self.assertEqual(settings['opensearch_security.auth.type'], '"jwt"')
        self.assertEqual(settings['opensearch_security.jwt.header'], '"Authorization"')
        self.assertNotIn('proxycache', template)
        self.assertEqual(settings['opensearch_security.multitenancy.enabled'], 'true')
        self.assertEqual(settings['opensearch.ssl.verificationMode'], 'full')
        self.assertEqual(set(json.loads(settings['opensearch.requestHeadersAllowlist'])), {'securitytenant', 'Authorization'})
        nginx = (ROOT / 'deploy' / 'nginx' / 'soc-wazuh-rutas.conf.example').read_text()
        self.assertIn('proxy_pass https://127.0.0.1:5602;', nginx)
        self.assertIn('auth_request_set $soc_wazuh_authorization $upstream_http_x_soc_wazuh_authorization;', nginx)
        self.assertIn('proxy_set_header Authorization $soc_wazuh_authorization;', nginx)
        self.assertNotIn('proxy_set_header Authorization "";', nginx)
        from . import wazuh_isolation
        self.assertEqual(wazuh_isolation.SSO_URL, 'https://127.0.0.1:5602/wazuh')
        unit = (ROOT / 'deploy' / 'wazuh5' / 'sso' / 'wazuh-dashboard-sso.service').read_text()
        self.assertIn('-c /etc/wazuh-dashboard/opensearch_dashboards_sso.yml', unit)
        self.assertIn('StateDirectory=wazuh-dashboard-sso', unit)  # path.data de la plantilla
        self.assertIn('/var/lib/wazuh-dashboard-sso', template)
