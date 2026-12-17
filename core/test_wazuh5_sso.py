"""SSO del panel con Wazuh 5 (M22, entrega 22.6).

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


class SsoSecurityTests(SimpleTestCase):
    def test_the_desired_config_enables_our_proxy_domain_only_from_internal_proxies(self):
        want = wazuh5_sso.desired_config(DEFAULT)['dynamic']
        proxy = want['authc']['proxy_auth_domain']
        self.assertEqual((proxy['http_enabled'], proxy['order']), (True, 0))
        self.assertEqual(proxy['http_authenticator']['config'], {'user_header': 'x-soc-wazuh-user', 'roles_header': 'x-soc-wazuh-roles'})
        self.assertEqual(want['http']['xff'], {'enabled': True, 'internalProxies': r'127\.0\.0\.1', 'remoteIpHeader': 'x-forwarded-for'})
        self.assertTrue(want['kibana']['multitenancy_enabled'])
        self.assertEqual(want['authc']['basic_internal_auth_domain'], DEFAULT['dynamic']['authc']['basic_internal_auth_domain'])  # intacto
        self.assertEqual(len(wazuh5_sso.config_problems(DEFAULT)), 3)
        self.assertEqual(wazuh5_sso.config_problems(wazuh5_sso.desired_config(DEFAULT)), [])
        # Las cabeceras son las que pone el portal (wazuh_sso) y Nginx.
        sso = (ROOT / 'core' / 'wazuh_sso.py').read_text()
        self.assertIn("response['X-SOC-Wazuh-User']", sso)
        self.assertIn("response['X-SOC-Wazuh-Roles']", sso)

    def test_apply_creates_roles_and_mappings_through_the_api_but_never_the_config(self):
        fake = FakeSecurity()
        with mock.patch.object(wazuh5_sso, '_api', fake):
            self.assertEqual(wazuh5_sso.apply(), ['rol soc_portal_scoped', 'asignación de soc_portal_scoped', 'asignación de soc_portal_reader'])
            self.assertEqual(fake.mappings['soc_portal_reader'], {'backend_roles': ['soc_portal_reader'], 'users': ['soc_portal_reader'], 'hosts': []})
            self.assertEqual(wazuh5_sso.apply(), [])  # repetirlo no cambia nada
            self.assertEqual(wazuh5_sso.problems(), wazuh5_sso.config_problems(DEFAULT))  # falta solo la configuración
        self.assertEqual(fake.roles['soc_portal_scoped'], {'cluster_permissions': ['cluster_composite_ops_ro'], 'index_permissions': [],
                                                           'tenant_permissions': []})  # marca sin datos: los da el rol del cliente

    def test_problems_lists_every_missing_piece(self):
        ready = FakeSecurity(config=wazuh5_sso.desired_config(DEFAULT),
                             roles={'soc_portal_reader': {}, 'soc_portal_scoped': dict(wazuh5_sso.SCOPED_ROLE)},
                             mappings={'soc_portal_reader': {'backend_roles': ['soc_portal_reader']}, **wazuh5_sso.MAPPINGS})
        with mock.patch.object(wazuh5_sso, '_api', ready):
            self.assertEqual(wazuh5_sso.problems(), [])
        broken = copy.deepcopy(ready.roles)
        broken['soc_portal_scoped']['index_permissions'] = [{'index_patterns': ['*'], 'allowed_actions': ['read']}]
        with mock.patch.object(wazuh5_sso, '_api', FakeSecurity(config=ready.config, roles=broken, mappings=ready.mappings)):
            self.assertEqual(wazuh5_sso.problems(), ['Falta el rol soc_portal_scoped o es distinto.'])
        with mock.patch.object(wazuh5_sso, '_api', FakeSecurity(config=ready.config, roles={'soc_portal_scoped': wazuh5_sso.SCOPED_ROLE}, mappings=ready.mappings)):
            self.assertIn('Falta el rol soc_portal_reader (crear_lector_indexador.sh).', wazuh5_sso.problems())

    def test_the_config_is_loaded_with_securityadmin_verifying_the_hostname(self):
        calls = []

        def run(command, **kwargs):
            calls.append(command)
            loaded = json.loads(Path(command[command.index('-f') + 1]).read_text())
            self.assertEqual(loaded['_meta'], {'type': 'config', 'config_version': 2})
            self.assertTrue(loaded['config']['dynamic']['kibana']['multitenancy_enabled'])
            return subprocess.CompletedProcess(command, 0, 'Done with success', '')
        with mock.patch.object(wazuh5_sso, '_api', FakeSecurity()), mock.patch('subprocess.run', side_effect=run):
            self.assertTrue(wazuh5_sso.load_config('indexer.example.test'))
        command = calls[0]
        self.assertEqual(command[command.index('-h') + 1], 'indexer.example.test')
        self.assertNotIn('-nhnv', command)  # sin desactivar la verificación (invariante 9)
        self.assertEqual(command[command.index('-t') + 1], 'config')
        with mock.patch.object(wazuh5_sso, '_api', FakeSecurity()), \
                mock.patch('subprocess.run', return_value=subprocess.CompletedProcess([], 1, 'ERR', '')), \
                self.assertRaisesMessage(RuntimeError, 'securityadmin no cargó'):
            wazuh5_sso.load_config('indexer.example.test')
        with mock.patch.object(wazuh5_sso, '_api', FakeSecurity(config=wazuh5_sso.desired_config(DEFAULT))), \
                mock.patch('subprocess.run', side_effect=AssertionError('no debe ejecutar')):
            self.assertFalse(wazuh5_sso.load_config('indexer.example.test'))

    @override_settings(SOC_WAZUH_VERSION=5)
    def test_the_command_needs_root(self):
        with mock.patch('core.management.commands.wazuh5_sso.os.geteuid', return_value=1000), self.assertRaisesMessage(CommandError, 'root'):
            call_command('wazuh5_sso', '--comprobar')

    def test_the_dashboard_template_matches_nginx_and_the_isolation_check(self):
        template = (ROOT / 'deploy' / 'wazuh5' / 'sso' / 'opensearch_dashboards_sso.yml.example').read_text()
        settings = dict(re.findall(r'^([A-Za-z_.]+):\s*(.+)$', template, re.M))
        self.assertEqual((settings['server.host'], settings['server.port'], settings['server.basePath']), ('127.0.0.1', '5602', '"/wazuh"'))
        self.assertEqual(settings['opensearch_security.auth.type'], '"proxy"')
        self.assertEqual(settings['opensearch_security.proxycache.user_header'], '"x-soc-wazuh-user"')
        self.assertEqual(settings['opensearch_security.multitenancy.enabled'], 'true')
        self.assertEqual(settings['opensearch.ssl.verificationMode'], 'full')
        allowed = json.loads(settings['opensearch.requestHeadersAllowlist'])
        self.assertEqual(set(allowed), {'securitytenant', 'x-forwarded-for', 'x-soc-wazuh-user', 'x-soc-wazuh-roles'})
        nginx = (ROOT / 'deploy' / 'nginx' / 'soc-wazuh-rutas.conf.example').read_text()
        self.assertIn('proxy_pass https://127.0.0.1:5602;', nginx)
        from . import wazuh_isolation
        self.assertEqual(wazuh_isolation.SSO_URL, 'https://127.0.0.1:5602/wazuh')
        unit = (ROOT / 'deploy' / 'wazuh5' / 'sso' / 'wazuh-dashboard-sso.service').read_text()
        self.assertIn('-c /etc/wazuh-dashboard/opensearch_dashboards_sso.yml', unit)
        self.assertIn('StateDirectory=wazuh-dashboard-sso', unit)  # path.data de la plantilla
        self.assertIn('/var/lib/wazuh-dashboard-sso', template)
