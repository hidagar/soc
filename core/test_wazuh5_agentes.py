"""Agentes y grupos de los clientes con Wazuh 5 por la API del servidor (M22, 22.5 tercera parte; M23, S.2 segunda
parte). Sin red: una API de Wazuh simulada en memoria con lo visto en el laboratorio de Wazuh 5.0 (19/12/2026)."""
import io
import json
import os
import tempfile
import urllib.error
from datetime import timedelta
from pathlib import Path
from unittest import mock

from django.core.management import call_command
from django.core.management.base import CommandError
from django.test import SimpleTestCase, TestCase, override_settings
from django.utils import timezone

from core import background_jobs, servicio_soc, wazuh5, wazuh5_agentes, wazuh_api, wazuh_node
from core.endpoints import claimed_code
from core.models import Client, OperationalIssue, WorkerState

PASSWORD = 'contraseña-no-vale'
GOOD = wazuh5_agentes.new_password()


class FakeApi:
    """API de Wazuh en memoria: políticas, roles, usuarios, grupos con su `agent.conf` y agentes."""
    url, ca = 'https://wazuh.example.test:55000', '/ruta/ca.pem'

    def __init__(self, agents=None, read_only=False):
        # Como en una instalación nueva: ya existe una política igual a la de leer grupos con otro nombre.
        self.policies = [{'id': 6, 'name': 'agents_read_groups', 'policy': {'actions': ['group:read'], 'resources': ['group:id:*'], 'effect': 'allow'}},
                         {'id': 3, 'name': 'agents_all_groups', 'policy': {'actions': ['group:read', 'group:update_config'], 'resources': ['group:id:*'], 'effect': 'allow'}}]
        self.roles, self.users, self.passwords = [], [], {}
        self.groups = {'default': '<agent_config>\n</agent_config>\n'}
        self.agents = agents or []
        self.read_only = read_only
        self.calls = []

    def items(self, path, params=None):
        self.calls.append(('GET', path))
        return {'/security/policies': lambda: self.policies, '/security/roles': lambda: self.roles,
                '/security/users': lambda: self.users, '/groups': lambda: [{'name': n} for n in self.groups],
                '/agents': lambda: self.agents}[path]()

    def request(self, method, path, payload=None, xml=None, raw=False):
        self.calls.append((method, path))
        base, _, query = path.partition('?')
        args = dict(part.split('=', 1) for part in query.split('&') if '=' in part)
        if method == 'GET' and base.startswith('/groups/') and base.endswith('/files/agent.conf'):
            return self.groups[base.split('/')[2]]
        if self.read_only:
            raise wazuh_api.ApiError('La API de Wazuh respondió 403.', 403)
        if method == 'POST' and base == '/security/policies':
            body = payload['policy']
            if any(p['policy'] == body for p in self.policies):
                raise wazuh_api.ApiError('La API de Wazuh no completó la operación.')
            self.policies.append({'id': 100 + len(self.policies), 'name': payload['name'], 'policy': body})
        elif method == 'POST' and base == '/security/roles':
            self.roles.append({'id': 100 + len(self.roles), 'name': payload['name'], 'policies': []})
        elif base.startswith('/security/roles/') and base.endswith('/policies'):
            role = next(r for r in self.roles if r['id'] == int(base.split('/')[3]))
            ids = [int(i) for i in args['policy_ids'].split(',')]
            role['policies'] = (sorted(set(role['policies']) | set(ids)) if method == 'POST'
                                else [i for i in role['policies'] if i not in ids])
        elif method == 'POST' and base == '/security/users':
            self.users.append({'id': 100 + len(self.users), 'username': payload['username'], 'roles': [], 'allow_run_as': False})
            self.passwords[payload['username']] = payload['password']
        elif base.startswith('/security/users/') and base.endswith('/roles'):
            user = next(u for u in self.users if u['id'] == int(base.split('/')[3]))
            ids = [int(i) for i in args['role_ids'].split(',')]
            user['roles'] = sorted(set(user['roles']) | set(ids)) if method == 'POST' else [i for i in user['roles'] if i not in ids]
        elif base.startswith('/security/users/') and base.endswith('/run_as'):
            next(u for u in self.users if u['id'] == int(base.split('/')[3]))['allow_run_as'] = args['allow_run_as'] == 'true'
        elif method == 'PUT' and base.startswith('/security/users/'):
            user = next(u for u in self.users if u['id'] == int(base.split('/')[3]))
            self.passwords[user['username']] = payload['password']
        elif method == 'POST' and base == '/groups':
            self.groups[payload['group_id']] = '<agent_config>\n</agent_config>\n'
        elif method == 'PUT' and base.startswith('/groups/') and base.endswith('/configuration'):
            # Wazuh guarda el archivo reindentado (laboratorio).
            self.groups[base.split('/')[2]] = ''.join('  ' + line + '\n' for line in xml.splitlines())
        else:
            raise AssertionError(f'llamada no prevista: {method} {path}')
        return {'error': 0}

    def login_as(self, username, password):
        if self.passwords.get(username) != password:
            raise wazuh_api.ApiError('La API de Wazuh respondió 401.', 401)


class FakeClient:
    api = None

    def __init__(self, url, ca, username, password):
        self.username, self.password = username, password

    def login(self):
        FakeClient.api.login_as(self.username, self.password)


class UserTests(SimpleTestCase):
    def setUp(self):
        self.api = FakeApi()
        FakeClient.api = self.api
        patcher = mock.patch('core.wazuh5_agentes.Client', FakeClient)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_the_portal_user_only_reads_agents_and_groups_and_is_idempotent(self):
        self.assertTrue(wazuh5_agentes.user_problems(self.api, GOOD))
        changed = wazuh5_agentes.apply_user(self.api, GOOD)
        self.assertIn('usuario soc-portal', changed)
        self.assertEqual(wazuh5_agentes.user_problems(self.api, GOOD), [])
        role = self.api.roles[0]
        granted = [p['policy'] for p in self.api.policies if p['id'] in role['policies']]
        self.assertEqual(sorted(a for p in granted for a in p['actions']), ['agent:read', 'group:read'],
                         'ni configurar grupos, ni asignar agentes, ni leer claves, ni tokens de alta')
        self.assertIn(6, role['policies'], 'reutiliza la política igual que ya existe con otro nombre')
        self.assertEqual(self.api.users[0]['roles'], [role['id']])
        self.assertEqual(wazuh5_agentes.apply_user(self.api, GOOD), [], 'aplicar dos veces no cambia nada')

    def test_drift_is_repaired_role_user_and_password(self):
        wazuh5_agentes.apply_user(self.api, GOOD)
        role, user = self.api.roles[0], self.api.users[0]
        role['policies'].append(3)  # alguien le da configurar grupos
        user['roles'].append(1)  # y un rol de administración
        user['allow_run_as'] = True
        self.api.passwords['soc-portal'] = wazuh5_agentes.new_password()
        bad = wazuh5_agentes.user_problems(self.api, GOOD)
        self.assertEqual(len(bad), 4, bad)
        changed = wazuh5_agentes.apply_user(self.api, GOOD)
        self.assertEqual(set(changed), {'políticas de más en el rol soc_portal_agentes', 'contraseña de soc-portal',
                                        'soc-portal sin actuar como otro', 'roles de más de soc-portal'})
        self.assertEqual(wazuh5_agentes.user_problems(self.api, GOOD), [])
        self.assertNotIn(3, role['policies'])

    def test_a_weak_password_is_never_sent(self):
        with self.assertRaises(wazuh_api.ApiError):
            wazuh5_agentes.apply_user(self.api, PASSWORD)
        self.assertEqual(self.api.users, [])
        for value in (GOOD, wazuh5_agentes.new_password()):
            self.assertTrue(wazuh5_agentes.valid_password(value))
        for value in ('Aa1!', 'a' * 40, 'Aa1' * 10, GOOD + '\n', GOOD + ' ', None, 'Aa1!' + 'x' * 70):
            self.assertFalse(wazuh5_agentes.valid_password(value), value)


class GroupTests(SimpleTestCase):
    def test_each_client_gets_its_group_with_the_soc_configuration_and_nothing_is_deleted(self):
        api = FakeApi()
        self.assertEqual(wazuh5_agentes.group_problems(api, ['labcli']), ['Falta el grupo de agentes soc-labcli.'])
        changed = wazuh5_agentes.apply_groups(api, ['labcli', 'LabCli', 'otro', '../x', 'demasiado-' * 6])
        self.assertEqual(changed, ['grupo soc-labcli', 'configuración de soc-labcli', 'grupo soc-otro', 'configuración de soc-otro'])
        self.assertEqual(set(api.groups), {'default', 'soc-labcli', 'soc-otro'}, 'códigos no válidos, sin grupo; nada se borra')
        config = api.groups['soc-labcli']
        self.assertIn('Microsoft-Windows-Windows Defender/Operational', config)
        self.assertIn('soc-integridad', config)
        self.assertNotIn('<labels>', config, 'Wazuh 5.0 eliminó las etiquetas de agente')
        self.assertEqual(wazuh5_agentes.group_problems(api, ['labcli', 'otro']), [], 'la sangría de Wazuh no cuenta')
        self.assertEqual(wazuh5_agentes.apply_groups(api, ['labcli', 'otro']), [])
        api.groups['soc-otro'] = '<agent_config>\n</agent_config>\n'  # cambio hecho a mano
        self.assertEqual(wazuh5_agentes.group_problems(api, ['labcli', 'otro']),
                         ['El grupo de agentes soc-otro no tiene la configuración del SOC.'])
        self.assertEqual(wazuh5_agentes.apply_groups(api, ['labcli', 'otro']), ['configuración de soc-otro'])
        self.assertFalse([c for c in api.calls if c[0] == 'DELETE' or '/agents/' in c[1]], 'no borra ni mueve agentes')

    def test_the_portal_user_can_check_groups_without_writing(self):
        admin = FakeApi()
        wazuh5_agentes.apply_groups(admin, ['labcli'])
        reader = FakeApi(read_only=True)
        reader.groups = admin.groups
        self.assertEqual(wazuh5_agentes.group_problems(reader, ['labcli']), [])

    def test_wazuh4_template_and_wazuh5_config_share_the_same_blocks(self):
        config = wazuh5_agentes.group_config()
        for name in wazuh5_agentes.TEMPLATE_FILES:
            body = (wazuh5_agentes.TEMPLATES / name).read_text()
            self.assertIn(body[body.index('<agent_config'):].strip(), config)


class SummaryTests(SimpleTestCase):
    def test_agents_are_counted_by_state_version_and_client_group(self):
        api = FakeApi(agents=[
            {'id': '000', 'version': 'v5.0.0', 'status': 'active', 'group': []},
            {'id': '001', 'version': 'v5.0.0', 'status': 'active', 'group': ['default', 'soc-labcli']},
            {'id': '002', 'version': 'Wazuh v4.14.1', 'status': 'disconnected', 'group': ['soc-labcli']},
            {'id': '003', 'version': '', 'status': 'never_connected', 'group': ['soc-a', 'soc-b']},
            {'id': '004', 'version': 'v5.0.1', 'status': 'estado raro!', 'group': None},
        ])
        summary = wazuh5_agentes.agent_summary(api)
        self.assertEqual(summary, {'total': 4, 'estados': {'active': 1, 'disconnected': 1, 'never_connected': 1, 'desconocido': 1},
                                   'wazuh4': 1, 'wazuh4_ids': ['002'], 'version_desconocida': 1, 'varios_grupos': 1, 'sin_grupo': 1})
        bad = wazuh5_agentes.summary_problems(summary)
        self.assertEqual(len(bad), 2)
        self.assertIn('002', bad[0])
        self.assertEqual(wazuh5_agentes.summary_problems(wazuh5_agentes.agent_summary(FakeApi())), [])


class DeclaredClientTests(SimpleTestCase):
    def event(self, groups, location='/var/log/secure'):
        return {'@timestamp': '2026-12-19T09:00:48Z', 'event': {'original': 'x'},
                'wazuh': {'agent': {'id': '001', 'name': 'equipo', 'groups': groups}, 'protocol': {'location': location}}}

    def test_the_client_group_replaces_the_removed_label_and_only_proposes(self):
        legacy = wazuh5.to_legacy(self.event(['default', 'soc-labcli']))
        self.assertEqual(legacy['agent']['labels'], {'soc.cliente': 'labcli'})
        self.assertEqual(claimed_code(legacy), 'labcli')
        for groups in (['default'], ['soc-a', 'soc-b'], ['soc-UPPER'], ['soc-'], None, 'soc-labcli'):
            with self.subTest(groups=groups):
                self.assertEqual(claimed_code(wazuh5.to_legacy(self.event(groups))), '')
        self.assertEqual(claimed_code(wazuh5.to_legacy(self.event(['soc-a', 'soc-a']))), 'a')

    def test_a_firewall_line_read_by_the_server_agent_declares_nothing(self):
        relay = wazuh5.to_legacy(self.event(['soc-labcli'], location=wazuh5.RELAY_DIRECTORY + '/203.0.113.9.log'))
        self.assertEqual(relay['agent'], {'id': '000', 'name': 'syslog'})


class ApiClientTests(SimpleTestCase):
    def response(self, body):
        response = mock.MagicMock()
        response.__enter__.return_value.read.return_value = json.dumps(body).encode()
        return response

    def test_errors_never_carry_the_response_and_tls_is_required(self):
        with self.assertRaises(wazuh_api.ApiError):
            wazuh_api.Client('http://wazuh.example.test:55000', None, 'u', 'p')
        client = wazuh_api.Client('https://wazuh.example.test:55000', None, 'u', 'p')
        error = urllib.error.HTTPError('https://x', 500, 'Error', {}, io.BytesIO(b'{"detail": "secreto-del-fabricante"}'))
        with mock.patch('urllib.request.OpenerDirector.open', side_effect=error), self.assertRaises(wazuh_api.ApiError) as raised:
            client.login()
        self.assertEqual(str(raised.exception), 'La API de Wazuh respondió 500.')
        self.assertNotIn('secreto', str(raised.exception))

    def test_an_expired_token_is_renewed_once_and_lists_must_be_complete(self):
        client = wazuh_api.Client('https://wazuh.example.test:55000', None, 'u', 'p')
        expired = urllib.error.HTTPError('https://x', 401, 'Unauthorized', {}, io.BytesIO(b''))
        answers = [self.response({'data': {'token': 't1'}}), expired, self.response({'data': {'token': 't2'}}),
                   self.response({'error': 0, 'data': {'affected_items': [{'id': '001'}], 'total_affected_items': 1}})]
        with mock.patch('urllib.request.OpenerDirector.open', side_effect=answers) as opened:
            self.assertEqual(client.items('/agents'), [{'id': '001'}])
        self.assertEqual(opened.call_count, 4)
        self.assertEqual(client.token, 't2')
        short = [self.response({'error': 0, 'data': {'affected_items': [{'id': '001'}], 'total_affected_items': 3}}),
                 self.response({'error': 0, 'data': {'affected_items': [], 'total_affected_items': 3}})]
        with mock.patch('urllib.request.OpenerDirector.open', side_effect=short), self.assertRaises(wazuh_api.ApiError):
            client.items('/agents')
        failed = [self.response({'error': 1, 'data': {'affected_items': [], 'failed_items': [{'error': {'code': 4009}}]}})]
        with mock.patch('urllib.request.OpenerDirector.open', side_effect=failed), self.assertRaises(wazuh_api.ApiError):
            client.request('POST', '/security/policies', {'name': 'x'})

    def test_credentials_files_are_read_without_showing_them(self):
        path = Path(tempfile.mkdtemp()) / 'api.json'
        with self.assertRaises(wazuh_api.ApiError):
            wazuh_api.read_credentials(path)
        path.write_text('{"username": "soc-portal"}')
        with self.assertRaises(wazuh_api.ApiError) as raised:
            wazuh_api.read_credentials(path)
        self.assertNotIn('soc-portal', str(raised.exception))
        path.write_text(json.dumps({'username': 'soc-portal', 'password': GOOD}))
        self.assertEqual(wazuh_api.read_credentials(path), ('soc-portal', GOOD))


class ServiceActionTests(SimpleTestCase):
    def test_the_action_schema_is_closed(self):
        self.assertEqual(servicio_soc._check_agentes({'clave': GOOD, 'grupos': ['labcli']}), {'clave': GOOD, 'grupos': ['labcli']})
        for spec in ({'clave': PASSWORD, 'grupos': []}, {'clave': GOOD, 'grupos': ['LabCli']}, {'clave': GOOD, 'grupos': ['a', 'a']},
                     {'clave': GOOD, 'grupos': ['../etc']}, {'clave': GOOD}, {'clave': GOOD, 'grupos': [], 'admin': 'x'}, None):
            with self.subTest(spec=spec), self.assertRaises(servicio_soc.Rejected):
                servicio_soc._check_agentes(spec)

    def test_the_handler_applies_with_the_admin_account_and_never_reports_the_password(self):
        api = FakeApi()
        FakeClient.api = api
        state = Path(tempfile.mkdtemp())
        context = servicio_soc.Context(None, state, 1_000_000)
        with mock.patch('core.wazuh5_agentes.Client', FakeClient), mock.patch('core.wazuh_api.admin_client', return_value=api):
            result = servicio_soc._agentes({'clave': GOOD, 'grupos': ['labcli']}, context)
            again = servicio_soc._agentes({'clave': GOOD, 'grupos': ['labcli']}, servicio_soc.Context(None, state, 1_000_001))
        self.assertTrue(result['ok'], result)
        self.assertIn('grupo soc-labcli', result['cambios'])
        self.assertEqual(again, result, 'en los siguientes 30 minutos, el último resultado')
        self.assertEqual(servicio_soc.check_result('agentes', result)['ok'], True)
        self.assertNotIn(GOOD, json.dumps(result) + (state / 'comprobaciones.json').read_text())

    def test_an_api_failure_is_a_known_error_without_the_response(self):
        with mock.patch('core.wazuh_api.admin_client', side_effect=wazuh_api.ApiError('No se pudo conectar con la API de Wazuh.')):
            results = servicio_soc.apply({'acciones': {'agentes': {'clave': GOOD, 'grupos': []}}},
                                         context=servicio_soc.Context(None, Path(tempfile.mkdtemp()), 1))
        self.assertEqual(results['agentes'], {'ok': False, 'mensaje': 'Agentes y grupos: No se pudo conectar con la API de Wazuh.'})


class PortalTests(TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.api_file = self.dir / 'wazuh-api.json'
        patcher = mock.patch.dict(os.environ, {'SOC_WAZUH_API_FILE': str(self.api_file)})
        patcher.start()
        self.addCleanup(patcher.stop)
        Client.objects.create(name='Uno', code='labcli')
        Client.objects.create(name='Dos', code='Otro-Cliente')
        Client.objects.create(name='Baja', code='baja', active=False)

    def test_the_state_carries_the_groups_of_active_clients_and_the_password_only_with_its_file(self):
        self.assertNotIn('agentes', wazuh_node.desired_state()['acciones'])
        self.api_file.write_text(json.dumps({'username': 'soc-portal', 'password': GOOD}))
        state = wazuh_node.desired_state()
        self.assertEqual(state['acciones']['agentes'], {'clave': GOOD, 'grupos': ['labcli', 'otro-cliente']})
        servicio_soc.validate(json.loads(json.dumps(state)))
        self.api_file.write_text(json.dumps({'username': 'otro', 'password': GOOD}))
        self.assertNotIn('agentes', wazuh_node.desired_state()['acciones'], 'un archivo de otro usuario no se envía')

    @override_settings(SOC_WAZUH_VERSION=5)
    def test_health_warns_without_data_and_with_wazuh4_agents_and_resolves_when_clean(self):
        now = timezone.now()
        with mock.patch('core.wazuh_api.client', side_effect=wazuh_api.ApiError('No se pudo leer el archivo de credenciales de la API de Wazuh.')):
            background_jobs.wazuh5_agents_health(now)
        issue = OperationalIssue.objects.get(key='platform:wazuh5-agents', active=True)
        self.assertIn('Sin dato', issue.details)
        self.assertIn('wazuh5_agentes --aplicar', issue.details)
        background_jobs.wazuh5_agents_health(now + timedelta(minutes=5))  # dentro de los 30 minutos no repite
        self.assertEqual(WorkerState.objects.get(pk='wazuh5-agents').last_run_at, now)
        api = FakeApi(agents=[{'id': '002', 'version': 'v4.14.1', 'status': 'active', 'group': ['soc-labcli']}])
        wazuh5_agentes.apply_groups(api, ['labcli', 'otro-cliente'])
        with mock.patch('core.wazuh_api.client', return_value=api):
            background_jobs.wazuh5_agents_health(now + timedelta(minutes=31))
        self.assertIn('Wazuh 4', OperationalIssue.objects.get(key='platform:wazuh5-agents', active=True).details)
        api.agents[0]['version'] = 'v5.0.0'
        with mock.patch('core.wazuh_api.client', return_value=api):
            background_jobs.wazuh5_agents_health(now + timedelta(minutes=62))
        self.assertFalse(OperationalIssue.objects.filter(key='platform:wazuh5-agents', active=True).exists())

    @override_settings(SOC_WAZUH_VERSION=5)
    def test_with_two_machines_the_service_report_is_used_and_missing_report_is_no_data(self):
        api = FakeApi()
        with mock.patch('core.wazuh_node.enabled', return_value=True), mock.patch('core.wazuh_node.result', return_value=None), \
                mock.patch('core.wazuh_api.client', return_value=api):
            background_jobs.wazuh5_agents_health(timezone.now())
        details = OperationalIssue.objects.get(key='platform:wazuh5-agents', active=True).details
        self.assertIn('Sin informe reciente', details)
        self.assertIn('journalctl -u soc-nodo', details)
        self.assertFalse([c for c in api.calls if c[0] != 'GET'], 'el portal solo lee')

    def test_the_command_is_root_only_wazuh5_only_and_single_machine_only(self):
        with self.assertRaisesMessage(CommandError, 'Wazuh 5'):
            call_command('wazuh5_agentes', '--comprobar')
        with override_settings(SOC_WAZUH_VERSION=5):
            with mock.patch('core.management.commands.wazuh5_agentes.os.geteuid', return_value=1000), \
                    self.assertRaisesMessage(CommandError, 'root'):
                call_command('wazuh5_agentes', '--aplicar')
            with mock.patch('core.management.commands.wazuh5_agentes.os.geteuid', return_value=0), \
                    mock.patch('core.wazuh_node.enabled', return_value=True), self.assertRaisesMessage(CommandError, 'servicio del SOC'):
                call_command('wazuh5_agentes', '--aplicar')

    @override_settings(SOC_WAZUH_VERSION=5)
    def test_the_command_applies_with_the_admin_account_and_prints_no_password(self):
        api = FakeApi(agents=[{'id': '001', 'version': 'v5.0.0', 'status': 'active', 'group': ['soc-labcli']}])
        FakeClient.api = api
        out = io.StringIO()
        with mock.patch('core.management.commands.wazuh5_agentes.os.geteuid', return_value=0), \
                mock.patch('grp.getgrnam', return_value=mock.Mock(gr_gid=os.getgid())), \
                mock.patch('core.credenciales_indexador.os.chown'), mock.patch('core.wazuh5_agentes.Client', FakeClient), \
                mock.patch('core.wazuh_api.admin_client', return_value=api), mock.patch('core.wazuh_api.client', return_value=api):
            call_command('wazuh5_agentes', '--aplicar', stdout=out)
        password = json.loads(self.api_file.read_text())['password']
        self.assertEqual(api.passwords['soc-portal'], password)
        self.assertEqual(set(api.groups), {'default', 'soc-labcli', 'soc-otro-cliente'})
        self.assertIn('2 grupos de clientes correctos', out.getvalue())
        self.assertNotIn(password, out.getvalue())
