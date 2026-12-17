"""Equipos de los clientes con Wazuh 5 (M22, entrega 22.5, primera parte).

Documentos reales del laboratorio de Wazuh 5.0.0 (`core/fixtures/wazuh5/`): accesos SSH del propio equipo
(`equipo-ssh-*`), estado SCA (`estado-sca-*`) y una línea de firewall leída del archivo de rsyslog
(`almacenado-sshd`), que lleva el identificador del agente colector del servidor.
"""
import json
from datetime import timedelta
from pathlib import Path
from unittest import mock

from django.test import SimpleTestCase, TestCase, override_settings
from django.utils import timezone

from . import wazuh5
from .models import (Client, EndpointAccessAlert, EndpointAgent, EndpointPolicy, EndpointPolicyCheck, OperationalIssue,
                     Site, WorkerState)
from .operations import ingest_events

FIXTURES = Path(__file__).parent / 'fixtures' / 'wazuh5'


def fixture(name):
    return json.loads((FIXTURES / f'{name}.json').read_text())


def answer(*docs, timed_out=False):
    return {'timed_out': timed_out, '_shards': {'failed': 0}, 'hits': {'hits': list(docs)}}


class Wazuh5EndpointTests(TestCase):
    def setUp(self):
        self.company = Client.objects.create(name='Talleres Ejemplo', code='talleres')
        self.site = Site.objects.create(client=self.company, name='Palma', code='palma')
        self.now = timezone.now()
        self.agent = EndpointAgent.objects.create(agent_id='001', name='colector-lab', status='assigned', client=self.company,
                                                  site=self.site, assigned_at=self.now - timedelta(hours=2))

    def stamped(self, name, when):
        doc = fixture(name)
        doc['_source']['@timestamp'] = when.isoformat().replace('+00:00', 'Z')
        return doc

    def test_a_firewall_line_read_by_the_server_agent_never_becomes_a_device(self):
        line = fixture('almacenado-sshd')['_source']  # emisor 198.51.100.14, sin firewall registrado
        self.assertEqual(line['wazuh']['agent']['id'], '001')  # el agente del servidor, no un equipo del cliente
        legacy = wazuh5.to_legacy(line)
        self.assertEqual(legacy['agent']['id'], '000')
        EndpointAgent.objects.all().delete()
        line['@timestamp'] = self.now.isoformat()
        self.assertEqual(ingest_events([line], self.now), 0)
        self.assertFalse(EndpointAgent.objects.exists())  # invariante 2: no se atribuye a nadie
        # Un registro del propio equipo sí conserva su agente y su ruta (como en Wazuh 4).
        own = wazuh5.to_legacy(fixture('equipo-ssh-fallo')['_source'])
        self.assertEqual((own['agent']['id'], own['location']), ('001', '/var/log/secure'))

    def test_failures_then_success_are_correlated_by_the_soc(self):
        # Wazuh 5 no tiene correlación (ni la regla 40112): la hace el SOC con los intentos de siempre.
        when = self.now - timedelta(minutes=10)
        failures = []
        for n in range(5):
            doc = self.stamped('equipo-ssh-fallo', when + timedelta(seconds=n))['_source']
            doc['wazuh']['event']['id'] = f'fallo-{n}'
            failures.append(doc)
        success = self.stamped('equipo-ssh-correcto', when + timedelta(minutes=1))['_source']
        ingest_events(failures + [success], self.now)
        row = EndpointAccessAlert.objects.get()
        self.assertEqual((row.failures, row.kind, row.source_ip, row.success_user), (5, 'success', '203.0.113.77', 'prueba'))
        self.agent.refresh_from_db()
        self.assertEqual(self.agent.platform, 'linux')
        ingest_events(failures, self.now)  # repetir la lectura no infla los intentos (invariante 6)
        row.refresh_from_db()
        self.assertEqual(row.failures, 5)

    @override_settings(SOC_WAZUH_VERSION=5)
    def test_access_recovery_reads_the_wazuh5_events_of_the_devices(self):
        from .endpoints import reconcile
        calls = []
        doc = self.stamped('equipo-ssh-fallo', self.now - timedelta(minutes=5))
        doc['sort'] = [1, doc['_source']['wazuh']['event']['id'], doc['_index']]

        def search(body, authorization, index=None):
            calls.append((body, index))
            return answer(doc)
        with mock.patch('core.reporting._search', side_effect=search), \
                mock.patch('core.reporting.indexer_authorization', return_value='Basic x'):
            self.assertEqual(reconcile(now=self.now, stream='access'), 1)
        body, index = calls[0]
        self.assertEqual(index, 'wazuh-events-v5-*')
        self.assertIn({'terms': {'wazuh.integration.name': ['system-auth']}}, body['query']['bool']['filter'])
        self.assertIn({'prefix': {'wazuh.protocol.location': '/var/log/remote/'}}, body['query']['bool']['must_not'])
        self.assertEqual(EndpointAccessAlert.objects.get().failures, 1)
        with mock.patch('core.reporting._search', return_value=answer(doc, timed_out=True)), \
                mock.patch('core.reporting.indexer_authorization', return_value='Basic x'):
            reconcile(now=self.now + timedelta(minutes=10), stream='access')
        self.assertTrue(OperationalIssue.objects.filter(key='platform:endpoint-access-reconciliation', active=True).exists())

    def states(self, **changes):
        docs = [fixture(f'estado-sca-{name}') for name in ('passed', 'failed', 'not-applicable')]
        for doc, (key, value) in zip(docs, changes.items()):
            doc['_source']['check'][key] = value
        return docs

    def test_sca_comes_from_the_wazuh5_state_with_its_summary(self):
        from .endpoint_hardening import sync_states
        docs = self.states()
        bodies = []
        self.assertEqual(sync_states(now=self.now, search=lambda body: bodies.append(body) or answer(*docs)), 3)
        self.assertEqual(bodies[0]['query']['bool']['filter'], [{'terms': {'wazuh.agent.id': ['001']}}])
        results = dict(EndpointPolicyCheck.objects.values_list('check_id', 'result'))
        self.assertEqual(sorted(results.values()), ['failed', 'not_applicable', 'passed'])
        policy = EndpointPolicy.objects.get()
        self.assertEqual((policy.policy_id, policy.passed, policy.failed, policy.invalid, policy.total, policy.score),
                         ('cis_amazon_linux_2023', 1, 1, 1, 3, 50))
        failed = EndpointPolicyCheck.objects.get(result='failed')
        self.assertEqual(failed.title, 'Ensure AIDE is installed.')
        self.assertGreaterEqual(failed.observed_at, self.agent.assigned_at)  # nunca antes de la asignación
        # Cada 30 minutos como mucho; después, un cambio de resultado queda en el historial.
        self.assertEqual(sync_states(now=self.now + timedelta(minutes=5), search=lambda body: self.fail('no debe leer')), 0)
        later = self.now + timedelta(hours=1)
        changed = self.states()
        changed[1]['_source']['check']['result'] = 'Passed'
        changed[1]['_source']['state']['modified_at'] = later.isoformat()
        sync_states(now=later + timedelta(minutes=1), search=lambda body: answer(*changed))
        failed.refresh_from_db()
        self.assertEqual((failed.result, failed.previous_result), ('passed', 'failed'))
        self.assertEqual(EndpointPolicy.objects.get().score, 100)

    def test_an_incomplete_state_read_changes_nothing(self):
        from .endpoint_hardening import sync_states
        with self.assertRaises(ValueError):
            sync_states(now=self.now, search=lambda body: answer(*self.states(), timed_out=True))
        self.assertFalse(EndpointPolicyCheck.objects.exists())
        self.assertFalse(EndpointPolicy.objects.exists())

    def test_unassigned_devices_get_no_state(self):
        from .endpoint_hardening import sync_states
        EndpointAgent.objects.update(status='pending', client=None, assigned_at=None)
        self.assertEqual(sync_states(now=self.now, search=lambda body: self.fail('no debe leer')), 0)

    @override_settings(SOC_WAZUH_VERSION=5)
    def test_the_sca_job_reports_a_failed_read_and_pending_families_are_visible(self):
        from .endpoints import reconcile
        with mock.patch('core.endpoint_hardening.sync_states', side_effect=ValueError('incompleta')):
            self.assertEqual(reconcile(now=self.now, stream='sca'), 0)
        self.assertTrue(OperationalIssue.objects.filter(key='platform:endpoint-sca-reconciliation', active=True).exists())
        # Antivirus e integridad aún sin comprobar en Wazuh 5: un aviso, nunca «sin datos».
        with mock.patch('core.reporting._search', side_effect=AssertionError('no debe consultar')):
            for stream, key in (('defender', 'platform:endpoint-reconciliation'), ('fim', 'platform:endpoint-fim-reconciliation')):
                self.assertEqual(reconcile(now=self.now, stream=stream), 0)
                issue = OperationalIssue.objects.filter(active=True, details__contains='Wazuh 5').filter(key__startswith='platform:endpoint')
                self.assertTrue(issue.exists(), stream)
        EndpointAgent.objects.update(status='retired', retired_at=self.now)
        OperationalIssue.objects.all().delete()
        self.assertEqual(reconcile(now=self.now, stream='fim'), 0)
        self.assertFalse(OperationalIssue.objects.exists())  # sin equipos asignados no hay nada que avisar
        self.assertFalse(WorkerState.objects.filter(name='endpoint-fim-reconciliation', details__has_key='completed_until').exists())


class Wazuh5VulnerabilityFieldTests(SimpleTestCase):
    def test_the_agent_field_follows_the_version(self):
        from . import endpoint_vulnerabilities as vulns
        # Mismos campos en Wazuh 5 salvo el agente, que pasa a `wazuh.agent.id` (mapeo del índice en el laboratorio).
        doc = {'wazuh': {'agent': {'id': '001'}}, 'package': {'name': 'openssl', 'version': '3.0.8'},
               'vulnerability': {'id': 'CVE-2024-0001', 'severity': 'High', 'score': {'base': 7.5}}}
        self.assertEqual(vulns.parse(doc)['agent_id'], '001')
        bodies = []
        with override_settings(SOC_WAZUH_VERSION=5), \
                mock.patch.object(vulns, '_search', side_effect=lambda body, auth: bodies.append(body) or answer()):
            vulns.read(['001'], 'Basic x')
        self.assertEqual(bodies[0]['query']['bool']['filter'], [{'terms': {'wazuh.agent.id': ['001']}}])
        self.assertIn('wazuh.agent.id', bodies[0]['_source'])
        with mock.patch.object(vulns, '_search', side_effect=lambda body, auth: bodies.append(body) or answer()):
            vulns.read(['001'], 'Basic x')
        self.assertEqual(bodies[1]['query']['bool']['filter'], [{'terms': {'agent.id': ['001']}}])  # Wazuh 4 igual
