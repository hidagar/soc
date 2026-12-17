"""Lectura continua de Wazuh 5 desde el indexador, en lugar de alerts.json (M22, entrega 22.6).

Documentos reales del laboratorio de Wazuh 5.0.0 (`core/fixtures/wazuh5/`): una alerta de Suricata con su finding,
una amenaza de UniFi (contenido propio) y un acceso SSH de un equipo con agente.
"""
import json
from datetime import timedelta
from pathlib import Path
from unittest import mock

from django.test import TestCase, override_settings
from django.utils import timezone

from .models import (Client, Device, EndpointAgent, ExportConfiguration, FeedBucket, SecurityEvidence, Site,
                     WorkerState)
from .operations import read_indexed_receipts, read_receipts

FIXTURES = Path(__file__).parent / 'fixtures' / 'wazuh5'


def fixture(name):
    return json.loads((FIXTURES / f'{name}.json').read_text())


def answer(*hits, timed_out=False):
    return {'timed_out': timed_out, '_shards': {'failed': 0}, 'hits': {'hits': list(hits)}}


class IndexedReceiptsTests(TestCase):
    def setUp(self):
        company = Client.objects.create(name='Talleres Ejemplo', code='talleres')
        site = Site.objects.create(client=company, name='Palma', code='palma')
        self.opnsense = Device.objects.create(site=site, name='FW-Palma', vendor='opnsense')
        self.udm = Device.objects.create(site=site, name='UDM', vendor='unifi')
        ExportConfiguration.objects.create(device=self.opnsense, source_ip='198.51.100.10', receiver_ready=True)
        ExportConfiguration.objects.create(device=self.udm, source_ip='198.51.100.11', receiver_ready=True)
        self.now = timezone.now() + timedelta(minutes=10)
        when = self.now - timedelta(minutes=7)  # dentro de la ventana: posterior a la propiedad y antes del margen
        self.docs = []
        for n, name in enumerate(('almacenado-suricata', 'almacenado-unifi-amenaza', 'equipo-ssh-fallo', 'almacenado-filterlog')):
            doc = fixture(name)
            doc['_source']['@timestamp'] = (when + timedelta(seconds=n)).isoformat()
            doc['sort'] = [n, doc['_source']['wazuh']['event']['id'], doc['_index']]
            self.docs.append(doc)
        self.finding = fixture('finding-suricata')
        self.finding['_source']['wazuh']['event'] = self.docs[0]['_source']['wazuh']['event']  # el de ese evento

    def search(self, calls, events=None, findings=None):
        def run(body, index):
            calls.append((index, body))
            if index == 'wazuh-findings-v5-*':
                return answer(*(findings if findings is not None else [self.finding]))
            return answer(*(events if events is not None else self.docs))
        return run

    def test_every_event_is_ingested_once_with_its_finding(self):
        calls = []
        self.assertEqual(read_indexed_receipts(now=self.now, search=self.search(calls)), 3)  # los de firewalls
        index, body = calls[0]
        self.assertEqual(index, 'wazuh-events-v5-*')
        window = body['query']['bool']['filter'][0]['range']['@timestamp']
        self.assertEqual(window['lt'], (self.now - timedelta(minutes=5)).isoformat())  # margen para findings y retrasos
        self.assertEqual([list(s)[0] for s in body['sort']], ['@timestamp', 'wazuh.event.id', '_index'])
        self.assertEqual(calls[1][1]['query'], {'terms': {'wazuh.event.id': sorted(d['_source']['wazuh']['event']['id'] for d in self.docs)}})
        suricata = SecurityEvidence.objects.get(engine='suricata')
        self.assertEqual((suricata.device_id, suricata.level), (self.opnsense.pk, 12))  # nivel de su finding (high)
        self.assertTrue(SecurityEvidence.objects.filter(engine='unifi', device=self.udm).exists())
        self.assertEqual(SecurityEvidence.objects.count(), 2)  # evento y finding: un solo hecho
        self.assertTrue(FeedBucket.objects.filter(device=self.opnsense, kind='suricata').exists())  # «logs recibidos»
        # El registro del filtro no es una detección, pero cuenta como log recibido, una sola vez.
        self.assertEqual(FeedBucket.objects.get(device=self.opnsense, kind='system').event_count, 1)
        self.assertTrue(EndpointAgent.objects.filter(agent_id='001').exists())  # el equipo con agente, sin asignar
        cursor = WorkerState.objects.get(name='receipts').details['wazuh5']
        self.assertEqual(cursor, {'since': window['lt']})
        # La ventana siguiente empieza donde terminó: no se vuelve a leer ni se infla nada (invariante 6).
        later = []
        read_indexed_receipts(now=self.now + timedelta(minutes=1), search=self.search(later, events=[]))
        self.assertEqual(later[0][1]['query']['bool']['filter'][0]['range']['@timestamp']['gte'], window['lt'])
        self.assertEqual(SecurityEvidence.objects.count(), 2)

    def test_a_full_page_resumes_after_its_last_event(self):
        calls = []
        with mock.patch('core.operations.RECEIPTS_PAGE', 2):
            read_indexed_receipts(now=self.now, search=self.search(calls, events=self.docs[:2]), pages=1)
        cursor = WorkerState.objects.get(name='receipts').details['wazuh5']
        self.assertEqual(cursor['after'], self.docs[1]['sort'])
        self.assertEqual(cursor['since'], (self.now - timedelta(minutes=10)).isoformat())  # misma ventana, sin saltos

    def test_an_incomplete_answer_moves_nothing(self):
        def broken(body, index):
            return answer(*self.docs, timed_out=True)
        with self.assertRaises(ValueError):
            read_indexed_receipts(now=self.now, search=broken)
        self.assertFalse(SecurityEvidence.objects.exists())
        self.assertNotIn('wazuh5', WorkerState.objects.get_or_create(name='receipts')[0].details)  # invariante 5

    @override_settings(SOC_WAZUH_VERSION=5)
    def test_the_receipts_job_reads_the_indexer_with_wazuh5(self):
        with mock.patch('core.operations.read_indexed_receipts', return_value=7) as indexed:
            self.assertEqual(read_receipts(path=Path('/no/existe/alerts.json')), 7)  # no hay alerts.json
        indexed.assert_called_once()

    @override_settings(SOC_WAZUH_VERSION=5)
    def test_wazuh5_health_checks_rsyslog_and_the_server_agent(self):
        from subprocess import CompletedProcess
        from .operations import platform_health
        checked = []

        def run(command, **kwargs):
            checked.append(command[-1])
            return CompletedProcess(command, 0)
        with mock.patch('core.operations.subprocess.run', side_effect=run), \
                mock.patch('shutil.disk_usage', return_value=type('U', (), {'free': 50, 'total': 100})()):
            platform_health()
        for service in ('wazuh-manager', 'wazuh-indexer', 'rsyslog', 'wazuh-agent'):
            self.assertIn(service, checked)

    def test_the_backup_includes_the_wazuh5_configuration(self):
        from .recovery import BACKUP_ROOTS
        roots = {str(path): prefix for path, prefix in BACKUP_ROOTS}
        self.assertEqual(roots['/etc/wazuh-manager'], 'config/wazuh-manager')
        self.assertEqual(roots['/var/wazuh-manager/api/configuration'], 'config/wazuh-manager-api')
        self.assertEqual(roots['/var/ossec/etc'], 'config/wazuh')  # Wazuh 4, o el agente del servidor en Wazuh 5
        source = (Path(__file__).parent / 'recovery.py').read_text()
        self.assertIn("Path('/etc/rsyslog.d/60-soc-remoto.conf')", source)
        self.assertIn("Path('/var/wazuh-manager/api/configuration/security/rbac.db')", source)
        install = (Path(__file__).resolve().parent.parent / 'deploy' / 'install.sh').read_text()
        self.assertEqual(install.count('-f /etc/wazuh-manager/wazuh-manager.conf'), 2)  # timers también con Wazuh 5
