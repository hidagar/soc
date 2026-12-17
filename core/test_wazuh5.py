"""Lectura de eventos de Wazuh 5 con la interpretación de Wazuh 4 (M22, entrega 22.1).

Los documentos de `core/fixtures/wazuh5/` son salidas reales del motor de Wazuh 5.0.0 (laboratorio del 17/12/2026),
con IP de documentación.
"""
import json
from pathlib import Path

from django.test import SimpleTestCase

from . import wazuh5
from .operations import normalize

FIXTURES = Path(__file__).parent / 'fixtures' / 'wazuh5'


def fixture(name):
    return json.loads((FIXTURES / f'{name}.json').read_text())


def same_alert_in_wazuh4():
    """La misma alerta de Suricata tal como la guardaba Wazuh 4 (decodificador json, regla 86601, nivel 3)."""
    return {'id': '1765963800.123', 'timestamp': '2026-12-17T09:30:00.000+0000', 'location': '198.51.100.10',
            'decoder': {'name': 'json'}, 'rule': {'id': '86601', 'level': 3, 'groups': ['ids', 'suricata'],
                                                   'description': 'Suricata: Alert - ET SCAN Suspicious inbound to MSSQL port 1433'},
            'data': {'event_type': 'alert', 'src_ip': '203.0.113.9', 'src_port': '51000', 'dest_ip': '10.0.0.20', 'dest_port': '443',
                     'proto': 'TCP', 'alert': {'action': 'blocked', 'signature_id': '2010935', 'severity': '2',
                                               'signature': 'ET SCAN Suspicious inbound to MSSQL port 1433',
                                               'category': 'Potentially Bad Traffic'}}}


class Wazuh5ReadingTests(SimpleTestCase):
    def test_a_suricata_alert_means_the_same_in_both_versions(self):
        data = fixture('suricata-alerta-bloqueada')
        v5 = data['evento']
        self.assertTrue(wazuh5.is_v5(v5))
        self.assertFalse(wazuh5.is_v5(same_alert_in_wazuh4()))
        new, old = normalize(wazuh5.to_legacy(v5)), normalize(same_alert_in_wazuh4())
        for key in ('engine', 'security', 'category', 'signature', 'action', 'source_ip', 'destination_ip', 'destination_port',
                    'affected_ip', 'level'):
            self.assertEqual(new[key], old[key], key)
        self.assertEqual((new['engine'], new['action'], new['signature']),
                         ('suricata', 'blocked', 'ET SCAN Suspicious inbound to MSSQL port 1433'))
        # Con el finding de la regla tipo Sigma, el nivel pasa a ser el suyo y se conserva su identificador.
        legacy = wazuh5.to_legacy(v5, data['coincidencias'][0]['rule'])
        self.assertEqual(legacy['rule']['level'], 12)
        self.assertEqual(legacy['rule']['finding']['id'], 'c82a6898-61ed-52bf-aa95-9a0f9d334d0e')
        self.assertIn('attack.t1190', legacy['rule']['finding']['tags'])

    def test_the_owner_comes_only_from_the_rsyslog_file_of_the_sender_ip(self):
        v5 = fixture('suricata-alerta-bloqueada')['evento']
        legacy = wazuh5.to_legacy(v5)
        self.assertEqual(legacy['location'], '198.51.100.10')  # /var/log/remote/198.51.100.10.log
        self.assertEqual((legacy['id'], legacy['timestamp']), (v5['wazuh']['event']['id'], v5['@timestamp']))
        for location in ('/var/log/remote/fw-lab.log', '/var/log/remote/../198.51.100.10.log', '/var/log/syslog', '',
                         '/var/log/remote/198.51.100.10.log.1', '/var/log/remote/999.1.1.1.log'):
            with self.subTest(location=location):
                other = json.loads(json.dumps(v5))
                other['wazuh']['protocol']['location'] = location
                self.assertEqual(wazuh5.sender(other), '')  # sin IP de emisor no se atribuye a nadie (invariante 2)
        ipv6 = json.loads(json.dumps(v5))
        ipv6['wazuh']['protocol']['location'] = '/var/log/remote/2001:db8::1.log'
        self.assertEqual(wazuh5.sender(ipv6), '2001:db8::1')

    def test_the_firewall_filter_keeps_addresses_without_inventing_an_action(self):
        legacy = wazuh5.to_legacy(fixture('opnsense-filterlog-bloqueo')['evento'])
        self.assertEqual((legacy['data']['srcip'], legacy['data']['dstip'], legacy['data']['dstport']), ('203.0.113.9', '10.0.0.20', 22))
        event = normalize(legacy)
        # Como en Wazuh 4, el registro del filtro no es una detección por sí solo.
        self.assertEqual((event['engine'], event['security'], event['action']), ('system', False, 'unknown'))
        self.assertEqual((event['source_ip'], event['destination_ip'], event['destination_port']), ('203.0.113.9', '10.0.0.20', '22'))

    def test_a_failed_ssh_login_keeps_its_authentication_group(self):
        legacy = wazuh5.to_legacy(fixture('sshd-fallo')['evento'])
        self.assertEqual(legacy['rule']['groups'], ['authentication_failed'])
        self.assertEqual((legacy['decoder']['name'], legacy['data']['srcip'], legacy['data']['dstuser']), ('sshd', '203.0.113.5', 'admin'))
        self.assertEqual(legacy['location'], '198.51.100.14')

    def test_a_family_without_its_own_decoder_is_never_a_detection(self):
        # UniFi aún no tiene decodificador en Wazuh 5 (entrega 22.2): llega como Syslog genérico y no se interpreta.
        v5 = fixture('unifi-sin-decodificador')['evento']
        self.assertEqual(v5['wazuh']['integration']['name'], 'wazuh-core')
        legacy = wazuh5.to_legacy(v5)
        self.assertIn('UNIFIcategory=Security', legacy['full_log'])
        event = normalize(legacy)
        self.assertEqual((event['security'], event['action'], event['level']), (False, 'unknown', 0))  # invariante 4

    def test_wazuh4_documents_pass_through_untouched(self):
        old = same_alert_in_wazuh4()
        self.assertIs(wazuh5.readable(old), old)
        v5 = fixture('sshd-fallo')['evento']
        self.assertEqual(wazuh5.readable(v5)['wazuh_version'], 5)

    def test_unknown_finding_levels_keep_the_event_level(self):
        v5 = fixture('suricata-alerta-bloqueada')['evento']
        self.assertEqual(wazuh5.to_legacy(v5, {'level': 'raro'})['rule']['level'], wazuh5.ALERT_LEVEL)
        self.assertEqual([wazuh5.LEVELS[k] for k in ('informational', 'low', 'medium', 'high', 'critical')], [3, 5, 8, 12, 15])


from datetime import timedelta  # noqa: E402
from unittest import mock  # noqa: E402

from django.test import TestCase, override_settings  # noqa: E402
from django.utils import timezone  # noqa: E402
from django.utils.dateparse import parse_datetime  # noqa: E402

from .models import Client, Device, ExportConfiguration, SecurityEvidence, Site, WorkerState  # noqa: E402
from .operations import ingest_events, reconcile_security  # noqa: E402


class Wazuh5IngestTests(TestCase):
    """Documentos reales guardados por Wazuh 5 en el indexador del laboratorio (rsyslog, agente 5.0 y gestor)."""

    def setUp(self):
        self.company = Client.objects.create(name='Talleres Ejemplo', code='talleres')
        site = Site.objects.create(client=self.company, name='Palma', code='palma')
        self.firewall = Device.objects.create(site=site, name='FW-Palma', vendor='opnsense')
        ExportConfiguration.objects.create(device=self.firewall, source_ip='198.51.100.10', receiver_ready=True)
        self.stored = fixture('almacenado-suricata')
        # La IP pasa a ser de este equipo al crear su exportación: el evento tiene que ser posterior (invariante 2).
        self.now = timezone.now() + timedelta(minutes=2)
        self.stored['_source']['@timestamp'] = (self.now - timedelta(minutes=1)).isoformat().replace('+00:00', 'Z')

    def hit(self):
        """Respuesta a la consulta real: orden por fecha, identidad del evento e índice."""
        source = self.stored['_source']
        return {'_index': self.stored['_index'], '_source': source,
                'sort': [int(parse_datetime(source['@timestamp']).timestamp() * 1000), source['wazuh']['event']['id'], self.stored['_index']]}

    def test_a_stored_suricata_event_becomes_the_same_evidence_as_in_wazuh4(self):
        self.assertEqual(ingest_events([self.stored['_source']], self.now), 1)
        new = SecurityEvidence.objects.get()
        old_doc = same_alert_in_wazuh4()
        old_doc['timestamp'] = self.stored['_source']['@timestamp']
        self.assertEqual(ingest_events([old_doc], self.now), 1)
        old = SecurityEvidence.objects.exclude(pk=new.pk).get()
        for field in ('device_id', 'client_scope_id', 'engine', 'category', 'signature', 'action', 'source_ip', 'destination_ip',
                      'destination_port', 'level'):
            self.assertEqual(getattr(new, field), getattr(old, field), field)
        self.assertEqual((new.engine, new.action, new.client_scope_id), ('suricata', 'blocked', self.company.pk))
        self.assertEqual(ingest_events([self.stored['_source']], self.now), 0)  # repetir no duplica (invariante 6)

    def test_a_sender_without_owner_or_a_stored_finding_keeps_its_rules(self):
        sshd = fixture('almacenado-sshd')['_source']  # 198.51.100.14 no es de ningún equipo
        self.assertEqual(ingest_events([sshd], self.now), 0)
        finding = fixture('finding-suricata')['_source']
        legacy = wazuh5.to_legacy(finding)
        self.assertEqual(legacy['rule']['level'], wazuh5.LEVELS[finding['wazuh']['rule']['level']])
        self.assertEqual(legacy['rule']['finding']['id'], finding['wazuh']['rule']['id'])
        self.assertEqual(legacy['location'], '198.51.100.10')

    @override_settings(SOC_WAZUH_VERSION=5)
    def test_reconciliation_reads_the_wazuh5_indices_with_the_same_cursor(self):
        calls = []

        def search(body, authorization, index=None):
            calls.append((body, index))
            return {'timed_out': False, '_shards': {'total': 1, 'successful': 1, 'failed': 0},
                    'hits': {'hits': [self.hit()]}}
        with mock.patch('core.reporting._search', side_effect=search), mock.patch('core.reporting.indexer_authorization', return_value='Basic x'):
            self.assertEqual(reconcile_security(now=self.now), 1)
        body, index = calls[0]
        self.assertEqual(index, 'wazuh-events-v5-*')
        filters = body['query']['bool']['filter']
        self.assertEqual(filters[0], {'terms': {'wazuh.protocol.location': ['/var/log/remote/198.51.100.10.log']}})
        self.assertIn({'term': {'wazuh.integration.name': 'suricata'}}, filters[1]['bool']['filter'])
        self.assertEqual([list(s)[0] for s in body['sort']], ['@timestamp', 'wazuh.event.id', '_index'])
        self.assertIn('completed_until', WorkerState.objects.get(name='security-reconciliation').details)
        self.assertEqual(SecurityEvidence.objects.get().action, 'blocked')

    @override_settings(SOC_WAZUH_VERSION=5)
    def test_an_incomplete_wazuh5_answer_does_not_move_the_cursor(self):
        partial = {'timed_out': True, '_shards': {'total': 1, 'successful': 1, 'failed': 0},
                   'hits': {'hits': [self.hit()]}}
        with mock.patch('core.reporting._search', return_value=partial), mock.patch('core.reporting.indexer_authorization', return_value='Basic x'):
            self.assertEqual(reconcile_security(now=self.now), 0)
        state = WorkerState.objects.get(name='security-reconciliation')
        self.assertNotIn('completed_until', state.details)  # invariante 5
        self.assertFalse(SecurityEvidence.objects.exists())
