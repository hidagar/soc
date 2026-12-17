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


from datetime import date  # noqa: E402

from .models import FeedBucket, UrgentAlert, UrgentMonitorCursor, WeeklyReport  # noqa: E402
from .reporting import collect_client_week, refresh_week  # noqa: E402
from .urgent_alerts import scan_events  # noqa: E402


class Wazuh5QueryTranslationTests(SimpleTestCase):
    def test_only_fields_with_a_proven_equivalent_are_translated(self):
        ownership = {'bool': {'should': [{'bool': {'filter': [{'term': {'location': '198.51.100.10'}},
                                                               {'range': {'timestamp': {'gte': 'a', 'lt': 'b'}}}]}}], 'minimum_should_match': 1}}
        self.assertEqual(wazuh5.translate(ownership), {'bool': {'should': [{'bool': {'filter': [
            {'term': {'wazuh.protocol.location': '/var/log/remote/198.51.100.10.log'}}, {'range': {'@timestamp': {'gte': 'a', 'lt': 'b'}}}]}}],
            'minimum_should_match': 1}})
        self.assertEqual(wazuh5.translate({'match_none': {}}), {'match_none': {}})
        # Consultar en Wazuh 5 un campo que no existe daría cero resultados: es un error, nunca un «sin detecciones».
        for query in ({'term': {'data.unifi.event_name': 'Internet Down'}}, {'range': {'rule.level': {'gte': 8}}},
                      {'prefix': {'decoder.name': 'unifi'}}, {'exists': {'field': 'data.alert.signature'}},
                      {'terms': {'location': ['fw-lab']}}, {'regexp': {'location': '.*'}}, {'bool': {'boost': 2}}):
            with self.subTest(query=query), self.assertRaises(wazuh5.UnsupportedField):
                wazuh5.translate(query)


class Wazuh5ReaderTests(TestCase):
    def setUp(self):
        self.now = timezone.now()
        self.company = Client.objects.create(name='Talleres Ejemplo', code='talleres', urgent_alerts_enabled=True,
                                             urgent_email='soc@talleres.example.test', report_email='informes@talleres.example.test')
        self.site = Site.objects.create(client=self.company, name='Palma', code='palma')
        self.firewall = Device.objects.create(site=self.site, name='FW-Palma', vendor='opnsense')
        ExportConfiguration.objects.create(device=self.firewall, source_ip='198.51.100.10', receiver_ready=True)
        self.event = fixture('almacenado-suricata')
        self.finding = fixture('finding-suricata')

    def stamp(self, doc, when):
        doc['_source']['@timestamp'] = when.isoformat().replace('+00:00', 'Z')
        return doc

    def test_families_wazuh5_cannot_interpret_yet_are_listed(self):
        self.assertEqual(wazuh5.missing_families(self.company, self.now), [])
        FeedBucket.objects.create(device=self.firewall, kind='suricata', hour=self.now.replace(minute=0, second=0, microsecond=0))
        self.assertEqual(wazuh5.missing_families(self.company, self.now), [])
        FeedBucket.objects.create(device=self.firewall, kind='clamav', hour=self.now.replace(minute=0, second=0, microsecond=0))
        Device.objects.create(site=self.site, name='UDM', vendor='unifi')
        self.firewall.zenarmor_enabled = True
        self.firewall.save()
        self.assertEqual(wazuh5.missing_families(self.company, self.now), ['clamav', 'unifi', 'zenarmor'])

    @override_settings(SOC_WAZUH_VERSION=5)
    def test_the_weekly_report_reads_events_and_findings(self):
        week = date.today() - timedelta(days=date.today().weekday())
        when = timezone.now()
        event, finding = self.stamp(self.event, when), self.stamp(self.finding, when)
        finding['_source']['wazuh']['event'] = event['_source']['wazuh']['event']  # el finding de ese mismo evento
        calls = []

        def search(body, authorization, index=None):
            calls.append((index, body))
            if body['size'] == 0:
                aggs = ({'security': {'doc_count': 1, 'allowed': {'doc_count': 0}, 'blocked': {'doc_count': 1}}} if index == 'wazuh-events-v5-*'
                        else {'high': {'doc_count': 1}})
                return {'timed_out': False, '_shards': {'failed': 0}, 'hits': {'total': {'value': 3 if index == 'wazuh-findings-v5-*' else 40}, 'hits': []},
                        'aggregations': aggs}
            doc = event if index == 'wazuh-events-v5-*' else finding
            return {'timed_out': False, '_shards': {'failed': 0}, 'hits': {'total': {'value': 1}, 'hits': [doc]}}
        with mock.patch('core.reporting._search', side_effect=search):
            values = collect_client_week(self.company, week, 'Basic x')
        self.assertEqual({index for index, _ in calls}, {'wazuh-events-v5-*', 'wazuh-findings-v5-*'})
        first = calls[0][1]['query']['bool']['filter']
        self.assertEqual(first[0], {'terms': {'wazuh.protocol.location': ['/var/log/remote/198.51.100.10.log']}})
        self.assertNotIn('location', json.dumps(first).replace('wazuh.protocol.location', ''))
        self.assertEqual((values['security_count'], values['blocked_count'], values['allowed_count'], values['wazuh_alert_count']), (1, 1, 0, 3))
        self.assertEqual((values['other_high_count'], values['availability_count']), (0, 0))
        self.assertEqual(values['coverage']['wazuh_version'], 5)
        # El evento y su finding son el mismo hecho: un solo hallazgo en el detalle.
        self.assertEqual(len(values['notable_alerts']), 1)
        self.assertIn('ET SCAN Suspicious inbound to MSSQL port 1433', json.dumps(values['notable_alerts']))

    @override_settings(SOC_WAZUH_VERSION=5)
    def test_a_client_with_unsupported_families_keeps_its_last_report(self):
        Device.objects.create(site=self.site, name='UDM', vendor='unifi')
        week = date.today() - timedelta(days=date.today().weekday())
        old = WeeklyReport.objects.create(client=self.company, week_start=week, security_count=7)
        with mock.patch('core.reporting.indexer_authorization', return_value='Basic x'), \
                mock.patch('core.reporting._search', side_effect=AssertionError('no debe consultar')):
            reports, failures = refresh_week(week)
        self.assertEqual(reports, [])
        self.assertIn('unifi', str(failures[0][1]))
        self.assertEqual(WeeklyReport.objects.get(pk=old.pk).security_count, 7)  # invariante 5

    @override_settings(SOC_WAZUH_VERSION=5)
    def test_an_event_and_its_finding_give_a_single_urgent_alert(self):
        when = self.now + timedelta(seconds=1)  # posterior a la propiedad de la IP (invariante 2)
        event, finding = self.stamp(self.event, when), self.stamp(self.finding, when)
        finding['_source']['wazuh']['event'] = event['_source']['wazuh']['event']
        for doc in (event, finding):  # una detección permitida: aviso urgente
            doc['_source']['event']['type'] = ['allowed']
        event['_id'], finding['_id'] = 'evento-1', 'finding-1'
        UrgentMonitorCursor.objects.create(pk=1, last_checked_at=when - timedelta(minutes=1))
        indices = []

        def search(body, authorization, index=None):
            indices.append(index)
            return {'timed_out': False, '_shards': {'failed': 0}, 'hits': {'hits': [event, finding]}}
        with mock.patch('core.urgent_alerts._search', side_effect=search), mock.patch('core.urgent_alerts.indexer_authorization', return_value='Basic x'):
            scan_events(now=when + timedelta(minutes=1))
        self.assertEqual(indices, ['wazuh-events-v5-*,wazuh-findings-v5-*'])
        self.assertEqual(UrgentAlert.objects.count(), 1)  # invariante 6
        self.assertEqual(UrgentAlert.objects.get().kind, UrgentAlert.Kind.SECURITY_ALLOWED)

    @override_settings(SOC_WAZUH_VERSION=5)
    def test_internet_outages_are_not_reported_as_zero_without_unifi_support(self):
        from .connectivity import collect
        self.assertEqual(collect(search=lambda body: self.fail('no debe consultar')), 0)  # sin UniFi no hay caídas que leer
        Device.objects.create(site=self.site, name='UDM', vendor='unifi')
        with self.assertRaisesMessage(ValueError, 'falta el decodificador de UniFi'):
            collect(search=lambda body: self.fail('no debe consultar'))
