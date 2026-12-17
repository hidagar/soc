"""Lectura de eventos de Wazuh 5 con la interpretación de Wazuh 4 (M22, entregas 22.1 y 22.2).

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
        # Sin el contenido propio cargado (22.2), UniFi llega como Syslog genérico y no se interpreta.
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
        self.assertEqual(filters[1], wazuh5.security_filter())
        self.assertIn('"suricata"', json.dumps(filters[1]))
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
        # UniFi, Hillstone y Zenarmor se interpretan con el contenido propio (22.2); ClamAV todavía no.
        Device.objects.create(site=self.site, name='UDM', vendor='unifi')
        Device.objects.create(site=self.site, name='HS', vendor='hillstone')
        self.firewall.zenarmor_enabled = True
        self.firewall.save()
        for kind in ('unifi', 'hillstone', 'zenarmor'):
            FeedBucket.objects.create(device=self.firewall, kind=kind, hour=self.now.replace(minute=0, second=0, microsecond=0))
        self.assertEqual(wazuh5.missing_families(self.company, self.now), [])
        FeedBucket.objects.create(device=self.firewall, kind='clamav', hour=self.now.replace(minute=0, second=0, microsecond=0))
        self.assertEqual(wazuh5.missing_families(self.company, self.now), ['clamav'])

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
                aggs = ({'availability': {'doc_count': 0}, 'security': {'doc_count': 1, 'allowed': {'doc_count': 0}, 'blocked': {'doc_count': 1}}}
                        if index == 'wazuh-events-v5-*'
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
        FeedBucket.objects.create(device=self.firewall, kind='clamav', hour=self.now.replace(minute=0, second=0, microsecond=0))
        week = date.today() - timedelta(days=date.today().weekday())
        old = WeeklyReport.objects.create(client=self.company, week_start=week, security_count=7)
        with mock.patch('core.reporting.indexer_authorization', return_value='Basic x'), \
                mock.patch('core.reporting._search', side_effect=AssertionError('no debe consultar')):
            reports, failures = refresh_week(week)
        self.assertEqual(reports, [])
        self.assertIn('clamav', str(failures[0][1]))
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
    def test_internet_outages_are_read_from_the_unifi_decoder(self):
        from .connectivity import collect
        from .models import ConnectivityEvent
        udm = Device.objects.create(site=self.site, name='UDM', vendor='unifi')
        ExportConfiguration.objects.create(device=udm, source_ip='198.51.100.11', receiver_ready=True)
        outage = self.stamp(fixture('almacenado-unifi-caida'), self.now + timedelta(seconds=1))
        outage['_id'] = 'caida-1'
        bodies = []

        def search(body):
            bodies.append(body)
            return {'timed_out': False, '_shards': {'failed': 0}, 'hits': {'hits': [outage]}}
        self.assertEqual(collect(now=self.now + timedelta(minutes=1), search=search), 1)
        filters = bodies[0]['query']['bool']['filter']
        self.assertIn({'terms': {'wazuh.protocol.location': ['/var/log/remote/198.51.100.10.log', '/var/log/remote/198.51.100.11.log']}}, filters)
        self.assertIn({'term': {'wazuh.integration.name': 'soc-unifi'}}, filters)
        self.assertIn('Internet Down', filters[3]['terms']['event.reason'])
        row = ConnectivityEvent.objects.get()
        self.assertEqual((row.client_id, row.device_id, row.kind), (self.company.pk, udm.pk, 'internet_down'))
        # Repetir la lectura (el solapamiento del cursor) no duplica la caída (invariante 6).
        self.assertEqual(collect(now=self.now + timedelta(minutes=2), search=search), 0)
        self.assertEqual(ConnectivityEvent.objects.count(), 1)

    @override_settings(SOC_WAZUH_VERSION=5)
    def test_an_incomplete_outage_answer_does_not_move_the_cursor(self):
        from .connectivity import collect
        udm = Device.objects.create(site=self.site, name='UDM', vendor='unifi')
        ExportConfiguration.objects.create(device=udm, source_ip='198.51.100.11', receiver_ready=True)
        with self.assertRaises(Exception):
            collect(now=self.now, search=lambda body: {'timed_out': True, '_shards': {'failed': 0}, 'hits': {'hits': []}})
        self.assertFalse(WorkerState.objects.filter(name='connectivity').exists())  # invariante 5

    @override_settings(SOC_WAZUH_VERSION=5)
    def test_the_weekly_report_counts_internet_outages_like_wazuh4(self):
        week = date.today() - timedelta(days=date.today().weekday())

        def search(body, authorization, index=None):
            if body['size'] == 0 and index == 'wazuh-events-v5-*':
                self.assertEqual(body['aggs']['availability'], {'filter': wazuh5.availability_filter()})
                return {'timed_out': False, '_shards': {'failed': 0}, 'hits': {'total': {'value': 9}, 'hits': []},
                        'aggregations': {'availability': {'doc_count': 2}, 'security': {'doc_count': 1, 'allowed': {'doc_count': 0}, 'blocked': {'doc_count': 1}}}}
            if body['size'] == 0:
                return {'timed_out': False, '_shards': {'failed': 0}, 'hits': {'total': {'value': 5}, 'hits': []}, 'aggregations': {'high': {'doc_count': 4}}}
            return {'timed_out': False, '_shards': {'failed': 0}, 'hits': {'total': {'value': 0}, 'hits': []}}
        with mock.patch('core.reporting._search', side_effect=search):
            values = collect_client_week(self.company, week, 'Basic x')
        # La misma cuenta que en Wazuh 4: altas que no son de seguridad ni caídas.
        self.assertEqual((values['availability_count'], values['other_high_count']), (2, 1))


# --- Contenido propio de Wazuh 5 (entrega 22.2) --------------------------------------------------------------------

import re  # noqa: E402

from . import wazuh5_content  # noqa: E402
from .event_contract import ACTION_VALUES  # noqa: E402


def _field(doc, path):
    value = doc
    for part in path.split('.'):
        value = value.get(part) if isinstance(value, dict) else None
    return value


def _values_of(doc, path):
    value = _field(doc, path)
    return [] if value is None else value if isinstance(value, list) else [value]


def matches(query, doc):
    """Evaluador mínimo de las consultas que usa el Centro SOC (bool, term, terms, regexp, exists) sobre un documento,
    con la semántica de OpenSearch para campos keyword: coincidencia exacta o expresión regular completa."""
    (kind, body), = query.items()
    if kind == 'bool':
        ok = all(matches(q, doc) for q in body.get('filter', []) + body.get('must', []))
        ok = ok and not any(matches(q, doc) for q in body.get('must_not', []))
        if body.get('should'):
            ok = ok and sum(matches(q, doc) for q in body['should']) >= body.get('minimum_should_match', 1)
        return ok
    (path, wanted), = body.items()
    found = [str(v) for v in _values_of(doc, path)]
    if kind == 'term':
        return str(wanted) in found
    if kind == 'terms':
        return any(str(w) in found for w in wanted)
    if kind == 'regexp':
        return any(re.fullmatch(wanted if isinstance(wanted, str) else wanted['value'], v) for v in found)
    if kind == 'exists':
        return bool(_values_of(doc, wanted))
    raise AssertionError(f'Consulta no prevista en la prueba: {kind}')


def sigma(detection, doc):
    """Evaluador mínimo de las reglas tipo Sigma del contenido propio: selecciones con valores exactos, listas
    (cualquiera), '*' (presente y no vacío) y condiciones con and/or/not y paréntesis."""
    def selection(fields):
        def one(path, wanted):
            found = [str(v) for v in _values_of(doc, path) if v not in ('', None)]
            return bool(found) if wanted == '*' else any(str(w) in found for w in (wanted if isinstance(wanted, list) else [wanted]))
        return all(one(path, wanted) for path, wanted in fields.items())
    names = {name: selection(fields) for name, fields in detection.items() if name != 'condition'}
    tokens = re.findall(r'\(|\)|\w+', detection['condition'])
    expression = ' '.join(t if t in ('(', ')', 'and', 'or', 'not') else str(names[t]) for t in tokens)
    return eval(expression, {'__builtins__': {}})  # solo True/False y operadores lógicos


def wazuh4(name):
    """El mismo registro tal como lo guardaba Wazuh 4 con los decodificadores y reglas XML (deploy/wazuh)."""
    unifi = {'decoder': {'name': 'soc-unifi-cef'}, 'rule': {'id': '111102', 'level': 8, 'groups': ['soc', 'unifi', 'attack']},
             'data': {'srcip': '203.0.113.9', 'dstip': '10.0.0.20', 'dstport': '443',
                      'unifi': {'version': '1', 'event_id': 'test', 'event_name': 'Threat Detected and Blocked', 'severity': '5',
                                'category': 'Security', 'action': 'blocked', 'ips_signature': 'Lab sample', 'risk': 'medium'}}}
    caida = {'decoder': {'name': 'soc-unifi-cef'}, 'rule': {'id': '111100', 'level': 0, 'groups': ['soc', 'unifi']},
             'data': {'unifi': {'version': '9.0.114', 'event_id': '400', 'event_name': 'Internet Down', 'severity': '3',
                                'category': 'System', 'subcategory': 'WAN'}}}
    message = ('FROM 203.0.113.9:61009(ethernet0/0) to 10.20.0.8:8082(-), threat name:IP-Reputation, threat type:Attack, '
               'threat subtype:Risk IP, App/Protocol:, action:Log-Only, defender:PTF, severity:High, reason:hit ip-reputation '
               'category Bot, hit-count:1(in the last 60 seconds)')
    hillstone = {'decoder': {'name': 'soc-hillstone'}, 'rule': {'id': '110602', 'level': 8, 'groups': ['hillstone', 'syslog', 'hillstone_security']},
                 'data': {'srcip': '203.0.113.9', 'srcport': '61009', 'dstip': '10.20.0.8', 'dstport': '8082', 'action': 'Log-Only',
                          'hillstone': {'category': 'Threat', 'code': 'FLOW', 'message': message}}}
    bloqueo = {'decoder': {'name': 'zenarmor'}, 'rule': {'id': '110102', 'level': 8, 'groups': ['zenarmor', 'zenarmor_block', 'zenarmor_security']},
               'data': {'ip_src_saddr': '10.0.0.20', 'ip_dst_saddr': '203.0.113.9', 'ip_dst_port': '443', 'security_tags': ['Malware'], 'is_blocked': '1'}}
    permitido = {'decoder': {'name': 'zenarmor-iso'}, 'rule': {'id': '110105', 'level': 10, 'groups': ['zenarmor', 'zenarmor_security']},
                 'data': {'ip_src_saddr': '10.0.0.21', 'ip_dst_saddr': '203.0.113.50', 'ip_dst_port': '8443', 'security_tags': ['Phishing'],
                          'is_blocked': 'false', 'threat_name': 'Phishing kit', 'security_category': 'Phishing'}}
    return {'unifi-amenaza': unifi, 'unifi-caida': caida, 'hillstone-amenaza': hillstone, 'zenarmor-bloqueo': bloqueo,
            'zenarmor-permitido': permitido}[name]


FAMILIES = ('unifi-amenaza', 'unifi-caida', 'hillstone-amenaza', 'zenarmor-bloqueo', 'zenarmor-permitido')
MEANING = ('engine', 'security', 'category', 'signature', 'action', 'source_ip', 'destination_ip', 'destination_port',
           'affected_ip', 'event_family', 'soc_priority')
# Nivel de Wazuh 4 de cada registro y el finding que da su regla propia (excluyentes: uno como mucho por evento).
LEVEL4 = {'unifi-amenaza': 8, 'unifi-caida': 0, 'hillstone-amenaza': 8, 'zenarmor-bloqueo': 8, 'zenarmor-permitido': 10}


class Wazuh5ContentTests(SimpleTestCase):
    """Documentos reales guardados por Wazuh 5.0.0 con el contenido propio (`deploy/wazuh5/contenido`)."""

    def stored(self, name):
        return fixture(f'almacenado-{name}')['_source']

    def findings(self, doc):
        integration = _field(doc, 'wazuh.integration.name')
        content = next(c for c in wazuh5_content.build().values() if c['integration']['metadata']['title'] == integration)
        return [rule for rule in content['rules'] if sigma(rule['detection'], doc)]

    def test_each_family_means_the_same_as_in_wazuh4(self):
        for name in FAMILIES:
            with self.subTest(name=name):
                doc = self.stored(name)
                self.assertTrue(name.startswith(doc['wazuh']['integration']['name'][4:].split('-')[0]))
                hits = self.findings(doc)
                self.assertLessEqual(len(hits), 1)  # un evento, como mucho un finding (no se cuenta dos veces)
                finding = {'level': hits[0]['level']} if hits else None
                new, old = normalize(wazuh5.to_legacy(doc, finding)), normalize(wazuh4(name))
                for key in MEANING:
                    self.assertEqual(new[key], old[key], key)
                # El nivel sigue la tabla del finding; un nivel 10 de Wazuh 4 queda en medium (8): nunca más urgente.
                expected = {0: 0, 8: 8, 10: 8}[LEVEL4[name]]
                self.assertEqual(new['level'], expected)
                self.assertEqual(new['level'] >= 8, LEVEL4[name] >= 8)
        threat = normalize(wazuh5.to_legacy(self.stored('unifi-amenaza')))
        self.assertEqual((threat['engine'], threat['security'], threat['action'], threat['signature']), ('unifi', True, 'blocked', 'Lab sample'))
        allowed = normalize(wazuh5.to_legacy(self.stored('zenarmor-permitido')))
        self.assertEqual((allowed['action'], allowed['destination_port'], allowed['signature']), ('allowed', '8443', 'Phishing kit'))

    def test_the_stored_finding_of_our_rules_gives_the_wazuh4_level(self):
        finding = fixture('finding-unifi-amenaza')['_source']
        legacy = wazuh5.to_legacy(finding)
        self.assertEqual((legacy['rule']['level'], legacy['decoder']['name']), (8, 'soc-unifi-cef'))
        self.assertEqual(legacy['rule']['finding']['title'], 'UniFi: detección de seguridad o evento crítico')
        self.assertTrue(matches(wazuh5.level_filter(8), finding))
        self.assertEqual(normalize(legacy)['action'], 'blocked')

    def test_an_action_outside_the_vocabulary_stays_unknown(self):
        for name in ('unifi-amenaza', 'hillstone-amenaza', 'zenarmor-bloqueo'):
            with self.subTest(name=name):
                doc = self.stored(name)
                doc['event'].pop('type')
                doc['event']['action'] = 'quarantine'
                if name == 'hillstone-amenaza':
                    doc['message'] = doc['message'].replace('Log-Only', 'Quarantine')
                event = normalize(wazuh5.to_legacy(doc))
                self.assertEqual(event['action'], 'unknown')  # invariante 4: ni permitida ni bloqueada
                self.assertFalse(matches(wazuh5.action_filter('allowed'), doc))
                self.assertFalse(matches(wazuh5.action_filter('blocked'), doc))

    def test_hillstone_keeps_the_decoded_action_when_the_flow_check_is_stricter(self):
        # El decodificador acepta el registro, pero la comprobación del Centro SOC (hillstone_events.flow) lo rechaza
        # (IP imposible): como en Wazuh 4, la acción es la decodificada, no se pierde.
        doc = self.stored('hillstone-amenaza')
        doc['message'] = doc['message'].replace('FROM 203.0.113.9', 'FROM 999.0.113.9')
        old = wazuh4('hillstone-amenaza')
        old['data']['hillstone']['message'] = doc['message']
        new = normalize(wazuh5.to_legacy(doc))
        self.assertEqual((new['action'], new['security']), ('allowed', True))
        self.assertEqual(new['action'], normalize(old)['action'])

    def test_the_indexer_filters_agree_with_the_interpretation(self):
        # Lo que el informe cuenta en el indexador (seguridad, permitidas, bloqueadas, caídas) es lo mismo que
        # `normalize` dice de cada documento real.
        docs = {name: self.stored(name) for name in FAMILIES}
        docs['suricata'] = fixture('almacenado-suricata')['_source']
        docs['filterlog'] = fixture('almacenado-filterlog')['_source']
        docs['sshd'] = fixture('almacenado-sshd')['_source']
        for name, doc in docs.items():
            with self.subTest(name=name):
                event = normalize(wazuh5.to_legacy(doc))
                security = matches(wazuh5.security_filter(), doc)
                self.assertEqual(security, event['security'])
                for action in ('allowed', 'blocked'):
                    self.assertEqual(security and matches(wazuh5.action_filter(action), doc), security and event['action'] == action, action)
                self.assertEqual(matches(wazuh5.availability_filter(), doc), name == 'unifi-caida')
        self.assertTrue(matches(wazuh5.urgent_query(['198.51.100.13'], 'a', 'b', 10)['query']['bool']['should'][0], docs['zenarmor-permitido']))

    def test_rules_are_exclusive_and_follow_the_wazuh4_levels(self):
        base = self.stored('unifi-caida')
        cases = [  # (integración, campos, nivel de Wazuh 4)
            ('soc-unifi', {'rule.category': 'Security', 'event.severity': 5}, 8),
            ('soc-unifi', {'rule.category': 'System', 'event.severity': 9, 'event.provider': 'Monitoring'}, 10),
            ('soc-unifi', {'rule.category': 'Security', 'event.severity': 9}, 10),
            ('soc-unifi', {'rule.category': 'Audit', 'event.severity': 2}, 3),
            ('soc-unifi', {'rule.category': 'Audit', 'event.severity': 10}, 10),
            ('soc-unifi', {'rule.category': 'System', 'event.severity': 2, 'event.provider': 'Admin'}, 3),
            ('soc-unifi', {'rule.category': 'System', 'event.severity': 3, 'event.provider': 'WAN'}, 0),
            ('soc-hillstone', {'rule.category': 'Threat'}, 8),
            ('soc-hillstone', {'rule.category': 'THREAT'}, 8),
            ('soc-hillstone', {'rule.category': 'Event'}, 3),
            ('soc-hillstone', {'rule.category': 'Network'}, 0),
            ('soc-zenarmor', {'event.type': ['denied'], 'tags': ['Malware']}, 8),
            ('soc-zenarmor', {'event.type': ['allowed'], 'tags': ['Phishing']}, 10),
            ('soc-zenarmor', {'event.type': ['denied'], 'tags': []}, 5),
            ('soc-zenarmor', {'event.type': ['allowed']}, 3),
        ]
        word = {0: None, 3: 'informational', 5: 'low', 8: 'medium', 10: 'medium'}
        for integration, fields, level in cases:
            with self.subTest(integration=integration, fields=fields):
                doc = {'wazuh': {'integration': {'name': integration}}, 'event': {}, 'rule': {}}
                for path, value in fields.items():
                    head, tail = path.split('.') if '.' in path else (path, None)
                    if tail:
                        doc.setdefault(head, {})[tail] = value
                    else:
                        doc[head] = value
                hits = self.findings(doc)
                self.assertLessEqual(len(hits), 1)
                self.assertEqual(hits[0]['level'] if hits else None, word[level])
        self.assertEqual(self.findings(base), [])

    def test_the_generated_files_are_up_to_date_and_use_the_wazuh4_vocabulary(self):
        self.assertEqual(wazuh5_content.stale(), [], 'Ejecutar: python -m core.wazuh5_content')
        content = wazuh5_content.build()
        for engine, file in (('unifi', 'soc-unifi.json'), ('hillstone', 'soc-hillstone.json')):
            stages = content[file]['decoders'][0]['normalize']
            words = {}
            for stage in stages:
                found = re.fullmatch(r'regex_match\(\$_action_l, "\^\(\?:(.*)\)\$"\)', str(stage.get('check')))
                if found:
                    kind = stage['map'][0]['event.type']
                    words[kind] = {re.sub(r'\\\\(.)', r'\1', w) for w in found.group(1).split('|')}
            self.assertEqual(words, {'array_append(denied)': set(ACTION_VALUES[engine]['blocked']),
                                     'array_append(allowed)': set(ACTION_VALUES[engine]['allowed'])}, engine)
        # El patrón de Threat@FLOW es el del decodificador de Wazuh 4.
        import html
        xml = (Path(__file__).resolve().parent.parent / 'deploy' / 'wazuh' / 'soc_hillstone_decoder.xml').read_text()
        self.assertEqual(html.unescape(xml.split('<regex type="pcre2">')[2].split('</regex>')[0]), wazuh5_content.FLOW)
        for name, data in content.items():
            title = data['integration']['metadata']['title']
            self.assertEqual(name, f'{title}.json')
            for rule in data['rules']:
                self.assertEqual(rule['logsource'], {'product': title})  # Wazuh lo exige para asociar la regla
                self.assertIn(rule['level'], wazuh5.LEVELS)
                self.assertNotIn('high', rule['level'])  # nada más urgente que en Wazuh 4
        # La raíz solo acepta nuestras familias: el resto lo interpreta el contenido estándar sin duplicarlo.
        root = content['soc-base.json']['decoders'][0]['check']
        for name in ('suricata-alerta-bloqueada', 'opnsense-filterlog-bloqueo', 'sshd-fallo'):
            line = fixture(name)['evento']['event']['original']
            pattern = re.search(r'regex_match\(\$event\.original, "(.*)"\)', root).group(1).replace('\\\\', '\\')
            self.assertIsNone(re.search(pattern, line), name)
