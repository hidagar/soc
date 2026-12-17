"""Paneles internos del SOC en el panel de Wazuh (M22, entrega 22.6).

Con Wazuh 5, los eventos (recibidos, bloqueos, fuentes) y las detecciones con su nivel (findings) están en índices
distintos: cada visualización apunta a su patrón (`wazuh-events-v5*` o `wazuh-findings-v5*`, que trae el panel). En el
laboratorio de Wazuh 5.0.0 se cargaron los 30 objetos y cada consulta dio lo mismo que un recuento independiente.
Con Wazuh 4, la salida es byte a byte la de antes (huella).
"""
import hashlib
import importlib.util
import json
import re
import sys
from pathlib import Path
from unittest import SkipTest

from django.test import SimpleTestCase

ROOT = Path(__file__).resolve().parent.parent
PATTERNS = json.loads((Path(__file__).parent / 'fixtures' / 'wazuh5' / 'patrones-panel.json').read_text())['patrones']
V4_FINGERPRINT = '433f58b3eaf3a18e78f56941d05174dfdc7d1c49ad339e88e87c053e74869fef'
CLIENTS = [{'name': 'Talleres', 'code': 'talleres', 'sources': {'198.51.100.10', '198.51.100.11'}},
           {'name': 'Vacío', 'code': 'vacio', 'sources': set()}]


def modules():
    sys.path.insert(0, str(ROOT / 'deploy'))
    try:
        spec = importlib.util.spec_from_file_location('soc_sync_dashboards_test', ROOT / 'deploy' / 'sync_wazuh_dashboards.py')
        sync = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(sync)
        import soc_dashboard_design as design
    finally:
        sys.path.remove(str(ROOT / 'deploy'))
    return sync, design


def everything(design, sync, version):
    out = []
    for geo in (False, True):
        out += design.build(sync, 'client-talleres', 'Talleres', CLIENTS[0]['sources'], has_geo=geo, version=version)
        out += design.build(sync, 'general', 'SOC general', CLIENTS[0]['sources'], CLIENTS, geo, version)
    return out


class InternalDashboardsTests(SimpleTestCase):
    def setUp(self):
        self.sync, self.design = modules()

    def test_wazuh4_dashboards_do_not_change(self):
        if self.design.__file__ is None:
            raise SkipTest('sin módulo')
        output = json.dumps(everything(self.design, self.sync, 4), sort_keys=True, ensure_ascii=False) + '\n'
        self.assertEqual(hashlib.sha256(output.encode()).hexdigest(), V4_FINGERPRINT)

    def test_wazuh5_visualizations_use_the_right_pattern_and_existing_fields(self):
        objects = everything(self.design, self.sync, 5)
        text = json.dumps(objects)
        for old in ('rule.level >=', 'GeoLocation', 'data.unifi', 'decoder.name', 'wazuh-alerts-*', '"location: '):
            self.assertNotIn(old, text, old)
        for kind, oid, body in objects:
            if kind == 'dashboard':
                continue
            pattern = next(r['id'] for r in body['references'] if r['type'] == 'index-pattern')
            self.assertIn(pattern, PATTERNS, oid)
            fields = PATTERNS[pattern]['campos']
            state = json.loads(body['attributes'].get('visState', '{"aggs": []}'))
            for agg in state['aggs']:
                field = agg.get('params', {}).get('field')
                if field:
                    self.assertTrue(fields[field]['aggregatable'], (oid, field))
            for column in body['attributes'].get('columns', []):
                self.assertIn(column, fields, (oid, column))
            query = json.loads(body['attributes']['kibanaSavedObjectMeta']['searchSourceJSON'])['query']['query']
            self.assertIn('wazuh.protocol.location: "/var/log/remote/198.51.100.', query)  # el archivo del emisor
            for field in re.findall(r'([a-z_.@]+):', query):
                self.assertIn(field, fields, (oid, field))
            if oid.endswith(('-events', '-blocked', '-origins', '-engines')):
                self.assertEqual(pattern, 'wazuh-events-v5*', oid)  # lo recibido sale de los eventos
            elif oid.endswith(('-priority', '-critical', '-rules', '-targets', '-severity', '-trend', '-clients', '-map')):
                self.assertEqual(pattern, 'wazuh-findings-v5*', oid)  # el nivel solo está en los findings
        self.assertEqual(PATTERNS['wazuh-findings-v5*']['timeFieldName'], '@timestamp')

    def test_levels_follow_the_report_threshold(self):
        five = self.design.SCHEMAS[5]
        self.assertEqual(five['high'], 'wazuh.rule.level: (medium or high or critical)')  # medium = 8: el umbral de 4.x
        self.assertEqual(five['critical'], 'wazuh.rule.level: (high or critical)')  # high = 12
        self.assertEqual(self.design.scope_query(set(), 5), 'wazuh.protocol.location: "__soc_sin_origen__"')

    def test_the_sync_needs_both_wazuh5_patterns(self):
        sync, design = self.sync, self.design
        asked = []

        class Fake:
            pass
        fake = Fake()
        fake.clients_and_sources = lambda: CLIENTS
        fake.credentials = lambda: 'x'
        fake.wazuh_version = lambda: 5
        fake.search_source, fake.index_reference, fake.search_object = sync.search_source, sync.index_reference, sync.search_object

        def request(path, auth, *args, **kwargs):
            asked.append(path)
            if path.endswith('wazuh-findings-v5*'):
                return 404, {}
            return 200, {'attributes': {'fields': '[]'}}
        fake.request = request
        with self.assertRaisesMessage(RuntimeError, 'Missing Wazuh index pattern'):
            design.sync(fake)
        self.assertEqual(asked, ['/api/saved_objects/index-pattern/wazuh-events-v5*', '/api/saved_objects/index-pattern/wazuh-findings-v5*'])

    def test_the_version_comes_from_the_portal_environment(self):
        import tempfile
        with tempfile.NamedTemporaryFile('w', suffix='.env') as env:
            env.write('SOC_WAZUH_VERSION=5\n')
            env.flush()
            self.assertEqual(self.sync.wazuh_version(Path(env.name)), 5)
        self.assertEqual(self.sync.wazuh_version(Path('/no/existe.env')), 4)
        with tempfile.NamedTemporaryFile('w', suffix='.env') as env:
            env.write('SOC_WAZUH_VERSION=6\n')
            env.flush()
            with self.assertRaises(RuntimeError):
                self.sync.wazuh_version(Path(env.name))
