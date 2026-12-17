"""Snapshot del indexador y su prueba de restauración con Wazuh 5 (M22, entrega 22.6).

`indices-laboratorio.json` son los nombres reales de los índices del laboratorio de Wazuh 5.0.0. Allí se hizo el
snapshot con estas mismas funciones (17 índices) y la prueba de restauración con prefijo (17 índices, 2872
documentos, sin restos).
"""
import json
from pathlib import Path
from unittest import mock

from django.test import SimpleTestCase

from . import recovery
from .recovery_components import selected_indices

NAMES = json.loads((Path(__file__).parent / 'fixtures' / 'wazuh5' / 'indices-laboratorio.json').read_text())['indices']


class Wazuh5SnapshotTests(SimpleTestCase):
    def test_events_findings_and_saved_objects_are_copied_and_nothing_else(self):
        chosen = selected_indices([{'index': n} for n in NAMES])
        self.assertIn('.ds-wazuh-events-v5-network-activity-000001', chosen)
        self.assertIn('.ds-wazuh-findings-v5-security-000001', chosen)
        self.assertIn('.kibana_1', chosen)
        for name in chosen:
            self.assertTrue(name.startswith(('.ds-wazuh-events-v5-', '.ds-wazuh-findings-v5-', '.kibana', '.opensearch_dashboards',
                                             'soc-customer-')), name)
        # Ni estados (los reconstruyen los agentes), ni el catálogo (lo reaplica wazuh5_contenido), ni internos.
        for left_out in ('wazuh-states-sca-a', 'wazuh-threatintel-rules-a', '.ds-wazuh-events-raw-v5-000001',
                         '.ds-wazuh-metrics-agents-000001', '.opensearch-sap-wazuh-sca-alerts'):
            if left_out in NAMES:
                self.assertNotIn(left_out, chosen)
        self.assertEqual(len(chosen), 17)

    def test_a_copy_needs_alerts_or_wazuh5_events(self):
        with self.assertRaisesMessage(ValueError, 'No alert indices'):
            selected_indices([{'index': '.kibana_1'}, {'index': '.ds-wazuh-findings-v5-security-000001'}])
        self.assertEqual(selected_indices([{'index': '.kibana_1'}, {'index': 'wazuh-alerts-4.x-2026.12.17'}]),
                         ['.kibana_1', 'wazuh-alerts-4.x-2026.12.17'])  # Wazuh 4, igual que antes

    def test_the_restore_check_takes_the_latest_generation_of_each_family(self):
        self.assertEqual(recovery.index_family('.ds-wazuh-events-v5-security-000002'), '.ds-wazuh-events-v5-security-*')
        self.assertEqual(recovery.index_family('wazuh-alerts-4.x-2026.12.17'), 'wazuh-alerts-4.x-*')  # sin cambios
        sample = recovery.restore_sample(['.ds-wazuh-events-v5-security-000001', '.ds-wazuh-events-v5-security-000002',
                                          '.ds-wazuh-findings-v5-security-000001', '.kibana_1'])
        self.assertEqual(sample, ['.ds-wazuh-events-v5-security-000002', '.ds-wazuh-findings-v5-security-000001', '.kibana_1'])

    def test_the_snapshot_asks_for_exactly_the_chosen_indices(self):
        calls = []
        chosen = selected_indices([{'index': n} for n in NAMES])

        def api(path, payload=None, method=None, timeout=20):
            calls.append((path, payload))
            if path.startswith('/_cat/indices'):
                return [{'index': n} for n in NAMES]
            return {'snapshot': {'state': 'SUCCESS', 'indices': chosen}}
        with mock.patch('core.indexer_admin.admin_request', side_effect=api):
            name = recovery.native_snapshot()
        self.assertTrue(name.startswith('soc-'))
        body = calls[1][1]
        self.assertEqual(sorted(body['indices'].split(',')), chosen)
        self.assertEqual((body['ignore_unavailable'], body['include_global_state']), (False, False))
