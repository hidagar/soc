"""Aislamiento de la proyección por cliente con Wazuh 5 (M22, entrega 22.6).

En el laboratorio de Wazuh 5.0.0, con el rol, el DLS y el tenant de `wazuh_scoped`, un usuario del cliente 990:
lee solo sus documentos (uno inyectado de otro cliente queda oculto), recibe 403 en eventos, findings y estados de
Wazuh, en el índice de otro cliente, en el comodín y al borrar. Y aparece un rol más, `wazuh_ai_assistant`, que Wazuh 5
asigna a todos los usuarios (`rol-wazuh-ai-assistant.json`).
"""
import copy
import json
from pathlib import Path
from unittest import mock

from django.test import SimpleTestCase, override_settings

from . import wazuh_isolation

RESERVED = json.loads((Path(__file__).parent / 'fixtures' / 'wazuh5' / 'rol-wazuh-ai-assistant.json').read_text())


class FakeProxy:
    """Respuestas del indexador y del panel para la identidad del cliente 7 con todo aislado."""

    def __init__(self, roles):
        self.roles, self.paths = roles, []

    def __call__(self, path, cid, *, dashboard=False, tenant=None, method='GET', version=None):
        self.paths.append(path)
        if path == '/_plugins/_security/authinfo':
            return 200, {'roles': self.roles}
        if path.endswith('/_count') or method == 'DELETE':
            return 403, {}
        if path.startswith('/soc-customer-7-events/_search'):
            return 200, {'timed_out': False, '_shards': {'failed': 0}}
        if dashboard and tenant == 'global':
            return 403, {}
        if dashboard:
            return 200, {'saved_objects': [{'id': 'soc-customer-7'}]}
        raise AssertionError(path)


def api_with(role):
    return lambda path: role


class Wazuh5IsolationTests(SimpleTestCase):
    def verify(self, roles, role=None):
        proxy = FakeProxy(roles)
        with mock.patch.object(wazuh_isolation, 'proxy_get', proxy), \
                mock.patch('core.indexer_admin.admin_request', side_effect=api_with(role or RESERVED['rol'])):
            wazuh_isolation.verify_isolation(7)
        return proxy.paths

    def test_the_reserved_ai_role_is_what_the_lab_showed(self):
        self.assertEqual(RESERVED['asignacion']['wazuh_ai_assistant']['users'], ['*'])  # se asigna a todo usuario
        self.assertEqual(wazuh_isolation.tolerated_roles({'wazuh_ai_assistant'}, api_with(RESERVED['rol'])), {'wazuh_ai_assistant'})

    @override_settings(SOC_WAZUH_VERSION=5)
    def test_wazuh5_denies_its_own_indices_and_tolerates_only_the_known_reserved_role(self):
        paths = self.verify(['soc_customer_7_reader', 'soc_portal_scoped', 'wazuh_ai_assistant'])
        for raw in ('/wazuh-events-v5-*/_count', '/wazuh-findings-v5-*/_count', '/wazuh-states-*/_count'):
            self.assertIn(raw, paths)
        self.assertNotIn('/wazuh-alerts-*/_count', paths)  # en Wazuh 5 no existe: no probaría nada
        # Si alguien amplía el rol reservado (p. ej. a todos los índices), deja de tolerarse.
        widened = copy.deepcopy(RESERVED['rol'])
        widened['wazuh_ai_assistant']['index_permissions'][0]['index_patterns'].append('*')
        with self.assertRaisesMessage(ValueError, 'Unexpected effective roles'):
            self.verify(['soc_customer_7_reader', 'soc_portal_scoped', 'wazuh_ai_assistant'], widened)
        without_dls = copy.deepcopy(RESERVED['rol'])
        without_dls['wazuh_ai_assistant']['index_permissions'][0]['dls'] = ''
        with self.assertRaises(ValueError):
            self.verify(['soc_customer_7_reader', 'soc_portal_scoped', 'wazuh_ai_assistant'], without_dls)
        for roles in (['soc_customer_7_reader', 'soc_portal_scoped', 'all_access'], ['soc_customer_7_reader', 'wazuh_ai_assistant']):
            with self.subTest(roles=roles), self.assertRaisesMessage(ValueError, 'Unexpected effective roles'):
                self.verify(roles)

    def test_wazuh4_keeps_its_check(self):
        paths = self.verify(['soc_customer_7_reader', 'soc_portal_scoped'])
        self.assertIn('/wazuh-alerts-*/_count', paths)
        self.assertNotIn('/wazuh-events-v5-*/_count', paths)
