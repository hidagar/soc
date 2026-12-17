"""Carga y comprobación del contenido propio de Wazuh 5 (M22, entrega 22.6).

`catalogo-propio.json` son los documentos reales del Content Manager y de Security Analytics del laboratorio de
Wazuh 5.0.0 con el contenido del repositorio cargado. Un indexador falso responde con ellos y anota lo que se
escribe.
"""
import copy
import json
import os
from datetime import timedelta
from io import StringIO
from pathlib import Path
from unittest import mock

from django.core.management import call_command
from django.core.management.base import CommandError
from django.test import SimpleTestCase, TestCase, override_settings
from django.utils import timezone

from . import wazuh5_content, wazuh5_loader
from .models import OperationalIssue

CATALOG = json.loads((Path(__file__).parent / 'fixtures' / 'wazuh5' / 'catalogo-propio.json').read_text())
ROOT = Path(__file__).resolve().parent.parent


class FakeIndexer:
    """El catálogo de dos espacios y los detectores; anota las escrituras."""

    def __init__(self, catalog=None):
        self.catalog = copy.deepcopy(catalog or CATALOG)
        self.writes = []
        self.preview = {'draft': {}, 'test': {}}

    def __call__(self, path, payload=None, method=None):
        method = method or ('POST' if payload is not None else 'GET')
        if path.endswith('/_refresh'):
            return {}
        if path.startswith('/wazuh-threatintel-') and path.endswith('/_search'):
            kind = path.split('-')[2].split('/')[0].rstrip('*')
            space = payload['query']['term']['space.name']
            docs = self.catalog['spaces'].get(space, {}).get(kind, [])
            return {'hits': {'hits': [{'_source': {'document': d}} for d in docs]}}
        if path == wazuh5_loader.SAP + '/_search':
            return {'hits': {'hits': self.catalog['detectors']}}
        if path.startswith(wazuh5_loader.CM + '/promote?space='):
            return {'changes': self.preview[path.rsplit('=', 1)[1]]}
        self.writes.append((method, path, payload))
        if path.startswith(wazuh5_loader.SAP):
            return {'_id': 'nuevo'}
        return {'status': 201 if method == 'POST' else 200, 'message': 'nuevo-id'}


def custom(catalog):
    return catalog['spaces']['custom']


class ContentCheckTests(SimpleTestCase):
    def check(self, catalog):
        with mock.patch.object(wazuh5_loader, '_request', FakeIndexer(catalog)):
            return wazuh5_loader.problems()

    def test_the_lab_content_matches_the_repository(self):
        self.assertEqual(len(custom(CATALOG)['rules']), sum(len(c['rules']) for c in wazuh5_content.build().values()))
        self.assertEqual(self.check(CATALOG), [])

    def test_every_difference_is_reported(self):
        catalog = copy.deepcopy(CATALOG)
        rule = next(r for r in custom(catalog)['rules'] if r['metadata']['title'] == 'Hillstone: amenaza detectada')
        rule['level'] = 'high'
        self.assertEqual(self.check(catalog), ['La regla «Hillstone: amenaza detectada» falta o es distinta.'])
        catalog = copy.deepcopy(CATALOG)
        custom(catalog)['decoders'] = [d for d in custom(catalog)['decoders'] if d['name'] != 'decoder/soc-unifi/0']
        self.assertIn('El decodificador decoder/soc-unifi/0 falta o es distinto.', self.check(catalog))
        catalog = copy.deepcopy(CATALOG)
        custom(catalog)['policies'][0]['root_decoder'] = 'otra-raiz'
        self.assertEqual(self.check(catalog), ['La política del espacio propio no usa nuestra raíz.'])
        catalog = copy.deepcopy(CATALOG)
        catalog['detectors'] = [d for d in catalog['detectors'] if d['_source']['detector']['name'] != 'soc-zenarmor']
        self.assertEqual(self.check(catalog), ['Falta el detector activo de soc-zenarmor: sus reglas no crean findings.'])
        catalog = copy.deepcopy(CATALOG)
        detector = catalog['detectors'][0]['_source']['detector']
        detector['inputs'][0]['detector_input']['custom_rules'] = detector['inputs'][0]['detector_input']['custom_rules'][:1]
        self.assertEqual(self.check(catalog), [f'El detector de {detector["name"]} no incluye todas sus reglas.'])
        catalog = copy.deepcopy(CATALOG)
        catalog['detectors'][0]['_source']['detector']['enabled'] = False
        self.assertEqual(len(self.check(catalog)), 1)
        catalog = copy.deepcopy(CATALOG)
        custom(catalog)['integrations'] = [i for i in custom(catalog)['integrations'] if i['metadata']['title'] != 'soc-base']
        self.assertIn('Falta la integración soc-base.', self.check(catalog))

    def test_matching_ignores_what_the_server_adds_but_not_what_changes(self):
        self.assertTrue(wazuh5_loader.matches({'a': 1, 'b': [{'c': 2}]}, {'a': 1, 'id': 'x', 'b': [{'c': 2, 'date': 'hoy'}]}))
        self.assertFalse(wazuh5_loader.matches({'b': [1, 2]}, {'b': [1, 2, 3]}))
        self.assertFalse(wazuh5_loader.matches({'a': {'b': 1}}, {'a': {'b': 2}}))


class ContentApplyTests(SimpleTestCase):
    def apply(self, fake):
        with mock.patch.object(wazuh5_loader, '_request', fake):
            return wazuh5_loader.apply(wait=0)

    def test_nothing_is_written_when_everything_is_in_place(self):
        fake = FakeIndexer()
        self.assertEqual(self.apply(fake), [])
        self.assertEqual(fake.writes, [])  # repetirlo no cambia nada

    def test_a_changed_rule_is_updated_in_the_draft_and_promoted(self):
        catalog = copy.deepcopy(CATALOG)
        rule = next(r for r in catalog['spaces']['draft']['rules'] if r['metadata']['title'] == 'Zenarmor: conexión bloqueada')
        rule['level'] = 'medium'
        fake = FakeIndexer(catalog)
        fake.preview = {'draft': {'rules': [{'id': rule['id'], 'operation': 'update'}]}, 'test': {'rules': [{'id': rule['id']}]}}
        changed = self.apply(fake)
        self.assertEqual(changed, ['regla Zenarmor: conexión bloqueada', 'promoción de draft', 'promoción de test'])
        method, path, payload = fake.writes[0]
        self.assertEqual((method, path, payload['resource']['level']), ('PUT', f'{wazuh5_loader.CM}/rules/{rule["id"]}', 'low'))
        promotions = [w for w in fake.writes if w[1] == f'{wazuh5_loader.CM}/promote']
        self.assertEqual([p[2]['space'] for p in promotions], ['draft', 'test'])

    def test_a_missing_detector_is_created_with_the_custom_rules(self):
        catalog = copy.deepcopy(CATALOG)
        catalog['detectors'] = [d for d in catalog['detectors'] if d['_source']['detector']['name'] != 'soc-unifi']
        fake = FakeIndexer(catalog)
        self.assertEqual(self.apply(fake), ['detector soc-unifi'])
        (method, path, body), = fake.writes
        self.assertEqual((method, path, body['name'], body['enabled']), ('POST', wazuh5_loader.SAP, 'soc-unifi', True))
        unifi = next(i for i in custom(CATALOG)['integrations'] if i['metadata']['title'] == 'soc-unifi')
        self.assertEqual(sorted(r['id'] for r in body['inputs'][0]['detector_input']['custom_rules']), sorted(unifi['rules']))
        self.assertEqual(body['inputs'][0]['detector_input']['indices'], ['wazuh-events-v5-network-activity'])

    def test_a_rejected_write_stops_the_load(self):
        catalog = copy.deepcopy(CATALOG)
        catalog['spaces']['draft']['decoders'][0]['enabled'] = False
        fake = FakeIndexer(catalog)
        original = fake.__call__

        def refuse(path, payload=None, method=None):
            if method == 'PUT' and '/decoders/' in path:
                return {'status': 400, 'message': 'campo no admitido'}
            return original(path, payload, method)
        with mock.patch.object(wazuh5_loader, '_request', refuse), self.assertRaisesMessage(RuntimeError, 'no lo aceptó'):
            wazuh5_loader.apply(wait=0)
        self.assertFalse(any(w[1].endswith('/promote') for w in fake.writes))  # no se promueve un borrador a medias


class ContentHealthTests(TestCase):
    @override_settings(SOC_WAZUH_VERSION=5)
    def test_health_reports_missing_content_every_30_minutes(self):
        from .background_jobs import wazuh5_content_health
        now = timezone.now()
        with mock.patch('core.wazuh5_loader.problems', return_value=['Falta el detector activo de soc-unifi.']) as check:
            wazuh5_content_health(now)
            wazuh5_content_health(now + timedelta(minutes=5))
        self.assertEqual(check.call_count, 1)
        issue = OperationalIssue.objects.get(key='platform:wazuh5-content', active=True)
        self.assertIn('wazuh5_contenido --aplicar', issue.details)
        with mock.patch('core.wazuh5_loader.problems', side_effect=OSError('sin certificado')):
            wazuh5_content_health(now + timedelta(minutes=31))
        self.assertIn('No se pudo leer', OperationalIssue.objects.get(key='platform:wazuh5-content', active=True).details)
        with mock.patch('core.wazuh5_loader.problems', return_value=[]):
            wazuh5_content_health(now + timedelta(minutes=62))
        self.assertFalse(OperationalIssue.objects.filter(key='platform:wazuh5-content', active=True).exists())

    def test_wazuh4_does_not_check_it(self):
        from .background_jobs import wazuh5_content_health
        with mock.patch('core.wazuh5_loader.problems', side_effect=AssertionError('no debe comprobar')):
            wazuh5_content_health(timezone.now())

    @override_settings(SOC_WAZUH_VERSION=5)
    def test_the_command_needs_root_and_reports_problems(self):
        with mock.patch('core.management.commands.wazuh5_contenido.os.geteuid', return_value=1000), \
                self.assertRaisesMessage(CommandError, 'root'):
            call_command('wazuh5_contenido', '--comprobar')
        out = StringIO()
        with mock.patch('core.management.commands.wazuh5_contenido.os.geteuid', return_value=0), \
                mock.patch('core.wazuh5_loader.problems', return_value=['La política del espacio propio no usa nuestra raíz.']), \
                self.assertRaisesMessage(CommandError, 'no está como en el repositorio'):
            call_command('wazuh5_contenido', '--comprobar', stdout=out)
        self.assertIn('no usa nuestra raíz', out.getvalue())

    def test_the_reader_role_covers_the_wazuh5_indices_only(self):
        script = (ROOT / 'deploy' / 'wazuh' / 'crear_lector_indexador.sh').read_text()
        role = json.loads(script.split("roles/$NAME\" -H 'Content-Type: application/json' \\\n    -d '")[1].split("'")[0])
        patterns = role['index_permissions'][0]['index_patterns']
        self.assertEqual(role['index_permissions'][0]['allowed_actions'], ['read'])
        for needed in ('wazuh-events-v5-*', 'wazuh-findings-v5-*', 'wazuh-states-sca-*', 'wazuh-states-vulnerabilities-*'):
            self.assertIn(needed, patterns)
        self.assertFalse(any('threatintel' in p or p in ('*', 'wazuh-*') for p in patterns))  # nada del catálogo
        self.assertEqual(os.environ.get('SOC_INDEXER_ADMIN_URL', 'https://127.0.0.1:9200').startswith('https://'), True)
