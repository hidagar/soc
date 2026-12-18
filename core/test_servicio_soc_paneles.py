"""M23, S.1 tercera parte (b): paneles internos y snapshot del indexador por el servicio del SOC de la VM de Wazuh.
Sin red ni root: el indexador y el panel se sustituyen."""
import json
import tempfile
import time
from datetime import timedelta
from pathlib import Path
from unittest import mock

from django.test import SimpleTestCase, TestCase, override_settings
from django.utils import timezone

from core import recovery, servicio_soc, snapshot_indexador, wazuh_clientes, wazuh_node
from core.models import BackupRun, Client, Device, ExportConfiguration, OperationalIssue, RecoverySettings, Site

DAY = 24 * 3600 * 1000


def now_ms():
    return int(time.time() * 1000)


class PanelsSchemaTests(SimpleTestCase):
    def spec(self, **changes):
        spec = {'clientes': [['talleres', 'Talleres Ejemplo'], ['vacio', 'Vacío']], 'fuentes': [['talleres', '198.51.100.10']]}
        spec.update(changes)
        return spec

    def test_codes_names_and_sources_are_closed(self):
        servicio_soc._check_paneles(self.spec())
        for spec in (self.spec(clientes=[['talleres; rm', 'T']]), self.spec(clientes=[['talleres', 'T\nX']]),
                     self.spec(fuentes=[['otro', '198.51.100.10']]), self.spec(fuentes=[['talleres', '127.0.0.1']]),
                     self.spec(clientes=[['talleres', 'A'], ['talleres', 'B']]), {'clientes': []}):
            with self.subTest(spec=spec), self.assertRaises(servicio_soc.Rejected):
                servicio_soc._check_paneles(spec)
        for spec in ({'retencion_dias': 0}, {'retencion_dias': True}, {'retencion_dias': 30, 'ruta': '/'}):
            with self.subTest(spec=spec), self.assertRaises(servicio_soc.Rejected):
                servicio_soc._check_snapshot(spec)


class ServicePanelsTests(SimpleTestCase):
    def setUp(self):
        self.context = servicio_soc.Context(None, tempfile.mkdtemp(), now_ms())
        self.sync = wazuh_clientes.load('sync_wazuh_dashboards')
        self.design = mock.Mock()
        self.design.sync.return_value = (3, 30)
        self.spec = servicio_soc._check_paneles({'clientes': [['talleres', 'Talleres'], ['vacio', 'Vacío']],
                                                 'fuentes': [['talleres', '198.51.100.10']]})

    def load(self, name):
        return self.sync if name == 'sync_wazuh_dashboards' else self.design

    def run_panels(self, spec=None):
        with mock.patch('core.wazuh_clientes.load', side_effect=self.load):
            return servicio_soc._paneles(spec or self.spec, self.context)

    def test_panels_use_the_state_and_wazuh5_without_the_portal_database(self):
        with mock.patch.object(self.sync, 'clients_and_sources', side_effect=AssertionError('no lee la base')):
            result = self.run_panels()
        self.assertEqual((result['ok'], result['paneles'], result['objetos']), (True, 3, 30))
        args, kwargs = self.design.sync.call_args
        self.assertEqual(kwargs, {'clients': [{'code': 'talleres', 'name': 'Talleres', 'sources': {'198.51.100.10'}},
                                              {'code': 'vacio', 'name': 'Vacío', 'sources': set()}],
                                  'version': 5, 'keep_originals': False})
        self.run_panels()
        self.assertEqual(self.design.sync.call_count, 1, 'sin cambios, cada 30 minutos')
        changed = servicio_soc._check_paneles({'clientes': [['talleres', 'Talleres']], 'fuentes': []})
        self.run_panels(changed)
        self.assertEqual(self.design.sync.call_count, 2, 'un cambio de clientes o fuentes se aplica en la vuelta')

    def test_a_source_in_two_clients_fails_with_a_fixed_message(self):
        spec = servicio_soc._check_paneles({'clientes': [['a', 'A'], ['b', 'B']],
                                            'fuentes': [['a', '198.51.100.10'], ['b', '198.51.100.10']]})
        with self.assertRaisesMessage(servicio_soc.ServiceError, 'paneles internos'):
            self.run_panels(spec)
        self.design.sync.assert_not_called()

    def test_the_design_sync_takes_the_given_clients_and_keeps_no_originals(self):
        design = wazuh_clientes.load('soc_dashboard_design')
        calls = []

        class Fake:
            search_source, index_reference, search_object = (staticmethod(self.sync.search_source),
                                                             staticmethod(self.sync.index_reference), staticmethod(self.sync.search_object))

            @staticmethod
            def clients_and_sources():
                raise AssertionError('no lee la base del portal')

            @staticmethod
            def wazuh_version():
                raise AssertionError('no lee portal.env')

            @staticmethod
            def credentials():
                return 'x'

            @staticmethod
            def request(path, auth, *args, **kwargs):
                calls.append(path)
                return 200, {'attributes': {'fields': '[]'}}

            @staticmethod
            def upsert(auth, kind, oid, body, fields):
                return 'ok'
        with mock.patch('pathlib.Path.exists', side_effect=AssertionError('no mira los originales')):
            dashboards, objects = design.sync(Fake, clients=[{'code': 'talleres', 'name': 'Talleres', 'sources': {'198.51.100.10'}}],
                                              version=5, keep_originals=False)
        self.assertEqual(dashboards, 2)
        self.assertGreater(objects, 10)
        self.assertIn('/api/saved_objects/index-pattern/wazuh-findings-v5*', calls)


class ServiceSnapshotTests(SimpleTestCase):
    def setUp(self):
        self.state = Path(tempfile.mkdtemp())
        self.context = servicio_soc.Context(None, self.state, now_ms())

    def write(self, **info):
        (self.state / 'snapshot.json').write_text(json.dumps(info))

    def test_the_minute_report_only_reads_the_last_daily_result(self):
        result = servicio_soc._snapshot({'retencion_dias': 15}, self.context)
        self.assertFalse(result['ok'])
        self.assertIn('Todavía no hay snapshot', result['mensaje'])
        self.assertEqual(json.loads((self.state / 'snapshot-deseado.json').read_text()), {'retencion_dias': 15})
        self.write(ultimo='soc-20261218031700', creado_ms=self.context.now_ms - 3600_000, indices=17, prueba='ok')
        self.assertTrue(servicio_soc._snapshot({'retencion_dias': 15}, self.context)['ok'])
        self.write(ultimo='soc-20261216031700', creado_ms=self.context.now_ms - 2 * DAY, indices=17, prueba='ok')
        self.assertIn('más de 36 horas', servicio_soc._snapshot({'retencion_dias': 15}, self.context)['mensaje'])
        self.write(ultimo='soc-20261218031700', creado_ms=self.context.now_ms, indices=17, prueba='fallo')
        self.assertFalse(servicio_soc._snapshot({'retencion_dias': 15}, self.context)['ok'])
        self.write(ultimo='soc-20261218031700', creado_ms=self.context.now_ms, indices=17, prueba='pospuesta',
                   prueba_motivo='el disco del indexador quedaría por encima del 80 %')
        postponed = servicio_soc._snapshot({'retencion_dias': 15}, self.context)
        self.assertFalse(postponed['ok'], 'sin prueba de restauración, aviso, como en una sola máquina')
        self.assertIn('80 %', postponed['mensaje'])
        report = servicio_soc.check_result('snapshot', servicio_soc._snapshot({'retencion_dias': 15}, self.context))
        self.assertEqual(report['ultimo'], 'soc-20261218031700')

    def daily(self, now, create=None, restore=None):
        with mock.patch.object(snapshot_indexador, 'remove_restore_leftovers'), \
                mock.patch.object(snapshot_indexador, 'create', side_effect=create or (lambda name: ['.kibana_1', 'wazuh-alerts-x'])) as made, \
                mock.patch.object(snapshot_indexador, 'test_restore', side_effect=restore or (lambda name: {'native_restore': 'ok'})) as tested, \
                mock.patch.object(snapshot_indexador, 'expire') as expire:
            info = servicio_soc.run_snapshot(self.state, now)
        return info, made, tested, expire

    def test_the_daily_run_snapshots_tests_when_needed_and_expires_with_the_portal_retention(self):
        with self.assertRaisesMessage(SystemExit, 'Sin estado aplicado'):
            servicio_soc.run_snapshot(self.state)
        (self.state / 'snapshot-deseado.json').write_text(json.dumps({'retencion_dias': 15}))
        first = 1797600000000
        info, made, tested, expire = self.daily(first)
        made.assert_called_once_with('soc-20261218132000')
        tested.assert_called_once()
        expire.assert_called_once_with(first - 15 * DAY)
        self.assertEqual((info['prueba'], info['indices']), ('ok', 2))
        _, _, tested, _ = self.daily(first + DAY)
        tested.assert_not_called()  # mismas familias y menos de 30 días
        _, _, tested, _ = self.daily(first + 2 * DAY, create=lambda name: ['.kibana_1', 'wazuh-alerts-x', 'soc-customer-8-events'])
        tested.assert_called_once()  # una familia nueva se prueba

    def test_a_failed_snapshot_is_reported_and_a_failed_restore_is_not_ok(self):
        (self.state / 'snapshot-deseado.json').write_text(json.dumps({'retencion_dias': 15}))
        with self.assertRaises(SystemExit):
            self.daily(now_ms(), create=mock.Mock(side_effect=ValueError('El indexador no confirmó su snapshot completo.')))
        result = servicio_soc._snapshot({'retencion_dias': 15}, self.context)
        self.assertEqual((result['ok'], result['mensaje']), (False, 'No se pudo hacer el snapshot del indexador; revisar el repositorio soc_recovery y el espacio.'))
        self.daily(self.context.now_ms, restore=mock.Mock(side_effect=OSError('detalle interno')))
        result = servicio_soc._snapshot({'retencion_dias': 15}, self.context)
        self.assertFalse(result['ok'])
        self.assertNotIn('detalle interno', json.dumps(result))


class SnapshotRetentionTests(SimpleTestCase):
    def test_retention_never_empties_the_repository(self):
        """Antes, con todos los snapshots anteriores al plazo (copias detenidas), se borraban todos."""
        snapshots = [{'snapshot': f'soc-2026120{d}030000', 'end_time_in_millis': d} for d in range(1, 4)]
        deleted = []

        def api(path, payload=None, method=None, **kwargs):
            if method == 'DELETE':
                deleted.append(path)
                return {}
            return {'snapshots': snapshots}
        with mock.patch('core.indexer_admin.admin_request', side_effect=api):
            self.assertEqual(snapshot_indexador.expire(10), 2)
        self.assertEqual(deleted, ['/_snapshot/soc_recovery/soc-20261201030000', '/_snapshot/soc_recovery/soc-20261202030000'])


@override_settings(SOC_WAZUH_VERSION=5, SOC_WAZUH_REMOTE=True)
class PortalTests(TestCase):
    def test_the_state_carries_ready_sources_and_the_backup_retention(self):
        company = Client.objects.create(name='Talleres  Ejemplo', code='talleres')
        site = Site.objects.create(client=company, name='Palma', code='palma')
        ready = Device.objects.create(site=site, name='FW-1', vendor='opnsense')
        pending = Device.objects.create(site=site, name='FW-2', vendor='opnsense')
        ExportConfiguration.objects.create(device=ready, source_ip='198.51.100.10', status='configured', receiver_ready=True)
        ExportConfiguration.objects.create(device=pending, source_ip='198.51.100.11', status='configured')
        RecoverySettings.objects.update_or_create(pk=1, defaults={'retention_days': 15})
        actions = servicio_soc.validate(json.loads(json.dumps(wazuh_node.desired_state())))['acciones']
        self.assertEqual(actions['paneles'], {'clientes': [['talleres', 'Talleres Ejemplo']], 'fuentes': [['talleres', '198.51.100.10']]})
        self.assertEqual(actions['snapshot'], {'retencion_dias': 15})

    def test_the_portal_backup_fails_clearly_until_s4_without_touching_the_indexer(self):
        run = BackupRun.objects.create()
        with mock.patch.object(recovery, 'native_snapshot') as snapshot, mock.patch('core.indexer_admin.admin_request') as admin:
            recovery.make_backup(run)
        snapshot.assert_not_called()
        admin.assert_not_called()
        run.refresh_from_db()
        self.assertEqual((run.status, run.error), ('failed', recovery.REMOTE_PENDING))
        self.assertIn('S.4', OperationalIssue.objects.get(key='platform:backup', active=True).details)
        self.assertFalse(BackupRun.objects.filter(status__in=['verified', 'local_verified']).exists())
        self.assertLess(run.created_at, timezone.now() + timedelta(seconds=1))
