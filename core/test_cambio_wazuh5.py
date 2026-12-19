"""La ventana del cambio a dos máquinas (M23, S.5c): la lista de «sí o no», el cursor de Wazuh 5 desde el traslado
final, los temporizadores que se activan y la vuelta atrás del portal nuevo. Sin red ni systemctl."""
import io
import tempfile
from datetime import timedelta
from pathlib import Path
from unittest import mock

from django.core.management import call_command
from django.core.management.base import CommandError
from django.test import TestCase, override_settings
from django.utils import timezone

from core import cambio_wazuh5, traslado
from core.models import Client, WazuhNodeReport, WorkerState

ALL_OK = {name: {'ok': True, 'mensaje': 'Correcto.'} for name in cambio_wazuh5.REQUIRED}


class Systemctl:
    def __init__(self):
        self.calls = []

    def __call__(self, *args):
        self.calls.append(args)
        return mock.Mock(stdout='', returncode=0)


@override_settings(SOC_WAZUH_VERSION=5, SOC_WAZUH_REMOTE=True)
class WindowTests(TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.timers = self.tmp / 'temporizadores-cambio'
        self.timers.write_text('soc-monitor.timer\nsoc-weekly-reports.timer\n')
        self.public = self.tmp / 'wg-soc.pub'
        self.public.write_text('clave-publica-de-socibred=\n')
        self.client = Client.objects.create(name='Uno', code='uno')
        self.now = timezone.now()
        for patcher in (mock.patch.object(traslado, 'TIMERS_FILE', self.timers),
                        mock.patch('core.vpn.PUBLIC_KEY', self.public),
                        mock.patch('core.credenciales_indexador.problems', return_value=[]),
                        mock.patch('core.reporting.indexer_authorization', return_value='Basic x'),
                        mock.patch('core.reporting._search', return_value={'hits': {'hits': []}}),
                        mock.patch('core.wazuh_api.client'),
                        mock.patch('core.wazuh5_agentes.agent_summary', return_value={'total': 2, 'wazuh4': 1}),
                        mock.patch('core.wazuh_node.vpn_spec', return_value={'pares': []}),
                        mock.patch('core.wazuh_node.dns_spec', return_value={'zonas': []})):
            patcher.start()
            self.addCleanup(patcher.stop)

    def report(self, actions=None, age=timedelta(minutes=1), rejected=''):
        actions = dict(ALL_OK if actions is None else actions)
        actions.setdefault('clientes', {'ok': True, 'mensaje': 'Verificados.', 'listos': {str(self.client.pk): 1}})
        return WazuhNodeReport.objects.create(received_at=self.now - age, ok=not rejected, rejected=rejected, actions=actions)

    def blocks(self):
        return {c['punto'] for c in cambio_wazuh5.blocked(cambio_wazuh5.checks(self.now))}

    def test_everything_ready_has_no_blocks(self):
        self.report()
        found = cambio_wazuh5.checks(self.now)
        self.assertEqual(cambio_wazuh5.blocked(found), [], found)
        api = next(c for c in found if c['punto'] == 'API del servidor')
        self.assertIn('1 con Wazuh 4', api['detalle'])

    def test_missing_or_old_data_blocks_never_passes_as_correct(self):
        self.assertIn('Informe de la VM de Wazuh', self.blocks(), 'sin informe: sin dato')
        self.assertIn('Emisores Syslog', self.blocks())
        WazuhNodeReport.objects.all().delete()
        self.report(age=timedelta(minutes=8))
        self.assertIn('Informe de la VM de Wazuh', self.blocks(), 'un informe viejo no confirma nada')
        WazuhNodeReport.objects.all().delete()
        self.report(rejected='Firma no válida.')
        self.assertIn('Informe de la VM de Wazuh', self.blocks())
        WazuhNodeReport.objects.all().delete()
        partial = {k: v for k, v in ALL_OK.items() if k != 'agentes'}
        partial['sso'] = {'ok': False, 'mensaje': 'Seguridad del SSO incompleta.'}
        self.report(partial)
        self.assertEqual(self.blocks(), {'Usuario de la API y grupos de agentes', 'Seguridad del SSO'})
        with mock.patch('core.reporting._search', side_effect=OSError('detalle del indexador')):
            found = cambio_wazuh5.checks(self.now)
        reader = next(c for c in found if c['punto'] == 'Lector del indexador')
        self.assertEqual(reader['estado'], cambio_wazuh5.BLOCK)
        self.assertNotIn('detalle del indexador', reader['detalle'])

    def test_one_machine_or_wazuh4_is_blocked(self):
        self.report()
        with override_settings(SOC_WAZUH_REMOTE=False):
            self.assertIn('Configuración', self.blocks())

    def test_with_vpn_sites_the_vm_must_use_the_same_server_key(self):
        vpn = {'ok': True, 'mensaje': 'Pares aplicados.', 'clave_servidor': 'otra-clave='}
        self.report({**ALL_OK, 'vpn': vpn})
        with mock.patch('core.wazuh_node.vpn_spec', return_value={'pares': [{'clave': 'x'}]}):
            self.assertIn('VPN de sedes', self.blocks())
            vpn['clave_servidor'] = 'clave-publica-de-socibred='
            WazuhNodeReport.objects.all().delete()
            self.report({**ALL_OK, 'vpn': vpn})
            self.assertNotIn('VPN de sedes', self.blocks())

    def test_start_reads_from_the_final_transfer_and_enables_only_the_portal_timers(self):
        self.report()
        created = self.now - timedelta(minutes=40)
        WorkerState.objects.create(name='traslado', details={'creado': created.isoformat()})
        WorkerState.objects.create(name='receipts', details={'offset_4x': 123})
        run = Systemctl()
        done = cambio_wazuh5.start(self.now, run)
        receipts = WorkerState.objects.get(pk='receipts')
        self.assertEqual(receipts.details['wazuh5'], {'since': created.isoformat()})
        self.assertEqual(receipts.details['offset_4x'], 123, 'lo demás del estado no se toca')
        self.assertEqual(run.calls, [('enable', '--now', 'soc-monitor.timer', 'soc-weekly-reports.timer')])
        self.assertTrue(done)
        # Repetir no mueve un cursor que ya avanzó.
        WorkerState.objects.filter(pk='receipts').update(details={'wazuh5': {'since': self.now.isoformat(), 'after': [1]}})
        cambio_wazuh5.start(self.now, Systemctl())
        self.assertEqual(WorkerState.objects.get(pk='receipts').details['wazuh5']['after'], [1])

    def test_an_old_transfer_does_not_set_the_cursor(self):
        self.report()
        WorkerState.objects.create(name='traslado', details={'creado': (self.now - timedelta(days=5)).isoformat()})
        done = cambio_wazuh5.start(self.now, Systemctl())
        self.assertFalse((WorkerState.objects.filter(pk='receipts').first().details or {}).get('wazuh5'))
        self.assertIn('10 minutos atrás', ' '.join(done))

    def test_start_is_refused_with_blocks_or_unknown_timers(self):
        run = Systemctl()
        with self.assertRaisesMessage(ValueError, 'bloqueos'):
            cambio_wazuh5.start(self.now, run)
        self.report()
        self.timers.write_text('soc-monitor.timer\nsoc-wazuh-dashboards.timer\n')
        with self.assertRaisesMessage(ValueError, 'bloqueos'):
            cambio_wazuh5.start(self.now, run)
        self.assertEqual(run.calls, [], 'no se activa nada')

    def test_stop_leaves_the_new_portal_without_sending_anything(self):
        run = Systemctl()
        with mock.patch.object(traslado, 'enabled_timers', return_value=['soc-monitor.timer']):
            cambio_wazuh5.stop(self.now, run)
        self.assertIn(('stop', 'soc-portal.service', 'soc-*.timer', 'soc-*.service'), run.calls)
        self.assertIn(('disable', 'soc-monitor.timer'), run.calls)
        self.assertEqual(run.calls[-1], ('start', 'soc-portal.service'))
        self.assertIn('parado', WorkerState.objects.get(pk='cambio-wazuh5').details)

    def test_the_command_shows_the_list_and_needs_root_to_act(self):
        self.report()
        out = io.StringIO()
        call_command('cambio_wazuh5', '--comprobar', stdout=out)
        self.assertIn('[sí ] Emisores Syslog', out.getvalue())
        self.assertIn('Sí: se puede abrir el tráfico', out.getvalue())
        with mock.patch('core.management.commands.cambio_wazuh5.os.geteuid', return_value=1000), \
                self.assertRaisesMessage(CommandError, 'root'):
            call_command('cambio_wazuh5', '--empezar')
        WazuhNodeReport.objects.all().delete()
        with self.assertRaisesMessage(CommandError, 'bloqueos'):
            call_command('cambio_wazuh5', '--comprobar', stdout=io.StringIO())
