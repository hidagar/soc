"""M23, S.4 (a): Salud del SOC con el portal y Wazuh en dos máquinas. El servicio del SOC informa de los servicios y el
disco de la VM de Wazuh; el portal solo comprueba en local lo suyo y lo muestra a quien opera la plataforma."""
import subprocess
import tempfile
import time
from datetime import timedelta
from pathlib import Path
from unittest import mock

from django.contrib.auth import get_user_model
from django.contrib.auth.models import Permission
from django.test import SimpleTestCase, TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from core import servicio_soc, wazuh_node
from core.models import Client, OperationalIssue, StaffAccess, Tenant, WazuhNodeReport
from core.operations import platform_health


def now_ms():
    return int(time.time() * 1000)


class ServiceHealthTests(SimpleTestCase):
    def run_health(self, states, free=50, dns=False):
        calls = []

        def run(args, **kwargs):
            calls.append(args[-1])
            return subprocess.CompletedProcess(args, 0 if states.get(args[-1], 'active') == 'active' else 3,
                                               states.get(args[-1], 'active') + '\n', '')
        usage = mock.Mock(total=100, free=free)
        marker = Path(tempfile.mkdtemp()) / 'soc-base.conf'
        if dns:
            marker.write_text('server:\n')
        with mock.patch('subprocess.run', side_effect=run), mock.patch('shutil.disk_usage', return_value=usage), \
                mock.patch.dict(servicio_soc.OPTIONAL_UNITS, {'unbound': str(marker)}):
            result = servicio_soc._salud({}, servicio_soc.Context())
        return result, calls

    def test_only_the_closed_list_of_units_is_asked(self):
        result, calls = self.run_health({})
        self.assertEqual(calls, list(servicio_soc.UNITS), 'sin DNS del SOC instalado, no se pregunta por unbound')
        self.assertTrue(result['ok'])
        self.assertEqual(result['disco'], {'raiz': 50, 'indexador': 50})
        _, calls = self.run_health({}, dns=True)
        self.assertIn('unbound', calls)
        servicio_soc.check_result('salud', result)

    def test_a_stopped_unit_or_low_disk_is_not_ok(self):
        result, _ = self.run_health({'wazuh-indexer': 'failed'})
        self.assertFalse(result['ok'])
        self.assertIn('wazuh-indexer', result['mensaje'])
        result, _ = self.run_health({}, free=10)
        self.assertFalse(result['ok'])
        self.assertIn('Poco espacio', result['mensaje'])

    def test_report_fields_are_closed(self):
        for item in ({'ok': True, 'mensaje': '', 'servicios': {'sshd': 'active'}},
                     {'ok': True, 'mensaje': '', 'servicios': {'rsyslog': 'active; rm -rf'}},
                     {'ok': True, 'mensaje': '', 'disco': {'/home': 20}},
                     {'ok': True, 'mensaje': '', 'disco': {'raiz': 120}}):
            with self.subTest(item=item), self.assertRaises(servicio_soc.Rejected):
                servicio_soc.check_result('salud', item)
        self.assertEqual(servicio_soc.SCHEMAS['salud']({}), {})


@override_settings(SOC_WAZUH_VERSION=5, SOC_WAZUH_REMOTE=True)
class PortalHealthTests(TestCase):
    def report(self, services, disks=None, received=None, ok=True):
        actions = {'salud': {'ok': ok, 'mensaje': 'x', 'servicios': services, 'disco': disks or {'raiz': 60, 'indexador': 60}},
                   'snapshot': {'ok': True, 'mensaje': 'ok', 'ultimo': 'soc-20261218031700', 'creado_ms': now_ms(), 'indices': 20,
                                'prueba': 'ok', 'prueba_ms': now_ms(), 'prueba_motivo': ''}}
        values = wazuh_node.parse_report({'formato': 1, 'emitido_ms': now_ms(), 'rechazo': '', 'acciones': actions})
        return WazuhNodeReport.objects.create(received_at=received or timezone.now(), **values)

    def run_platform(self):
        calls = []

        def run(args, **kwargs):
            calls.append(args[-1])
            return subprocess.CompletedProcess(args, 0)
        with mock.patch('core.operations.subprocess.run', side_effect=run), \
                mock.patch('shutil.disk_usage', return_value=mock.Mock(total=100, free=50)):
            platform_health()
        return calls

    def test_the_portal_checks_only_itself_and_wazuh_comes_from_the_report(self):
        from core.operations import set_issue
        set_issue('platform:wazuh-indexer', 'Servicio SOC detenido: wazuh-indexer', severity='critical')  # de antes del cambio
        self.assertEqual(self.run_platform(), ['soc-portal'], 'no se busca Wazuh en la máquina del portal')
        self.assertFalse(OperationalIssue.objects.filter(key='platform:wazuh-indexer', active=True).exists())
        self.report({'wazuh-indexer': 'failed', 'rsyslog': 'active'}, {'raiz': 60, 'indexador': 9})
        self.run_platform()
        issue = OperationalIssue.objects.get(key='platform:wazuh-vm:wazuh-indexer', active=True)
        self.assertEqual(issue.severity, 'critical')
        self.assertIsNone(issue.client_id)
        self.assertFalse(OperationalIssue.objects.filter(key='platform:wazuh-vm:rsyslog', active=True).exists())
        self.assertIn('9 % libre', OperationalIssue.objects.get(key='platform:wazuh-vm:disk', active=True).details)
        self.report({'wazuh-indexer': 'active', 'rsyslog': 'active'}, received=timezone.now() + timedelta(seconds=1))
        self.run_platform()
        self.assertFalse(OperationalIssue.objects.filter(key__startswith='platform:wazuh-vm:', active=True).exists())

    def test_without_a_recent_report_nothing_is_resolved(self):
        self.report({'wazuh-indexer': 'failed'})
        self.run_platform()
        WazuhNodeReport.objects.update(received_at=timezone.now() - timedelta(minutes=30))
        self.run_platform()
        self.assertTrue(OperationalIssue.objects.filter(key='platform:wazuh-vm:wazuh-indexer', active=True).exists())

    def test_single_machine_still_checks_wazuh_locally(self):
        with override_settings(SOC_WAZUH_REMOTE=False):
            calls = self.run_platform()
            self.assertIsNone(wazuh_node.panel(), 'con una sola máquina no hay tarjeta de la VM de Wazuh')
        self.assertIn('wazuh-indexer', calls)


@override_settings(SOC_WAZUH_VERSION=5, SOC_WAZUH_REMOTE=True)
class HealthPageTests(TestCase):
    PERMS = ('manage_security', 'manage_operations', 'manage_connections', 'change_client', 'add_client')

    def setUp(self):
        self.platform = Tenant.objects.get(is_platform=True)
        self.acme = Tenant.objects.create(name='Acme Ciberseguridad', slug='acme')
        Client.objects.create(name='Clinica Beta', code='clinica-beta', tenant=self.acme)

    def login(self, name, tenant):
        user = get_user_model().objects.create_user(name, email=f'{name}@example.test')
        StaffAccess.objects.create(user=user, role='manager', all_clients=True, tenant=tenant)
        user.user_permissions.add(*Permission.objects.filter(codename__in=self.PERMS))
        self.client.force_login(user)
        session = self.client.session
        session.update({'soc_mfa_user': user.pk, 'soc_mfa_at': time.time()})
        session.save()

    def report(self, received=None):
        values = wazuh_node.parse_report({'formato': 1, 'emitido_ms': now_ms(), 'rechazo': '', 'acciones': {
            'emisores': {'ok': True, 'mensaje': 'rsyslog admite 3 emisores.', 'ips': []},
            'salud': {'ok': False, 'mensaje': 'Sin activar: unbound.', 'servicios': {'wazuh-indexer': 'active', 'unbound': 'failed'},
                      'disco': {'raiz': 40, 'indexador': 12}}}})
        WazuhNodeReport.objects.create(received_at=received or timezone.now(), **values)

    def test_the_platform_sees_the_wazuh_vm_and_other_companies_do_not(self):
        self.report()
        self.login('plataforma', self.platform)
        page = self.client.get(reverse('health_list')).content.decode()
        self.assertIn('VM de Wazuh', page)
        self.assertIn('rsyslog admite 3 emisores.', page)
        self.assertIn('<code>unbound</code>', page)
        self.assertIn('>Fallido<', page, 'el estado de systemd, en español')
        self.assertNotIn('>failed<', page)
        self.assertIn('Datos del indexador 12 % (bajo)', page)
        self.assertIn('sin dato', page, 'sin snapshot informado, «sin dato»')
        self.client.logout()
        self.login('gestor-acme', self.acme)
        page = self.client.get(reverse('health_list')).content.decode()
        self.assertNotIn('VM de Wazuh', page)
        self.assertNotIn('rsyslog admite', page)

    def test_an_old_report_is_never_shown_as_applied_or_active(self):
        self.report(received=timezone.now() - timedelta(hours=2))
        self.login('plataforma', self.platform)
        page = self.client.get(reverse('health_list')).content.decode()
        self.assertIn('Sin informe reciente del servicio del SOC', page)
        self.assertNotIn('>Aplicado<', page)
        self.assertNotIn('>Activo<', page)
        self.assertIn('Sin dato reciente', page)
