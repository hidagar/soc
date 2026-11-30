"""Modo demostración: datos ficticios solo en una instalación de demostración y nada sale hacia fuera."""
import os
import subprocess
import time
from io import StringIO
from pathlib import Path

from django.conf import settings
from django.contrib.auth import get_user_model
from django.core.management import CommandError, call_command
from django.test import TestCase, override_settings
from django.urls import reverse

from . import demo
from .models import (Client, MailSettings, SecurityEvidence, StaffAccess, Tenant)


@override_settings(SECURE_SSL_REDIRECT=False, SOC_MFA_REQUIRED=False, SOC_DEMO=True)
class DemoTests(TestCase):
    def setUp(self):
        self.real = Client.objects.create(name='Cliente real', code='real')
        self.admin = get_user_model().objects.create_superuser('admin', 'admin@example.test', 'x')
        StaffAccess.objects.create(user=self.admin, role='manager', all_clients=True)

    def login(self, user):
        self.client.force_login(user)
        session = self.client.session
        session.update({'soc_mfa_user': user.pk, 'soc_mfa_at': time.time()})
        session.save()

    def test_never_outside_a_demo_installation(self):
        with override_settings(SOC_DEMO=False):
            with self.assertRaises(demo.DemoError):
                demo.create()
            with self.assertRaises(CommandError):
                call_command('demo_datos', '--crear', stdout=StringIO())
            with self.assertRaises(demo.DemoError):
                demo.delete()
        self.assertFalse(Client._base_manager.filter(code__startswith='demo-').exists())

    def test_create_and_delete_only_touch_demo_data(self):
        out = StringIO()
        call_command('demo_datos', '--crear', '--dias', '7', stdout=out)
        self.assertIn('demo-analista@demo.test', out.getvalue())
        demo_clients = Client._base_manager.filter(code__startswith='demo-')
        self.assertEqual(demo_clients.count(), 5)
        self.assertTrue(SecurityEvidence._base_manager.filter(client_scope_id__in=demo_clients.values('pk')).exists())
        mssp = Tenant.objects.get(slug='demo-mssp')
        self.assertEqual(list(Client._base_manager.filter(tenant=mssp).values_list('code', flat=True)), ['demo-bodegas'])
        for ip in SecurityEvidence._base_manager.values_list('source_ip', flat=True)[:50]:
            self.assertTrue(ip.startswith(('198.51.100.', '203.0.113.', '192.0.2.')), ip)  # direcciones de documentación
        with self.assertRaises(demo.DemoError):  # no se duplica
            demo.create()
        self.assertEqual(demo.summary()['clients'], 5)
        self.assertEqual(demo.delete(), 5)
        self.assertFalse(Client._base_manager.filter(code__startswith='demo-').exists())
        self.assertFalse(Tenant.objects.filter(slug='demo-mssp').exists())
        self.assertFalse(get_user_model().objects.filter(username__startswith='demo-').exists())
        self.assertTrue(Client.objects.filter(pk=self.real.pk).exists())
        self.assertTrue(get_user_model().objects.filter(pk=self.admin.pk).exists())

    def test_demo_pages_render_and_tenants_stay_isolated(self):
        demo.create(days=3)
        self.login(self.admin)
        client = Client._base_manager.get(code='demo-talleres')
        for url in (reverse('dashboard'), reverse('client_list'), reverse('client_detail', args=[client.pk]),
                    reverse('incident_list'), reverse('endpoints'), reverse('work_queue')):
            with self.subTest(url=url):
                page = self.client.get(url)
                self.assertEqual(page.status_code, 200)
                self.assertContains(page, 'todos los clientes, equipos y datos son ficticios')
        customer = get_user_model().objects.get(username='demo-cliente')
        self.login(customer)
        self.assertContains(self.client.get(reverse('customer_home')), 'todos los datos son ficticios')
        mssp_user = get_user_model().objects.get(username='demo-mssp')
        self.login(mssp_user)
        page = self.client.get(reverse('client_list'))
        self.assertContains(page, 'Bodegas Inventadas')
        self.assertNotContains(page, 'Talleres Ejemplo')

    def test_nothing_goes_out(self):
        from .chat_alerts import ChatConfigurationError, send
        from .mail_delivery import MailConfigurationError, send_customer_email
        from .models import ChatChannel
        MailSettings.objects.create(from_email='soc@example.test', encrypted_api_key='x', enabled=True, last_test_ok=True)
        with self.assertRaisesMessage(MailConfigurationError, 'demostración'):
            send_customer_email('alguien@example.test', 'Asunto', 'texto', '<p>texto</p>')
        channel = ChatChannel.objects.create(client=self.real, kind='telegram', chat_id='-100123')
        with self.assertRaisesMessage(ChatConfigurationError, 'demostración'):
            send(channel, None)

    def test_the_login_page_says_it_is_a_demo(self):
        self.assertContains(self.client.get('/login/'), 'datos ficticios')
        with override_settings(SOC_DEMO=False):
            self.assertNotContains(self.client.get('/login/'), 'datos ficticios')


class DemoInstallerTests(TestCase):
    def test_plan_includes_the_demo_step(self):
        result = subprocess.run(['bash', str(Path(settings.BASE_DIR) / 'deploy/instalar_soc.sh'), '--plan', '--direccion',
                                 '10.0.0.5', '--demo'], capture_output=True, text=True, timeout=60, env=dict(os.environ))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('Demostración: SOC_PORTAL_DEMO=1', result.stdout)
