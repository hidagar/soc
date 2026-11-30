"""Licencia de la instalación y módulos por empresa."""
import base64
import os
import stat
import tempfile
import time
from datetime import date, timedelta
from io import StringIO
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from django.conf import settings
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Permission
from django.core.management import CommandError, call_command
from django.test import TestCase, override_settings
from django.urls import reverse

from . import licensing
from .models import Client, LicenseState, StaffAccess, Tenant

KEY = Ed25519PrivateKey.generate()
PUBLIC = base64.b64encode(KEY.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()
PERMS = ('manage_security', 'manage_operations', 'manage_connections', 'change_client', 'add_client')


def license_text(key=KEY, **changes):
    payload = {'licensee': 'Integrador de prueba', 'expires': (date.today() + timedelta(days=365)).isoformat(),
               'modules': sorted(licensing.MODULES), 'max_clients': 0, 'max_tenants': 0, 'grace_days': 30, **changes}
    return licensing.sign(payload, key)


@override_settings(SECURE_SSL_REDIRECT=False, SOC_MFA_REQUIRED=False, SOC_LICENSE_PUBLIC_KEYS=PUBLIC, SOC_LICENSE_REQUIRED=True)
class LicenseTests(TestCase):
    def setUp(self):
        licensing.invalidate()
        self.addCleanup(licensing.invalidate)
        self.platform = Tenant.objects.get(is_platform=True)
        self.acme = Tenant.objects.create(name='Acme', slug='acme')
        self.admin = self.make('plataforma', self.platform)
        self.acme_manager = self.make('gestor-acme', self.acme)

    def make(self, name, tenant):
        user = get_user_model().objects.create_user(name, email=f'{name}@example.test')
        StaffAccess.objects.create(user=user, role='manager', all_clients=True, tenant=tenant)
        user.user_permissions.add(*Permission.objects.filter(codename__in=PERMS))
        return user

    def login(self, user):
        self.client.force_login(user)
        session = self.client.session
        session.update({'soc_mfa_user': user.pk, 'soc_mfa_at': time.time()})
        session.save()

    def install(self, text):
        LicenseState.objects.update_or_create(pk=1, defaults={'license_text': text})
        licensing.invalidate()

    def test_own_installation_without_license_has_everything(self):
        with override_settings(SOC_LICENSE_REQUIRED=False):
            licensing.invalidate()
            info = licensing.status()
            self.assertEqual((info.state, set(info.modules)), ('own', set(licensing.MODULES)))
            self.assertEqual(licensing.limit_error('clients'), '')
            self.assertEqual(licensing.notice(), '')

    def test_evaluation_limits_clients_and_tenants(self):
        self.assertEqual(licensing.status().state, 'evaluation')
        Client.objects.create(name='Uno', code='uno')
        self.assertEqual(licensing.limit_error('clients'), '')
        Client.objects.create(name='Dos', code='dos')
        self.assertIn('máximo de la evaluación', licensing.limit_error('clients'))
        self.assertIn('En evaluación no se pueden crear empresas', licensing.limit_error('tenants'))
        self.login(self.admin)
        self.client.post(reverse('tenants'), {'action': 'create', 'name': 'Gamma', 'slug': 'gamma'})
        self.assertFalse(Tenant.objects.filter(slug='gamma').exists())
        self.assertContains(self.client.get(reverse('dashboard')), 'Instalación en evaluación')

    def test_uploading_a_valid_license(self):
        self.login(self.admin)
        page = self.client.get(reverse('license'))
        self.assertContains(page, str(LicenseState.objects.get(pk=1).installation_id))
        self.client.post(reverse('license'), {'license': license_text(modules=['equipos'], max_clients=10)})
        info = licensing.status()
        self.assertEqual((info.state, info.modules, info.max_clients), ('valid', ['equipos'], 10))
        page = self.client.get(reverse('license'))
        self.assertContains(page, 'Integrador de prueba')
        self.assertNotContains(self.client.get(reverse('dashboard')), 'Instalación en evaluación')

    def test_tampered_foreign_or_misbound_licenses_are_refused(self):
        self.login(self.admin)
        text = license_text()
        body, signature = ''.join(text.split('\n')[1:-2]).split('.')
        forged = licensing.HEADER + '\n' + body[:-4] + 'AAAA.' + signature + '\n' + licensing.FOOTER
        for bad in (forged, license_text(key=Ed25519PrivateKey.generate()), license_text(installation='0' * 8 + '-0000-0000-0000-' + '0' * 12),
                    'texto cualquiera'):
            with self.subTest():
                self.client.post(reverse('license'), {'license': bad})
                self.assertEqual(LicenseState.objects.get(pk=1).license_text, '')
        own_id = str(LicenseState.objects.get(pk=1).installation_id)
        self.client.post(reverse('license'), {'license': license_text(installation=own_id)})
        self.assertEqual(licensing.status().state, 'valid')
        with override_settings(SOC_LICENSE_PUBLIC_KEYS=''):
            with self.assertRaisesMessage(licensing.LicenseError, 'clave pública del fabricante'):
                licensing.verify(license_text())

    def test_expiry_grace_and_growth(self):
        self.install(license_text(expires=(date.today() - timedelta(days=5)).isoformat()))
        self.assertEqual(licensing.status().state, 'grace')
        self.assertIn('Periodo de gracia', licensing.notice())
        self.assertEqual(licensing.limit_error('clients'), '')
        self.install(license_text(expires=(date.today() - timedelta(days=40)).isoformat()))
        self.assertEqual(licensing.status().state, 'expired')
        self.assertIn('no se pueden añadir clientes', licensing.limit_error('clients'))
        self.assertEqual(set(licensing.status().modules), set(licensing.MODULES))  # los módulos no se apagan

    def test_a_module_outside_the_license_hides_its_pages(self):
        self.install(license_text(modules=['equipos']))
        client = Client.objects.create(name='Clinica', code='clinica', tenant=self.acme)
        self.login(self.acme_manager)
        response = self.client.get(reverse('compliance', args=[client.pk]))
        self.assertEqual(response.status_code, 403)
        self.assertContains(response, 'Módulo no incluido', status_code=403)
        self.assertEqual(self.client.get(reverse('endpoints')).status_code, 200)
        nav = self.client.get(reverse('dashboard'))
        self.assertNotContains(nav, reverse('blocklists'))
        self.assertContains(nav, reverse('endpoints'))

    def test_the_platform_chooses_the_modules_of_each_tenant(self):
        self.install(license_text())
        self.login(self.admin)
        prefix = f't{self.acme.pk}'
        self.client.post(reverse('tenants'), {'action': 'settings', 'tenant': self.acme.pk, f'{prefix}-modules_sent': '1',
                                              f'{prefix}-module_list': ['equipos', 'informe_mensual']})
        self.acme.refresh_from_db()
        self.assertEqual(self.acme.modules, ['equipos', 'informe_mensual'])
        self.assertEqual(licensing.modules_for(self.acme), {'equipos', 'informe_mensual'})
        self.assertEqual(licensing.modules_for(self.platform), set(licensing.MODULES))
        self.login(self.acme_manager)
        self.assertEqual(self.client.get(reverse('vulnerabilities')).status_code, 403)
        self.assertEqual(self.client.get(reverse('endpoints')).status_code, 200)
        self.login(self.admin)
        self.assertEqual(self.client.get(reverse('vulnerabilities')).status_code, 200)

    def test_device_feeds_are_never_gated(self):
        for name in ('blocklist_serve', 'blocklist_serve_out', 'blocklist_serve_qfeeds', 'blocklist_serve_dns',
                     'monthly_public', 'monthly_public_pdf', 'customer_report', 'delivery_webhook'):
            self.assertNotIn(name, licensing.VIEW_MODULES)

    def test_tenant_pages_are_not_for_tenants(self):
        self.login(self.acme_manager)
        self.assertEqual(self.client.get(reverse('license')).status_code, 403)


class VendorCommandTests(TestCase):
    def test_keys_are_created_outside_the_repository_and_sign_licenses(self):
        with self.assertRaises(CommandError):
            call_command('licencia_claves', '--salida', str(Path(settings.BASE_DIR) / 'clave.pem'), stdout=StringIO())
        folder = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: [p.unlink() for p in folder.iterdir()] and folder.rmdir())
        out = StringIO()
        call_command('licencia_claves', '--salida', str(folder / 'clave.pem'), stdout=out)
        self.assertEqual(stat.S_IMODE(os.stat(folder / 'clave.pem').st_mode), 0o600)
        public = out.getvalue().strip().splitlines()[-1]
        with self.assertRaises(CommandError):  # nunca se sobrescribe
            call_command('licencia_claves', '--salida', str(folder / 'clave.pem'), stdout=StringIO())
        call_command('licencia_firmar', '--clave', str(folder / 'clave.pem'), '--titular', 'Integrador', '--hasta', '2030-01-31',
                     '--modulos', 'equipos,cumplimiento', '--clientes', '25', '--salida', str(folder / 'licencia.txt'),
                     stdout=StringIO())
        with override_settings(SOC_LICENSE_PUBLIC_KEYS=public):
            payload = licensing.verify((folder / 'licencia.txt').read_text())
        self.assertEqual((payload['licensee'], payload['modules'], payload['max_clients']), ('Integrador', ['cumplimiento', 'equipos'], 25))
        with self.assertRaises(CommandError):
            call_command('licencia_firmar', '--clave', str(folder / 'clave.pem'), '--titular', 'X', '--hasta', '2030-01-31',
                         '--modulos', 'inventado', stdout=StringIO())
