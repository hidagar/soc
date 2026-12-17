"""Instalador completo y asistente de primer arranque."""
import hashlib
import os
import subprocess
import tempfile
import time
from pathlib import Path

from django.conf import settings
from django.contrib.auth import get_user_model
from django.test import SimpleTestCase, TestCase, override_settings
from django.urls import reverse

from . import branding, first_run
from .models import AuditEvent, CompanySettings, StaffAccess, Tenant

ROOT = Path(settings.BASE_DIR)
TOKEN = 'codigo-de-prueba-0123456789abcdef'
HASH = hashlib.sha256(TOKEN.encode()).hexdigest()


def wizard_data(**changes):
    return {'token': TOKEN, 'company': 'Acme Ciberseguridad', 'short_name': 'Acme', 'product_name': 'SOC Acme',
            'support_email': 'soporte@acme.test', 'primary_color': '#5b2a86', 'username': 'admin-acme',
            'email': 'admin@acme.test', 'password1': 'Una-clave-larga-2026', 'password2': 'Una-clave-larga-2026', **changes}


@override_settings(SECURE_SSL_REDIRECT=False, SOC_MFA_REQUIRED=False, SOC_SETUP_TOKEN_HASH=HASH)
class FirstRunTests(TestCase):
    def setUp(self):
        first_run._done['value'] = False
        branding.invalidate()
        self.addCleanup(branding.invalidate)
        self.addCleanup(first_run._done.update, {'value': False})

    def test_a_new_installation_goes_to_the_wizard(self):
        for path in ('/', '/login/'):
            with self.subTest(path=path):
                self.assertRedirects(self.client.get(path), reverse('first_run'), fetch_redirect_response=False)
        self.assertContains(self.client.get(reverse('first_run')), 'Código de primer arranque')

    def test_without_the_installer_code_there_is_no_wizard(self):
        with override_settings(SOC_SETUP_TOKEN_HASH=''):
            self.assertEqual(self.client.get(reverse('first_run')).status_code, 404)
            self.assertEqual(self.client.get('/login/').status_code, 200)

    def test_a_wrong_code_creates_nothing_and_is_throttled(self):
        response = self.client.post(reverse('first_run'), wizard_data(token='otro'))
        self.assertContains(response, 'El código no es correcto')
        self.assertFalse(get_user_model().objects.exists())
        for _ in range(8):
            self.client.post(reverse('first_run'), wizard_data(token='otro'))
        response = self.client.post(reverse('first_run'), wizard_data())  # ya con el código bueno
        self.assertContains(response, 'Demasiados intentos')
        self.assertFalse(get_user_model().objects.exists())

    def test_the_wizard_sets_the_time_zone(self):
        self.client.post(reverse('first_run'), wizard_data(time_zone='Atlantic/Canary'))
        self.assertEqual(Tenant.objects.get(is_platform=True).time_zone, 'Atlantic/Canary')

    def test_weak_passwords_are_refused(self):
        response = self.client.post(reverse('first_run'), wizard_data(password1='corta', password2='corta'))
        self.assertEqual(response.status_code, 200)
        self.assertFalse(get_user_model().objects.exists())

    def test_the_wizard_creates_the_administrator_and_the_brand_once(self):
        response = self.client.post(reverse('first_run'), wizard_data())
        self.assertRedirects(response, reverse('login'), fetch_redirect_response=False)
        user = get_user_model().objects.get()
        self.assertTrue(user.is_superuser)
        self.assertTrue(user.check_password('Una-clave-larga-2026'))
        platform = Tenant.objects.get(is_platform=True)
        self.assertEqual((platform.name, platform.slug), ('Acme Ciberseguridad', 'acme-ciberseguridad'))
        access = StaffAccess.objects.get(user=user)
        self.assertEqual((access.role, access.all_clients, access.tenant), ('manager', True, platform))
        brand = CompanySettings.objects.get(tenant=platform)
        self.assertEqual((brand.name, brand.short_name, brand.primary_color), ('Acme Ciberseguridad', 'Acme', '#5B2A86'))
        self.assertEqual(branding.get().product_name, 'SOC Acme')
        self.assertEqual(platform.time_zone, '')  # la de la instalación
        self.assertTrue(AuditEvent.objects.filter(action='setup.completed').exists())
        # Terminado: la página ya no existe y el código no sirve para otra cuenta.
        self.assertEqual(self.client.get(reverse('first_run')).status_code, 404)
        self.assertEqual(self.client.post(reverse('first_run'), wizard_data(username='otro', email='o@acme.test')).status_code, 404)
        self.assertEqual(self.client.get('/login/').status_code, 200)

    def test_the_checklist_is_for_the_platform(self):
        self.client.post(reverse('first_run'), wizard_data())
        user = get_user_model().objects.get()
        self.client.force_login(user)
        session = self.client.session
        session.update({'soc_mfa_user': user.pk, 'soc_mfa_at': time.time()})
        session.save()
        page = self.client.get(reverse('setup_checklist'))
        self.assertContains(page, 'Primeros pasos')
        self.assertContains(page, 'Correo del SOC (SendGrid) probado')
        self.assertContains(page, 'paso-marca')
        acme = Tenant.objects.create(name='Otra', slug='otra')
        other = get_user_model().objects.create_user('gestor-otra', email='g@otra.test')
        StaffAccess.objects.create(user=other, role='manager', all_clients=True, tenant=acme)
        self.client.force_login(other)
        self.assertEqual(self.client.get(reverse('setup_checklist')).status_code, 403)


class InstallerScriptTests(SimpleTestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: subprocess.run(['rm', '-rf', str(self.dir)]))
        (self.dir / 'os-release').write_text('ID=ubuntu\nVERSION_ID="24.04"\n')
        (self.dir / 'meminfo').write_text('MemTotal:       16000000 kB\n')

    def run_plan(self, *args, os_release=None, memory=None):
        if os_release:
            (self.dir / 'os-release').write_text(os_release)
        if memory:
            (self.dir / 'meminfo').write_text(f'MemTotal:       {memory} kB\n')
        env = {**os.environ, 'SOC_OS_RELEASE': str(self.dir / 'os-release'), 'SOC_MEMINFO': str(self.dir / 'meminfo')}
        return subprocess.run(['bash', str(ROOT / 'deploy/instalar_soc.sh'), '--plan', *args], env=env,
                              capture_output=True, text=True, timeout=60)

    def test_plan_lists_the_steps_in_order_without_changes(self):
        result = self.run_plan('--direccion', '10.0.0.5', '--dominio', 'soc.ejemplo.es', '--wazuh', '--crowdsec', '--dns',
                               '--antivirus')
        self.assertEqual(result.returncode, 0, result.stderr)
        out = result.stdout
        order = [out.index(text) for text in ('Wazuh', 'configurar_defender.sh --reglas', 'deploy/install.sh',
                                              'crear_lector_indexador.sh', 'CrowdSec', 'configurar_dns_soc.sh',
                                              'configurar_antivirus.sh', 'Resumen')]
        self.assertEqual(order, sorted(order))
        self.assertIn('nombre soc.ejemplo.es', out)

    def test_plan_reports_what_blocks_the_installation(self):
        result = self.run_plan('--direccion', '10.0.0.5', '--wazuh', os_release='ID=debian\nVERSION_ID="11"\n', memory=4000000)
        self.assertEqual(result.returncode, 0)
        self.assertIn('Sistema no probado: debian 11', result.stdout)
        self.assertIn('se necesitan al menos 8 GB con Wazuh', result.stdout)

    def test_bad_arguments_are_refused(self):
        for args in (('--direccion', '10.0.0.5', '--zona', 'Marte/Olimpo'), ('--direccion', 'no-es-ip'), ('--direccion', '10.0.0.5', '--dominio', 'Mal Nombre'),
                     ('--direccion', '10.0.0.5', '--puerto', '70000'), ('--direccion', '10.0.0.5', '--wazuh', '--puerto', '443'),
                     ('--direccion', '10.0.0.5', '--otra')):
            with self.subTest(args=args):
                self.assertNotEqual(self.run_plan(*args).returncode, 0)

    def test_install_needs_root(self):
        if os.geteuid() == 0:
            self.skipTest('Las pruebas se ejecutan como root.')
        result = subprocess.run(['bash', str(ROOT / 'deploy/instalar_soc.sh'), '--instalar', '--direccion', '10.0.0.5'],
                                capture_output=True, text=True, timeout=60)
        self.assertNotEqual(result.returncode, 0)

    def test_the_indexer_reader_script_never_overwrites_an_existing_file(self):
        certs = self.dir / 'certs'
        certs.mkdir()
        (certs / 'admin.pem').write_text('x')
        reader = self.dir / 'reader.json'
        reader.write_text('{"username":"existente","password":"no-se-toca"}')
        (self.dir / 'bin').mkdir()
        (self.dir / 'bin' / 'curl').write_text('#!/bin/sh\nexit 22\n')  # sin indexador: nunca se llama con éxito
        (self.dir / 'bin' / 'curl').chmod(0o755)
        env = {**os.environ, 'PATH': f'{self.dir}/bin:{os.environ["PATH"]}', 'SOC_INDEXER_CERTS': str(certs),
               'SOC_INDEXER_READER_FILE': str(reader)}
        result = subprocess.run(['bash', str(ROOT / 'deploy/wazuh/crear_lector_indexador.sh'), '--aplicar', '--yes'],
                                env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('no se cambia nada', result.stdout)
        self.assertIn('no-se-toca', reader.read_text())
        self.assertNotIn('no-se-toca', result.stdout + result.stderr)

    def test_the_reader_check_uses_the_portal_user_and_its_roles(self):
        """Producción usa soc_reports_reader (anterior al instalador): --ver no debe decir que no existe el lector."""
        certs = self.dir / 'certs'
        certs.mkdir()
        (certs / 'admin.pem').write_text('x')
        reader = self.dir / 'reader.json'
        reader.write_text('{"username":"soc_reports_reader","password":"secreta-no-mostrar"}')
        (self.dir / 'bin').mkdir()
        (self.dir / 'bin' / 'curl').write_text('''#!/bin/bash
case "$*" in
  *internalusers/soc_reports_reader*) echo '{"soc_reports_reader":{}}' ;;
  *internalusers/*) exit 22 ;;
  *rolesmapping*) echo '{"soc_portal_reader":{"users":["soc_reports_reader"]},"soc_vulnerabilities_reader":{"users":[]},"all_access":{"users":["admin"]}}' ;;
  *) exit 22 ;;
esac
''')
        (self.dir / 'bin' / 'curl').chmod(0o755)
        env = {**os.environ, 'PATH': f'{self.dir}/bin:{os.environ["PATH"]}', 'SOC_INDEXER_CERTS': str(certs),
               'SOC_INDEXER_READER_FILE': str(reader)}
        result = subprocess.run(['bash', str(ROOT / 'deploy/wazuh/crear_lector_indexador.sh'), '--ver'],
                                env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('Usuario del portal soc_reports_reader en el indexador: existe.', result.stdout)
        self.assertIn('Roles asignados a soc_reports_reader: soc_portal_reader.', result.stdout)
        self.assertNotIn('secreta-no-mostrar', result.stdout + result.stderr)
