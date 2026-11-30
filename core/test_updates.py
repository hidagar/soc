"""Versiones firmadas y aviso de actualización."""
import base64
import subprocess
import tempfile
import time
from datetime import date
from io import StringIO
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from django.contrib.auth import get_user_model
from django.core.management import CommandError, call_command
from django.test import SimpleTestCase, TestCase, override_settings
from django.urls import reverse

from . import licensing, updates
from .models import StaffAccess, Tenant

KEY = Ed25519PrivateKey.generate()
PUBLIC = base64.b64encode(KEY.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()


def manifest(**changes):
    payload = {'version': '2099.1.1', 'commit': 'a' * 40, 'sha256': 'b' * 64, 'size': 10, 'published': date.today().isoformat(),
               'notes': 'Mejoras.', 'security': False, **changes}
    return updates.sign_manifest(payload, KEY)


@override_settings(SOC_LICENSE_PUBLIC_KEYS=PUBLIC)
class ManifestTests(SimpleTestCase):
    def test_signed_manifests_verify_and_tampering_fails(self):
        self.assertEqual(updates.verify_manifest(manifest())['version'], '2099.1.1')
        with self.assertRaises(updates.ReleaseError):
            updates.verify_manifest(updates.sign_manifest({'version': '2099.1.1'}, Ed25519PrivateKey.generate()))
        with self.assertRaises(updates.ReleaseError):
            updates.verify_manifest(manifest(version='mañana'))
        with self.assertRaises(updates.ReleaseError):
            updates.verify_manifest(manifest(url='http://inseguro.test/x'))

    def test_a_license_signature_is_not_a_release_signature(self):
        license_text = licensing.sign({'version': '2099.1.1', 'commit': 'a' * 40, 'sha256': 'b' * 64, 'size': 10,
                                       'published': '2026-11-30'}, KEY)
        body = license_text.replace(licensing.HEADER, updates.HEADER).replace(licensing.FOOTER, updates.FOOTER)
        with self.assertRaisesMessage(updates.ReleaseError, 'firma'):
            updates.verify_manifest(body)

    def test_the_package_must_match_its_manifest(self):
        folder = Path(tempfile.mkdtemp())
        package = folder / 'soc.tar.gz'
        package.write_bytes(b'contenido del paquete')
        import hashlib
        good = manifest(sha256=hashlib.sha256(b'contenido del paquete').hexdigest(), size=len(b'contenido del paquete'))
        self.assertEqual(updates.verify_package(good, package)['version'], '2099.1.1')
        package.write_bytes(b'contenido cambiado!!!')
        with self.assertRaisesMessage(updates.ReleaseError, 'no coincide'):
            updates.verify_package(good, package)

    def test_versions_compare_as_numbers(self):
        self.assertGreater(updates.parse_version('2026.12.1'), updates.parse_version('2026.11.30'))
        self.assertEqual(updates.installed_version(), (Path(__file__).resolve().parent.parent / 'VERSION').read_text().strip())


@override_settings(SECURE_SSL_REDIRECT=False, SOC_MFA_REQUIRED=False, SOC_LICENSE_PUBLIC_KEYS=PUBLIC,
                   SOC_UPDATE_URL='https://descargas.ejemplo.test/soc/ultima.manifest')
class CheckTests(TestCase):
    def setUp(self):
        licensing.invalidate()
        self.addCleanup(licensing.invalidate)
        self.admin = get_user_model().objects.create_user('plataforma', email='p@example.test')
        StaffAccess.objects.create(user=self.admin, role='manager', all_clients=True)

    def login(self, user):
        self.client.force_login(user)
        session = self.client.session
        session.update({'soc_mfa_user': user.pk, 'soc_mfa_at': time.time()})
        session.save()

    def test_a_newer_signed_version_is_announced_to_the_platform(self):
        updates.check(fetch=lambda url: manifest(security=True, url='https://descargas.ejemplo.test/soc/soc-2099.1.1.tar.gz'))
        info = updates.status()
        self.assertTrue(info['newer'] and info['security'])
        self.login(self.admin)
        self.assertContains(self.client.get(reverse('dashboard')), 'versión de seguridad nueva (2099.1.1)')
        page = self.client.get(reverse('updates'))
        self.assertContains(page, 'deploy/update.sh --paquete /var/tmp/soc-2099.1.1.tar.gz')
        self.assertContains(page, 'https://descargas.ejemplo.test/soc/soc-2099.1.1.manifest')
        acme = Tenant.objects.create(name='Acme', slug='acme')
        other = get_user_model().objects.create_user('gestor', email='g@acme.test')
        StaffAccess.objects.create(user=other, role='manager', all_clients=True, tenant=acme)
        self.login(other)
        self.assertNotContains(self.client.get(reverse('dashboard')), '2099.1.1')
        self.assertEqual(self.client.get(reverse('updates')).status_code, 403)

    def test_an_older_or_equal_version_is_not_announced(self):
        updates.check(fetch=lambda url: manifest(version=updates.installed_version()))
        self.assertFalse(updates.status()['newer'])
        updates.check(fetch=lambda url: manifest(version='2020.1.1'))
        self.assertFalse(updates.status()['newer'])

    def test_bad_signatures_and_network_errors_are_reported_without_announcing(self):
        updates.check(fetch=lambda url: updates.sign_manifest({'version': '2099.1.1'}, Ed25519PrivateKey.generate()))
        self.assertIn('firma', updates.status()['error'])
        self.assertFalse(updates.status()['newer'])

        def broken(url):
            raise OSError('sin red')
        updates.check(fetch=broken)
        self.assertIn('No se pudo descargar', updates.status()['error'])

    def test_without_an_update_url_nothing_is_checked(self):
        with override_settings(SOC_UPDATE_URL=''):
            self.assertEqual(updates.check(), 0)
            self.login(self.admin)
            self.assertContains(self.client.get(reverse('updates')), 'no comprueba versiones')


@override_settings(SOC_LICENSE_PUBLIC_KEYS=PUBLIC)
class PublishCommandTests(TestCase):
    def test_publish_and_verify_a_release(self):
        repo = Path(tempfile.mkdtemp())
        key_file = Path(tempfile.mkdtemp()) / 'clave.pem'
        key_file.write_bytes(KEY.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                               serialization.NoEncryption()))
        git = ['git', '-C', str(repo), '-c', 'user.email=t@example.test', '-c', 'user.name=Pruebas']
        subprocess.run(['git', 'init', '-q', str(repo)], check=True)
        (repo / 'VERSION').write_text('2099.2.1\n')
        (repo / 'manage.py').write_text('# prueba\n')
        (repo / 'core').mkdir()
        (repo / 'core' / 'x.py').write_text('X = 1\n')
        subprocess.run([*git, 'add', '.'], check=True)
        subprocess.run([*git, 'commit', '-q', '-m', 'v'], check=True)
        out = repo.parent / (repo.name + '-dist')
        with override_settings(BASE_DIR=repo):
            with self.assertRaisesMessage(CommandError, 'no 2099.3.1'):
                call_command('version_publicar', '--clave', str(key_file), '--numero', '2099.3.1', '--salida', str(out),
                             stdout=StringIO())
            call_command('version_publicar', '--clave', str(key_file), '--numero', '2099.2.1', '--notas', 'Prueba',
                         '--url-base', 'https://descargas.ejemplo.test/soc/', '--salida', str(out), stdout=StringIO())
            (repo / 'manage.py').write_text('# cambiado\n')
            with self.assertRaisesMessage(CommandError, 'cambios sin confirmar'):
                call_command('version_publicar', '--clave', str(key_file), '--numero', '2099.2.1', '--salida', str(out),
                             stdout=StringIO())
        result = StringIO()
        call_command('version_verificar', '--paquete', str(out / 'soc-2099.2.1.tar.gz'), '--manifiesto',
                     str(out / 'soc-2099.2.1.manifest'), stdout=result)
        self.assertTrue(result.getvalue().startswith('2099.2.1 '))
        latest = updates.verify_manifest((out / 'ultima.manifest').read_text())
        self.assertEqual(latest['url'], 'https://descargas.ejemplo.test/soc/soc-2099.2.1.tar.gz')
        listing = subprocess.run(['tar', '-tzf', str(out / 'soc-2099.2.1.tar.gz')], capture_output=True, text=True).stdout
        self.assertIn('VERSION', listing)
        self.assertIn('core/x.py', listing)
        (out / 'soc-2099.2.1.tar.gz').write_bytes(b'otro')
        with self.assertRaises(CommandError):
            call_command('version_verificar', '--paquete', str(out / 'soc-2099.2.1.tar.gz'), '--manifiesto',
                         str(out / 'soc-2099.2.1.manifest'), stdout=StringIO())
