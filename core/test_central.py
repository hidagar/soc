"""Panel central de instalaciones e informe diario de cada instalación."""
import base64
import json
import tempfile
import time
import uuid
from datetime import date, timedelta
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Permission
from django.test import TestCase, override_settings
from django.urls import reverse

from . import central, central_client, licensing
from .models import Installation, IssuedLicense, LicenseState, StaffAccess, Tenant

KEY = Ed25519PrivateKey.generate()
PUBLIC = base64.b64encode(KEY.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()
KEY_FILE = Path(tempfile.mkdtemp()) / 'clave.pem'
KEY_FILE.write_bytes(KEY.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))


def license_for(installation_id=None, **changes):
    payload = {'licensee': 'Integrador', 'expires': (date.today() + timedelta(days=300)).isoformat(),
               'modules': ['equipos'], 'max_clients': 10, 'max_tenants': 0, 'grace_days': 30, 'id': str(uuid.uuid4()), **changes}
    if installation_id:
        payload['installation'] = str(installation_id)
    return licensing.sign(payload, KEY)


@override_settings(SECURE_SSL_REDIRECT=False, SOC_MFA_REQUIRED=False, SOC_VENDOR=True, SOC_LICENSE_PUBLIC_KEYS=PUBLIC)
class CentralPanelTests(TestCase):
    def setUp(self):
        licensing.invalidate()
        self.addCleanup(licensing.invalidate)
        self.admin = get_user_model().objects.create_user('plataforma', email='p@example.test')
        StaffAccess.objects.create(user=self.admin, role='manager', all_clients=True)
        self.admin.user_permissions.add(*Permission.objects.filter(codename='manage_security'))
        self.login(self.admin)
        self.item = Installation.objects.create(name='Integrador Norte', licensee='Integrador Norte S.L.')

    def login(self, user):
        self.client.force_login(user)
        session = self.client.session
        session.update({'soc_mfa_user': user.pk, 'soc_mfa_at': time.time()})
        session.save()

    def token(self):
        self.client.post(reverse('central_detail', args=[self.item.pk]), {'action': 'token'})
        page = self.client.get(reverse('central_detail', args=[self.item.pk]))
        token = page.context['token']
        self.assertTrue(token)
        self.assertIsNone(self.client.get(reverse('central_detail', args=[self.item.pk])).context['token'])  # una vez
        return token

    def report(self, token, installation_id, license_id='', **extra):
        body = {'installation_id': str(installation_id), 'version': '2026.11.30', 'license_state': 'valid',
                'license_id': license_id, 'counts': {'clients': 7, 'tenants': 1, 'staff': 3}, **extra}
        return self.client.post(reverse('central_report'), json.dumps(body), content_type='application/json',
                                HTTP_AUTHORIZATION=f'Bearer {token}')

    def test_only_for_the_vendor_platform(self):
        with override_settings(SOC_VENDOR=False):
            self.assertEqual(self.client.get(reverse('central')).status_code, 404)
            self.assertEqual(self.client.post(reverse('central_report'), '{}', content_type='application/json').status_code, 404)
        acme = Tenant.objects.create(name='Acme', slug='acme')
        other = get_user_model().objects.create_user('gestor', email='g@acme.test')
        StaffAccess.objects.create(user=other, role='manager', all_clients=True, tenant=acme)
        self.login(other)
        self.assertEqual(self.client.get(reverse('central')).status_code, 403)

    def test_register_an_installation(self):
        self.client.post(reverse('central'), {'name': 'Integrador Sur', 'licensee': 'Sur S.L.', 'contact_email': 's@sur.test'})
        self.assertTrue(Installation.objects.filter(name='Integrador Sur').exists())
        self.assertContains(self.client.get(reverse('central')), 'Integrador Sur')

    def test_sign_with_the_server_key(self):
        url = reverse('central_detail', args=[self.item.pk])
        data = {'action': 'sign', 'expires': (date.today() + timedelta(days=365)).isoformat(), 'modules': ['equipos', 'cumplimiento'],
                'max_clients': 20, 'max_tenants': 2, 'grace_days': 30, 'bind': 'on'}
        with override_settings(SOC_VENDOR_KEY_FILE=str(KEY_FILE)):
            response = self.client.post(url, data)
            self.assertContains(response, 'Aún no se conoce su identificador')
            self.item.installation_id = uuid.uuid4()
            self.item.save()
            self.client.post(url, data)
        issued = IssuedLicense.objects.get(installation=self.item)
        payload = licensing.verify(issued.license_text, self.item.installation_id)
        self.assertEqual((payload['modules'], payload['max_clients'], payload['installation']),
                         (['cumplimiento', 'equipos'], 20, str(self.item.installation_id)))
        download = self.client.get(reverse('central_license', args=[self.item.pk, issued.pk]))
        self.assertEqual(download.content.decode(), issued.license_text)

    def test_without_the_key_prepare_the_command_and_register_the_text(self):
        url = reverse('central_detail', args=[self.item.pk])
        response = self.client.post(url, {'action': 'sign', 'expires': '2027-12-31', 'modules': ['equipos'], 'max_clients': 5,
                                          'max_tenants': 0, 'grace_days': 15})
        self.assertContains(response, 'licencia_firmar --clave ~/licencias/clave-privada.pem --titular &quot;Integrador Norte S.L.&quot; --hasta 2027-12-31 --modulos equipos')
        self.client.post(url, {'action': 'register', 'license': 'no es una licencia'})
        self.assertFalse(IssuedLicense.objects.exists())
        text = license_for()
        self.client.post(url, {'action': 'register', 'license': text})
        self.client.post(url, {'action': 'register', 'license': text})  # no se duplica
        self.assertEqual(IssuedLicense.objects.count(), 1)

    def test_the_daily_report(self):
        token = self.token()
        self.assertEqual(self.report('otro-token-que-no-vale-0123456789', uuid.uuid4()).status_code, 401)
        installation_id = uuid.uuid4()
        answer = self.report(token, installation_id)
        self.assertEqual((answer.status_code, answer.json()), (200, {'ok': True}))
        self.item.refresh_from_db()
        self.assertEqual((self.item.installation_id, self.item.last_version, self.item.last_counts['clients']),
                         (installation_id, '2026.11.30', 7))
        self.assertEqual(self.report(token, uuid.uuid4()).status_code, 409)  # el token es de otra instalación
        self.assertEqual(self.report(token, installation_id, counts={'clients': 'muchos'}).status_code, 400)
        text = license_for(installation_id)
        IssuedLicense.objects.create(installation=self.item, license_id=json.loads(base64.urlsafe_b64decode(
            text.split('\n')[1].split('.')[0] + '==='))['id'], license_text=text, expires=date.today() + timedelta(days=300))
        latest = IssuedLicense.objects.get()
        self.assertEqual(self.report(token, installation_id).json()['license'], text)
        self.assertNotIn('license', self.report(token, installation_id, license_id=latest.license_id).json())
        self.item.active = False
        self.item.save()
        self.assertEqual(self.report(token, installation_id).status_code, 401)


@override_settings(SECURE_SSL_REDIRECT=False, SOC_MFA_REQUIRED=False, SOC_VENDOR=True, SOC_LICENSE_PUBLIC_KEYS=PUBLIC,
                   SOC_LICENSE_REQUIRED=True, SOC_CENTRAL_URL='https://central.ejemplo.test/central/informe/',
                   SOC_CENTRAL_TOKEN='token-de-prueba-suficientemente-largo')
class CentralClientTests(TestCase):
    def setUp(self):
        licensing.invalidate()
        self.addCleanup(licensing.invalidate)
        self.own = LicenseState.objects.get_or_create(pk=1)[0].installation_id

    def test_round_trip_renews_the_license(self):
        """Instalación → informe → panel central (esta misma base) → licencia nueva → comprobada y guardada."""
        item = Installation.objects.create(name='Yo', licensee='Integrador', token_hash=central.token_hash('token-de-prueba-suficientemente-largo'))
        text = license_for(self.own)
        IssuedLicense.objects.create(installation=item, license_id='l1', license_text=text, expires=date.today() + timedelta(days=300))
        sent = {}

        def post(url, token, body):
            sent.update(json.loads(body))
            response = self.client.post('/central/informe/', body, content_type='application/json', HTTP_AUTHORIZATION=f'Bearer {token}')
            return response.json()
        self.assertEqual(licensing.status().state, 'evaluation')
        self.assertEqual(central_client.send(post=post), 1)
        self.assertEqual(set(sent), {'installation_id', 'version', 'license_state', 'license_id', 'counts'})
        self.assertEqual(sent['installation_id'], str(self.own))
        self.assertEqual(central_client.status()['error'], '')
        self.assertEqual(licensing.status().state, 'valid')
        item.refresh_from_db()
        self.assertEqual(item.installation_id, self.own)

    def test_a_license_that_does_not_verify_is_ignored(self):
        foreign = license_for(uuid.uuid4())  # de otra instalación
        central_client.send(post=lambda url, token, body: {'ok': True, 'license': foreign})
        self.assertEqual(LicenseState.objects.get(pk=1).license_text, '')
        self.assertIn('no vale', central_client.status()['error'])

    def test_errors_and_missing_configuration(self):
        def broken(url, token, body):
            raise OSError('sin red')
        central_client.send(post=broken)
        self.assertIn('No se pudo enviar', central_client.status()['error'])
        central_client.send(post=lambda url, token, body: {'error': 'token no válido'})
        self.assertIn('rechazó el informe: token no válido', central_client.status()['error'])
        with override_settings(SOC_CENTRAL_URL=''):
            self.assertEqual(central_client.send(), 0)
