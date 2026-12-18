"""M23, S.6: SSO del panel de Wazuh 5 con un JWT firmado por el portal (ES256) en lugar de cabeceras de identidad.

Probado en el laboratorio de Wazuh 5.0 (18/12/2026): el indexador acepta el token y rechaza uno caducado, de otra
clave o de otro emisor, y las cabeceras del proxy antiguas; la instancia SSO en modo JWT da a un cliente solo su panel.
"""
import base64
import json
import tempfile
import time
from pathlib import Path
from unittest import mock

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, rsa, utils
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from django.contrib.auth import get_user_model
from django.test import SimpleTestCase, TestCase, override_settings
from django.utils import timezone

from core import jwt_soc, wazuh_isolation
from core.models import Client, MfaProfile, StaffAccess, WorkerState


def decode(token, public_key):
    """Comprueba la firma ES256 (r||s) con la clave pública y devuelve (cabecera, cuerpo)."""
    head, body, signature = token.split('.')
    pad = lambda part: base64.urlsafe_b64decode(part + '=' * (-len(part) % 4))  # noqa: E731
    raw = pad(signature)
    der = utils.encode_dss_signature(int.from_bytes(raw[:32], 'big'), int.from_bytes(raw[32:], 'big'))
    public_key.verify(der, f'{head}.{body}'.encode(), ec.ECDSA(hashes.SHA256()))
    return json.loads(pad(head)), json.loads(pad(body))


class TokenTests(SimpleTestCase):
    def setUp(self):
        self.key = ec.generate_private_key(ec.SECP256R1())

    def test_the_token_is_es256_short_lived_and_verifiable_with_the_public_key(self):
        token = jwt_soc.sign(self.key, jwt_soc.PORTAL_ISSUER, 'soc-c7-u3', ['soc_customer_7_reader', 'soc_portal_scoped'], now=1000)
        head, body = decode(token, self.key.public_key())
        self.assertEqual(head, {'alg': 'ES256', 'typ': 'JWT'})
        self.assertEqual(body, {'iss': 'centro-soc-portal', 'sub': 'soc-c7-u3', 'roles': ['soc_customer_7_reader', 'soc_portal_scoped'],
                                'iat': 1000, 'nbf': 995, 'exp': 1300})
        with self.assertRaises(InvalidSignature):
            decode(token, ec.generate_private_key(ec.SECP256R1()).public_key())
        tampered = token.split('.')
        tampered[1] = base64.urlsafe_b64encode(json.dumps({**body, 'roles': ['all_access']}).encode()).rstrip(b'=').decode()
        with self.assertRaises(InvalidSignature):
            decode('.'.join(tampered), self.key.public_key())

    def test_only_known_issuers_and_plain_subjects_and_roles(self):
        for args in (('otro', 'soc-c7-u3', ['r']), (jwt_soc.PORTAL_ISSUER, 'admin', ['rol']),
                     (jwt_soc.PORTAL_ISSUER, 'soc-c7-u3', []), (jwt_soc.PORTAL_ISSUER, 'soc-c7-u3', ['all access'])):
            with self.subTest(args=args), self.assertRaises(ValueError):
                jwt_soc.sign(self.key, *args)

    def test_public_keys_and_key_files(self):
        self.assertTrue(jwt_soc.valid_public_pem(jwt_soc.public_pem(self.key)))
        rsa_pem = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key().public_bytes(
            Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode()
        p384 = jwt_soc.public_pem(ec.generate_private_key(ec.SECP384R1()))
        for bad in (rsa_pem, p384, 'texto', None, jwt_soc.public_pem(self.key) + 'x' * 1000):
            with self.subTest(bad=str(bad)[:30]):
                self.assertFalse(jwt_soc.valid_public_pem(bad))
        path = Path(tempfile.mkdtemp()) / 'clave.key'
        self.assertTrue(jwt_soc.ensure_key(path))
        before = path.read_bytes()
        self.assertFalse(jwt_soc.ensure_key(path), 'nunca sustituye una clave existente')
        self.assertEqual(path.read_bytes(), before)
        self.assertEqual(oct(path.stat().st_mode & 0o777), '0o600')
        self.assertIsInstance(jwt_soc.load_private(path), ec.EllipticCurvePrivateKey)


@override_settings(SECURE_SSL_REDIRECT=False, SOC_WAZUH_PROXY_KEY='test-proxy-secret', SOC_MFA_REQUIRED=True, SOC_WAZUH_VERSION=5)
class PortalTokenTests(TestCase):
    def setUp(self):
        self.key_path = Path(tempfile.mkdtemp()) / 'wazuh-jwt.key'
        jwt_soc.ensure_key(self.key_path)
        self.public = jwt_soc.load_private(self.key_path).public_key()
        patcher = override_settings(SOC_WAZUH_JWT_KEY=str(self.key_path))
        patcher.enable()
        self.addCleanup(patcher.disable)
        self.user = get_user_model().objects.create_user('analyst')
        self.access = StaffAccess.objects.create(user=self.user, role='reader', all_clients=True)
        self.profile = MfaProfile.objects.create(user=self.user, enabled=True, encrypted_secret='unused')
        self.client.force_login(self.user)
        session = self.client.session
        session.update({'soc_mfa_user': self.user.pk, 'soc_mfa_version': self.profile.version, 'soc_mfa_at': time.time()})
        session.save()

    def check(self, **headers):
        return self.client.get('/security/wazuh/check/', HTTP_X_SOC_WAZUH_KEY='test-proxy-secret', **headers)

    def test_the_global_user_gets_a_signed_token_and_no_identity_headers(self):
        response = self.check(HTTP_X_PROXY_USER='admin', HTTP_AUTHORIZATION='Bearer falso')
        self.assertEqual(response.status_code, 200)
        self.assertNotIn('X-SOC-Wazuh-User', response)
        self.assertNotIn('X-SOC-Wazuh-Roles', response)
        self.assertEqual(response['X-SOC-Wazuh-Tenant'], 'global')
        scheme, token = response['X-SOC-Wazuh-Authorization'].split(' ')
        self.assertEqual(scheme, 'Bearer')
        _, body = decode(token, self.public)
        self.assertEqual((body['iss'], body['sub'], body['roles']), ('centro-soc-portal', f'soc-portal-{self.user.pk}', ['soc_portal_global']))
        self.assertLessEqual(body['exp'] - time.time(), 300)

    def test_a_client_user_gets_only_its_client_roles(self):
        company = Client.objects.create(name='Talleres', code='talleres')
        self.access.all_clients = False
        self.access.save()
        self.access.clients.add(company)
        WorkerState.objects.create(name=f'wazuh-customer-{company.pk}', last_success_at=timezone.now(),
                                   details={'version': 1, 'ready': True})
        session = self.client.session
        session['soc_wazuh_client'] = company.pk
        session.save()
        response = self.check()
        _, body = decode(response['X-SOC-Wazuh-Authorization'].split(' ')[1], self.public)
        self.assertEqual(body['roles'], [f'soc_customer_{company.pk}_reader', 'soc_portal_scoped'])
        self.assertEqual(response['X-SOC-Wazuh-Tenant'], f'soc_customer_{company.pk}')

    def test_without_the_signing_key_there_is_no_access(self):
        with override_settings(SOC_WAZUH_JWT_KEY=str(self.key_path.with_name('no-existe.key'))):
            self.assertEqual(self.check().status_code, 403)

    def test_wazuh4_keeps_its_headers_and_sends_no_token(self):
        with override_settings(SOC_WAZUH_VERSION=4):
            response = self.check()
        self.assertEqual((response['X-SOC-Wazuh-User'], response['X-SOC-Wazuh-Roles']), (f'soc-portal-{self.user.pk}', 'soc_portal_reader'))
        self.assertNotIn('X-SOC-Wazuh-Authorization', response)


class IsolationIdentityTests(SimpleTestCase):
    def test_wazuh5_checks_isolation_with_a_token_of_its_own_key(self):
        path = Path(tempfile.mkdtemp()) / 'jwt-verificacion.key'
        jwt_soc.ensure_key(path)
        with mock.patch.dict('os.environ', {'SOC_WAZUH_JWT_KEY': str(path), 'SOC_WAZUH_JWT_ISSUER': jwt_soc.VERIFY_ISSUER}):
            headers = wazuh_isolation.identity_headers(7, 5)
        self.assertEqual(set(headers), {'authorization'}, 'sin cabeceras de identidad del proxy')
        _, body = decode(headers['authorization'].split(' ')[1], jwt_soc.load_private(path).public_key())
        self.assertEqual((body['iss'], body['sub'], body['roles']),
                         ('centro-soc-verificacion', 'soc-c7-isolation-check', ['soc_customer_7_reader', 'soc_portal_scoped']))
        self.assertIn('x-soc-wazuh-user', wazuh_isolation.identity_headers(7, 4), 'Wazuh 4, como siempre')
