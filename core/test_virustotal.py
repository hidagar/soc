"""Reputación en VirusTotal bajo demanda (M8). La API se simula: ninguna prueba sale a Internet."""
import os
import time
from unittest import mock

from cryptography.fernet import Fernet
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Permission
from django.test import TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from . import virustotal
from .models import StaffAccess, Tenant, VirusTotalLookup, VirusTotalQuery, VirusTotalSettings

KEY = Fernet.generate_key().decode()
ATTRIBUTES = {'last_analysis_stats': {'malicious': 7, 'suspicious': 1, 'harmless': 50, 'undetected': 22, 'timeout': 0},
              'reputation': -12, 'last_analysis_date': 1765000000, 'as_owner': 'Ejemplo Hosting', 'country': 'NL'}


def login(test, user):
    test.client.force_login(user)
    session = test.client.session
    session.update({'soc_mfa_user': user.pk, 'soc_mfa_at': time.time()})
    session.save()
    return user


@override_settings(SECURE_SSL_REDIRECT=False, SOC_MFA_REQUIRED=False)
class VirusTotalTests(TestCase):
    def setUp(self):
        patcher = mock.patch.dict(os.environ, {'SOC_PORTAL_MAIL_KEY': KEY})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.platform = Tenant.objects.get(is_platform=True)
        self.acme = Tenant.objects.create(name='Acme', slug='acme')
        self.calls = []
        from .chat_alerts import encrypt_target
        self.row = VirusTotalSettings.objects.create(tenant=self.acme, enabled=True, encrypted_key=encrypt_target('a' * 64),
                                                     commercial_confirmed_at=timezone.now(), daily_limit=3)

    def fetcher(self, result=ATTRIBUTES):
        def fetch(kind, value, api_key):
            self.calls.append((kind, value, api_key))
            return result
        return fetch

    def test_only_indicators_without_client_data_are_accepted(self):
        self.assertEqual(virustotal.normalize(' 45.155.205.7 '), ('ip', '45.155.205.7'))
        self.assertEqual(virustotal.normalize('Malo.Example[.]test'), ('domain', 'malo.example.test'))
        self.assertEqual(virustotal.normalize('hxxps://Malo.example/descarga'), ('url', 'https://malo.example/descarga'))
        self.assertEqual(virustotal.normalize('A' * 64), ('file', 'a' * 64))
        for bad in ('10.0.0.5', 'https://malo.example/?email=ana@cliente.test', 'https://user:pw@malo.example/',
                    'https://192.168.1.1/admin', 'no es nada'):
            with self.assertRaises(virustotal.VirusTotalError):
                virustotal.normalize(bad)
        self.assertEqual(virustotal.object_id('url', 'https://malo.example/descarga'), 'aHR0cHM6Ly9tYWxvLmV4YW1wbGUvZGVzY2FyZ2E')

    def test_lookup_cache_quota_and_reading(self):
        row, cached = virustotal.lookup(self.acme, '45.155.205.7', None, fetcher=self.fetcher())
        self.assertEqual((cached, self.calls[0]), (False, ('ip', '45.155.205.7', 'a' * 64)))
        self.assertEqual(virustotal.verdict(row), ('bad', '7 de 80 motores lo marcan como malicioso y 1 como sospechoso.'))
        self.assertEqual(row.summary['details'], [['Red', 'Ejemplo Hosting'], ['País', 'NL']])
        self.assertNotIn('last_analysis_results', row.summary)  # nunca la respuesta cruda
        _, cached = virustotal.lookup(self.acme, '45.155.205.7', None, fetcher=self.fetcher())
        self.assertEqual((cached, len(self.calls)), (True, 1))  # de la caché: sin llamada
        unknown, _ = virustotal.lookup(self.acme, 'b' * 64, None, fetcher=self.fetcher(None))
        self.assertEqual(virustotal.verdict(unknown)[0], 'unknown')
        self.assertIn('No significa que esté limpio', virustotal.verdict(unknown)[1])
        virustotal.lookup(self.acme, 'malo.example', None, fetcher=self.fetcher())
        with self.assertRaises(virustotal.VirusTotalError) as caught:  # límite diario de 3
            virustotal.lookup(self.acme, 'otro.example', None, fetcher=self.fetcher())
        self.assertIn('límite', str(caught.exception))
        clean = VirusTotalLookup(found=True, summary={**virustotal.summarize('ip', {'last_analysis_stats': {'harmless': 80}})})
        self.assertEqual(virustotal.verdict(clean)[0], 'none')

    def test_needs_a_commercial_licence_and_errors_are_recorded(self):
        VirusTotalSettings.objects.filter(pk=self.row.pk).update(commercial_confirmed_at=None)
        with self.assertRaises(virustotal.VirusTotalError):
            virustotal.lookup(self.acme, '45.155.205.7', None, fetcher=self.fetcher())
        VirusTotalSettings.objects.filter(pk=self.row.pk).update(commercial_confirmed_at=timezone.now())

        def broken(kind, value, api_key):
            raise virustotal.VirusTotalError('VirusTotal rechazó la clave.')
        with self.assertRaises(virustotal.VirusTotalError):
            virustotal.lookup(self.acme, '45.155.205.7', None, fetcher=broken)
        self.assertEqual(VirusTotalQuery.objects.get().status, 'error')
        self.row.refresh_from_db()
        self.assertIn('clave', self.row.last_error)
        self.assertEqual(virustotal.used_today(self.acme), 0)  # los errores no gastan cupo
        # Otra empresa no usa esta clave.
        with self.assertRaises(virustotal.VirusTotalError):
            virustotal.lookup(self.platform, '45.155.205.7', None, fetcher=self.fetcher())

    def test_pages(self):
        user = get_user_model().objects.create_user('gestor', email='g@acme.test')
        StaffAccess.objects.create(user=user, role='manager', all_clients=True, tenant=self.acme)
        user.user_permissions.add(*Permission.objects.filter(codename__in=('manage_operations', 'manage_connections')))
        login(self, user)
        response = self.client.post(reverse('virustotal_settings'), {'key': 'b' * 64, 'enabled': 'on', 'daily_limit': 50, 'cache_days': 7})
        self.row.refresh_from_db()
        self.assertEqual((self.row.enabled, self.row.commercial_confirmed_at), (False, None))  # sin confirmar la licencia
        self.assertNotIn('b' * 64, self.row.encrypted_key)
        self.client.post(reverse('virustotal_settings'), {'commercial': 'on', 'enabled': 'on', 'daily_limit': 50, 'cache_days': 7})
        self.row.refresh_from_db()
        self.assertEqual((self.row.enabled, self.row.commercial_confirmed_by), (True, user))
        self.assertNotContains(self.client.get(reverse('virustotal_settings')), 'b' * 64)
        with mock.patch('core.virustotal.fetch', self.fetcher()):
            response = self.client.post(reverse('virustotal'), {'q': '45.155.205.7'})
        self.assertContains(response, '7 de 80 motores lo marcan como malicioso')
        self.assertContains(response, 'no prueba una infección')
        self.assertEqual(self.calls[0][2], 'b' * 64)
        # La plataforma no ve las consultas de Acme.
        admin = get_user_model().objects.create_user('plataforma', email='p@example.test')
        StaffAccess.objects.create(user=admin, role='manager', all_clients=True)
        admin.user_permissions.add(*Permission.objects.filter(codename='manage_operations'))
        login(self, admin)
        self.assertNotContains(self.client.get(reverse('virustotal')), '45.155.205.7')
