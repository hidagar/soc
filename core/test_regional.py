"""Datos regionales por empresa: zona horaria y países habituales."""
import os
import time
from datetime import datetime, timezone as dt_timezone
from unittest import mock

from django.contrib.auth import get_user_model
from django.contrib.auth.models import Permission
from django.test import TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from . import regional, tenancy
from .models import Client, StaffAccess, Tenant, UrgentAlert

PERMS = ('manage_security', 'manage_operations', 'manage_connections', 'change_client')
NOON_UTC = datetime(2026, 11, 30, 12, 0, tzinfo=dt_timezone.utc)


@override_settings(SECURE_SSL_REDIRECT=False, SOC_MFA_REQUIRED=False)
class RegionalTests(TestCase):
    def setUp(self):
        self.platform = Tenant.objects.get(is_platform=True)
        self.acme = Tenant.objects.create(name='Acme Andina', slug='acme', time_zone='America/Bogota', home_countries='CO,MX')
        self.client_a = Client.objects.create(name='Talleres Ejemplo', code='talleres')
        self.client_b = Client.objects.create(name='Clinica Beta', code='clinica-beta', tenant=self.acme)
        self.manager = get_user_model().objects.create_user('gestor-acme', email='g@acme.test')
        StaffAccess.objects.create(user=self.manager, role='manager', all_clients=True, tenant=self.acme)
        self.manager.user_permissions.add(*Permission.objects.filter(codename__in=PERMS))

    def login(self, user):
        self.client.force_login(user)
        session = self.client.session
        session.update({'soc_mfa_user': user.pk, 'soc_mfa_at': time.time()})
        session.save()

    def test_jobs_use_the_zone_of_the_client_tenant(self):
        with tenancy.for_client(self.client_b):
            self.assertEqual(timezone.get_current_timezone_name(), 'America/Bogota')
            self.assertEqual(f'{timezone.localtime(NOON_UTC):%H:%M}', '07:00')
            self.assertEqual(regional.hour_phrase(), 'hora de Bogotá')
        with tenancy.for_client(self.client_a):
            self.assertEqual(timezone.get_current_timezone_name(), 'Europe/Madrid')
            self.assertEqual(regional.hour_phrase(), 'hora de Madrid')
        self.assertEqual(timezone.get_current_timezone_name(), 'Europe/Madrid')  # se restaura

    def alert(self, client):
        return UrgentAlert.objects.create(client=client, event_uid=os.urandom(16).hex(), fingerprint='f' * 64,
                                          kind='security_allowed', observed_at=NOON_UTC, signature='ET EXPLOIT prueba',
                                          action='allowed', asset_name='PC-1')

    def test_alerts_say_the_local_hour_of_the_client(self):
        from .chat_alerts import facts
        from .chat_whatsapp import alert_params
        from .urgent_alerts import _message, content
        alert = self.alert(self.client_b)
        with tenancy.for_client(self.client_b):
            subject, plain, html = _message(alert)
            rows = dict(facts(alert, content(alert)))
            params = alert_params(mock.Mock(service_name='SOC'), alert)
        self.assertIn('07:00 (hora de Bogotá)', plain)
        self.assertIn('07:00 (hora de Bogotá)', html)
        self.assertEqual(rows['Detectado'], '30/11/2026 a las 07:00 (hora de Bogotá)')
        self.assertEqual(params[4], '30/11/2026 a las 07:00 (hora de Bogotá)')
        with tenancy.for_client(self.client_a):
            _, plain, _ = _message(self.alert(self.client_a))
        self.assertIn('13:00 (hora de Madrid)', plain)

    def test_pages_use_the_zone_of_the_user_tenant(self):
        self.login(self.manager)
        page = self.client.get(reverse('company_settings'))
        self.assertContains(page, 'hora de Bogotá')
        self.assertContains(self.client.get(reverse('threat_map')), 'data-zone="America/Bogota"')

    def test_each_tenant_sets_its_regional_data(self):
        self.login(self.manager)
        self.client.post(reverse('company_settings'), {'action': 'regional', 'time_zone': 'Atlantic/Canary', 'home_countries': 'es pt'})
        self.acme.refresh_from_db()
        self.assertEqual((self.acme.time_zone, self.acme.home_countries), ('Atlantic/Canary', 'ES,PT'))
        self.client.post(reverse('company_settings'), {'action': 'regional', 'time_zone': 'Marte/Olympus', 'home_countries': 'ES'})
        self.client.post(reverse('company_settings'), {'action': 'regional', 'time_zone': 'Europe/Madrid', 'home_countries': 'España'})
        self.acme.refresh_from_db()
        self.assertEqual((self.acme.time_zone, self.acme.home_countries), ('Atlantic/Canary', 'ES,PT'))
        self.platform.refresh_from_db()
        self.assertEqual(self.platform.time_zone, '')

    def test_home_countries(self):
        from .policy_proposals import home_countries
        self.assertEqual(home_countries(self.client_b), {'CO', 'MX'})
        self.assertEqual(home_countries(self.client_a), {'ES'})
        with mock.patch.dict(os.environ, {'SOC_PORTAL_POLICY_HOME_COUNTRIES': 'ES,PT'}):
            self.assertEqual(home_countries(self.client_a), {'ES', 'PT'})
        with self.assertRaises(ValueError):
            regional.parse_countries('ESP')

    def test_invalid_zones_fall_back_to_the_installation(self):
        self.acme.time_zone = 'No/Existe'
        self.assertEqual(regional.zone_for(self.acme), 'Europe/Madrid')
        self.assertEqual(regional.zone_for(None), 'Europe/Madrid')
        self.assertEqual(regional.hour_phrase('UTC'), 'hora UTC')
        self.assertEqual(regional.label('America/Argentina/Cordoba'), 'Cordoba')
