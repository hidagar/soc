"""Barrido retrospectivo de indicadores y MISP como fuente."""
import os
import time
import uuid
from datetime import timedelta
from unittest import mock

from cryptography.fernet import Fernet
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Permission
from django.test import TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from . import ioc_sweep, misp
from .models import (Client, Device, Incident, M365Connection, M365Detection, MispSource, SecurityEvidence, Site, StaffAccess,
                     SweepHit, SweepIndicator, Tenant, ThreatIndicator, ThreatIntelMatch)

PERMS = ('manage_operations', 'manage_connections', 'add_incident', 'change_incident')
KEY = Fernet.generate_key().decode()


class ParseTests(TestCase):
    def test_indicators_are_public_ips_or_bounded_networks(self):
        found, ignored = ioc_sweep.parse_manual('45.155.205.7\n91.92.240.0/24, 45.155.205[.]8 10.0.0.1 evil.example.test '
                                                '0.0.0.0/0 2001:db8::1 94.102.49.9:443')
        self.assertEqual(found, {'45.155.205.7': 'ip', '91.92.240.0/24': 'net', '45.155.205.8': 'ip', '94.102.49.9': 'ip'})
        self.assertEqual(ignored, 4)  # privada, dominio, media Internet y documentación IPv6 no global


@override_settings(SECURE_SSL_REDIRECT=False, SOC_MFA_REQUIRED=False)
class SweepTests(TestCase):
    def setUp(self):
        self.now = timezone.now()
        self.platform = Tenant.objects.get(is_platform=True)
        self.acme = Tenant.objects.create(name='Acme', slug='acme')
        self.client_a = Client.objects.create(name='Talleres Ejemplo', code='talleres')
        self.client_b = Client.objects.create(name='Clinica Beta', code='clinica', tenant=self.acme)
        self.device_a = self.device(self.client_a)
        self.device_b = self.device(self.client_b)

    def device(self, client):
        site = Site.objects.create(client=client, name='Sede', code=f'{client.code}-sede')
        return Device.objects.create(site=site, name=f'FW-{client.code}', vendor='opnsense')

    def evidence(self, device, days, src='10.0.0.5', dst='10.0.0.6', action='blocked'):
        return SecurityEvidence.objects.create(uid=uuid.uuid4().hex, device=device, observed_at=self.now - timedelta(days=days),
                                               engine='suricata', signature='ET prueba', action=action, source_ip=src,
                                               destination_ip=dst)

    def manual(self, tenant, text):
        return ioc_sweep.add_manual(tenant, text, 'Boletín de prueba', None, self.now)

    def test_past_outbound_and_allowed_inbound_are_found_once(self):
        self.evidence(self.device_b, 40, dst='45.155.205.7')                                  # saliente hace 40 días
        self.evidence(self.device_b, 10, src='91.92.240.9', action='blocked')               # escaneo bloqueado: ruido
        self.evidence(self.device_b, 12, src='91.92.240.10', action='allowed')              # entrante permitido
        self.evidence(self.device_b, 120, dst='45.155.205.7')                                 # fuera de los 90 días
        self.manual(self.acme, '45.155.205.7\n91.92.240.0/24')
        self.assertEqual(ioc_sweep.sweep(self.now), 2)
        out = SweepHit.objects.get(role='destination')
        self.assertEqual((out.ip, out.indicator, out.client_scope_id, out.events, out.source), ('45.155.205.7', '45.155.205.7', self.client_b.pk, 1, 'manual'))
        inbound = SweepHit.objects.get(role='source')
        self.assertEqual((inbound.ip, inbound.indicator, inbound.allowed), ('91.92.240.10', '91.92.240.0/24', 1))
        self.assertEqual(ioc_sweep.sweep(self.now), 0)  # repetir no duplica
        self.assertEqual(SweepHit.objects.count(), 2)

    def test_a_tenant_indicator_only_sweeps_its_clients(self):
        self.evidence(self.device_a, 5, dst='45.155.205.7')
        self.manual(self.acme, '45.155.205.7')
        self.assertEqual(ioc_sweep.sweep(self.now), 0)
        self.manual(self.platform, '45.155.205.7')
        self.assertEqual(ioc_sweep.sweep(self.now), 1)
        self.assertEqual(SweepHit.objects.get().client_scope_id, self.client_a.pk)

    def test_new_traffic_after_review_reopens_the_hit(self):
        self.evidence(self.device_b, 30, dst='45.155.205.7')
        self.manual(self.acme, '45.155.205.7')
        ioc_sweep.sweep(self.now)
        SweepHit.objects.update(review='reviewed', reviewed_at=self.now - timedelta(days=1))
        self.evidence(self.device_b, 0, dst='45.155.205.7')
        ioc_sweep.sweep(self.now + timedelta(minutes=1))
        hit = SweepHit.objects.get()
        self.assertEqual((hit.review, hit.events), ('pending', 2))

    def test_qfeeds_skips_what_the_7_day_review_already_has(self):
        ThreatIndicator.objects.create(feed='malware_ip', kind='ip', value='45.155.205.50')
        self.evidence(self.device_a, 50, dst='45.155.205.50')
        self.evidence(self.device_b, 2, dst='45.155.205.50')
        ThreatIntelMatch.objects.create(client=self.client_b, ip='45.155.205.50', role='destination', events=1,
                                        first_seen=self.now, last_seen=self.now)
        with mock.patch('core.threat_intel.usable_feeds', return_value=['malware_ip']):
            self.assertEqual(ioc_sweep.sweep(self.now), 1)
        hit = SweepHit.objects.get()
        self.assertEqual((hit.client_scope_id, hit.source, hit.label), (self.client_a.pk, 'qfeeds', 'IPs maliciosas'))

    def test_microsoft_365_logins_are_swept(self):
        connection = M365Connection.objects.create(client=self.client_b, ms_tenant_id=uuid.uuid4(), status='active')
        M365Detection.objects.create(connection=connection, client_scope_id=self.client_b.pk, detection_key='k', kind='foreign_login',
                                     observed_at=self.now - timedelta(days=3), user='ana@clinica.test', ip='94.102.49.77')
        self.manual(self.acme, '94.102.49.77')
        ioc_sweep.sweep(self.now)
        self.assertEqual(SweepHit.objects.get().role, 'm365')

    # --- Páginas ---------------------------------------------------------------------------------------------------

    def make(self, name, tenant):
        user = get_user_model().objects.create_user(name, email=f'{name}@example.test')
        StaffAccess.objects.create(user=user, role='manager', all_clients=True, tenant=tenant)
        user.user_permissions.add(*Permission.objects.filter(codename__in=PERMS))
        self.client.force_login(user)
        session = self.client.session
        session.update({'soc_mfa_user': user.pk, 'soc_mfa_at': time.time()})
        session.save()
        return user

    def test_add_review_and_incident_from_the_page(self):
        self.evidence(self.device_b, 20, dst='45.155.205.7', action='allowed')
        self.evidence(self.device_a, 20, dst='45.155.205.7')
        self.make('gestor-acme', self.acme)
        response = self.client.post(reverse('sweep'), {'action': 'add', 'indicators': '45.155.205.7 evil.test', 'label': 'Boletín'}, follow=True)
        self.assertContains(response, 'Barrido de 90 días: 1 hallazgo nuevo')
        self.assertContains(response, '1 ignorado')
        self.assertEqual(SweepIndicator.objects.get().tenant, self.acme)
        hit = SweepHit.objects.get()
        self.assertEqual(hit.client_scope_id, self.client_b.pk)
        response = self.client.post(reverse('sweep'), {'action': 'incident', 'hit': hit.pk})
        incident = Incident.objects.get()
        self.assertRedirects(response, reverse('incident_detail', args=[incident.pk]), fetch_redirect_response=False)
        self.assertIn('no confirma compromiso', incident.description)
        self.make('plataforma', self.platform)
        self.assertNotContains(self.client.get(reverse('sweep') + '?estado=all'), '45.155.205.7')


@override_settings(SECURE_SSL_REDIRECT=False, SOC_MFA_REQUIRED=False)
class MispTests(TestCase):
    def setUp(self):
        patcher = mock.patch.dict(os.environ, {'SOC_PORTAL_MAIL_KEY': KEY})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.acme = Tenant.objects.create(name='Acme', slug='acme')
        from .chat_alerts import encrypt_target
        self.source = MispSource.objects.create(tenant=self.acme, url='https://misp.ejemplo.test', encrypted_key=encrypt_target('clave'),
                                                days=30)

    def test_urls_of_other_tenants_must_be_public(self):
        with self.assertRaises(misp.MispError):
            misp.validate_url('https://10.1.1.1', platform=False)
        self.assertEqual(misp.validate_url('https://10.1.1.1/', platform=True), 'https://10.1.1.1')
        with self.assertRaises(misp.MispError):
            misp.validate_url('http://misp.ejemplo.test', platform=True)

    def fake(self, pages):
        calls = []

        def post(source, path, payload, platform):
            calls.append(payload)
            assert path == '/attributes/restSearch' and payload['to_ids'] == 1 and payload['publish_timestamp'] == '30d'
            return {'response': {'Attribute': pages[payload['page'] - 1]}}
        return post, calls

    def test_sync_reads_all_pages_and_drops_what_misp_no_longer_publishes(self):
        SweepIndicator.objects.create(tenant=self.acme, source='misp', kind='ip', value='94.102.49.200',
                                      seen_at=timezone.now() - timedelta(days=1))
        first = [{'value': f'91.92.240.{i % 250 + 1}|443' if i == 0 else f'45.155.205.{i % 250 + 1}', 'event_id': 7,
                  'Event': {'info': 'Campaña de prueba'}} for i in range(misp.PAGE)]
        second = [{'value': '10.0.0.1', 'event_id': 8}, {'value': '94.102.49.10', 'event_id': 9, 'Event': {'info': 'Otra'}}]
        post, calls = self.fake([first, second])
        self.assertGreater(misp.sync(self.source, post=post), 200)
        self.assertEqual(len(calls), 2)
        self.assertTrue(SweepIndicator.objects.filter(value='91.92.240.1', label='Campaña de prueba').exists())
        self.assertFalse(SweepIndicator.objects.filter(value='94.102.49.200').exists())  # ya no lo publica
        self.source.refresh_from_db()
        self.assertEqual((self.source.last_error, self.source.ignored), ('', 1))

    def test_a_failed_read_changes_nothing(self):
        SweepIndicator.objects.create(tenant=self.acme, source='misp', kind='ip', value='94.102.49.200')

        def broken(source, path, payload, platform):
            raise misp.MispError('MISP respondió HTTP 500.')
        misp.sync(self.source, post=broken)
        self.assertTrue(SweepIndicator.objects.filter(value='94.102.49.200').exists())
        self.source.refresh_from_db()
        self.assertIn('HTTP 500', self.source.last_error)

    def test_settings_page(self):
        user = get_user_model().objects.create_user('gestor-acme', email='g@acme.test')
        StaffAccess.objects.create(user=user, role='manager', all_clients=True, tenant=self.acme)
        user.user_permissions.add(*Permission.objects.filter(codename__in=PERMS))
        self.client.force_login(user)
        session = self.client.session
        session.update({'soc_mfa_user': user.pk, 'soc_mfa_at': time.time()})
        session.save()
        response = self.client.post(reverse('misp_settings'), {'url': 'https://192.168.1.10', 'days': 30, 'active': 'on'})
        self.assertContains(response, 'red interna')
        self.client.post(reverse('misp_settings'), {'url': 'https://misp.sector.test', 'key': 'nueva-clave', 'days': 15, 'active': 'on'})
        self.source.refresh_from_db()
        self.assertEqual((self.source.url, self.source.days), ('https://misp.sector.test', 15))
        self.assertNotIn('nueva-clave', self.source.encrypted_key)
        self.assertNotContains(self.client.get(reverse('misp_settings')), 'nueva-clave')
