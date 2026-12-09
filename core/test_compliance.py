"""Evidencias de cumplimiento (NIS2/ENS): medidas, proyección sin datos internos, congelación con huella y portal."""
import time
from datetime import timedelta

from django.contrib.auth import get_user_model
from django.contrib.auth.models import Permission
from django.test import TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from . import compliance
from .models import (Client, ComplianceSnapshot, CustomerPublication, Device, DeviceHealth, EndpointAgent, Incident,
                     SecurityEvidence, Site, StaffAccess)
from .operations import ingest_events
from .test_endpoint_access import PUBLIC, win
from .test_endpoints import alert as defender_alert


@override_settings(SECURE_SSL_REDIRECT=False, SOC_MFA_REQUIRED=False)
class ComplianceTests(TestCase):
    def setUp(self):
        self.now = timezone.now()
        self.company = Client.objects.create(name='Talleres Ejemplo', code='te', urgent_alerts_enabled=True,
                                             urgent_email='it@te.test')
        self.other = Client.objects.create(name='Empresa B', code='b')
        self.site = Site.objects.create(client=self.company, name='Palma', code='palma')
        self.device = Device.objects.create(site=self.site, name='FW-Palma', vendor='opnsense', log_method='syslog')
        DeviceHealth.objects.create(device=self.device, last_log_at=self.now - timedelta(hours=1))
        for i, action in enumerate(('blocked', 'blocked', 'allowed')):
            SecurityEvidence.objects.create(uid=f'e{i}', device=self.device, observed_at=self.now - timedelta(days=2),
                                            engine='suricata', signature='ET SCAN', category='Attempted Recon',
                                            action=action, source_ip='45.155.205.1', destination_ip='10.0.0.5',
                                            client_scope_id=self.company.pk, level=8)
        ingest_events([defender_alert('1150', stamp=self.now - timedelta(hours=3), ident='seed')], self.now)
        EndpointAgent.objects.update(status='assigned', client=self.company, site=self.site,
                                     assigned_at=self.now - timedelta(hours=2))
        incident = Incident.objects.create(client=self.company, title='Ransomware en el NAS de contabilidad', description='interno',
                                           severity='high', observed_at=self.now - timedelta(days=3),
                                           acknowledged_at=self.now - timedelta(days=3) + timedelta(hours=2))
        CustomerPublication.objects.create(client=self.company, incident=incident, title='Incidencia comunicada',
                                           summary='Resumen', visible=True, status='resolved')
        Incident.objects.create(client=self.company, title='Sospecha interna sin publicar', description='interno',
                                observed_at=self.now - timedelta(days=1))

    def login(self, role='operator', client=None, perms=('manage_operations',)):
        user = get_user_model().objects.create_user(role + str(time.time_ns()))
        access = StaffAccess.objects.create(user=user, role=role, all_clients=client is None)
        if client is not None:
            access.clients.add(client)
        for codename in perms:
            user.user_permissions.add(Permission.objects.get(codename=codename))
        self.client.force_login(user)
        session = self.client.session
        session.update({'soc_mfa_user': user.pk, 'soc_mfa_at': time.time()})
        session.save()
        return user

    def items(self, data):
        return {i['key']: i for i in data['items']}

    def test_measures_use_the_soc_data_with_references(self):
        ingest_events([win('4625', ident=f'f{i}', stamp=self.now - timedelta(minutes=30, seconds=-i)) for i in range(5)]
                      + [win('4624', ident='ok', stamp=self.now - timedelta(minutes=20), rule='60106',
                             groups=['windows', 'authentication_success'], level=3)], self.now)
        items = self.items(compliance.evaluate(self.company, 90, self.now))
        self.assertEqual(list(items), ['inventory', 'logging', 'detection', 'proactive', 'malware', 'vulnerabilities',
                                       'hardening', 'integrity', 'access', 'incidents', 'outside'])
        self.assertEqual(dict(items['inventory']['facts'])['Firewalls vigilados'], 1)
        self.assertEqual(dict(items['logging']['facts'])['Firewalls con registros en las últimas 24 h'], '1 de 1')
        self.assertEqual(dict(items['detection']['facts']), {'Detecciones en el periodo': 3, 'Bloqueadas': 2,
                                                             'Permitidas, revisadas por el SOC': 1})
        self.assertIn('op.exp.6 Protección frente a código dañino', items['malware']['ens'])
        self.assertIn('23 (obligaciones de notificación)', items['incidents']['nis2'])
        self.assertEqual(items['access']['status'], 'attention')  # acceso tras fallos desde Internet sin revisar
        self.assertEqual(items['outside']['status'], 'outside')
        self.assertEqual(items['hardening']['status'], 'none')
        self.assertEqual(items['integrity']['status'], 'none')  # ningún equipo ha enviado datos de integridad

    def test_integrity_counts_only_when_some_device_reports(self):
        from .test_endpoint_integrity import fim
        ingest_events([fim('/etc/sudoers.d/90-admin', 'f1', self.now - timedelta(minutes=10))], self.now)
        item = self.items(compliance.evaluate(self.company, 90, self.now))['integrity']
        self.assertEqual((item['status'], dict(item['facts'])['Equipos que han enviado cambios de archivos']), ('covered', '1 de 1'))

    def test_projection_has_no_internal_data_or_unpublished_incidents(self):
        ingest_events([win('4625', ident=f'f{i}', stamp=self.now - timedelta(minutes=30, seconds=-i)) for i in range(5)],
                      self.now)
        data = compliance.evaluate(self.company, 90, self.now)
        # Sin las marcas de tiempo: sus microsegundos pueden contener por azar un texto buscado (p. ej. «003»).
        text = compliance.canonical({k: v for k, v in data.items() if k not in ('generated_at', 'period_start', 'period_end')})
        for secret in (PUBLIC, '45.155.205.1', '10.0.0.5', 'ana.garcia', 'Ransomware', 'Sospecha interna', '003', 'PC-CONTA-01'):
            self.assertNotIn(secret, text)
        self.assertEqual(dict(self.items(data)['incidents']['facts'])['Incidencias comunicadas en el periodo'], 1)
        self.assertEqual(dict(self.items(data)['incidents']['facts'])['Mediana hasta que el SOC la atendió'], '2.0 h')
        self.assertEqual(dict(self.items(compliance.evaluate(self.other, 90, self.now))['detection']['facts'])['Detecciones en el periodo'], 0)

    def test_frozen_evidence_keeps_its_digest_and_detects_tampering(self):
        user = self.login()
        snapshot = compliance.freeze(self.company, 30, user, self.now)
        self.assertTrue(compliance.verified(snapshot))
        self.assertEqual(len(snapshot.digest), 64)
        self.assertEqual((snapshot.period_end - snapshot.period_start).days, 30)
        data = dict(snapshot.data)
        data['client'] = 'Otro nombre'
        ComplianceSnapshot.objects.filter(pk=snapshot.pk).update(data=data)
        snapshot.refresh_from_db()
        self.assertFalse(compliance.verified(snapshot))

    def test_soc_freezes_publishes_and_withdraws(self):
        self.login()
        url = reverse('compliance', args=[self.company.pk])
        page = self.client.get(url + '?days=30')
        self.assertContains(page, 'Evidencias de cumplimiento')
        self.assertContains(page, 'op.exp.1 Inventario de activos')
        response = self.client.post(url + '?days=30', {'action': 'freeze'})
        snapshot = ComplianceSnapshot.objects.get()
        self.assertRedirects(response, reverse('compliance_snapshot', args=[self.company.pk, snapshot.pk]),
                             fetch_redirect_response=False)
        self.assertIsNone(snapshot.published_at)
        self.client.post(url, {'action': 'publish', 'snapshot': snapshot.pk})
        self.assertIsNotNone(ComplianceSnapshot.objects.get().published_at)
        self.assertContains(self.client.get(reverse('compliance_snapshot', args=[self.company.pk, snapshot.pk])), snapshot.digest)
        self.client.post(url, {'action': 'withdraw', 'snapshot': snapshot.pk})
        self.assertIsNone(ComplianceSnapshot.objects.get().published_at)

    def test_scope_and_permissions(self):
        compliance.freeze(self.company, 90, None, self.now)
        self.login(client=self.other)
        self.assertEqual(self.client.get(reverse('compliance', args=[self.company.pk])).status_code, 404)
        self.login(perms=())
        self.assertEqual(self.client.get(reverse('compliance', args=[self.company.pk])).status_code, 403)

    def test_customer_sees_only_published_evidence_of_its_own_company(self):
        hidden = compliance.freeze(self.company, 90, None, self.now)
        shown = compliance.freeze(self.company, 30, None, self.now)
        ComplianceSnapshot.objects.filter(pk=shown.pk).update(published_at=self.now)
        foreign = compliance.freeze(self.other, 30, None, self.now)
        ComplianceSnapshot.objects.filter(pk=foreign.pk).update(published_at=self.now)
        self.login(role='customer', client=self.company, perms=())
        home = self.client.get(reverse('customer_home'))
        self.assertContains(home, reverse('customer_compliance'))
        listing = self.client.get(reverse('customer_compliance'))
        self.assertContains(listing, reverse('customer_compliance_snapshot', args=[shown.pk]))
        self.assertNotContains(listing, reverse('customer_compliance_snapshot', args=[hidden.pk]))
        page = self.client.get(reverse('customer_compliance_snapshot', args=[shown.pk]))
        self.assertContains(page, shown.digest)
        self.assertContains(page, 'Medidas que dependen de la entidad')
        for pk in (hidden.pk, foreign.pk):
            self.assertEqual(self.client.get(reverse('customer_compliance_snapshot', args=[pk])).status_code, 404)

    def test_soc_preview_of_the_customer_list(self):
        shown = compliance.freeze(self.company, 30, None, self.now)
        ComplianceSnapshot.objects.filter(pk=shown.pk).update(published_at=self.now)
        self.login()
        page = self.client.get(reverse('customer_preview_compliance', args=[self.company.pk]))
        self.assertContains(page, reverse('compliance_snapshot', args=[self.company.pk, shown.pk]))
