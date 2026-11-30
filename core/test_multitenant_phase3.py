"""Multiempresa, fase 3: avisos de «Salud del SOC», plazos y horario, webhook de SendGrid, agentes sin asignar y cuotas
por empresa. Nada de una empresa aparece en otra."""
import base64
import json
import time
import uuid
from datetime import timedelta

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Permission
from django.test import TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from . import sla, tenancy
from .models import (Client, CustomerRequest, DeliverySettings, EndpointAgent, Incident, MailDispatch, OperationalIssue,
                     SlaPolicy, SlaSettings, StaffAccess, Tenant)

PERMS = ('manage_security', 'manage_operations', 'manage_connections', 'change_client', 'add_client', 'change_incident')


@override_settings(SECURE_SSL_REDIRECT=False, SOC_MFA_REQUIRED=False)
class PhaseThreeTests(TestCase):
    def setUp(self):
        self.platform = Tenant.objects.get(is_platform=True)
        self.acme = Tenant.objects.create(name='Acme Ciberseguridad', slug='acme')
        self.client_a = Client.objects.create(name='Talleres Ejemplo', code='talleres')
        self.client_b = Client.objects.create(name='Clinica Beta', code='clinica-beta', tenant=self.acme)
        self.platform_manager = self.make('plataforma', self.platform)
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

    # --- Avisos de «Salud del SOC» ---------------------------------------------------------------------------------

    def test_issues_of_a_tenant_client_are_not_shown_to_the_platform(self):
        from .operations import set_issue
        set_issue('request-sla:1:response', 'Plazo vencido · Clinica Beta: consulta privada', client=self.client_b)
        set_issue('platform:disk', 'Espacio libre inferior al 15 %', severity='critical')
        self.login(self.platform_manager)
        page = self.client.get(reverse('health_list'))
        self.assertNotContains(page, 'consulta privada')
        self.assertContains(page, 'Espacio libre')
        self.login(self.acme_manager)
        page = self.client.get(reverse('health_list'))
        self.assertContains(page, 'consulta privada')
        self.assertNotContains(page, 'Espacio libre')

    def test_an_issue_of_a_device_takes_the_client_of_the_device(self):
        from .models import Device, Site
        device = Device.objects.create(site=Site.objects.create(client=self.client_b, name='Sede', code='sede'), name='FW')
        issue = OperationalIssue.objects.create(device=device, key='device:x', title='Equipo')
        self.assertEqual(issue.client, self.client_b)

    # --- Plazos y horario ------------------------------------------------------------------------------------------

    def test_each_tenant_has_its_own_sla_settings_and_targets(self):
        self.login(self.acme_manager)
        values = {f'{sev}_{key}': '1 h' for sev in ('critical', 'high', 'medium', 'low')
                  for key in ('acknowledge', 'investigate', 'resolve')}
        self.client.post(reverse('sla_settings'), {'action': 'global', 'enabled': 'on', **values})
        own = SlaSettings.objects.get(tenant=self.acme)
        self.assertTrue(own.enabled)
        self.assertFalse(SlaSettings.objects.filter(tenant=self.platform, enabled=True).exists())
        self.assertEqual(SlaPolicy.objects.filter(tenant=self.acme, client=None).count(), 4)
        self.assertEqual(sla.policies(self.acme)[(None, 'high')], (60, 60, 60))
        self.assertEqual(sla.policies(self.platform)[(None, 'high')], sla.DEFAULTS['high'])  # la plataforma, intacta
        self.assertIsNone(sla.config(Tenant.objects.create(name='Gamma', slug='gamma')))  # empresa nueva: sin plazos

    def test_the_sla_job_uses_each_tenant_settings(self):
        SlaSettings.objects.create(tenant=self.acme, enabled=True, enabled_at=timezone.now() - timedelta(days=2))
        old = timezone.now() - timedelta(days=1)
        case_b = Incident.objects.create(client=self.client_b, title='Caso de Clinica', severity='critical', description='x')
        case_a = Incident.objects.create(client=self.client_a, title='Caso de Talleres', severity='critical', description='x')
        Incident.objects.filter(pk__in=[case_a.pk, case_b.pk]).update(created_at=old)
        self.assertGreater(sla.check(), 0)
        issues = OperationalIssue.objects.filter(key__startswith='sla:')
        self.assertTrue(issues.filter(key__startswith=f'sla:{case_b.pk}:', client=self.client_b).exists())
        self.assertFalse(issues.filter(key__startswith=f'sla:{case_a.pk}:').exists())  # la plataforma no los tiene activos
        from .models import AuditEvent
        self.assertTrue(AuditEvent.objects.filter(action='incident.sla_breached', tenant=self.acme).exists())

    def test_request_sla_issues_belong_to_the_client(self):
        from . import request_sla
        SlaSettings.objects.create(tenant=self.acme, requests_enabled=True, requests_enabled_at=timezone.now() - timedelta(days=30))
        req = CustomerRequest.objects.create(client=self.client_b, kind='question', subject='Duda de Clinica')
        CustomerRequest.objects.filter(pk=req.pk).update(created_at=timezone.now() - timedelta(days=10))
        self.assertGreater(request_sla.check(), 0)
        self.assertTrue(OperationalIssue.objects.filter(key__startswith=f'request-sla:{req.pk}:', client=self.client_b).exists())

    # --- Webhook de eventos de SendGrid ----------------------------------------------------------------------------

    def signed_post(self, key, url, events):
        body = json.dumps(events).encode()
        stamp = str(int(time.time()))
        signature = key.sign(stamp.encode() + body, ec.ECDSA(hashes.SHA256()))
        return self.client.post(url, body, content_type='application/json', HTTP_X_TWILIO_EMAIL_EVENT_WEBHOOK_TIMESTAMP=stamp,
                                HTTP_X_TWILIO_EMAIL_EVENT_WEBHOOK_SIGNATURE=base64.b64encode(signature).decode())

    def test_a_tenant_webhook_only_updates_its_own_dispatches(self):
        url = reverse('tenant_delivery_webhook', args=['acme'])
        self.assertEqual(self.signed_post(ec.generate_private_key(ec.SECP256R1()), url, []).status_code, 503)
        key = ec.generate_private_key(ec.SECP256R1())
        public = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
        DeliverySettings.objects.create(tenant=self.acme, enabled=True, public_key=public)
        own = MailDispatch.objects.create(token=uuid.uuid4(), recipient='b@beta.test', status='accepted', client=self.client_b)
        foreign = MailDispatch.objects.create(token=uuid.uuid4(), recipient='a@talleres.test', status='accepted', client=self.client_a)
        events = [{'event': 'delivered', 'email': d.recipient, 'timestamp': int(time.time()), 'soc_dispatch': str(d.token),
                   'sg_event_id': str(uuid.uuid4())} for d in (own, foreign)]
        self.assertEqual(self.signed_post(key, url, events).status_code, 204)
        own.refresh_from_db()
        foreign.refresh_from_db()
        self.assertEqual((own.status, foreign.status), ('delivered', 'accepted'))
        self.assertEqual(self.signed_post(key, reverse('delivery_webhook'), events).status_code, 503)  # la de la plataforma, no
        self.assertEqual(self.signed_post(key, reverse('tenant_delivery_webhook', args=['no-existe']), events).status_code, 404)

    def test_the_delivery_settings_page_is_per_tenant(self):
        DeliverySettings.objects.create(tenant=self.platform, ack_minutes=45)
        self.login(self.acme_manager)
        page = self.client.get(reverse('delivery_settings'))
        self.assertContains(page, '/reports/delivery-events/acme/')
        self.assertContains(page, 'aún no tiene cuenta propia de SendGrid')
        self.client.post(reverse('delivery_settings'), {'ack_minutes': 20})
        self.assertEqual(DeliverySettings.objects.get(tenant=self.acme).ack_minutes, 20)
        self.assertEqual(DeliverySettings.objects.get(tenant=self.platform).ack_minutes, 45)

    # --- Agentes sin asignar ---------------------------------------------------------------------------------------

    def test_agents_declare_their_client_with_a_label(self):
        from .endpoints import claimed_code
        self.assertEqual(claimed_code({'agent': {'labels': {'soc': {'cliente': 'clinica-beta'}}}}), 'clinica-beta')
        self.assertEqual(claimed_code({'agent': {'labels': {'soc.cliente': 'Talleres'}}}), 'talleres')
        self.assertEqual(claimed_code({'agent': {'labels': {'soc.cliente': '../etc'}}}), '')
        self.assertEqual(claimed_code({'agent': {}}), '')

    def test_a_tenant_assigns_only_the_agents_that_declare_its_clients(self):
        ours = EndpointAgent._base_manager.create(agent_id='601', name='PC-CLINICA', claimed_code='clinica-beta')
        theirs = EndpointAgent._base_manager.create(agent_id='602', name='PC-TALLERES', claimed_code='talleres')
        silent = EndpointAgent._base_manager.create(agent_id='603', name='PC-SIN-ETIQUETA')
        self.login(self.acme_manager)
        page = self.client.get(reverse('endpoints'))
        self.assertContains(page, 'PC-CLINICA')
        self.assertNotContains(page, 'PC-TALLERES')
        self.assertNotContains(page, 'PC-SIN-ETIQUETA')
        self.client.post(reverse('endpoints'), {'action': 'assign', 'agent': [ours.pk, theirs.pk, silent.pk],
                                                'client': self.client_b.pk})
        for agent in (ours, theirs, silent):
            agent.refresh_from_db()
        self.assertEqual((ours.status, ours.client), ('assigned', self.client_b))
        self.assertEqual((theirs.status, silent.status), ('pending', 'pending'))
        self.login(self.platform_manager)
        page = self.client.get(reverse('endpoints'))
        self.assertContains(page, 'PC-TALLERES')
        self.assertContains(page, 'PC-SIN-ETIQUETA')

    # --- Cuotas ----------------------------------------------------------------------------------------------------

    def test_client_quota(self):
        self.acme.max_clients = 1
        self.acme.save()
        self.login(self.acme_manager)
        self.client.get(reverse('client_new'))
        token = self.client.session['onboarding_tokens']['client:new']['token']
        response = self.client.post(reverse('client_new'), {'name': 'Farmacia Gamma', 'code': '', 'contact_email': 'g@g.test',
                                                            'creation_token': token})
        self.assertContains(response, 'máximo contratado')
        self.assertFalse(Client._base_manager.filter(name='Farmacia Gamma').exists())
        self.assertEqual(tenancy.quota_error(self.platform, 'clients'), '')

    def test_staff_quota(self):
        self.acme.max_staff = 1
        self.acme.save()
        self.login(self.acme_manager)
        response = self.client.post(reverse('staff'), {'username': 'nuevo-acme', 'email': 'n@acme.test', 'role': 'operator',
                                                       'clients': [self.client_b.pk], 'active': True})
        self.assertContains(response, 'máximo contratado')
        self.assertFalse(get_user_model().objects.filter(username='nuevo-acme').exists())
        # Un usuario del portal del cliente no cuenta.
        self.client.post(reverse('staff'), {'username': 'portal-acme', 'email': 'p@acme.test', 'role': 'customer',
                                            'clients': [self.client_b.pk], 'active': True})
        self.assertTrue(get_user_model().objects.filter(username='portal-acme').exists())

    def test_the_platform_sets_quotas(self):
        self.login(self.platform_manager)
        prefix = f't{self.acme.pk}'
        self.client.post(reverse('tenants'), {'action': 'settings', 'tenant': self.acme.pk, f'{prefix}-public_origin': '',
                                              f'{prefix}-operational_email': '', f'{prefix}-max_clients': '5',
                                              f'{prefix}-max_staff': '3'})
        self.acme.refresh_from_db()
        self.assertEqual((self.acme.max_clients, self.acme.max_staff), (5, 3))
        self.client.post(reverse('tenants'), {'action': 'settings', 'tenant': self.platform.pk,
                                              f't{self.platform.pk}-public_origin': '', f't{self.platform.pk}-operational_email': ''})
        self.platform.refresh_from_db()
        self.assertEqual(self.platform.max_clients, 0)


class PhaseThreeMigrationTests(TestCase):
    def test_existing_settings_and_issues(self):
        import importlib
        from django.apps import apps
        from .models import Device, Site
        migration = importlib.import_module('core.migrations.0104_multiempresa_fase3')
        platform = Tenant.objects.get(is_platform=True)
        sla_row = SlaSettings.objects.create(enabled=True)
        delivery = DeliverySettings.objects.create(ack_minutes=40)
        policy = SlaPolicy.objects.create(severity='high', acknowledge_minutes=1, investigate_minutes=2, resolve_minutes=3)
        client = Client.objects.create(name='Antiguo', code='antiguo')
        device = Device.objects.create(site=Site.objects.create(client=client, name='S', code='s'), name='FW')
        issue = OperationalIssue.objects.create(device=device, key='device:antiguo', title='x')
        OperationalIssue.objects.filter(pk=issue.pk).update(client=None)
        migration.assign(apps, None)
        migration.assign(apps, None)  # idempotente
        for row in (sla_row, delivery, policy):
            row.refresh_from_db()
            self.assertEqual(row.tenant, platform)
        issue.refresh_from_db()
        self.assertEqual(issue.client, client)
