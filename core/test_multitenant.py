"""Multiempresa: cada empresa ve solo sus clientes, sus usuarios y sus datos; lo de toda la instalación, solo la plataforma."""
import time

from django.contrib.auth import get_user_model
from django.contrib.auth.models import Permission
from django.test import TestCase, override_settings
from django.urls import reverse

from . import tenancy
from .models import (Client, EndpointAgent, Incident, ManualBlock, OperationalIssue, StaffAccess, Tenant)

PERMS = ('manage_security', 'manage_operations', 'manage_connections', 'manage_recovery', 'change_client', 'add_client',
         'add_incident', 'change_incident')


@override_settings(SECURE_SSL_REDIRECT=False, SOC_MFA_REQUIRED=False)
class MultiTenantTests(TestCase):
    def setUp(self):
        self.platform = Tenant.objects.get(is_platform=True)
        self.acme = Tenant.objects.create(name='Acme Ciberseguridad', slug='acme')
        self.client_a = Client.objects.create(name='Talleres Ejemplo', code='talleres')  # de la plataforma
        self.client_b = Client.objects.create(name='Clinica Beta', code='clinica-beta', tenant=self.acme)
        self.incident_a = Incident.objects.create(client=self.client_a, title='Incidencia de Talleres', description='x')
        self.incident_b = Incident.objects.create(client=self.client_b, title='Incidencia de Clinica', description='x')
        self.platform_manager = self.make('plataforma', self.platform)
        self.acme_manager = self.make('gestor-acme', self.acme)

    def make(self, name, tenant, all_clients=True, role='manager', clients=()):
        user = get_user_model().objects.create_user(name, email=f'{name}@example.test')
        access = StaffAccess.objects.create(user=user, role=role, all_clients=all_clients, tenant=tenant)
        access.clients.set(clients)
        user.user_permissions.add(*Permission.objects.filter(codename__in=PERMS))
        return user

    def login(self, user):
        self.client.force_login(user)
        session = self.client.session
        session.update({'soc_mfa_user': user.pk, 'soc_mfa_at': time.time()})
        session.save()

    def test_scope_is_the_tenant_clients(self):
        self.assertEqual(tenancy.scope_ids(self.acme_manager.soc_access), [self.client_b.pk])
        self.assertEqual(tenancy.scope_ids(self.platform_manager.soc_access), [self.client_a.pk])
        # Un usuario limitado al que se asignara por error un cliente de otra empresa no lo ve.
        limited = self.make('limitado-acme', self.acme, all_clients=False, role='operator', clients=[self.client_a, self.client_b])
        self.assertEqual(tenancy.scope_ids(limited.soc_access), [self.client_b.pk])
        self.assertTrue(tenancy.platform_access(self.platform_manager))
        self.assertFalse(tenancy.platform_access(self.acme_manager))
        self.assertTrue(tenancy.tenant_wide(self.acme_manager))

    def test_a_tenant_sees_only_its_clients_and_cases(self):
        self.login(self.acme_manager)
        clients = self.client.get(reverse('client_list'))
        self.assertContains(clients, 'Clinica Beta')
        self.assertNotContains(clients, 'Talleres Ejemplo')
        self.assertEqual(self.client.get(reverse('client_detail', args=[self.client_a.pk])).status_code, 404)
        incidents = self.client.get(reverse('incident_list'))
        self.assertContains(incidents, 'Incidencia de Clinica')
        self.assertNotContains(incidents, 'Incidencia de Talleres')
        self.assertEqual(self.client.get(reverse('incident_detail', args=[self.incident_a.pk])).status_code, 404)
        self.assertNotContains(self.client.get(reverse('dashboard')), 'Talleres Ejemplo')

    def test_the_platform_does_not_see_other_tenants_clients(self):
        self.login(self.platform_manager)
        clients = self.client.get(reverse('client_list'))
        self.assertContains(clients, 'Talleres Ejemplo')
        self.assertNotContains(clients, 'Clinica Beta')

    def test_installation_pages_are_only_for_the_platform(self):
        self.login(self.acme_manager)
        for name in ('recovery', 'tenants', 'soc_reputation'):
            with self.subTest(page=name):
                self.assertEqual(self.client.get(reverse(name)).status_code, 403)
        # Fase 2: marca, correo, WhatsApp y auditoría son de cada empresa (test_multitenant_independence.py).
        for name in ('mail_settings', 'audit_log', 'company_settings', 'whatsapp_settings', 'sla_settings', 'delivery_settings'):
            with self.subTest(page=name):
                self.assertEqual(self.client.get(reverse(name)).status_code, 200)
        self.assertEqual(self.client.get('/admin/').status_code, 403)
        self.login(self.platform_manager)
        for name in ('mail_settings', 'tenants', 'company_settings', 'sla_settings'):
            with self.subTest(page=name):
                self.assertEqual(self.client.get(reverse(name)).status_code, 200)

    def test_rows_without_client_are_only_for_the_platform(self):
        OperationalIssue.objects.create(key='plataforma:prueba', title='Fallo de la plataforma de prueba', details='x')
        from datetime import timedelta
        from django.utils import timezone
        ManualBlock.objects.create(client=None, network='203.0.113.10/32', reason='para todos', created_by=self.platform_manager,
                                   expires_at=timezone.now() + timedelta(days=1))
        from .scope import customer_scope, platform_scope
        token, flag = customer_scope.set([self.client_b.pk]), platform_scope.set(False)
        try:
            self.assertFalse(OperationalIssue.objects.filter(key='plataforma:prueba').exists())
            self.assertFalse(ManualBlock.objects.exists())
        finally:
            platform_scope.reset(flag)
            customer_scope.reset(token)
        token, flag = customer_scope.set([self.client_a.pk]), platform_scope.set(True)
        try:
            self.assertTrue(OperationalIssue.objects.filter(key='plataforma:prueba').exists())
            self.assertTrue(ManualBlock.objects.exists())
            self.assertFalse(Client.objects.filter(pk=self.client_b.pk).exists())  # la plataforma tampoco ve otra empresa
        finally:
            platform_scope.reset(flag)
            customer_scope.reset(token)

    def test_staff_management_stays_inside_the_tenant(self):
        acme_user = self.make('analista-acme', self.acme, all_clients=False, role='operator', clients=[self.client_b])
        platform_user = self.make('analista-plataforma', self.platform, all_clients=False, role='operator', clients=[self.client_a])
        self.login(self.acme_manager)
        page = self.client.get(reverse('staff'))
        self.assertContains(page, 'analista-acme')
        self.assertNotContains(page, 'analista-plataforma')
        self.assertNotContains(page, 'name="tenant"')
        self.assertEqual(self.client.get(reverse('staff_edit', args=[platform_user.pk])).status_code, 404)
        response = self.client.post(reverse('staff'), {'username': 'nuevo-acme', 'email': 'nuevo@acme.test', 'role': 'operator',
                                                       'clients': [self.client_a.pk], 'active': True})
        self.assertEqual(response.status_code, 200)  # Talleres no es elegible: no es de su empresa
        self.assertFalse(get_user_model().objects.filter(username='nuevo-acme').exists())
        self.client.post(reverse('staff'), {'username': 'nuevo-acme', 'email': 'nuevo@acme.test', 'role': 'operator',
                                            'clients': [self.client_b.pk], 'active': True})
        self.assertEqual(get_user_model().objects.get(username='nuevo-acme').soc_access.tenant, self.acme)
        self.assertEqual(self.client.post(reverse('mfa_reset', args=[platform_user.pk]),
                                          {'username': platform_user.username}).status_code, 403)
        self.assertTrue(acme_user.pk)

    def test_the_platform_creates_the_first_manager_of_a_tenant(self):
        self.login(self.platform_manager)
        page = self.client.get(reverse('staff'))
        self.assertContains(page, 'name="tenant"')
        self.client.post(reverse('staff'), {'username': 'admin-acme', 'email': 'admin@acme.test', 'role': 'manager',
                                            'all_clients': 'on', 'tenant': self.acme.pk, 'active': True})
        access = get_user_model().objects.get(username='admin-acme').soc_access
        self.assertEqual((access.tenant, access.all_clients), (self.acme, True))
        self.assertEqual(tenancy.scope_ids(access), [self.client_b.pk])

    def test_case_owners_are_people_of_the_client_tenant(self):
        from .forms import IncidentForm
        form = IncidentForm(initial={'client': self.client_b.pk})
        owners = set(form.fields['owner'].queryset.values_list('username', flat=True))
        self.assertIn('gestor-acme', owners)
        self.assertNotIn('plataforma', owners)

    def test_new_clients_belong_to_the_creator_tenant_and_codes_are_unique_across_tenants(self):
        self.login(self.acme_manager)
        response = self.client.post(reverse('client_new'), {'name': 'Otra', 'code': 'talleres', 'contact_email': 'a@b.test',
                                                            'creation_token': self.client.session.get('onboarding_tokens', {})
                                                            .get('client:new', {}).get('token', '')})
        self.assertIn(response.status_code, (200, 302))
        self.assertEqual(Client._base_manager.filter(code='talleres').count(), 1)
        page = self.client.get(reverse('client_new'))
        token = self.client.session['onboarding_tokens']['client:new']['token']
        self.client.post(reverse('client_new'), {'name': 'Farmacia Gamma', 'code': '', 'contact_email': 'g@g.test',
                                                 'creation_token': token})
        self.assertEqual(Client._base_manager.get(name='Farmacia Gamma').tenant, self.acme)
        self.assertTrue(page.status_code == 200)

    def test_a_deactivated_tenant_cannot_enter(self):
        self.acme.active = False
        self.acme.save()
        self.login(self.acme_manager)
        self.assertEqual(self.client.get(reverse('dashboard')).status_code, 403)

    def test_wazuh_general_and_pending_agents_are_for_the_platform(self):
        from .wazuh_sso import global_access, visible_clients
        self.assertFalse(global_access(self.acme_manager))
        self.assertTrue(global_access(self.platform_manager))
        self.assertEqual(list(visible_clients(self.acme_manager.soc_access)), [self.client_b])
        EndpointAgent._base_manager.create(agent_id='501', name='PC-SIN-ASIGNAR')
        self.login(self.acme_manager)
        page = self.client.get(reverse('endpoints'))
        self.assertNotContains(page, 'PC-SIN-ASIGNAR')
        agent = EndpointAgent._base_manager.get(agent_id='501')
        self.client.post(reverse('endpoints'), {'action': 'assign', 'agent': agent.pk, 'client': self.client_b.pk})
        agent.refresh_from_db()
        self.assertEqual(agent.status, 'pending')  # no declara ningún cliente de la empresa: solo lo asigna la plataforma

    def test_tenants_page(self):
        self.login(self.platform_manager)
        self.client.post(reverse('tenants'), {'action': 'create', 'name': 'Gamma Seguridad', 'slug': 'gamma'})
        gamma = Tenant.objects.get(slug='gamma')
        self.assertTrue(gamma.active)
        self.client.post(reverse('tenants'), {'action': 'deactivate', 'tenant': gamma.pk})
        gamma.refresh_from_db()
        self.assertFalse(gamma.active)
        self.assertEqual(self.client.post(reverse('tenants'), {'action': 'deactivate', 'tenant': self.platform.pk}).status_code, 403)
        page = self.client.get(reverse('tenants'))
        self.assertContains(page, 'Acme Ciberseguridad')


class MigrationTests(TestCase):
    def test_existing_clients_and_users_go_to_the_platform_tenant(self):
        import importlib
        from django.apps import apps
        migration = importlib.import_module('core.migrations.0102_multiempresa')
        platform = Tenant.objects.get(is_platform=True)
        client = Client.objects.create(name='Antiguo', code='antiguo')
        Client.objects.filter(pk=client.pk).update(tenant=platform)
        migration.create_platform_tenant(apps, None)  # idempotente: no crea otra plataforma
        migration.assign_platform_tenant(apps, None)
        self.assertEqual(Tenant.objects.filter(is_platform=True).count(), 1)
        self.assertEqual(Client.objects.get(pk=client.pk).tenant, platform)
