"""Multiempresa, fase 2: cada empresa es independiente (marca, claves, correo, WhatsApp, Telegram, dominio, avisos
internos y auditoría). Nada de una empresa aparece en otra ni sale con lo de otra."""
import os
import time
from unittest import mock

from cryptography.fernet import Fernet

from django.contrib.auth import get_user_model
from django.contrib.auth.models import Permission
from django.test import TestCase, override_settings
from django.urls import reverse

from . import branding, integration_settings, tenancy
from .models import (AuditEvent, Client, CompanySettings, CustomerRequest, IntegrationSetting, MailSettings,
                     RecoverySettings, StaffAccess, Tenant, WhatsAppSettings)

PERMS = ('manage_security', 'manage_operations', 'manage_connections', 'change_client', 'add_client')
TOKEN = '123456:' + 'A' * 35
KEY = Fernet.generate_key().decode()


@override_settings(SECURE_SSL_REDIRECT=False, SOC_MFA_REQUIRED=False, SOC_PUBLIC_ORIGIN='https://soc.plataforma.test',
                   ALLOWED_HOSTS=['testserver', 'soc.plataforma.test', 'soc.acme.test'])
class TenantIndependenceTests(TestCase):
    def setUp(self):
        branding.invalidate()
        patcher = mock.patch.dict(os.environ, {'SOC_PORTAL_MAIL_KEY': KEY})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.platform = Tenant.objects.get(is_platform=True)
        self.acme = Tenant.objects.create(name='Acme Ciberseguridad', slug='acme', operational_email='noc@acme.test')
        self.client_a = Client.objects.create(name='Talleres Ejemplo', code='talleres')
        self.client_b = Client.objects.create(name='Clinica Beta', code='clinica-beta', tenant=self.acme)
        self.platform_manager = self.make('plataforma', self.platform)
        self.acme_manager = self.make('gestor-acme', self.acme)

    def tearDown(self):
        branding.invalidate()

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

    # --- Marca -----------------------------------------------------------------------------------------------------

    def test_a_tenant_without_brand_gets_a_neutral_one_never_the_platform_brand(self):
        CompanySettings.objects.create(tenant=self.platform, name='Plataforma SOC', short_name='Plataforma')
        with tenancy.using(self.acme):
            brand = branding.get()
            self.assertEqual((brand.name, brand.primary_color, brand.neutral), ('Acme Ciberseguridad', branding.NEUTRAL_COLOR, True))
            self.assertEqual(brand.support_email, 'noc@acme.test')
            self.assertIn('neutral-color.png', branding.logo_url('light'))
        with tenancy.using(self.platform):
            self.assertEqual(branding.get().name, 'Plataforma SOC')
        self.login(self.acme_manager)
        page = self.client.get(reverse('dashboard'))
        self.assertContains(page, 'Acme Ciberseguridad')
        self.assertNotContains(page, 'Plataforma SOC')

    def test_each_tenant_saves_its_own_brand(self):
        self.login(self.acme_manager)
        response = self.client.post(reverse('company_settings'), {
            'action': 'brand', 'name': 'Acme SOC', 'short_name': 'Acme', 'product_name': 'Vigilancia Acme',
            'support_email': 'soporte@acme.test', 'primary_color': '#123456'})
        self.assertRedirects(response, reverse('company_settings'), fetch_redirect_response=False)
        row = CompanySettings.objects.get(tenant=self.acme)
        self.assertEqual(row.name, 'Acme SOC')
        self.assertEqual(CompanySettings.objects.count(), 1)  # la plataforma sigue con la suya (la predeterminada)
        with tenancy.using(self.platform):
            self.assertEqual(branding.get().name, branding.DEFAULTS['name'])
        with tenancy.using(self.acme):
            self.assertEqual(branding.get().product_name, 'Vigilancia Acme')
        self.assertEqual(AuditEvent.objects.filter(action='company.brand').get().tenant, self.acme)

    def test_tenant_logo_route(self):
        self.assertEqual(self.client.get(reverse('tenant_brand_logo', args=['acme', 'light'])).status_code, 200)
        self.assertEqual(self.client.get(reverse('tenant_brand_logo', args=['no-existe', 'light'])).status_code, 404)
        self.assertEqual(self.client.get(reverse('tenant_brand_logo', args=[self.platform.slug, 'light'])).status_code, 404)

    def test_the_login_page_of_a_tenant_domain_shows_its_brand(self):
        self.acme.public_origin = 'https://soc.acme.test'
        self.acme.save()
        page = self.client.get(reverse('login'), HTTP_HOST='soc.acme.test')
        self.assertContains(page, 'Acme Ciberseguridad')
        other = self.client.get(reverse('login'), HTTP_HOST='soc.plataforma.test')
        self.assertNotContains(other, 'Acme Ciberseguridad')

    # --- Claves de servicios ---------------------------------------------------------------------------------------

    def test_telegram_bot_is_per_tenant_and_installation_keys_are_platform_only(self):
        self.login(self.acme_manager)
        page = self.client.get(reverse('company_settings'))
        self.assertContains(page, 'SOC_PORTAL_TELEGRAM_BOT_TOKEN')
        self.assertNotContains(page, 'SOC_PORTAL_QFEEDS_KEY')
        self.assertEqual(self.client.post(reverse('company_settings'), {'action': 'integration_save', 'name': 'SOC_PORTAL_QFEEDS_KEY',
                                                                        'value': 'x'}).status_code, 403)
        self.client.post(reverse('company_settings'), {'action': 'integration_save', 'name': 'SOC_PORTAL_TELEGRAM_BOT_TOKEN',
                                                       'value': TOKEN})
        self.assertEqual(IntegrationSetting.objects.get(name='SOC_PORTAL_TELEGRAM_BOT_TOKEN').tenant, self.acme)
        with mock.patch.dict('os.environ', {'SOC_PORTAL_TELEGRAM_BOT_TOKEN': '999999:' + 'B' * 35}):
            self.assertEqual(integration_settings.value('SOC_PORTAL_TELEGRAM_BOT_TOKEN', tenant=self.acme), TOKEN)
            self.assertEqual(integration_settings.value('SOC_PORTAL_TELEGRAM_BOT_TOKEN', tenant=self.platform), '999999:' + 'B' * 35)
            gamma = Tenant.objects.create(name='Gamma', slug='gamma')
            self.assertEqual(integration_settings.value('SOC_PORTAL_TELEGRAM_BOT_TOKEN', tenant=gamma), '')  # nunca el de la plataforma
        from .chat_alerts import bot_token
        with tenancy.for_client(self.client_b):
            self.assertEqual(bot_token(), TOKEN)
        with tenancy.for_client(self.client_a):
            self.assertNotEqual(bot_token(), TOKEN)

    def test_whatsapp_number_is_per_tenant(self):
        from . import chat_whatsapp
        WhatsAppSettings.objects.create(tenant=self.platform, phone_number_id='111', encrypted_token='x')
        with tenancy.for_client(self.client_a):
            self.assertEqual(chat_whatsapp.settings().phone_number_id, '111')
        with tenancy.for_client(self.client_b):
            self.assertIsNone(chat_whatsapp.settings())  # sin el suyo, nunca el de la plataforma
        self.login(self.acme_manager)
        self.assertEqual(self.client.get(reverse('whatsapp_settings')).status_code, 200)
        self.client.post(reverse('whatsapp_settings'), {'action': 'save', 'phone_number_id': '222222', 'token': 'EAAG' + 'x' * 40,
                                                        'template_name': 'aviso_urgente_soc', 'language': 'es',
                                                        'api_version': 'v21.0', 'service_name': 'Acme'})
        self.assertEqual(WhatsAppSettings.objects.get(tenant=self.acme).phone_number_id, '222222')
        self.assertEqual(WhatsAppSettings.objects.get(tenant=self.platform).phone_number_id, '111')

    # --- Correo ----------------------------------------------------------------------------------------------------

    def platform_mail(self):
        return MailSettings.objects.create(tenant=self.platform, from_email='soc@plataforma.test', encrypted_api_key='x',
                                           enabled=True, last_test_ok=True, report_copy_email='copia@plataforma.test',
                                           reply_to_email='respuestas@plataforma.test',
                                           public_reports_url='https://informes.plataforma.test', public_reports_verified=True)

    def test_a_tenant_without_sendgrid_borrows_the_platform_one_without_copy_and_with_its_reply_to(self):
        from .mail_delivery import send_customer_email
        self.platform_mail()
        with mock.patch('core.mail_delivery.send_via_sendgrid', return_value='id') as send:
            send_customer_email('cliente@beta.test', 'Asunto', 'texto', '<p>texto</p>', report_copy=True,
                                delivery_context={'client': self.client_b, 'kind': 'report'})
        kwargs = send.call_args.kwargs
        self.assertEqual((kwargs['copy_to'], kwargs['reply_to']), ('', 'noc@acme.test'))
        with mock.patch('core.mail_delivery.send_via_sendgrid', return_value='id') as send:
            send_customer_email('cliente@talleres.test', 'Asunto', 'texto', '<p>texto</p>', report_copy=True,
                                delivery_context={'client': self.client_a, 'kind': 'report'})
        self.assertEqual((send.call_args.kwargs['copy_to'], send.call_args.kwargs['reply_to']), ('copia@plataforma.test', None))

    def test_a_tenant_with_its_own_sendgrid_uses_it(self):
        from .mail_delivery import send_customer_email
        self.platform_mail()
        own = MailSettings.objects.create(tenant=self.acme, from_email='soc@acme.test', encrypted_api_key='y', enabled=True,
                                          last_test_ok=True, report_copy_email='copia@acme.test')
        with mock.patch('core.mail_delivery.send_via_sendgrid', return_value='id') as send:
            send_customer_email('cliente@beta.test', 'Asunto', 'texto', '<p>texto</p>', report_copy=True,
                                delivery_context={'client': self.client_b, 'kind': 'report'})
        self.assertEqual(send.call_args.args[0].pk, own.pk)
        self.assertEqual(send.call_args.kwargs['copy_to'], 'copia@acme.test')

    def test_the_mail_settings_page_is_per_tenant(self):
        self.platform_mail()
        self.login(self.acme_manager)
        page = self.client.get(reverse('mail_settings'))
        self.assertNotContains(page, 'soc@plataforma.test')
        self.assertContains(page, 'salen por la de la plataforma')

    def test_report_links_use_the_tenant_domain(self):
        self.platform_mail()
        self.assertEqual(tenancy.reports_base(self.acme), 'https://informes.plataforma.test')
        self.acme.public_origin = 'https://soc.acme.test'
        self.acme.save()
        self.assertEqual(tenancy.reports_base(self.acme), 'https://soc.acme.test')
        self.assertEqual(tenancy.reports_base(self.platform), 'https://informes.plataforma.test')
        from .invitations import installation_origin, origin
        with tenancy.using(self.acme):
            self.assertEqual(origin(), 'https://soc.acme.test')
            self.assertEqual(installation_origin(), 'https://soc.plataforma.test')  # VPN, listas y relé: el servidor

    # --- Avisos internos -------------------------------------------------------------------------------------------

    def test_internal_notices_go_to_each_tenant_operations_mailbox(self):
        from . import customer_requests
        RecoverySettings.objects.update_or_create(pk=1, defaults={'notify_enabled': True, 'operational_email': 'noc@plataforma.test'})
        CustomerRequest.objects.create(client=self.client_a, kind='question', subject='Duda de Talleres')
        CustomerRequest.objects.create(client=self.client_b, kind='question', subject='Duda de Clinica')
        with mock.patch('core.mail_delivery.send_customer_email', return_value='x') as send:
            self.assertEqual(customer_requests.notify_soc(), 2)
        sent = {call.args[0]: call.args[2] for call in send.call_args_list}
        self.assertIn('Duda de Clinica', sent['noc@acme.test'])
        self.assertNotIn('Duda de Talleres', sent['noc@acme.test'])
        self.assertIn('Duda de Talleres', sent['noc@plataforma.test'])
        self.assertNotIn('Duda de Clinica', sent['noc@plataforma.test'])

    # --- Auditoría -------------------------------------------------------------------------------------------------

    def test_each_tenant_sees_only_its_audit(self):
        from .security import audit
        audit('prueba.acme', None, user=self.acme_manager)
        audit('prueba.plataforma', None, user=self.platform_manager)
        self.login(self.acme_manager)
        page = self.client.get(reverse('audit_log'))
        self.assertContains(page, 'prueba.acme')
        self.assertNotContains(page, 'prueba.plataforma')
        self.assertNotContains(page, 'Ancla externa')
        self.login(self.platform_manager)
        page = self.client.get(reverse('audit_log'))
        self.assertContains(page, 'prueba.acme')
        self.assertContains(page, 'prueba.plataforma')

    # --- Empresas --------------------------------------------------------------------------------------------------

    def test_the_platform_sets_the_domain_and_operations_mailbox_of_a_tenant(self):
        self.login(self.platform_manager)
        prefix = f't{self.acme.pk}'
        self.client.post(reverse('tenants'), {'action': 'settings', 'tenant': self.acme.pk,
                                              f'{prefix}-public_origin': 'http://soc.acme.test',
                                              f'{prefix}-operational_email': 'noc@acme.test'})
        self.acme.refresh_from_db()
        self.assertEqual(self.acme.public_origin, '')  # sin HTTPS no se acepta
        self.client.post(reverse('tenants'), {'action': 'settings', 'tenant': self.acme.pk,
                                              f'{prefix}-public_origin': 'https://soc.plataforma.test',
                                              f'{prefix}-operational_email': 'noc@acme.test'})
        self.acme.refresh_from_db()
        self.assertEqual(self.acme.public_origin, '')  # el de la instalación no es un dominio propio
        self.client.post(reverse('tenants'), {'action': 'settings', 'tenant': self.acme.pk,
                                              f'{prefix}-public_origin': 'https://soc.acme.test',
                                              f'{prefix}-operational_email': 'avisos@acme.test'})
        self.acme.refresh_from_db()
        self.assertEqual((self.acme.public_origin, self.acme.operational_email), ('https://soc.acme.test', 'avisos@acme.test'))
        gamma = Tenant.objects.create(name='Gamma', slug='gamma')
        self.client.post(reverse('tenants'), {'action': 'settings', 'tenant': gamma.pk,
                                              f't{gamma.pk}-public_origin': 'https://soc.acme.test',
                                              f't{gamma.pk}-operational_email': ''})
        gamma.refresh_from_db()
        self.assertEqual(gamma.public_origin, '')  # dos empresas no comparten dominio
        self.login(self.acme_manager)
        self.assertEqual(self.client.post(reverse('tenants'), {'action': 'settings', 'tenant': self.acme.pk}).status_code, 403)

    def test_a_tenant_manager_changes_its_operations_mailbox(self):
        self.login(self.acme_manager)
        self.client.post(reverse('company_settings'), {'action': 'operational', 'operational_email': 'turno@acme.test'})
        self.acme.refresh_from_db()
        self.assertEqual(self.acme.operational_email, 'turno@acme.test')
        self.platform.refresh_from_db()
        self.assertEqual(self.platform.operational_email, '')

    def test_the_platform_operations_mailbox_falls_back_to_recovery_settings(self):
        RecoverySettings.objects.update_or_create(pk=1, defaults={'notify_enabled': True, 'operational_email': 'noc@plataforma.test'})
        self.assertEqual(tenancy.operational_email(None), 'noc@plataforma.test')
        self.platform.operational_email = 'turno@plataforma.test'
        self.platform.save()
        self.assertEqual(tenancy.operational_email(None), 'turno@plataforma.test')
        self.assertEqual(tenancy.operational_email(self.acme), 'noc@acme.test')


class Phase2MigrationTests(TestCase):
    def test_existing_settings_and_audit_go_to_the_platform(self):
        import importlib
        from django.apps import apps
        migration = importlib.import_module('core.migrations.0103_multiempresa_fase2')
        platform = Tenant.objects.get(is_platform=True)
        brand = CompanySettings.objects.create(name='Antigua')
        mail = MailSettings.objects.create(from_email='soc@antigua.test')
        whatsapp = WhatsAppSettings.objects.create(phone_number_id='123456')
        event = AuditEvent.objects.create(actor_name='system', action='prueba', digest='x' * 64)
        migration.assign_platform(apps, None)
        migration.assign_platform(apps, None)  # idempotente
        for row in (brand, mail, whatsapp, event):
            row.refresh_from_db()
            self.assertEqual(row.tenant, platform)
        with tenancy.using(None):
            self.assertEqual(tenancy.own_row(CompanySettings).pk, brand.pk)
