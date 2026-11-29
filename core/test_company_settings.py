"""Ajustes de la empresa: marca en todas las superficies, logos seguros y claves de servicios con respaldo del entorno."""
import io
import os
import time
from unittest import mock

from cryptography.fernet import Fernet
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Permission
from django.core.files.uploadedfile import SimpleUploadedFile
from django.template import Context, Template
from django.test import TestCase, override_settings
from django.urls import reverse
from PIL import Image

from . import branding, chat_alerts, integration_settings
from .models import AuditEvent, Client, CompanySettings, IntegrationSetting, StaffAccess

KEY = Fernet.generate_key().decode()


def png(size=(200, 80), color=(10, 20, 200, 255), fmt='PNG', meta=False):
    out = io.BytesIO()
    image = Image.new('RGBA' if fmt == 'PNG' else 'RGB', size, color if fmt == 'PNG' else color[:3])
    kwargs = {}
    if meta and fmt == 'PNG':
        from PIL.PngImagePlugin import PngInfo
        info = PngInfo()
        info.add_text('Comment', 'dato oculto')
        kwargs['pnginfo'] = info
    image.save(out, format=fmt, **kwargs)
    return out.getvalue()


@override_settings(SECURE_SSL_REDIRECT=False, SOC_MFA_REQUIRED=False, SOC_PUBLIC_ORIGIN='https://soc.acme.test')
class CompanySettingsTests(TestCase):
    def setUp(self):
        branding.invalidate()
        self.addCleanup(branding.invalidate)
        patcher = mock.patch.dict(os.environ, {'SOC_PORTAL_MAIL_KEY': KEY})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.url = reverse('company_settings')

    def login(self, perms=('manage_connections',), all_clients=True, mfa_age=0, role='manager', client=None):
        user = get_user_model().objects.create_user(role + str(time.time_ns()))
        access = StaffAccess.objects.create(user=user, role=role, all_clients=all_clients)
        if client:
            access.clients.add(client)
        for codename in perms:
            user.user_permissions.add(Permission.objects.get(codename=codename))
        self.client.force_login(user)
        session = self.client.session
        session.update({'soc_mfa_user': user.pk, 'soc_mfa_at': time.time() - mfa_age})
        session.save()
        return user

    def brand_post(self, **extra):
        data = {'action': 'brand', 'name': 'Acme Ciberseguridad', 'short_name': 'Acme', 'product_name': 'SOC Acme',
                'support_email': 'soporte@acme.test', 'support_phone': '+34 900 000 000', 'website': 'https://acme.test',
                'legal_footer': 'Acme Seguridad S.L. · B00000000', 'primary_color': '#123456'}
        data.update(extra)
        return self.client.post(self.url, data)

    def test_defaults_are_the_ib_red_brand(self):
        out = Template("{% brand 'name' %}|{% brand 'short_name' %}|{% brand 'product_name' %}|{% brand 'support_email' %}|"
                       "{% brand_logo 'dark' %}").render(Context())
        self.assertEqual(out, 'ib-red empresas|ib-red|Centro SOC|noc@ibred.es|/static/brand/ibred-empresas-white.png')
        self.login()
        page = self.client.get(reverse('dashboard'))
        self.assertContains(page, '<title>')
        self.assertContains(page, 'ib-red empresas')
        self.assertContains(page, ':root{--brand:#0B612D;--brand-dark:#063B2B}')

    def test_brand_applies_to_panel_emails_pdf_and_chat(self):
        self.login()
        self.brand_post(logo_light_file=SimpleUploadedFile('logo.png', png(meta=True), content_type='image/png'))
        row = CompanySettings.objects.get()
        self.assertEqual((row.name, row.product_name, row.primary_color), ('Acme Ciberseguridad', 'SOC Acme', '#123456'))
        self.assertNotIn(b'dato oculto', bytes(row.logo_light))  # re-codificado, sin metadatos
        page = self.client.get(reverse('dashboard'))
        self.assertContains(page, 'Acme Ciberseguridad')
        self.assertContains(page, ':root{--brand:#123456;--brand-dark:#081727;--brand-hover:')
        self.assertNotContains(page, 'ib-red empresas')
        self.assertIn('SOC Acme', chat_alerts.footer())
        self.assertIn('Acme', chat_alerts.footer())
        self.assertTrue(branding.logo_url('light', absolute=True).startswith('https://soc.acme.test/marca/logo/light.png?v='))
        # PDF: el logo propio, con su proporción (200 x 80 → 40 x 16 mm)
        from reportlab.lib.units import mm
        image = branding.pdf_logo()
        self.assertAlmostEqual(image.drawWidth / mm, 40, places=1)
        self.assertAlmostEqual(image.drawHeight / mm, 16, places=1)
        # Correo: remitente con la marca
        import json
        from .mail_delivery import encrypt_sendgrid_key, send_via_sendgrid
        from .models import MailSettings
        config = MailSettings(region='eu', from_email='soc@acme.test', encrypted_api_key=encrypt_sendgrid_key('SG.k'))
        response = mock.MagicMock(status=202, headers={'X-Message-Id': 'm'})
        opener = mock.MagicMock()
        opener.open.return_value.__enter__.return_value = response
        with mock.patch('core.mail_delivery.request.build_opener', return_value=opener):
            send_via_sendgrid(config, 'cliente@a.test', 'Asunto', 'Texto', '<p>HTML</p>')
        payload = json.loads(opener.open.call_args.args[0].data)
        self.assertEqual(payload['from']['name'], 'Acme Ciberseguridad · SOC Acme')
        self.assertTrue(AuditEvent.objects.filter(action='company.brand').exists())

    def test_logo_rules(self):
        self.login()
        svg = SimpleUploadedFile('logo.svg', b'<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>',
                                 content_type='image/svg+xml')
        response = self.brand_post(logo_dark_file=svg)
        self.assertContains(response, 'No se reconoce la imagen')
        response = self.brand_post(logo_dark_file=SimpleUploadedFile('big.png', png(size=(3000, 50)), content_type='image/png'))
        self.assertContains(response, 'entre 16 y 2000')
        response = self.brand_post(logo_dark_file=SimpleUploadedFile('a.gif', b'GIF89a' + b'\x00' * 30, content_type='image/gif'))
        self.assertContains(response, 'No se reconoce')
        self.assertFalse(CompanySettings.objects.exists())
        self.brand_post(logo_dark_file=SimpleUploadedFile('l.jpg', png(fmt='JPEG'), content_type='image/jpeg'))
        self.assertTrue(bytes(CompanySettings.objects.get().logo_dark).startswith(b'\x89PNG'))

    def test_logo_is_public_and_served_safely(self):
        self.login()
        self.brand_post(logo_dark_file=SimpleUploadedFile('l.png', png(), content_type='image/png'))
        self.client.logout()
        response = self.client.get(reverse('brand_logo', args=['dark']))
        self.assertEqual((response.status_code, response['Content-Type'], response['X-Content-Type-Options']),
                         (200, 'image/png', 'nosniff'))
        self.assertEqual(self.client.get('/marca/logo/otro.png').status_code, 404)
        company = Client.objects.create(name='Empresa A', code='a')
        self.login(perms=(), all_clients=False, role='customer', client=company)
        self.assertEqual(self.client.get(reverse('brand_logo', args=['dark'])).status_code, 200)
        self.assertEqual(self.client.get(reverse('brand_logo', args=['light'])).status_code, 200)  # el de ib-red

    def test_removing_a_logo_goes_back_to_ib_red(self):
        self.login()
        self.brand_post(logo_dark_file=SimpleUploadedFile('l.png', png(), content_type='image/png'))
        self.assertIn('dark', branding.get().custom_logos)
        self.brand_post(remove_dark='on')
        self.assertEqual(branding.logo_url('dark'), '/static/brand/ibred-empresas-white.png')

    def test_only_global_managers_with_a_recent_mfa(self):
        self.login(all_clients=False)
        self.assertEqual(self.client.get(self.url).status_code, 403)
        self.login(perms=())
        self.assertEqual(self.client.get(self.url).status_code, 403)
        self.login(mfa_age=3600)
        response = self.brand_post()
        self.assertEqual(response.status_code, 302)
        self.assertFalse(CompanySettings.objects.exists())  # a confirmar el código, sin guardar

    def test_invalid_values_are_rejected(self):
        self.login()
        self.assertContains(self.brand_post(primary_color='red'), '#RRGGBB')
        self.assertContains(self.brand_post(name='<script>'), 'Sin los caracteres')
        self.assertFalse(CompanySettings.objects.exists())


@override_settings(SECURE_SSL_REDIRECT=False, SOC_MFA_REQUIRED=False)
class IntegrationSettingsTests(TestCase):
    def setUp(self):
        patcher = mock.patch.dict(os.environ, {'SOC_PORTAL_MAIL_KEY': KEY, 'SOC_PORTAL_NVD_KEY': 'clave-del-entorno'})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.url = reverse('company_settings')
        user = get_user_model().objects.create_user('gestor')
        StaffAccess.objects.create(user=user, role='manager', all_clients=True)
        user.user_permissions.add(Permission.objects.get(codename='manage_connections'))
        self.client.force_login(user)
        session = self.client.session
        session.update({'soc_mfa_user': user.pk, 'soc_mfa_at': time.time()})
        session.save()

    def test_panel_value_wins_and_clearing_goes_back_to_the_environment(self):
        self.assertEqual(integration_settings.value('SOC_PORTAL_NVD_KEY'), 'clave-del-entorno')
        self.client.post(self.url, {'action': 'integration_save', 'name': 'SOC_PORTAL_NVD_KEY', 'value': 'clave-del-panel-123'})
        row = IntegrationSetting.objects.get()
        self.assertNotIn('clave-del-panel', row.encrypted_value)
        self.assertEqual(integration_settings.value('SOC_PORTAL_NVD_KEY'), 'clave-del-panel-123')
        page = self.client.get(self.url)
        self.assertContains(page, 'En el panel')
        self.assertNotContains(page, 'clave-del-panel-123')
        self.assertNotContains(page, 'clave-del-entorno')
        self.assertNotIn('clave-del-panel', str(list(AuditEvent.objects.values_list('details', flat=True))))
        self.client.post(self.url, {'action': 'integration_clear', 'name': 'SOC_PORTAL_NVD_KEY'})
        self.assertEqual(integration_settings.value('SOC_PORTAL_NVD_KEY'), 'clave-del-entorno')

    def test_telegram_token_from_the_panel_is_used_by_the_bot(self):
        token = '123456789:AAbbCCddEEffGGhhIIjjKKllMMnnOOppQQr'
        self.client.post(self.url, {'action': 'integration_save', 'name': 'SOC_PORTAL_TELEGRAM_BOT_TOKEN', 'value': token})
        self.assertEqual(chat_alerts.bot_token(), token)
        self.assertTrue(chat_alerts.telegram_ready())

    def test_formats_and_unknown_names_are_rejected(self):
        response = self.client.post(self.url, {'action': 'integration_save', 'name': 'SOC_PORTAL_TELEGRAM_BOT_TOKEN',
                                               'value': 'no-es-un-token'}, follow=True)
        self.assertContains(response, 'formato no válido')
        self.assertFalse(IntegrationSetting.objects.exists())
        response = self.client.post(self.url, {'action': 'integration_save', 'name': 'SOC_PORTAL_SECRET_KEY', 'value': 'x'})
        self.assertEqual(response.status_code, 403)
        with self.assertRaises(KeyError):
            integration_settings.value('SOC_PORTAL_SECRET_KEY')
