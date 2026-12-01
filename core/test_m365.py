"""Microsoft 365 y Entra ID: alta por consentimiento, recogida con cursores y detecciones."""
import os
import time
import uuid
from datetime import timedelta, timezone as dt_timezone
from unittest import mock
from urllib.parse import parse_qs, urlsplit

from cryptography.fernet import Fernet
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Permission
from django.test import TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from . import m365
from .models import Client, Incident, M365App, M365Connection, M365Detection, StaffAccess, Tenant

PERMS = ('manage_operations', 'manage_connections', 'change_client', 'add_incident')
KEY = Fernet.generate_key().decode()
COUNTRIES = {'203.0.113.10': 'ES', '203.0.113.20': 'FR', '198.51.100.7': 'US', '192.0.2.5': 'NG'}


def stamp(value):
    return value.astimezone(dt_timezone.utc).strftime('%Y-%m-%dT%H:%M:%S')


class FakeMicrosoft:
    """Responde como Microsoft: token, suscripciones, listado paginado y contenidos."""

    def __init__(self, tenant_id, events, fail_blob=False, foreign_uri=False):
        self.tenant_id, self.events, self.fail_blob, self.foreign_uri = str(tenant_id), events, fail_blob, foreign_uri
        self.calls = []

    def __call__(self, method, url, token=None, form=None):
        self.calls.append((method, url))
        parts = urlsplit(url)
        if parts.hostname == 'login.microsoftonline.com':
            assert form['scope'] == 'https://manage.office.com/.default' and form['client_secret'] == 'secreto-de-prueba'
            return {'access_token': 'tok'}, {}
        assert token == 'tok'
        if parts.path.endswith('/subscriptions/start'):
            if 'Exchange' in parts.query:
                raise m365.M365Error('Microsoft respondió HTTP 400 (AF20024).')
            return {}, {}
        if parts.path.endswith('/subscriptions/content'):
            query = parse_qs(parts.query)
            kind = query['contentType'][0]
            if 'page' in query:
                return [{'contentUri': f'https://manage.office.com/api/v1.0/{self.tenant_id}/blob/{kind}/2'}], {}
            host = 'evil.example.test' if self.foreign_uri else 'manage.office.com'
            return ([{'contentUri': f'https://{host}/api/v1.0/{self.tenant_id}/blob/{kind}/1?start={query["startTime"][0]}&end={query["endTime"][0]}'}],
                    {'NextPageUri': url + '&page=2'})
        if '/blob/' in parts.path:
            if self.fail_blob:
                raise m365.M365Error('Microsoft respondió HTTP 500.')
            kind = parts.path.split('/blob/')[1].split('/')[0]
            if parts.path.endswith('/2'):
                return [], {}
            query = parse_qs(parts.query)
            start, end = query['start'][0], query['end'][0]
            return [e for e in self.events if e['_kind'] == kind and start <= e['CreationTime'] < end], {}
        raise AssertionError(url)


@override_settings(SECURE_SSL_REDIRECT=False, SOC_MFA_REQUIRED=False, SOC_PUBLIC_ORIGIN='https://soc.plataforma.test')
class M365Tests(TestCase):
    def setUp(self):
        patcher = mock.patch.dict(os.environ, {'SOC_PORTAL_MAIL_KEY': KEY})
        patcher.start()
        self.addCleanup(patcher.stop)
        country = mock.patch('core.m365.country_of', side_effect=lambda ip: COUNTRIES.get(ip, ''))
        country.start()
        self.addCleanup(country.stop)
        self.platform = Tenant.objects.get(is_platform=True)
        self.acme = Tenant.objects.create(name='Acme', slug='acme')
        self.client_a = Client.objects.create(name='Talleres Ejemplo', code='talleres')
        self.client_b = Client.objects.create(name='Clinica Beta', code='clinica', tenant=self.acme)
        self.admin = self.make('plataforma', self.platform)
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

    def app(self, tenant=None):
        from .chat_alerts import encrypt_target
        return M365App.objects.create(tenant=tenant or self.platform, client_id=str(uuid.uuid4()),
                                      encrypted_secret=encrypt_target('secreto-de-prueba'))

    def connected(self, client=None, assigned=None):
        connection = M365Connection.objects.create(client=client or self.client_a, ms_tenant_id=uuid.uuid4(), status='active',
                                                   assigned_at=assigned or timezone.now() - timedelta(hours=3))
        return connection

    # --- Aplicación y alta -----------------------------------------------------------------------------------------

    def test_each_tenant_saves_its_own_app(self):
        self.login(self.acme_manager)
        client_id = str(uuid.uuid4())
        self.client.post(reverse('m365_settings'), {'client_id': client_id, 'secret': 'secreto-de-acme'})
        app = M365App.objects.get(tenant=self.acme)
        self.assertEqual(app.client_id, client_id)
        self.assertNotIn('secreto-de-acme', app.encrypted_secret)
        self.assertNotContains(self.client.get(reverse('m365_settings')), 'secreto-de-acme')
        self.assertFalse(M365App.objects.filter(tenant=self.platform).exists())
        self.assertIsNone(m365.app_for(self.client_a))  # el cliente de la plataforma no usa la de Acme

    def test_consent_link_and_callback(self):
        app = self.app()
        self.login(self.admin)
        page = self.client.post(reverse('client_m365', args=[self.client_a.pk]), {'action': 'consent'})
        link = page.context['consent_link']
        query = parse_qs(urlsplit(link).query)
        self.assertEqual(query['client_id'], [app.client_id])
        self.assertEqual(query['redirect_uri'], ['https://soc.plataforma.test/m365/consentimiento/'])
        tenant_id = str(uuid.uuid4())
        self.client.logout()
        done = self.client.get(reverse('m365_consent'), {'tenant': tenant_id, 'admin_consent': 'True', 'state': query['state'][0]})
        self.assertContains(done, 'Aprobado')
        connection = M365Connection.objects.get(client=self.client_a)
        self.assertEqual((str(connection.ms_tenant_id), connection.status), (tenant_id, 'active'))
        again = self.client.get(reverse('m365_consent'), {'tenant': tenant_id, 'admin_consent': 'True', 'state': query['state'][0]})
        self.assertEqual(again.status_code, 400)  # un solo uso
        forged = self.client.get(reverse('m365_consent'), {'tenant': tenant_id, 'admin_consent': 'True', 'state': 'inventado'})
        self.assertEqual(forged.status_code, 400)

    def test_a_tenant_belongs_to_one_client(self):
        tenant_id = str(uuid.uuid4())
        self.login(self.admin)
        self.client.post(reverse('client_m365', args=[self.client_a.pk]), {'action': 'manual', 'ms_tenant_id': tenant_id})
        other = Client.objects.create(name='Otro', code='otro')
        self.client.post(reverse('client_m365', args=[other.pk]), {'action': 'manual', 'ms_tenant_id': tenant_id})
        self.assertEqual(M365Connection.objects.filter(ms_tenant_id=tenant_id).count(), 1)
        self.assertEqual(M365Connection.objects.get(ms_tenant_id=tenant_id).client, self.client_a)

    # --- Recogida y reglas -----------------------------------------------------------------------------------------

    def events(self, start):
        def at(minutes):
            return stamp(start + timedelta(minutes=minutes))

        def aad(minutes, operation, **extra):
            return {'_kind': 'Audit.AzureActiveDirectory', 'Id': str(uuid.uuid4()), 'CreationTime': at(minutes),
                    'Operation': operation, 'OrganizationId': self.tenant, **extra}

        def exo(minutes, operation, params, **extra):
            return {'_kind': 'Audit.Exchange', 'Id': str(uuid.uuid4()), 'CreationTime': at(minutes), 'Operation': operation,
                    'OrganizationId': self.tenant, 'UserId': 'ana@cliente.test', 'ClientIP': '203.0.113.10:51234',
                    'Parameters': [{'Name': k, 'Value': v} for k, v in params.items()], **extra}
        rows = [
            aad(1, 'UserLoggedIn', UserId='ana@cliente.test', ClientIP='203.0.113.10'),
            aad(5, 'UserLoggedIn', UserId='luis@cliente.test', ClientIP='203.0.113.20'),
            aad(30, 'UserLoggedIn', UserId='luis@cliente.test', ClientIP='198.51.100.7'),
            aad(40, 'Disable Strong Authentication.', UserId='admin@cliente.test', ClientIP='203.0.113.10',
                Target=[{'Type': 5, 'ID': 'luis@cliente.test'}]),
            aad(41, 'Add member to role.', UserId='admin@cliente.test',
                ModifiedProperties=[{'Name': 'Role.DisplayName', 'NewValue': '"Global Administrator"'}],
                Target=[{'Type': 5, 'ID': 'nuevo@cliente.test'}]),
            aad(42, 'Add member to role.', UserId='admin@cliente.test',
                ModifiedProperties=[{'Name': 'Role.DisplayName', 'NewValue': '"Directory Readers"'}]),
            aad(43, 'Consent to application.', UserId='ana@cliente.test', ObjectId='Aplicacion Sospechosa'),
            exo(50, 'New-InboxRule', {'Name': 'x', 'ForwardTo': 'fuera@externo.test'}),
            exo(51, 'Set-Mailbox', {'Identity': 'ana', 'ForwardingSmtpAddress': 'smtp:fuera@externo.test'}),
            exo(52, 'Set-Mailbox', {'Identity': 'ana', 'ForwardingSmtpAddress': '$null'}),
            exo(53, 'Add-MailboxPermission', {'Identity': 'direccion', 'User': 'ana', 'AccessRights': 'FullAccess'}),
            aad(54, 'UserLoggedIn', UserId='otro@ajeno.test', ClientIP='192.0.2.5', OrganizationId=str(uuid.uuid4())),
        ]
        rows += [aad(10 + i % 20, 'UserLoginFailed', UserId='pepe@cliente.test', ClientIP='192.0.2.5') for i in range(25)]
        rows.append(aad(-200, 'UserLoggedIn', UserId='antes@cliente.test', ClientIP='192.0.2.5'))  # antes del alta
        return rows

    def test_collection_and_rules(self):
        self.app()
        now = timezone.now().replace(minute=0, second=0, microsecond=0)
        start = now - timedelta(hours=2)
        connection = self.connected(assigned=start)
        self.tenant = str(connection.ms_tenant_id)
        events = self.events(start)
        fake = FakeMicrosoft(self.tenant, events)
        created = m365.collect(now=now, http=fake)
        kinds = sorted(M365Detection.objects.values_list('kind', flat=True))
        self.assertEqual(kinds, sorted(['foreign_login', 'foreign_login', 'impossible_travel', 'login_failures', 'mfa_removed',
                                        'admin_role', 'app_consent', 'mail_forwarding', 'mail_forwarding', 'mailbox_access']))
        self.assertEqual(created, 10)
        self.assertFalse(M365Detection.objects.filter(user__in=['otro@ajeno.test', 'antes@cliente.test']).exists())
        travel = M365Detection.objects.get(kind='impossible_travel')
        self.assertEqual((travel.user, travel.country, travel.details['from_country'], travel.severity),
                         ('luis@cliente.test', 'US', 'FR', 'high'))
        self.assertEqual(M365Detection.objects.get(kind='admin_role').details['role'], 'Global Administrator')
        connection.refresh_from_db()
        self.assertEqual(connection.status, 'active')
        self.assertTrue(all(c == (now - m365.LAG).isoformat() or c >= start.isoformat() for c in connection.cursors.values()))
        self.assertFalse(any('evil' in url for _, url in fake.calls))
        # Repetir las mismas ventanas no duplica nada.
        connection.cursors = {}
        connection.save()
        m365.collect(now=now, http=FakeMicrosoft(self.tenant, events))
        self.assertEqual(M365Detection.objects.count(), 10)

    def test_an_incomplete_window_does_not_advance_the_cursor(self):
        self.app()
        now = timezone.now().replace(minute=0, second=0, microsecond=0)
        connection = self.connected(assigned=now - timedelta(hours=2))
        m365.collect(now=now, http=FakeMicrosoft(connection.ms_tenant_id, [], fail_blob=True))
        connection.refresh_from_db()
        self.assertEqual((connection.status, connection.cursors), ('error', {}))
        self.assertIn('HTTP 500', connection.last_error)

    def test_content_from_another_host_is_never_fetched(self):
        self.app()
        now = timezone.now().replace(minute=0, second=0, microsecond=0)
        connection = self.connected(assigned=now - timedelta(hours=2))
        fake = FakeMicrosoft(connection.ms_tenant_id, [], foreign_uri=True)
        m365.collect(now=now, http=fake)
        connection.refresh_from_db()
        self.assertEqual(connection.status, 'error')
        self.assertFalse(any('evil' in url for _, url in fake.calls))

    def test_a_tenant_without_its_own_app_does_not_collect(self):
        self.app()  # la de la plataforma
        connection = self.connected(client=self.client_b)
        m365.collect(http=FakeMicrosoft(connection.ms_tenant_id, []))
        connection.refresh_from_db()
        self.assertIn('Falta la aplicación', connection.last_error)

    # --- Revisión --------------------------------------------------------------------------------------------------

    def test_review_open_incident_and_isolation(self):
        connection = self.connected()
        detection = M365Detection.objects.create(connection=connection, client_scope_id=self.client_a.pk, detection_key='k',
                                                 kind='mail_forwarding', severity='high', observed_at=timezone.now(),
                                                 user='ana@cliente.test', details={'operation': 'New-InboxRule'})
        self.login(self.acme_manager)
        self.assertNotContains(self.client.get(reverse('m365_detections')), 'ana@cliente.test')
        self.login(self.admin)
        self.assertContains(self.client.get(reverse('m365_detections')), 'ana@cliente.test')
        response = self.client.post(reverse('m365_detections'), {'detection': detection.pk, 'action': 'incident'})
        incident = Incident.objects.get()
        self.assertRedirects(response, reverse('incident_detail', args=[incident.pk]), fetch_redirect_response=False)
        self.assertIn('Revisar con el cliente', incident.description)
        detection.refresh_from_db()
        self.assertEqual((detection.review, detection.incident), ('incident', incident))


@override_settings(SECURE_SSL_REDIRECT=False, SOC_MFA_REQUIRED=False)
class M365AlertsAndPortalTests(TestCase):
    def setUp(self):
        self.company = Client.objects.create(name='Talleres Ejemplo', code='talleres', urgent_alerts_enabled=True,
                                             urgent_email='it@talleres.test', customer_m365_enabled=True)
        self.other = Client.objects.create(name='Otro Cliente', code='otro', customer_m365_enabled=True)
        self.connection = M365Connection.objects.create(client=self.company, ms_tenant_id=uuid.uuid4(), status='active',
                                                        assigned_at=timezone.now() - timedelta(days=3), last_ok_at=timezone.now())
        other_connection = M365Connection.objects.create(client=self.other, ms_tenant_id=uuid.uuid4(), status='active',
                                                         assigned_at=timezone.now() - timedelta(days=3))
        self.event = {'CreationTime': stamp(timezone.now() - timedelta(minutes=10))}
        m365._detect(other_connection, 'ajena', 'mfa_removed', 'high', self.event, 'secreto@otro.test', '192.0.2.9', '',
                     {'operation': 'Disable Strong Authentication.'})

    def detect(self, key, kind, severity, details, user='ana@talleres.test'):
        return m365._detect(self.connection, key, kind, severity, self.event, user, '203.0.113.10', 'ES', details)

    def test_high_detections_become_urgent_alerts_once(self):
        from .models import UrgentAlert
        from .urgent_alerts import _message
        self.detect('forward-1', 'mail_forwarding', 'high',
                    {'operation': 'New-InboxRule', 'mailbox': 'ana', 'destinations': {'forwardto': 'fuera@externo.test'}})
        self.detect('forward-1', 'mail_forwarding', 'high', {'operation': 'New-InboxRule'})  # la misma: no se repite
        self.detect('country-1', 'foreign_login', 'medium', {'operation': 'UserLoggedIn'})  # media: sin aviso urgente
        alert = UrgentAlert.objects.get(client=self.company)
        self.assertEqual((alert.kind, alert.asset_name, alert.status), ('m365', 'ana@talleres.test', 'pending'))
        self.assertNotIn('203.0.113.10', str(alert.interpretation))
        subject, plain, html = _message(alert)
        self.assertIn('Regla que reenvía el correo fuera de la empresa', plain)
        self.assertIn('fuera@externo.test', plain)
        self.assertIn('Cuenta: ana@talleres.test', plain)
        from .chat_alerts import facts
        from .urgent_alerts import content
        self.assertIn(('Cuenta', 'ana@talleres.test'), facts(alert, content(alert)))

    def test_no_alert_without_urgent_alerts_enabled(self):
        from .models import UrgentAlert
        self.company.urgent_alerts_enabled = False
        self.company.save()
        self.detect('role-1', 'admin_role', 'high', {'operation': 'Add member to role.', 'role': 'Global Administrator'})
        self.assertFalse(UrgentAlert.objects.filter(client=self.company).exists())

    def customer(self, client):
        user = get_user_model().objects.create_user(f'cliente-{client.code}', email=f'c@{client.code}.test')
        StaffAccess.objects.create(user=user, role='customer').clients.add(client)
        self.client.force_login(user)
        session = self.client.session
        session.update({'soc_mfa_user': user.pk, 'soc_mfa_at': time.time()})
        session.save()
        return user

    def test_the_customer_sees_its_detections_without_internal_data(self):
        self.detect('travel-1', 'impossible_travel', 'high', {'operation': 'UserLoggedIn', 'from_country': 'FR', 'minutes': 30})
        self.customer(self.company)
        page = self.client.get(reverse('customer_m365'))
        self.assertContains(page, 'Viaje imposible')
        self.assertContains(page, 'ana@talleres.test')
        self.assertContains(page, 'antes en FR hace 30 min')
        self.assertContains(page, 'En revisión por el SOC')
        self.assertNotContains(page, '203.0.113.10')
        self.assertNotContains(page, 'travel-1')
        self.assertNotContains(page, 'secreto@otro.test')
        self.assertContains(self.client.get(reverse('customer_home')), reverse('customer_m365'))
        self.company.customer_m365_enabled = False
        self.company.save()
        self.assertEqual(self.client.get(reverse('customer_m365')).status_code, 404)

    def test_soc_preview(self):
        admin = get_user_model().objects.create_superuser('admin', 'a@example.test', 'x')
        StaffAccess.objects.create(user=admin, role='manager', all_clients=True)
        self.client.force_login(admin)
        session = self.client.session
        session.update({'soc_mfa_user': admin.pk, 'soc_mfa_at': time.time()})
        session.save()
        self.assertContains(self.client.get(reverse('customer_preview_m365', args=[self.company.pk])), 'Vista previa como Talleres Ejemplo')

    def test_monthly_report_section(self):
        from .monthly_pdf import render_monthly_pdf
        from datetime import datetime, time as dt_time
        from .monthly_report import customer_context
        month = timezone.localdate().replace(day=1)
        self.event = {'CreationTime': stamp(timezone.make_aware(datetime.combine(month, dt_time(12, 0))))}  # dentro del mes
        self.detect('role-2', 'admin_role', 'high', {'operation': 'Add member to role.', 'role': 'Global Administrator'})
        self.detect('country-2', 'foreign_login', 'medium', {'operation': 'UserLoggedIn'})
        context = customer_context(self.company, month)
        self.assertEqual((context['m365']['total'], context['m365']['high']), (2, 1))
        self.assertIn(('Nuevo administrador', 1), context['m365']['by_kind'])
        self.assertTrue(render_monthly_pdf(context).startswith(b'%PDF'))
        self.company.customer_m365_enabled = False
        self.company.save()
        self.assertIsNone(customer_context(self.company, month)['m365'])
