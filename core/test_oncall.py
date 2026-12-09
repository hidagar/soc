"""Guardia del SOC (M9): escalado de avisos urgentes sin acusar. Los canales se simulan."""
import os
import time
from datetime import datetime, time as dt_time, timedelta
from unittest import mock

from cryptography.fernet import Fernet
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Permission
from django.test import TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from . import oncall
from .models import (AlertOnCall, Client, OnCallContact, OnCallPage, OnCallSettings, OnCallShift, SlaSettings, StaffAccess,
                     Tenant, UrgentAlert)

KEY = Fernet.generate_key().decode()


def login(test, user):
    test.client.force_login(user)
    session = test.client.session
    session.update({'soc_mfa_user': user.pk, 'soc_mfa_at': time.time()})
    session.save()
    return user


@override_settings(SECURE_SSL_REDIRECT=False, SOC_MFA_REQUIRED=False, SOC_PUBLIC_ORIGIN='https://soc.example.test')
class OnCallTests(TestCase):
    def setUp(self):
        patcher = mock.patch.dict(os.environ, {'SOC_PORTAL_MAIL_KEY': KEY})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.platform = Tenant.objects.get(is_platform=True)
        self.company = Client.objects.create(name='Talleres Ejemplo', code='talleres')
        self.lucia = self.staff('lucia', 'Lucía', 'Martín')
        self.pedro = self.staff('pedro', 'Pedro', 'Ruiz')
        self.now = timezone.now()
        OnCallShift.objects.create(tenant=self.platform, user=self.lucia, role='primary', starts_at=self.now - timedelta(hours=8),
                                   ends_at=self.now + timedelta(hours=8))
        OnCallShift.objects.create(tenant=self.platform, user=self.pedro, role='backup', starts_at=self.now - timedelta(hours=8),
                                   ends_at=self.now + timedelta(hours=8))
        OnCallSettings.objects.create(tenant=self.platform, enabled=True, mode='always', first_minutes=15, next_minutes=15)
        self.sent = []

    def staff(self, name, first, last):
        user = get_user_model().objects.create_user(name, email=f'{name}@example.test', first_name=first, last_name=last)
        StaffAccess.objects.create(user=user, role='manager', all_clients=True)
        user.user_permissions.add(*Permission.objects.filter(codename__in=('manage_operations', 'change_incident', 'view_client')))
        return user

    def alert(self, minutes_ago, uid='a1'):
        row = UrgentAlert.objects.create(client=self.company, event_uid=uid, fingerprint=uid, kind='security_critical', observed_at=self.now,
                                         recipient='it@talleres.test', asset_name='SRV-CONTA', signature='ET Ransomware',
                                         source_ip='45.155.205.9', status='accepted')
        UrgentAlert.objects.filter(pk=row.pk).update(created_at=self.now - timedelta(minutes=minutes_ago))
        return row

    def senders(self):
        def make(channel):
            return lambda destination, subject, text: self.sent.append((channel, destination, text))
        return {'telegram': make('telegram'), 'email': make('email')}

    def run_at(self, now):
        with mock.patch('core.chat_alerts.telegram_ready', return_value=True):
            return oncall.escalate(now, self.senders())

    def test_escalates_to_the_primary_then_the_backup_and_never_repeats(self):
        from .chat_alerts import encrypt_target
        OnCallContact.objects.create(user=self.lucia, encrypted_telegram=encrypt_target('123456789'))
        alert = self.alert(10)
        self.assertEqual(self.run_at(self.now), 0)  # aún dentro de los 15 minutos
        self.assertEqual(self.run_at(self.now + timedelta(minutes=6)), 2)  # titular: Telegram y correo
        self.assertEqual({(c, d) for c, d, _ in self.sent}, {('telegram', '123456789'), ('email', 'lucia@example.test')})
        text = self.sent[0][2]
        for secret in ('Talleres', 'SRV-CONTA', 'Ransomware', '45.155.205.9'):
            self.assertNotIn(secret, text)  # sin datos del cliente
        self.assertIn(f'https://soc.example.test/operations/guardia/aviso/{alert.pk}/', text)
        self.assertEqual(self.run_at(self.now + timedelta(minutes=10)), 0)  # no se repite
        self.assertEqual(self.run_at(self.now + timedelta(minutes=22)), 1)  # suplente, solo correo
        self.assertEqual(self.sent[-1][:2], ('email', 'pedro@example.test'))
        record = AlertOnCall.objects.get()
        self.assertEqual((record.primary_name, record.backup_name), ('Lucía Martín', 'Pedro Ruiz'))
        self.assertEqual(OnCallPage.objects.filter(status='sent').count(), 3)

    def test_acknowledging_stops_it_and_working_hours_can_hold_it(self):
        alert = self.alert(20)
        UrgentAlert.objects.filter(pk=alert.pk).update(acknowledged_at=self.now)
        self.assertEqual(self.run_at(self.now), 0)
        self.assertFalse(AlertOnCall.objects.exists())
        UrgentAlert.objects.filter(pk=alert.pk).update(acknowledged_at=None)
        # Solo fuera de horario: un martes a las 11:00 dentro del horario laboral no se escala.
        OnCallSettings.objects.update(mode='outside')
        SlaSettings.objects.update_or_create(tenant=self.platform, defaults={'business_hours_enabled': True, 'business_days': '0,1,2,3,4'})
        day = timezone.localdate()
        tuesday = day + timedelta(days=(1 - day.weekday()) % 7)
        inside = timezone.make_aware(datetime.combine(tuesday, dt_time(11, 0)))
        self.assertTrue(oncall.working_hours(self.platform, inside))
        self.assertFalse(oncall.working_hours(self.platform, inside.replace(hour=22)))

    def test_failures_are_recorded_and_nobody_on_duty_is_recorded(self):
        def broken(destination, subject, text):
            raise RuntimeError('SendGrid no responde')
        self.alert(30)
        with mock.patch('core.chat_alerts.telegram_ready', return_value=False):
            oncall.escalate(self.now, {'telegram': broken, 'email': broken})
        page = OnCallPage.objects.get(level=1)
        self.assertEqual((page.status, page.error), ('failed', 'SendGrid no responde'))
        OnCallShift.objects.all().delete()
        self.alert(30, uid='a2')
        oncall.escalate(self.now, self.senders())
        self.assertEqual(AlertOnCall.objects.get(alert__event_uid='a2').primary_name, '')

    def test_pages_and_acknowledge_from_the_link(self):
        alert = self.alert(30)
        self.run_at(self.now)
        login(self, self.lucia)
        page = self.client.get(reverse('oncall'))
        self.assertContains(page, 'Lucía Martín')
        self.assertContains(page, f'n.º {alert.pk}')
        self.client.post(reverse('oncall'), {'action': 'contact', 'telegram': '987654321', 'email': ''})
        contact = OnCallContact.objects.get(user=self.lucia)
        self.assertNotIn('987654321', contact.encrypted_telegram)
        self.assertEqual(oncall.telegram_chat(self.lucia), '987654321')
        response = self.client.post(reverse('acknowledge_alert', args=[alert.pk]), {'next': 'oncall'})
        self.assertRedirects(response, reverse('oncall_alert', args=[alert.pk]), fetch_redirect_response=False)
        self.assertContains(self.client.get(reverse('oncall_alert', args=[alert.pk])), 'Acusado por lucia')
        # Un turno de alguien de otra empresa no se acepta.
        acme = Tenant.objects.create(name='Acme', slug='acme')
        other = get_user_model().objects.create_user('externo', email='e@acme.test')
        StaffAccess.objects.create(user=other, role='manager', all_clients=True, tenant=acme)
        start = timezone.localtime() + timedelta(hours=1)
        self.client.post(reverse('oncall'), {'action': 'shift', 'user': other.pk, 'role': 'primary',
                                             'starts_at': start.strftime('%Y-%m-%dT%H:%M'),
                                             'ends_at': (start + timedelta(hours=8)).strftime('%Y-%m-%dT%H:%M')})
        self.assertFalse(OnCallShift.objects.filter(user=other).exists())
