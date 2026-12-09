"""Plan de respuesta a incidentes, ejercicios y notificación NIS2 (M4)."""
import time
from datetime import date, datetime, timedelta

from django.contrib.auth import get_user_model
from django.contrib.auth.models import Permission
from django.test import TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from . import response_plan
from .models import (Client, CrisisContact, CriticalAsset, CustomerPublication, Incident, IncidentNotification, PlanItem,
                     ResponseExercise, ResponsePlan, ResponsePlanVersion, StaffAccess, Tenant)

PERMS = ('manage_operations', 'view_client', 'view_incident', 'change_incident')


def login(test, user):
    test.client.force_login(user)
    session = test.client.session
    session.update({'soc_mfa_user': user.pk, 'soc_mfa_at': time.time()})
    session.save()
    return user


class StagesTests(TestCase):
    def test_deadlines_count_from_awareness(self):
        aware = timezone.make_aware(datetime(2027, 1, 31, 10, 0))
        row = IncidentNotification(significant='yes', aware_at=aware)
        now = aware + timedelta(hours=30)
        early, notification, final = response_plan.stages(row, now)
        self.assertEqual((early['due'], early['state']), (aware + timedelta(hours=24), 'late'))
        self.assertEqual((notification['due'], notification['state']), (aware + timedelta(hours=72), 'due'))
        self.assertEqual(timezone.localtime(final['due']).date(), date(2027, 3, 3))  # un mes desde el plazo de 72 h
        row.early_warning_at, row.notification_at = aware + timedelta(hours=20), aware + timedelta(hours=50)
        early, notification, final = response_plan.stages(row, now)
        self.assertEqual((early['state'], notification['state']), ('done', 'done'))
        self.assertEqual(timezone.localtime(final['due']).date(), date(2027, 3, 2))  # un mes desde la notificación
        self.assertEqual(response_plan.next_stage(row, now)['key'], 'final')
        row.significant = 'no'
        self.assertIsNone(response_plan.next_stage(row, now))


@override_settings(SECURE_SSL_REDIRECT=False, SOC_MFA_REQUIRED=False)
class ResponsePlanTests(TestCase):
    def setUp(self):
        self.acme = Tenant.objects.create(name='Acme', slug='acme')
        self.company = Client.objects.create(name='Talleres Ejemplo', code='talleres')
        self.analyst = self.staff('lucia', Tenant.objects.get(is_platform=True))
        self.outsider = self.staff('externo', self.acme)

    def staff(self, name, tenant):
        user = get_user_model().objects.create_user(name, email=f'{name}@example.test')
        StaffAccess.objects.create(user=user, role='manager', all_clients=True, tenant=tenant)
        user.user_permissions.add(*Permission.objects.filter(codename__in=PERMS))
        return user

    def customer(self):
        user = get_user_model().objects.create_user('cliente', email='c@talleres.test')
        StaffAccess.objects.create(user=user, role='customer').clients.add(self.company)
        return login(self, user)

    def prepared(self, **extra):
        plan = ResponsePlan.objects.create(client=self.company, nis2_status='important', authority='INCIBE-CERT',
                                           escalation='Llamar a gerencia antes de desconectar.', **extra)
        CrisisContact.objects.create(client=self.company, name='Ana Gerente', role='Decide la desconexión', phone='600000001', decides=True)
        CriticalAsset.objects.create(client=self.company, name='ERP', recovery_target='4 horas')
        return plan

    def test_versions_freeze_the_plan_and_set_the_review(self):
        login(self, self.analyst)
        url = reverse('response_plan', args=[self.company.pk])
        self.assertContains(self.client.get(url), 'Crear el plan')
        self.client.post(url, {'action': 'plan', 'plan-nis2_status': 'essential', 'plan-authority': 'CCN-CERT',
                               'plan-review_months': 12, 'plan-escalation': 'Gerencia decide.'})
        self.client.post(url, {'action': 'contact', 'contact-name': 'Ana Gerente', 'contact-role': 'Dirección',
                               'contact-phone': '600000001', 'contact-decides': 'on', 'contact-position': 1})
        self.client.post(url, {'action': 'asset', 'asset-name': 'ERP', 'asset-impact': 'high', 'asset-position': 1})
        self.client.post(url, {'action': 'approve', 'note': 'Primera versión'})
        version = ResponsePlanVersion.objects.get(client=self.company)
        self.assertEqual((version.number, version.data['authority'], version.data['contacts'][0]['name']), (1, 'CCN-CERT', 'Ana Gerente'))
        self.assertTrue(response_plan.verified(version))
        self.assertEqual(ResponsePlan.objects.get().next_review.year, timezone.localdate().year + 1)
        # Cambiar el borrador no cambia la versión aprobada; quitar un contacto tampoco.
        contact = CrisisContact.objects.get()
        self.client.post(url, {'action': 'contact', 'row': contact.pk, 'delete': '1'})
        self.assertContains(self.client.get(url), 'el borrador tiene cambios')
        version.refresh_from_db()
        self.assertEqual(version.data['contacts'][0]['name'], 'Ana Gerente')
        self.assertContains(self.client.get(reverse('response_plan_version', args=[self.company.pk, 1])), 'coincide con el contenido guardado')
        self.client.post(url, {'action': 'approve'})
        self.assertEqual(list(ResponsePlanVersion.objects.values_list('number', flat=True)), [2, 1])
        login(self, self.outsider)
        self.assertEqual(self.client.get(url).status_code, 404)

    def test_exercise_lessons_open_security_plan_items(self):
        self.prepared()
        login(self, self.analyst)
        url = reverse('response_plan', args=[self.company.pk])
        response = self.client.post(url, {'action': 'exercise', 'exercise-held_on': (timezone.localdate() + timedelta(days=2)).isoformat(),
                                          'exercise-kind': 'tabletop', 'exercise-scenario': 'Ransomware', 'exercise-result': 'x'})
        self.assertContains(response, 'Registra el ejercicio cuando se haya hecho')
        self.client.post(url, {'action': 'exercise', 'exercise-held_on': timezone.localdate().isoformat(), 'exercise-kind': 'tabletop',
                               'exercise-scenario': 'Ransomware en el ERP', 'exercise-result': 'Nadie tenía los teléfonos fuera del correo.',
                               'exercise-visible': 'on'})
        exercise = ResponseExercise.objects.get()
        self.client.post(url, {'action': 'improvement', 'exercise': exercise.pk, 'title': 'Imprimir los contactos de crisis', 'owner': 'client'})
        item = PlanItem.objects.get()
        self.assertEqual((item.client, item.owner), (self.company, 'client'))
        self.assertIn('Ransomware en el ERP', item.internal_note)
        self.assertEqual(list(exercise.improvements.all()), [item])

    def test_nis2_notification_on_the_incident_and_work_queue(self):
        self.prepared()
        incident = Incident.objects.create(client=self.company, title='Cifrado de archivos en el ERP', description='x',
                                           severity='critical', observed_at=timezone.now() - timedelta(hours=30))
        login(self, self.analyst)
        detail = self.client.get(reverse('incident_detail', args=[incident.pk]))
        self.assertContains(detail, 'Notificación NIS2')
        self.assertContains(detail, 'Por decidir')
        queue = self.client.get(reverse('work_queue'))
        self.assertContains(queue, 'Decidir si es significativo (NIS2)')
        url = reverse('incident_nis2', args=[incident.pk])
        # Un envío sin decidir que es significativo no se acepta.
        self.client.post(url, {'nis2-significant': 'pending', 'nis2-aware_at': timezone.localtime(incident.observed_at).strftime('%Y-%m-%dT%H:%M'),
                               'nis2-early_warning_at': timezone.localtime().strftime('%Y-%m-%dT%H:%M')})
        self.assertFalse(IncidentNotification.objects.exists())
        self.client.post(url, {'nis2-significant': 'yes', 'nis2-reason': 'Parada del ERP más de 4 horas.',
                               'nis2-aware_at': timezone.localtime(incident.observed_at).strftime('%Y-%m-%dT%H:%M')})
        row = IncidentNotification.objects.get()
        self.assertEqual((row.significant, row.decided_by), ('yes', self.analyst))
        queue = self.client.get(reverse('work_queue'))
        self.assertNotContains(queue, 'Decidir si es significativo (NIS2)')
        self.assertContains(queue, 'Alerta temprana')
        self.assertContains(self.client.get(reverse('incident_detail', args=[incident.pk])), 'venció el')

    def test_the_customer_sees_the_approved_version_and_published_notifications(self):
        plan = self.prepared()
        incident = Incident.objects.create(client=self.company, title='Título interno del caso', description='x', severity='high',
                                           observed_at=timezone.now() - timedelta(hours=2))
        IncidentNotification.objects.create(incident=incident, significant='yes', aware_at=incident.observed_at, reference='INC-77')
        ResponseExercise.objects.create(client=self.company, held_on=timezone.localdate(), scenario='Simulacro visible', result='Bien.')
        ResponseExercise.objects.create(client=self.company, held_on=timezone.localdate(), scenario='Solo interno', result='x', visible=False)
        self.customer()
        self.assertEqual(self.client.get(reverse('customer_response')).status_code, 404)
        response_plan.approve(self.company, self.analyst, 'Primera')
        self.assertEqual(self.client.get(reverse('customer_response')).status_code, 404)  # sin marcar para el portal
        ResponsePlan.objects.filter(pk=plan.pk).update(published=True, escalation='Borrador sin aprobar')
        page = self.client.get(reverse('customer_response'))
        for text in ('Ana Gerente', 'Entidad importante', 'Simulacro visible', 'Ver e imprimir la versión 1'):
            self.assertContains(page, text)
        for text in ('Solo interno', 'Título interno del caso', 'Notificaciones a la autoridad'):
            self.assertNotContains(page, text)  # la incidencia no está publicada para el cliente
        version = self.client.get(reverse('customer_response_version', args=[1]))
        self.assertContains(version, 'Llamar a gerencia antes de desconectar.')
        self.assertNotContains(version, 'Borrador sin aprobar')
        CustomerPublication.objects.create(client=self.company, incident=incident, title='Incidente en el ERP', summary='x', visible=True)
        page = self.client.get(reverse('customer_response'))
        self.assertContains(page, 'Notificaciones a la autoridad')
        self.assertContains(page, 'Incidente en el ERP')
        self.assertContains(page, 'INC-77')
        self.assertNotContains(page, 'Título interno del caso')
        self.assertContains(self.client.get(reverse('customer_home')), 'Notificar un incidente a la autoridad')
