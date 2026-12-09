"""Métricas de servicio (M7): tiempos de acuse, diagnóstico y resolución, solicitudes y avisos urgentes."""
import time
from datetime import datetime, time as dt_time, timedelta

from django.contrib.auth import get_user_model
from django.contrib.auth.models import Permission
from django.test import TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from . import service_metrics
from .models import Client, CustomerPublication, CustomerRequest, Incident, SlaSettings, StaffAccess, Tenant, UrgentAlert


@override_settings(SECURE_SSL_REDIRECT=False, SOC_MFA_REQUIRED=False)
class MetricsTests(TestCase):
    def setUp(self):
        self.company = Client.objects.create(name='Talleres Ejemplo', code='talleres')
        self.month = timezone.localdate().replace(day=1)
        self.start = timezone.make_aware(datetime.combine(self.month, dt_time(9, 0)))  # día 1 a las 9:00
        self.end = timezone.make_aware(datetime.combine((self.month + timedelta(days=32)).replace(day=1), dt_time.min))

    def incident(self, title, ack=None, diag=None, resolved=None, waited=0, published=True, severity='high'):
        row = Incident.objects.create(client=self.company, title=title, description='x', severity=severity)
        values = {'created_at': self.start, 'acknowledged_at': ack and self.start + ack,
                  'investigated_at': diag and self.start + diag, 'sla_waited_seconds': waited}
        if resolved:
            values.update(status='resolved', resolved_at=self.start + resolved)
        Incident.objects.filter(pk=row.pk).update(**values)
        if published:
            CustomerPublication.objects.create(client=self.company, incident=row, title=f'Publicado: {title}', summary='x', visible=True)
        return row

    def test_medians_only_from_recorded_times_and_pending_counted_apart(self):
        self.incident('Uno', ack=timedelta(minutes=10), diag=timedelta(hours=1), resolved=timedelta(hours=5), waited=3600)
        self.incident('Dos', ack=timedelta(minutes=30))  # sin diagnóstico ni resolución: pendientes
        self.incident('Tres', resolved=timedelta(hours=2))  # resuelto sin anotar acuse: cuenta al resolverse
        self.incident('Interno', ack=timedelta(minutes=1), published=False)
        data = service_metrics.month(self.company, self.start, self.end)
        self.assertEqual([c['title'] for c in data['cases']], ['Publicado: Uno', 'Publicado: Dos', 'Publicado: Tres'])
        ack, diag, resolve = data['milestones']
        self.assertEqual((ack['stats']['count'], ack['stats']['median_label'], ack['pending']), (3, '30 min', 0))
        self.assertEqual((diag['stats']['count'], diag['pending']), (2, 1))
        self.assertEqual((resolve['stats']['count'], resolve['pending']), (2, 1))
        self.assertEqual(sorted(c['labels']['resolve'] for c in data['cases']), ['2,0 h', '4,0 h', '—'])  # 5 h menos 1 h de espera
        self.assertIsNone(ack['met'])  # sin plazos de atención activos, no se dice «en plazo»
        everything = service_metrics.month(self.company, self.start, self.end, published_only=False)
        self.assertEqual(len(everything['cases']), 4)

    def test_nothing_to_measure_is_not_zero(self):
        data = service_metrics.month(self.company, self.start, self.end)
        self.assertFalse(data['any'])
        self.assertIsNone(data['milestones'][0]['stats'])
        self.assertEqual(service_metrics.duration(None), '—')
        self.assertEqual(service_metrics.duration(3 * 1440), '3,0 días')

    def test_sla_compliance_requests_and_alerts(self):
        SlaSettings.objects.update_or_create(tenant=Tenant.objects.get(is_platform=True), defaults={'enabled': True, 'enabled_at': self.start - timedelta(days=1)})
        self.incident('Rápido', ack=timedelta(minutes=10))  # alta: 30 min para el acuse
        self.incident('Lento', ack=timedelta(hours=2))
        request_row = CustomerRequest.objects.create(client=self.company, kind='question', subject='Abrir un puerto')
        CustomerRequest.objects.filter(pk=request_row.pk).update(created_at=self.start, first_response_at=self.start + timedelta(minutes=45))
        UrgentAlert.objects.create(client=self.company, event_uid='a1', fingerprint='f', kind='ips', observed_at=self.start,
                                   sent_at=self.start + timedelta(minutes=3), recipient='it@talleres.test')
        UrgentAlert.objects.create(client=self.company, event_uid='a2', fingerprint='g', kind='ips', observed_at=self.start,
                                   recipient='it@talleres.test')
        data = service_metrics.month(self.company, self.start, self.end)
        self.assertEqual((data['milestones'][0]['met'], data['milestones'][0]['measured']), (1, 2))
        self.assertEqual((data['requests']['first']['median_label'], data['requests']['resolve_pending']), ('45 min', 1))
        self.assertEqual((data['alerts']['sent']['median_label'], data['alerts']['unsent']), ('3 min', 1))

    def test_monthly_report_and_soc_page(self):
        from .monthly_pdf import render_monthly_pdf
        from .monthly_report import customer_context
        self.incident('Cifrado', ack=timedelta(minutes=12), diag=timedelta(hours=2), resolved=timedelta(hours=8))
        self.incident('Solo SOC', ack=timedelta(minutes=1), published=False)
        context = customer_context(self.company, self.month)
        self.assertEqual([c['title'] for c in context['metrics']['cases']], ['Publicado: Cifrado'])
        self.assertTrue(render_monthly_pdf(context).startswith(b'%PDF'))
        from django.template.loader import render_to_string
        html = render_to_string('monthly_report.html', {**context, 'report_base': 'report_snapshot_base.html'})
        self.assertIn('Tiempos de atención', html)
        self.assertIn('12 min', html)
        self.assertNotIn('Solo SOC', html)
        user = get_user_model().objects.create_user('lucia', email='l@example.test')
        StaffAccess.objects.create(user=user, role='manager', all_clients=True)
        user.user_permissions.add(*Permission.objects.filter(codename='manage_operations'))
        self.client.force_login(user)
        session = self.client.session
        session.update({'soc_mfa_user': user.pk, 'soc_mfa_at': time.time()})
        session.save()
        page = self.client.get(reverse('service_metrics') + f'?client={self.company.pk}')
        self.assertContains(page, 'Talleres Ejemplo')
        self.assertContains(page, 'Solo SOC')  # el SOC ve todas por defecto
        page = self.client.get(reverse('service_metrics') + f'?ver=published&client={self.company.pk}')
        self.assertNotContains(page, 'Solo SOC')
