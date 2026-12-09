"""Plan de seguridad por cliente y analista asignado (M3)."""
import time
from datetime import date, datetime, time as dt_time, timedelta

from django.contrib.auth import get_user_model
from django.contrib.auth.models import Permission
from django.test import TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from . import compliance, security_plan
from .models import Client, PlanItem, PlanItemChange, PlanReview, SecurityPlan, StaffAccess, Tenant

PERMS = ('manage_operations', 'view_client')


def login(test, user):
    test.client.force_login(user)
    session = test.client.session
    session.update({'soc_mfa_user': user.pk, 'soc_mfa_at': time.time()})
    session.save()
    return user


class CatalogTests(TestCase):
    def test_catalog_matches_the_evidence_measures(self):
        client = Client.objects.create(name='Talleres Ejemplo', code='talleres')
        for item in compliance.evaluate(client, 90)['items']:
            if item['key'] == 'outside':
                continue
            self.assertEqual(compliance.CATALOG[item['key']], (item['title'], item['nis2'], item['ens']), item['key'])
        self.assertEqual(set(compliance.CATALOG) & set(security_plan.ENTITY), set())

    def test_months_are_added_without_overflow(self):
        self.assertEqual(security_plan.add_months(date(2027, 1, 31), 1), date(2027, 2, 28))
        self.assertEqual(security_plan.add_months(date(2026, 11, 15), 3), date(2027, 2, 15))


@override_settings(SECURE_SSL_REDIRECT=False, SOC_MFA_REQUIRED=False)
class PlanTests(TestCase):
    def setUp(self):
        self.platform = Tenant.objects.get(is_platform=True)
        self.acme = Tenant.objects.create(name='Acme', slug='acme')
        self.company = Client.objects.create(name='Talleres Ejemplo', code='talleres')
        self.other = Client.objects.create(name='Clinica Beta', code='clinica', tenant=self.acme)
        self.analyst = self.staff('lucia', self.platform, first_name='Lucía', last_name='Martín')
        self.outsider = self.staff('externo', self.acme)

    def staff(self, name, tenant, **extra):
        user = get_user_model().objects.create_user(name, email=f'{name}@example.test', **extra)
        StaffAccess.objects.create(user=user, role='manager', all_clients=True, tenant=tenant)
        user.user_permissions.add(*Permission.objects.filter(codename__in=PERMS))
        return user

    def customer(self, client):
        user = get_user_model().objects.create_user(f'cliente-{client.code}', email=f'c@{client.code}.test')
        StaffAccess.objects.create(user=user, role='customer', tenant=client.tenant).clients.add(client)
        return login(self, user)

    def plan(self, **extra):
        values = {'analyst': self.analyst, 'published': True, 'next_review': timezone.localdate() + timedelta(days=60), **extra}
        return SecurityPlan.objects.create(client=self.company, **values)

    def item(self, title, **extra):
        item = PlanItem(client=self.company, title=title, **extra)
        security_plan.save_item(item, self.analyst)
        return item

    def test_create_the_plan_and_add_improvements_from_the_page(self):
        login(self, self.analyst)
        url = reverse('security_plan', args=[self.company.pk])
        page = self.client.get(url)
        self.assertContains(page, 'Crear el plan')
        self.assertContains(page, 'Sugerencias de las evidencias de cumplimiento')  # sin firewalls ni agentes: piden acción
        # Solo personal de su empresa con acceso al cliente puede ser analista.
        response = self.client.post(url, {'action': 'settings', 'plan-analyst': self.outsider.pk, 'plan-review_months': 3})
        self.assertContains(response, 'Escoja una opción válida')
        self.client.post(url, {'action': 'settings', 'plan-analyst': self.analyst.pk, 'plan-review_months': 6,
                               'plan-summary': 'Reducir la exposición y preparar la auditoría ENS.'})
        plan = SecurityPlan.objects.get(client=self.company)
        self.assertEqual((plan.analyst, plan.published), (self.analyst, False))
        self.assertEqual(plan.next_review, security_plan.add_months(timezone.localdate(), 6))
        self.client.post(url, {'action': 'add', 'new-title': 'Probar la restauración de las copias', 'new-measure': 'backups',
                               'new-owner': 'client', 'new-owner_name': 'Responsable de sistemas', 'new-priority': 'high',
                               'new-status': 'planned', 'new-visible': 'on', 'new-due_date': '2027-01-15'})
        item = PlanItem.objects.get()
        self.assertEqual((item.measure, item.created_by), ('backups', self.analyst))
        response = self.client.post(url, {'action': 'item', 'item': item.pk, f'item{item.pk}-title': item.title,
                                          f'item{item.pk}-measure': 'backups', f'item{item.pk}-owner': 'client',
                                          f'item{item.pk}-priority': 'high', f'item{item.pk}-status': 'done',
                                          f'item{item.pk}-visible': 'on', f'item{item.pk}-due_date': '2027-01-15',
                                          f'item{item.pk}-note': 'Restauración probada con el cliente.'})
        self.assertRedirects(response, f'{url}#mejora-{item.pk}', fetch_redirect_response=False)
        item.refresh_from_db()
        self.assertIsNotNone(item.completed_at)
        change = PlanItemChange.objects.filter(item=item).first()
        self.assertIn('Estado: Pendiente → Hecha', change.text)
        self.assertIn('Responsable concreto: Responsable de sistemas → —', change.text)
        self.assertEqual(change.note, 'Restauración probada con el cliente.')
        self.assertEqual(PlanItemChange.objects.filter(item=item).count(), 2)
        self.assertContains(self.client.get(url), 'Restauración probada con el cliente.')
        # Otra empresa no ve el plan de este cliente.
        login(self, self.outsider)
        self.assertEqual(self.client.get(url).status_code, 404)

    def test_a_review_keeps_what_the_customer_saw_and_sets_the_next_one(self):
        plan = self.plan(review_months=3)
        self.item('Activar MFA en el correo', owner='client', measure='crypto_mfa')
        self.item('Cerrar el puerto RDP', owner='soc', status='in_progress')
        self.item('Revisar con el gerente', visible=False)
        review = security_plan.add_review(plan, self.analyst, 'Buen avance.', 'El gerente duda del presupuesto.')
        self.assertEqual(review.snapshot['counts'], {'planned': 1, 'in_progress': 1, 'done': 0})
        self.assertNotIn('Revisar con el gerente', str(review.snapshot))
        self.assertEqual((review.reviewer_name, review.next_review), ('Lucía Martín', security_plan.add_months(timezone.localdate(), 3)))
        plan.refresh_from_db()
        self.assertEqual(plan.next_review, review.next_review)
        login(self, self.analyst)
        response = self.client.post(reverse('security_plan', args=[self.company.pk]),
                                    {'action': 'review', 'review-summary': 'x', 'review-next_review': timezone.localdate().isoformat()})
        self.assertContains(response, 'Tiene que ser posterior a hoy')

    def test_the_customer_sees_only_the_published_projection(self):
        plan = self.plan(published=False, summary='Preparar la auditoría ENS.')
        late = self.item('Formar al personal en phishing', owner='client', measure='training',
                         due_date=timezone.localdate() - timedelta(days=3), internal_note='Se resisten.')
        self.item('Plan B interno', visible=False)
        security_plan.add_review(plan, self.analyst, 'Revisado con el cliente.', 'Nota que no debe salir.')
        self.customer(self.company)
        self.assertEqual(self.client.get(reverse('customer_plan')).status_code, 404)
        self.assertNotContains(self.client.get(reverse('customer_home')), reverse('customer_plan'))
        SecurityPlan.objects.filter(pk=plan.pk).update(published=True)
        page = self.client.get(reverse('customer_plan'))
        for text in ('Lucía Martín', 'Preparar la auditoría ENS.', late.title, 'Fuera de plazo', 'mp.per.4 Formación',
                     'Revisado con el cliente.'):
            self.assertContains(page, text)
        for text in ('Se resisten.', 'Plan B interno', 'Nota que no debe salir.'):
            self.assertNotContains(page, text)
        home = self.client.get(reverse('customer_home'))
        self.assertContains(home, 'Completar una mejora de vuestro plan de seguridad')
        # Sin el módulo de cumplimiento en la empresa, el plan no aparece.
        self.company.tenant = self.acme
        self.company.save()
        Tenant.objects.filter(pk=self.acme.pk).update(modules=['equipos'])
        self.assertFalse(security_plan.portal_enabled(Client.objects.get(pk=self.company.pk)))

    def test_soc_preview_list_and_work_queue(self):
        plan = self.plan(next_review=timezone.localdate() - timedelta(days=1))
        self.item('Revisar las reglas del firewall', owner='soc', due_date=timezone.localdate() - timedelta(days=2))
        login(self, self.analyst)
        self.assertContains(self.client.get(reverse('customer_preview_plan', args=[self.company.pk])), 'Vista previa como Talleres Ejemplo')
        listing = self.client.get(reverse('security_plans') + '?ver=due')
        self.assertContains(listing, 'Talleres Ejemplo')
        self.assertContains(listing, 'Vencida')
        self.assertContains(self.client.get(reverse('security_plans') + '?ver=none'), 'Sin plan')  # el otro cliente no es suyo
        queue = self.client.get(reverse('work_queue'))
        self.assertContains(queue, 'Revisar el plan')
        self.assertContains(queue, 'Revisar las reglas del firewall')
        SecurityPlan.objects.filter(pk=plan.pk).update(next_review=timezone.localdate() + timedelta(days=5))
        PlanItem.objects.update(status='done')
        self.assertNotContains(self.client.get(reverse('work_queue')), 'Revisar el plan')

    def test_monthly_report_section(self):
        from .monthly_pdf import render_monthly_pdf
        from .monthly_report import customer_context
        month = timezone.localdate().replace(day=1)
        plan = self.plan()
        item = self.item('Segmentar la red de invitados', owner='soc')
        PlanItem.objects.filter(pk=item.pk).update(status='done', completed_at=timezone.make_aware(datetime.combine(month, dt_time(12))))
        self.item('Cifrar los portátiles', owner='client', due_date=month - timedelta(days=1))
        self.item('Nota interna', visible=False)
        PlanReview.objects.create(client=self.company, reviewed_at=timezone.make_aware(datetime.combine(month, dt_time(13))),
                                  reviewer_name='Lucía Martín', summary='Mensual.')
        context = customer_context(self.company, month)
        data = context['plan']
        self.assertEqual((data['done'], data['pending'], data['client_pending'], data['late']),
                         (['Segmentar la red de invitados'], 1, 1, ['Cifrar los portátiles']))
        self.assertEqual(data['analyst'], 'Lucía Martín')
        self.assertTrue(render_monthly_pdf(context).startswith(b'%PDF'))
        SecurityPlan.objects.filter(pk=plan.pk).update(published=False)
        self.assertIsNone(customer_context(self.company, month)['plan'])
