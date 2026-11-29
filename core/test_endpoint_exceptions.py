"""Excepciones de configuración segura aceptadas por el cliente: propuesta del SOC, decisión con MFA, efecto y caducidad."""
import time
from datetime import timedelta

from django.contrib.auth import get_user_model
from django.contrib.auth.models import Permission
from django.test import TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from . import compliance, endpoint_hardening, endpoints
from .models import (Client, EndpointAgent, EndpointPolicy, EndpointPolicyCheck, EndpointPolicyException, Site,
                     StaffAccess)
from .operations import ingest_events
from .test_endpoint_hardening import check, summary
from .test_endpoints import alert as defender_alert

TITLE = "Ensure 'Turn off Autoplay' is set to 'Enabled: All drives'"


@override_settings(SECURE_SSL_REDIRECT=False, SOC_MFA_REQUIRED=False)
class ExceptionTests(TestCase):
    def setUp(self):
        self.now = timezone.now()
        self.company = Client.objects.create(name='Talleres Ejemplo', code='te', customer_endpoints_enabled=True)
        self.other = Client.objects.create(name='Empresa B', code='b', customer_endpoints_enabled=True)
        self.site = Site.objects.create(client=self.company, name='Palma', code='palma')
        ingest_events([defender_alert('1150', agent=a, name=f'PC-{a}', stamp=self.now - timedelta(hours=3), ident=f'seed{a}')
                       for a in ('101', '102')], self.now)
        EndpointAgent.objects.update(status='assigned', client=self.company, site=self.site,
                                     assigned_at=self.now - timedelta(hours=2))
        stamp = self.now - timedelta(minutes=30)
        events = []
        for agent in ('101', '102'):
            events += [check('1', 'passed', f'{agent}a', stamp, agent=agent), check('2', 'passed', f'{agent}b', stamp, agent=agent),
                       check('3', 'failed', f'{agent}c', stamp, agent=agent, title=TITLE),
                       check('4', 'failed', f'{agent}d', stamp, agent=agent),
                       summary(f'{agent}s', stamp + timedelta(seconds=5), score='50', passed='2', failed='2', agent=agent)]
        ingest_events(events, self.now)
        self.pc101 = EndpointAgent.objects.get(agent_id='101')

    def login(self, role='operator', client=None, perms=('manage_operations',), mfa_age=0):
        user = get_user_model().objects.create_user(role + str(time.time_ns()), first_name='Marta', last_name='Ruiz')
        access = StaffAccess.objects.create(user=user, role=role, all_clients=client is None)
        if client is not None:
            access.clients.add(client)
        for codename in perms:
            user.user_permissions.add(Permission.objects.get(codename=codename))
        self.client.force_login(user)
        session = self.client.session
        session.update({'soc_mfa_user': user.pk, 'soc_mfa_at': time.time() - mfa_age})
        session.save()
        return user

    def scores(self):
        return {r['agent'].agent_id: (r['score'], r['failed'], r['excepted'])
                for r in endpoint_hardening.policy_rows(EndpointPolicy.objects.all())}

    def propose(self, agent=''):
        url = reverse('endpoint_hardening') + f'?client={self.company.pk}'
        return self.client.post(url, {'action': 'propose', 'client': self.company.pk, 'policy_id': 'cis_win11_enterprise_21H2',
                                      'check_id': '3', 'agent': agent, 'months': '12',
                                      'reason': 'La aplicación de fichaje necesita la reproducción automática del lector.',
                                      'compensating': 'Defender analiza las unidades al conectarlas.'})

    def accept(self, row, decision='accepted', mfa_age=0):
        self.login(role='customer', client=self.company, perms=(), mfa_age=mfa_age)
        return self.client.post(reverse('customer_exception_decision', args=[row.pk]), {'decision': decision, 'note': 'De acuerdo'})

    def test_soc_proposes_and_nothing_changes_until_the_customer_accepts(self):
        self.login()
        self.propose()
        row = EndpointPolicyException.objects.get()
        self.assertEqual((row.status, row.title, row.agent, row.review_months), ('proposed', TITLE, None, 12))
        self.assertEqual(self.scores()['101'], (50, 2, 0))
        self.propose()
        self.assertEqual(EndpointPolicyException.objects.count(), 1)  # no se duplica
        self.assertEqual(endpoints.portal_summary(self.company)['exception_proposals'], 1)
        page = self.client.get(reverse('endpoint_hardening') + f'?client={self.company.pk}')
        self.assertContains(page, 'Excepción propuesta')
        self.assertContains(page, '<title>Configuración de equipos', html=False)
        content = page.content.decode()
        self.assertLess(content.index('<main'), content.index('id="excepciones"'))  # en la página, no en el título
        self.assertContains(page, 'Retirar propuesta')

    def test_accepted_exception_stops_counting_until_it_expires(self):
        self.login()
        self.propose()
        row = EndpointPolicyException.objects.get()
        response = self.accept(row)
        self.assertRedirects(response, reverse('customer_endpoints') + '#excepciones', fetch_redirect_response=False)
        row.refresh_from_db()
        self.assertEqual(row.status, 'accepted')
        self.assertEqual(row.decision_note, 'De acuerdo')
        self.assertAlmostEqual((row.expires_at - row.decided_at).days, 365, delta=1)
        self.assertEqual(self.scores(), {'101': (67, 1, 1), '102': (67, 1, 1)})
        failed, _ = endpoint_hardening.top_failed(EndpointPolicyCheck.objects.all())
        self.assertNotIn(TITLE, [g['title'] for g in failed])
        hardening = {i['key']: i for i in compliance.evaluate(self.company, 90)['items']}['hardening']
        self.assertEqual(dict(hardening['facts'])['Excepciones aceptadas por la entidad, con su motivo'], 1)
        EndpointPolicyException.objects.update(expires_at=timezone.now() - timedelta(days=1))
        self.assertEqual(self.scores()['101'], (50, 2, 0))
        [projection] = endpoint_hardening.customer_exceptions(self.company)
        self.assertEqual((projection['status'], projection['can_revoke']), ('expired', False))

    def test_an_exception_for_one_device_only_applies_to_it(self):
        self.login()
        self.propose(agent=str(self.pc101.pk))
        self.accept(EndpointPolicyException.objects.get())
        self.assertEqual(self.scores(), {'101': (67, 1, 1), '102': (50, 2, 0)})

    def test_decisions_need_a_recent_mfa_and_belong_to_the_customer(self):
        self.login()
        self.propose()
        row = EndpointPolicyException.objects.get()
        response = self.accept(row, mfa_age=3600)
        self.assertEqual(response.status_code, 302)
        self.assertNotIn('excepciones', response['Location'])  # a confirmar el código, no decidido
        self.assertEqual(EndpointPolicyException.objects.get().status, 'proposed')
        self.login(role='customer', client=self.other, perms=())
        response = self.client.post(reverse('customer_exception_decision', args=[row.pk]), {'decision': 'accepted'})
        self.assertEqual(response.status_code, 404)
        self.assertEqual(EndpointPolicyException.objects.get().status, 'proposed')

    def test_customer_can_reject_or_later_revoke_and_soc_can_revoke(self):
        self.login()
        self.propose()
        self.accept(EndpointPolicyException.objects.get(), decision='rejected')
        self.assertEqual(EndpointPolicyException.objects.get().status, 'rejected')
        self.login()
        self.propose()
        second = EndpointPolicyException.objects.get(status='proposed')
        self.accept(second)
        self.client.post(reverse('customer_exception_decision', args=[second.pk]), {'decision': 'revoked'})
        self.assertEqual(EndpointPolicyException.objects.get(pk=second.pk).status, 'revoked')
        self.login()
        self.propose()
        third = EndpointPolicyException.objects.get(status='proposed')
        self.accept(third)
        self.login()
        self.client.post(reverse('endpoint_hardening'), {'action': 'revoke', 'exception': third.pk})
        self.assertEqual(EndpointPolicyException.objects.get(pk=third.pk).status, 'revoked')
        self.assertEqual(self.scores()['101'], (50, 2, 0))

    def test_customer_page_shows_the_proposal_without_identifiers_and_preview_has_no_buttons(self):
        self.login()
        self.propose()
        self.login(role='customer', client=self.company, perms=())
        page = self.client.get(reverse('customer_endpoints'))
        self.assertContains(page, 'La aplicación de fichaje necesita')
        self.assertContains(page, 'Aceptar la excepción')
        self.assertNotContains(page, 'cis_win11_enterprise_21H2')
        self.login()
        preview = self.client.get(reverse('customer_preview_endpoints', args=[self.company.pk]))
        self.assertContains(preview, 'La aplicación de fichaje necesita')
        self.assertNotContains(preview, 'Aceptar la excepción')

    def test_soc_needs_a_client_a_reason_and_a_failing_check(self):
        self.login()
        url = reverse('endpoint_hardening')
        self.client.post(url, {'action': 'propose', 'client': self.company.pk, 'policy_id': 'cis_win11_enterprise_21H2',
                               'check_id': '3', 'reason': '', 'months': '12'})
        self.client.post(url, {'action': 'propose', 'client': self.company.pk, 'policy_id': 'cis_win11_enterprise_21H2',
                               'check_id': '1', 'reason': 'Ya cumple', 'months': '12'})
        self.client.post(url, {'action': 'propose', 'client': self.company.pk, 'policy_id': 'cis_win11_enterprise_21H2',
                               'check_id': '3', 'reason': 'Motivo', 'months': '7'})
        self.assertFalse(EndpointPolicyException.objects.exists())
        self.login(client=self.other)
        self.propose()
        self.assertFalse(EndpointPolicyException.objects.exists())  # cliente fuera de su ámbito
