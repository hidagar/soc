"""Regresiones de la revisión de código del 10/12/2026.

- Identificadores de formulario mal formados: 404 o mensaje, nunca un error 500 (`core/request_values.py`).
- MISP con más indicadores que el límite de parámetros de SQLite (consultas IN por bloques).
- Superficie externa: DNS sin configurar = «no comprobado»; hallazgos de direcciones quitadas o sin autorización.
- VirusTotal: una redirección no se sigue (urllib reenviaría la clave).
- Bloqueos para todos los clientes: otra empresa no ve quién de la plataforma los creó.
"""
import os
import threading
import time
from datetime import timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest import mock

from cryptography.fernet import Fernet
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Permission
from django.test import RequestFactory, TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from . import misp, surface, virustotal
from .models import (Client, ManualBlock, MispSource, OnCallShift, PlanItem, SecurityPlan, StaffAccess, SurfaceFinding,
                     SurfaceTarget, SweepIndicator, Tenant)
from .request_values import posted_id
from .test_surface import DOMAIN, IP, Probes

KEY = Fernet.generate_key().decode()


def login(test, user):
    test.client.force_login(user)
    session = test.client.session
    session.update({'soc_mfa_user': user.pk, 'soc_mfa_at': time.time()})
    session.save()
    return user


def staff(name, tenant, perms=('manage_operations', 'manage_connections', 'change_incident', 'view_client')):
    user = get_user_model().objects.create_user(name, email=f'{name}@example.test')
    StaffAccess.objects.create(user=user, role='manager', all_clients=True, tenant=tenant)
    user.user_permissions.add(*Permission.objects.filter(codename__in=perms))
    return user


class PostedIdTests(TestCase):
    def test_only_reasonable_positive_integers(self):
        factory = RequestFactory()
        for raw, expected in (('42', 42), ('abc', 0), ('-3', 0), ('', 0), ('1' * 19, 0), ('٣', 0), ('4 2', 0)):
            self.assertEqual(posted_id(factory.post('/', {'x': raw}), 'x'), expected, raw)
        self.assertEqual(posted_id(factory.get('/', {'x': '7'}), 'x', 'GET'), 7)


@override_settings(SECURE_SSL_REDIRECT=False, SOC_MFA_REQUIRED=False)
class MalformedIdsTests(TestCase):
    """Antes, un identificador con letras convertía la petición en un error 500."""
    def setUp(self):
        self.platform = Tenant.objects.get(is_platform=True)
        self.company = Client.objects.create(name='Talleres Ejemplo', code='talleres')
        self.user = login(self, staff('lucia', self.platform))
        self.user.is_superuser = False

    def test_views_answer_without_a_server_error(self):
        SecurityPlan.objects.create(client=self.company)
        checks = [
            (reverse('security_plan', args=[self.company.pk]), {'action': 'item', 'item': 'abc'}, (404,)),
            (reverse('response_plan', args=[self.company.pk]), {'action': 'improvement', 'exercise': 'x1', 'title': 'a'}, (404,)),
            (reverse('compliance', args=[self.company.pk]), {'action': 'publish', 'snapshot': 'uno'}, (403,)),
            (reverse('sweep'), {'action': 'reviewed', 'hit': 'abc'}, (302,)),
            (reverse('sweep'), {'action': 'remove', 'indicator': '1e3'}, (302,)),
            (reverse('oncall'), {'action': 'delete', 'shift': 'abc'}, (302,)),
            (reverse('oncall'), {'action': 'shift', 'user': 'abc', 'starts_at': '', 'ends_at': ''}, (302,)),
            (reverse('surface', args=[self.company.pk]), {'action': 'remove', 'target': 'abc'}, (302,)),
            (reverse('surface', args=[self.company.pk]), {'action': 'revoke', 'authorization': 'abc'}, (404,)),
            (reverse('surface', args=[self.company.pk]), {'action': 'reviewed', 'finding': 'abc'}, (302,)),
            (reverse('m365_detections'), {'action': 'reviewed', 'detection': 'abc'}, (302,)),
        ]
        for url, data, expected in checks:
            response = self.client.post(url, data)
            self.assertIn(response.status_code, expected, (url, data, response.status_code))
        self.assertTrue(OnCallShift.objects.count() == 0 and PlanItem.objects.count() == 0)


class MispChunkTests(TestCase):
    def setUp(self):
        patcher = mock.patch.dict(os.environ, {'SOC_PORTAL_MAIL_KEY': KEY})
        patcher.start()
        self.addCleanup(patcher.stop)
        from .chat_alerts import encrypt_target
        self.acme = Tenant.objects.create(name='Acme', slug='acme')
        self.source = MispSource.objects.create(tenant=self.acme, url='https://misp.ejemplo.test', encrypted_key=encrypt_target('k'))

    def test_many_indicators_are_read_in_blocks(self):
        values = [f'45.155.{i // 250}.{i % 250 + 1}' for i in range(25)]
        SweepIndicator.objects.create(tenant=self.acme, source='misp', kind='ip', value=values[3], seen_at=timezone.now() - timedelta(days=1))

        def post(source, path, payload, platform):
            return {'response': {'Attribute': [{'value': v, 'event_id': 1} for v in values]}}
        sizes = []
        real_filter = SweepIndicator.objects.filter

        def counting_filter(*args, **kwargs):
            if 'value__in' in kwargs:
                sizes.append(len(kwargs['value__in']))
            return real_filter(*args, **kwargs)
        # 25 valores en bloques de 10: el mismo camino que 50 000 en bloques de 1000 (SQLite: 32 766 parámetros).
        with mock.patch.object(misp, 'CHUNK', 10), mock.patch.object(SweepIndicator.objects, 'filter', side_effect=counting_filter):
            self.assertEqual(misp.sync(self.source, post=post), 25)
        self.assertTrue(sizes and max(sizes) <= 10, sizes)
        self.assertEqual(SweepIndicator.objects.filter(tenant=self.acme, source='misp').count(), 25)
        self.assertEqual(SweepIndicator.objects.filter(value=values[3]).count(), 1)


@override_settings(SECURE_SSL_REDIRECT=False, SOC_MFA_REQUIRED=False)
class SurfaceReviewTests(TestCase):
    def setUp(self):
        self.company = Client.objects.create(name='Talleres Ejemplo', code='talleres')
        self.user = get_user_model().objects.create_user('lucia', email='l@example.test')
        surface.add_targets(self.company, f'{IP}\n{DOMAIN}', '', self.user)
        self.authorization = surface.authorize(self.company, 'Ana Gerente', 'Gerente', 'written', reference='Anexo III')
        surface.run(self.company, probes=Probes().as_dict())  # RDP abierto en la IP

    def test_dns_without_configuration_is_not_checked_instead_of_failing(self):
        import dns.resolver
        with mock.patch('dns.resolver.Resolver', side_effect=dns.resolver.NoResolverConfiguration):
            self.assertIsNone(surface.lookup_txt(DOMAIN))
            self.assertIsNone(surface.has_mx(DOMAIN))

    def test_unauthorized_targets_are_flagged_and_removed_ones_disappear(self):
        rdp = SurfaceFinding.objects.get(key='3389')
        surface.revoke(self.authorization, None)
        data = surface.summary(self.company)
        row = next(r for r in data['open'] if r.pk == rdp.pk)
        self.assertTrue(row.unchecked)  # sigue abierto, pero ya no se revisa
        self.assertIsNone(SurfaceFinding.objects.get(pk=rdp.pk).resolved_at)  # nunca «corregido» sin comprobarlo
        login(self, staff('analista', Tenant.objects.get(is_platform=True)))
        self.assertContains(self.client.get(reverse('surface', args=[self.company.pk])), 'Ya no se revisa')
        SurfaceTarget.objects.filter(value=IP).delete()
        self.assertNotIn(rdp.pk, [r.pk for r in surface.summary(self.company)['open']])
        self.assertNotIn(rdp.pk, [r.pk for r in surface.review_queue()])


class VirusTotalRedirectTests(TestCase):
    def test_a_redirect_is_not_followed(self):
        received = []

        class Target(BaseHTTPRequestHandler):
            def do_GET(self):
                received.append(self.headers.get('x-apikey'))
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{}')

            def log_message(self, *args):
                pass
        target = HTTPServer(('127.0.0.1', 0), Target)

        class Redirect(Target):
            def do_GET(self):
                self.send_response(302)
                self.send_header('Location', f'http://127.0.0.1:{target.server_port}/robada')
                self.end_headers()
        origin = HTTPServer(('127.0.0.1', 0), Redirect)
        for server in (target, origin):
            threading.Thread(target=server.serve_forever, daemon=True).start()
            self.addCleanup(server.server_close)
            self.addCleanup(server.shutdown)
        with mock.patch.object(virustotal, 'API', f'http://127.0.0.1:{origin.server_port}/api/v3'), \
                mock.patch.dict(os.environ, {'NO_PROXY': '127.0.0.1', 'no_proxy': '127.0.0.1'}):
            with self.assertRaises(virustotal.VirusTotalError) as caught:
                virustotal.fetch('ip', '45.155.205.7', 'clave-secreta')
        self.assertIn('redirección', str(caught.exception))
        self.assertEqual(received, [])  # la clave no llegó a la otra dirección


@override_settings(SECURE_SSL_REDIRECT=False, SOC_MFA_REQUIRED=False)
class SharedBlockCreatorTests(TestCase):
    def test_other_companies_do_not_see_who_in_the_platform_created_it(self):
        creator = staff('admin-plataforma', Tenant.objects.get(is_platform=True))
        ManualBlock.objects.create(client=None, network='45.155.205.7', reason='Campaña contra varios clientes',
                                   created_by=creator, expires_at=timezone.now() + timedelta(days=3))
        acme = Tenant.objects.create(name='Acme', slug='acme')
        login(self, staff('gestor-acme', acme))
        page = self.client.get(reverse('blocklists'))
        self.assertContains(page, 'Campaña contra varios clientes')
        self.assertNotContains(page, 'admin-plataforma')
        self.assertContains(page, 'Plataforma')
        login(self, creator)
        self.assertContains(self.client.get(reverse('blocklists')), 'admin-plataforma')
