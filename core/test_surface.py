"""Superficie de ataque externa (M5). Las comprobaciones de red se simulan: ninguna prueba sale a Internet."""
import socket
import time
from datetime import timedelta

from django.contrib.auth import get_user_model
from django.contrib.auth.models import Permission
from django.test import TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from . import surface
from .models import Client, StaffAccess, SurfaceAuthorization, SurfaceFinding, SurfaceRun, SurfaceSettings, SurfaceTarget, Tenant

PERMS = ('manage_operations', 'view_client')
IP = '45.155.205.10'
DOMAIN = 'talleres.example'


def login(test, user):
    test.client.force_login(user)
    session = test.client.session
    session.update({'soc_mfa_user': user.pk, 'soc_mfa_at': time.time()})
    session.save()
    return user


class Probes:
    """Red simulada: puertos abiertos por IP, estado TLS y registros DNS por nombre."""
    def __init__(self, open_ports=(443, 3389), tls=None, txt=None, mx=True, silent=False):
        self.open_ports, self.silent, self.mx = set(open_ports), silent, mx
        self.tls = tls or {'state': 'ok', 'days': 200}
        self.txt = {DOMAIN: ['v=spf1 include:_spf.example -all'], f'_dmarc.{DOMAIN}': ['v=DMARC1; p=reject']} if txt is None else txt
        self.touched = []

    def as_dict(self):
        def port(ip, number):
            self.touched.append(ip)
            return 'filtered' if self.silent else 'open' if number in self.open_ports else 'closed'
        return {'port': port, 'tls': lambda d: self.tls, 'txt': lambda name: self.txt.get(name, []) if self.txt is not False else None,
                'mx': lambda d: self.mx}


class NormalizeTests(TestCase):
    def test_only_public_single_addresses_and_domains(self):
        self.assertEqual(surface.normalize(' 45.155.205.10 '), ('ip', IP))
        self.assertEqual(surface.normalize('WWW.Talleres.Example.'), ('domain', 'www.talleres.example'))
        for bad in ('10.0.0.1', '192.168.1.0/24', '45.155.205.0/29', 'localhost', 'no es nada'):
            with self.assertRaises(surface.SurfaceError):
                surface.normalize(bad)

    def test_port_probe_distinguishes_open_and_refused(self):
        server = socket.socket()
        server.bind(('127.0.0.1', 0))
        server.listen(1)
        port = server.getsockname()[1]
        self.assertEqual(surface.probe_port('127.0.0.1', port), 'open')
        server.close()
        self.assertEqual(surface.probe_port('127.0.0.1', port), 'closed')


@override_settings(SECURE_SSL_REDIRECT=False, SOC_MFA_REQUIRED=False)
class SurfaceTests(TestCase):
    def setUp(self):
        self.company = Client.objects.create(name='Talleres Ejemplo', code='talleres')
        self.analyst = get_user_model().objects.create_user('lucia', email='l@example.test')
        StaffAccess.objects.create(user=self.analyst, role='manager', all_clients=True)
        self.analyst.user_permissions.add(*Permission.objects.filter(codename__in=PERMS))
        surface.add_targets(self.company, f'{IP}\n{DOMAIN}\n10.1.1.1', 'Sede', self.analyst)

    def authorize(self):
        return surface.authorize(self.company, 'Ana Gerente', 'Gerente', 'written', reference='Anexo III', recorded_by=self.analyst)

    def test_nothing_is_checked_without_a_valid_authorization(self):
        probes = Probes()
        self.assertEqual(SurfaceTarget.objects.count(), 2)  # la IP interna no entra
        SurfaceSettings.objects.create(client=self.company, active=True)
        self.assertEqual(surface.due(), [])
        surface.run(self.company, probes=probes.as_dict())
        self.assertEqual(probes.touched, [])
        row = self.authorize()
        surface.add_targets(self.company, '45.155.205.11', '', self.analyst)  # posterior: no autorizada
        self.assertEqual([t.value for t in surface.authorized(self.company)], [DOMAIN, IP])
        surface.revoke(row, self.analyst)
        self.assertEqual(surface.authorized(self.company), [])
        SurfaceAuthorization.objects.update(revoked_at=None, valid_until=timezone.localdate() - timedelta(days=1))
        self.assertEqual(surface.authorized(self.company), [])

    def test_findings_are_recorded_resolved_only_when_checked_and_reopened(self):
        self.authorize()
        probes = Probes(txt={DOMAIN: []}, tls={'state': 'ok', 'days': 10})
        revision = surface.run(self.company, probes=probes.as_dict())
        self.assertTrue(revision.complete)
        open_rows = {(f.target, f.key): f for f in SurfaceFinding.objects.filter(resolved_at__isnull=True)}
        self.assertEqual(open_rows[(IP, '3389')].severity, 'high')
        self.assertEqual(open_rows[(IP, '443')].severity, 'info')
        self.assertEqual(open_rows[(DOMAIN, 'cert')].severity, 'high')
        self.assertIn((DOMAIN, 'spf'), open_rows)
        self.assertIn((DOMAIN, 'dmarc'), open_rows)
        # Sin respuesta de ningún puerto y sin DNS: no se da nada por corregido.
        surface.run(self.company, probes=Probes(silent=True, tls={'state': 'unreachable'}, txt=False).as_dict())
        self.assertEqual(SurfaceFinding.objects.filter(resolved_at__isnull=True).count(), len(open_rows))
        last = SurfaceRun.objects.first()
        self.assertFalse(last.complete)
        self.assertIn('Ningún puerto respondió', str(last.results))
        # Corregido de verdad: RDP cerrado, certificado renovado, SPF y DMARC publicados.
        surface.run(self.company, probes=Probes(open_ports=(443,)).as_dict())
        self.assertEqual(set(SurfaceFinding.objects.filter(resolved_at__isnull=True).values_list('key', flat=True)), {'443'})
        # Vuelve a abrirse: se reabre y pide revisión.
        SurfaceFinding.objects.filter(key='3389').update(review='reviewed')
        surface.run(self.company, probes=Probes().as_dict())
        rdp = SurfaceFinding.objects.get(key='3389')
        self.assertEqual((rdp.resolved_at, rdp.review), (None, 'pending'))

    def test_spf_and_dmarc_rules(self):
        cases = [(['v=spf1 +all'], 'El SPF permite enviar a cualquiera («+all»)'), (['v=spf1 mx ?all'], 'El SPF no rechaza a nadie («?all» o sin «all»)'),
                 (['v=spf1 -all', 'v=spf1 mx -all'], 'Varios registros SPF (no es válido)')]
        for records, title in cases:
            result = surface.check_domain(DOMAIN, Probes(txt={DOMAIN: records, f'_dmarc.{DOMAIN}': ['v=DMARC1; p=none']}).as_dict())
            titles = [f['title'] for f in result['findings']]
            self.assertIn(title, titles)
            self.assertIn('DMARC solo vigila («p=none»)', titles)
        result = surface.check_domain(DOMAIN, Probes(txt={}, mx=False).as_dict())
        self.assertEqual({f['severity'] for f in result['findings'] if f['kind'] in ('spf', 'dmarc')}, {'low'})
        result = surface.check_domain(DOMAIN, Probes(tls={'state': 'invalid', 'error': 'certificate has expired'}).as_dict())
        self.assertEqual(result['findings'][0]['detail'], 'certificate has expired')

    def test_long_reviews_continue_in_the_next_pass(self):
        self.authorize()
        first = surface.run(self.company, probes=Probes().as_dict(), budget=-1)
        self.assertIsNone(first.finished_at)
        self.assertEqual(surface.due(), [self.company])  # a medias: sigue aunque no esté activa
        second = surface.run(self.company, probes=Probes().as_dict())
        self.assertEqual((second.pk, len(second.results)), (first.pk, 2))
        self.assertIsNotNone(second.finished_at)
        self.assertEqual(surface.due(), [])

    def test_soc_page_and_customer_authorization(self):
        login(self, self.analyst)
        url = reverse('surface', args=[self.company.pk])
        page = self.client.get(url)
        self.assertContains(page, 'Sin autorizar: no se revisa')
        self.client.post(url, {'action': 'run'})
        self.assertFalse(SurfaceSettings.objects.exists())  # nada autorizado: no se pide
        customer = get_user_model().objects.create_user('cliente', email='c@talleres.test')
        StaffAccess.objects.create(user=customer, role='customer').clients.add(self.company)
        login(self, customer)
        home = self.client.get(reverse('customer_home'))
        self.assertContains(home, 'Autorizar la revisión de 2 direcciones desde Internet')
        self.client.post(reverse('customer_surface_authorize'), {'name': 'Ana Gerente', 'role': 'Gerente'})  # sin la casilla
        self.assertFalse(SurfaceAuthorization.objects.exists())
        self.client.post(reverse('customer_surface_authorize'), {'name': 'Ana Gerente', 'role': 'Gerente', 'confirm': 'on'})
        row = SurfaceAuthorization.objects.get()
        self.assertEqual((row.method, row.granted_by, sorted(row.targets)), ('portal', customer, sorted([DOMAIN, IP])))
        self.assertContains(self.client.get(reverse('customer_surface')), 'Hasta el')
        self.client.post(reverse('customer_surface_revoke', args=[row.pk]))
        row.refresh_from_db()
        self.assertIsNotNone(row.revoked_at)
        # Otra empresa no ve nada de este cliente.
        acme = Tenant.objects.create(name='Acme', slug='acme')
        outsider = get_user_model().objects.create_user('externo', email='e@acme.test')
        StaffAccess.objects.create(user=outsider, role='manager', all_clients=True, tenant=acme)
        outsider.user_permissions.add(*Permission.objects.filter(codename__in=PERMS))
        login(self, outsider)
        self.assertEqual(self.client.get(url).status_code, 404)
