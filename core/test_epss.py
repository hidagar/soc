"""Probabilidad de explotación (EPSS de FIRST) en las vulnerabilidades (M11). Ninguna prueba sale a Internet."""
import json
import os
import threading
import time
from datetime import date, timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest import mock
from urllib.parse import parse_qs, urlsplit

from django.contrib.auth import get_user_model
from django.contrib.auth.models import Permission
from django.test import TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from . import epss
from . import vulnerabilities as vuln
from .models import (Client, Device, DeviceExposure, EndpointAgent, EndpointVulnerability, EpssScore, OperationalIssue, Site,
                     StaffAccess, VulnerabilityRecord)

# Formato real de https://api.first.org/data/v1/epss (comprobado el 14/12/2026).
REAL = {'status': 'OK', 'status-code': 200, 'version': '1.0', 'access': 'public', 'total': 2, 'offset': 0, 'limit': 100,
        'data': [{'cve': 'CVE-2021-44228', 'epss': '0.999990000', 'percentile': '1.000000000', 'date': '2026-12-13'},
                 {'cve': 'CVE-2014-0160', 'epss': '0.999990000', 'percentile': '0.999970000', 'date': '2026-12-13'}]}
LOCAL = {'NO_PROXY': '127.0.0.1', 'no_proxy': '127.0.0.1'}  # el servidor de prueba es local, nunca a través de un proxy


def login(test, user):
    test.client.force_login(user)
    session = test.client.session
    session.update({'soc_mfa_user': user.pk, 'soc_mfa_at': time.time()})
    session.save()
    return user


class FetchTests(TestCase):
    def serve(self, status=200, body=REAL, location=None):
        seen = []

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append(parse_qs(urlsplit(self.path).query))
                self.send_response(status)
                if location:
                    self.send_header('Location', location)
                self.end_headers()
                self.wfile.write(json.dumps(body).encode())

            def log_message(self, *args):
                pass
        server = HTTPServer(('127.0.0.1', 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return f'http://127.0.0.1:{server.server_port}/data/v1/epss', seen

    def test_reads_the_real_format_and_asks_only_for_cves(self):
        url, seen = self.serve()
        with mock.patch.object(epss, 'API', url), mock.patch.dict(os.environ, LOCAL):
            result = epss.fetch(['CVE-2021-44228', 'CVE-2014-0160', 'CVE-2099-0001'])
        self.assertEqual(result['CVE-2021-44228'], (0.99999, 1.0, date(2026, 12, 13)))
        self.assertNotIn('CVE-2099-0001', result)  # FIRST no la conoce: queda «sin EPSS»
        self.assertEqual(seen[0]['cve'], ['CVE-2021-44228,CVE-2014-0160,CVE-2099-0001'])
        with self.assertRaises(epss.EpssError):
            epss.fetch(['GHSA-xxxx-yyyy'])  # solo identificadores de CVE

    def test_bad_answers_and_redirects_are_errors(self):
        for kwargs in ({'status': 500}, {'body': {'status': 'ERROR', 'data': []}},
                       {'body': {**REAL, 'data': [{'cve': 'CVE-2021-44228', 'epss': '7', 'percentile': '1', 'date': '2026-12-13'}]}},
                       {'body': {**REAL, 'total': 3}}, {'status': 302, 'location': 'http://127.0.0.1:9/otra'}):
            url, _ = self.serve(**kwargs)
            with mock.patch.object(epss, 'API', url), mock.patch.dict(os.environ, LOCAL), self.assertRaises(epss.EpssError):
                epss.fetch(['CVE-2021-44228', 'CVE-2014-0160'])

    def test_labels(self):
        self.assertEqual([epss.label(v) for v in (0.97, 0.034, 0.0035, 0.0002)], ['97 %', '3,4 %', '0,35 %', '< 0,1 %'])


class Fixture(TestCase):
    def setUp(self):
        self.now = timezone.now()
        self.company = Client.objects.create(name='Talleres Ejemplo', code='talleres', customer_endpoints_enabled=True)
        site = Site.objects.create(client=self.company, name='Palma', code='palma')
        self.fw = Device.objects.create(site=site, name='FW-Palma', vendor='opnsense', software_version='26.1.7')
        for cve, severity in (('CVE-2026-1000', 'CRITICAL'), ('CVE-2026-2000', 'HIGH'), ('CVE-2026-3000', 'HIGH')):
            record = VulnerabilityRecord.objects.create(cve_id=cve, product='a:opnsense:opnsense', severity=severity,
                                                        ranges=[{'version': '*', 'ee': '26.1.8'}])
            DeviceExposure.objects.create(device=self.fw, client=self.company, record=record, version='26.1.7')
        self.pc = EndpointAgent.objects.create(agent_id='003', name='PC-CONTA', status='assigned', client=self.company, site=site,
                                               assigned_at=self.now)
        for cve in ('CVE-2026-4000', 'CVE-2026-5000', 'GHSA-abcd-efgh-ijkl'):
            EndpointVulnerability.objects.create(agent=self.pc, client=self.company, cve=cve, package='Chrome', severity='high', score=8.1)
        EndpointVulnerability.objects.create(agent=self.pc, client=self.company, cve='CVE-2026-6000', package='Zoom', severity='high',
                                             resolved_at=self.now)  # resuelta: no se vigila

    def fake(self, values):
        calls = []

        def fetcher(block):
            calls.append(list(block))
            return {c: (values[c], 0.5, date(2026, 12, 13)) for c in block if c in values}
        return fetcher, calls


class SyncTests(Fixture):
    def test_new_cves_at_once_and_a_daily_round(self):
        self.assertEqual(epss.wanted(), ['CVE-2026-1000', 'CVE-2026-2000', 'CVE-2026-3000', 'CVE-2026-4000', 'CVE-2026-5000'])
        fetcher, calls = self.fake({'CVE-2026-1000': 0.02, 'CVE-2026-2000': 0.6, 'CVE-2026-3000': 0.01, 'CVE-2026-4000': 0.3})
        self.assertEqual(epss.sync(self.now, fetcher), 5)
        self.assertIsNone(EpssScore.objects.get(cve_id='CVE-2026-5000').epss)  # sin EPSS, guardada para no repetirla
        self.assertIsNotNone(epss.status()['last_full'])
        EndpointVulnerability.objects.create(agent=self.pc, client=self.company, cve='CVE-2026-7000', package='7-Zip', severity='high')
        calls.clear()
        self.assertEqual(epss.sync(self.now + timedelta(hours=1), fetcher), 1)  # solo la nueva
        self.assertEqual(calls, [['CVE-2026-7000']])
        calls.clear()
        epss.sync(self.now + timedelta(hours=21), fetcher)  # ronda diaria: todas otra vez
        self.assertEqual(len(calls[0]), 6)

    def test_an_unfinished_round_continues_and_only_then_cleans(self):
        fetcher, calls = self.fake({'CVE-2026-1000': 0.02})
        epss.sync(self.now, fetcher)
        EpssScore.objects.create(cve_id='CVE-2020-0001', epss=0.5, percentile=0.5, scored_on=date(2026, 12, 1), fetched_at=self.now)
        later = self.now + timedelta(hours=21)
        with mock.patch.object(epss, 'BATCH', 2):
            epss.sync(later, fetcher, budget=-1)  # un bloque y se acaba el tiempo
            state = epss.status()
            self.assertLess(state['last_full'], later)  # la ronda no cuenta todavía
            self.assertTrue(EpssScore.objects.filter(cve_id='CVE-2020-0001').exists())  # ni se borra nada
            epss.sync(later + timedelta(minutes=5), fetcher)
        self.assertEqual(epss.status()['last_full'], later)
        self.assertFalse(EpssScore.objects.filter(cve_id='CVE-2020-0001').exists())  # ya no se vigila

    def test_a_failed_block_keeps_the_round_open_and_warns_after_three_days(self):
        fetcher, _ = self.fake({})
        epss.sync(self.now, fetcher)

        def broken(block):
            raise epss.EpssError('No se pudo conectar con FIRST.')
        with self.assertRaises(epss.EpssError):
            epss.sync(self.now + timedelta(days=1), broken)
        self.assertEqual((epss.status()['last_full'], epss.status()['error']), (self.now, 'No se pudo conectar con FIRST.'))
        self.assertFalse(OperationalIssue.objects.filter(key=epss.ISSUE, active=True).exists())
        with self.assertRaises(epss.EpssError):
            epss.sync(self.now + timedelta(days=4), broken)
        self.assertTrue(OperationalIssue.objects.filter(key=epss.ISSUE, active=True).exists())
        epss.sync(self.now + timedelta(days=4, hours=1), fetcher)
        self.assertFalse(OperationalIssue.objects.filter(key=epss.ISSUE, active=True).exists())


@override_settings(SECURE_SSL_REDIRECT=False, SOC_MFA_REQUIRED=False)
class DisplayTests(Fixture):
    def setUp(self):
        super().setUp()
        fetcher, _ = self.fake({'CVE-2026-1000': 0.02, 'CVE-2026-2000': 0.01, 'CVE-2026-3000': 0.6, 'CVE-2026-4000': 0.3})
        epss.sync(self.now, fetcher)

    def test_epss_orders_within_the_same_severity_only(self):
        groups = vuln.groups('open')[0]['groups']
        self.assertEqual([g['cve_id'] for g in groups], ['CVE-2026-1000', 'CVE-2026-3000', 'CVE-2026-2000'])  # la crítica, primero
        self.assertEqual(groups[1]['epss']['label'], '60 %')
        self.assertTrue(groups[1]['epss']['high'])
        from .endpoint_vulnerabilities import customer_rows
        rows = customer_rows(self.company)
        self.assertEqual([r['cve'] for r in rows], ['CVE-2026-4000', 'CVE-2026-5000', 'GHSA-abcd-efgh-ijkl'])
        self.assertEqual((rows[1]['epss'], rows[1]['is_cve'], rows[2]['is_cve']), (None, True, False))

    def test_pages_show_value_date_source_and_missing_data(self):
        staff = get_user_model().objects.create_user('lucia', email='l@example.test')
        StaffAccess.objects.create(user=staff, role='manager', all_clients=True)
        staff.user_permissions.add(*Permission.objects.filter(codename__in=('manage_operations', 'change_incident', 'change_device')))
        login(self, staff)
        page = self.client.get(reverse('vulnerabilities'))
        self.assertContains(page, 'EPSS 60 %')
        self.assertContains(page, 'Probabilidad de explotación (EPSS de FIRST): actualizada el')
        page = self.client.get(reverse('endpoint_vulnerabilities'))
        self.assertContains(page, 'EPSS 30 %')
        self.assertContains(page, 'Sin EPSS')
        vuln.publish(self.company, 'CVE-2026-3000', '', staff)
        customer = get_user_model().objects.create_user('cliente', email='c@talleres.test')
        StaffAccess.objects.create(user=customer, role='customer').clients.add(self.company)
        login(self, customer)
        page = self.client.get(reverse('customer_vulnerabilities'))
        self.assertContains(page, 'Probabilidad de explotación en 30 días: <strong>60 %</strong> (alta)', html=False)
        self.assertContains(page, 'No es la gravedad ni indica que os hayan atacado')
        page = self.client.get(reverse('customer_endpoints'))
        self.assertContains(page, 'Probabilidad de explotación: sin dato')
