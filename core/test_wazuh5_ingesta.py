"""Entrada Syslog de los firewalls con Wazuh 5: rsyslog con un archivo por IP de origen (M22, entrega 22.3)."""
import json
import os
import shutil
import socket
import subprocess
import tempfile
import time
from datetime import timedelta
from pathlib import Path
from unittest import mock, skipUnless

from django.core.management import call_command
from django.core.management.base import CommandError
from django.test import SimpleTestCase, TestCase, override_settings
from django.utils import timezone

from . import wazuh5, wazuh5_syslog
from .management.commands import sync_wazuh_sources as sync
from .models import Client, Device, ExportConfiguration, FirewallOnboarding, Site

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = Path(__file__).parent / 'fixtures' / 'wazuh5'


class RsyslogConfigTests(SimpleTestCase):
    def test_only_registered_senders_are_written_one_file_per_ip(self):
        text = wazuh5_syslog.render(['198.51.100.11', '198.51.100.10', '198.51.100.10'], 5514)
        self.assertIn('if not ($fromhost-ip == ["198.51.100.10", "198.51.100.11"]) then stop', text)
        self.assertIn('string="/var/log/remote/%fromhost-ip%.log"', text)  # la IP de red, nunca el nombre del mensaje
        self.assertIn('input(type="imudp" port="5514" ruleset="soc_remoto")', text)
        self.assertEqual(wazuh5_syslog.sources_in(text), {'198.51.100.10', '198.51.100.11'})
        # Sin emisores registrados no se escribe nada (ni archivos de IP desconocidas que llenen el disco).
        empty = wazuh5_syslog.render([], 5514)
        self.assertIn('  stop  # sin emisores registrados', empty)
        self.assertEqual(wazuh5_syslog.sources_in(empty), set())
        # El archivo escrito por rsyslog es lo que `wazuh5.sender` atribuye.
        self.assertEqual(wazuh5.sender({'wazuh': {'protocol': {'location': '/var/log/remote/198.51.100.10.log'}}}), '198.51.100.10')

    def test_values_that_would_change_the_configuration_are_rejected(self):
        for bad in ('198.51.100.10"]) then stop\naction(', 'fw-lab', '198.51.100.300'):
            with self.subTest(source=bad), self.assertRaises(ValueError):
                wazuh5_syslog.render([bad], 5514)
        for port in (0, 70000):
            with self.assertRaises(ValueError):
                wazuh5_syslog.render(['198.51.100.10'], port)
        for directory in ('/var/log/remote"\naction(', '/var/log/../etc', 'relativo'):
            with self.assertRaises(ValueError):
                wazuh5_syslog.render(['198.51.100.10'], 5514, directory)

    def test_the_lines_keep_the_format_the_decoders_need(self):
        text = wazuh5_syslog.render(['198.51.100.10'], 5514)
        # La línea de siempre (programa y mensaje sin espacio añadido: «CEF:0|…» sigue entero).
        self.assertIn('string="%timereported:::date-rfc3164% %hostname% %syslogtag%%msg%\\n"', text)
        self.assertNotIn('sp-if-no-1st-sp', text)
        # Suricata: JSON de EVE puro. filterlog: cabecera RFC 5424 con prioridad. Comprobado en el laboratorio.
        self.assertIn('if $programname == "suricata" and re_match($.soc_cuerpo, "^[{]")', text)
        self.assertIn('string="<%pri%>1 %timereported:::date-rfc3339% %hostname% filterlog %procid% - - %$.soc_cuerpo%\\n"', text)
        self.assertIn(f'global(maxMessageSize="{wazuh5_syslog.MAX_MESSAGE}")', text)
        self.assertGreaterEqual(wazuh5_syslog.MAX_MESSAGE, 65536)

    def test_deploy_files_match_the_module(self):
        folder = ROOT / 'deploy' / 'wazuh5' / 'ingesta'
        self.assertEqual((folder / 'agente-localfile.xml').read_text(), wazuh5_syslog.AGENT_LOCALFILE)
        self.assertEqual((folder / 'logrotate-soc-remoto').read_text(), wazuh5_syslog.LOGROTATE)
        self.assertIn('<only-future-events>no</only-future-events>', wazuh5_syslog.AGENT_LOCALFILE)
        self.assertIn('/usr/lib/rsyslog/rsyslog-rotate', wazuh5_syslog.LOGROTATE)  # HUP: si no, escribe en el rotado
        script = (folder / 'preparar_ingesta.sh').read_text()
        self.assertTrue(os.access(folder / 'preparar_ingesta.sh', os.X_OK))
        self.assertIn('install -d -o syslog -g adm -m 0750 "$REMOTO"', script)
        self.assertNotIn('rsyslog.d', script)  # los emisores solo los escribe sync_wazuh_sources
        unit = (ROOT / 'deploy' / 'soc-wazuh-sources.service').read_text()
        self.assertIn('ReadWritePaths=-/var/ossec/etc -/etc/rsyslog.d /srv/soc-portal/data', unit)

    @skipUnless(os.environ.get('SOC_RSYSLOG_GATE') == '1' and shutil.which('rsyslogd') and os.geteuid() == 0,
                'Ensayo con rsyslog real: SOC_RSYSLOG_GATE=1, rsyslogd instalado y root')
    def test_real_rsyslog_writes_what_the_wazuh5_decoders_accept(self):
        work = Path(tempfile.mkdtemp())
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        probe.bind(('127.0.0.1', 0))
        port = probe.getsockname()[1]
        probe.close()
        config = work / 'rsyslog.conf'
        config.write_text(wazuh5_syslog.render(['127.0.0.31'], port, str(work / 'remote'), owner='root', group='root'))
        self.assertEqual(subprocess.run(['rsyslogd', '-N1', '-f', str(config)], capture_output=True).returncode, 0)
        daemon = subprocess.Popen(['rsyslogd', '-n', '-f', str(config), '-i', str(work / 'pid')])
        try:
            time.sleep(1.5)
            eve = json.loads(json.loads((FIXTURES / 'suricata-alerta-bloqueada.json').read_text())['evento']['event']['original'])
            eve['http'] = {'url': '/' + 'a' * 9000}  # más que los 8 KB por defecto de rsyslog
            lines = [
                '<134>Dec 17 10:30:00 fw-lab suricata[1234]: ' + json.dumps(eve),
                '<134>Dec 17 10:30:01 fw-lab filterlog[777]: 5,,,1000000103,vtnet0,match,block,in,4',
                '<14>Dec 17 10:30:02 udm-lab CEF:0|Ubiquiti|UniFi Network|9.0.114|400|Internet Down|3|UNIFIcategory=System',
                '<134>1 2026-12-17T10:30:03+00:00 fw-lab zenarmor 321 - - daemon=zenarmor, index=alerts, data={"is_blocked": 1}',
                '<38>Dec 17 10:30:04 fw-lab sshd[999]: Failed password\nDec 17 00:00:00 fw-lab sshd[1]: inyectada',
            ]
            for source, batch in (('127.0.0.31', lines), ('127.0.0.32', ['<134>Dec 17 10:30:05 intruso sshd[1]: no registrado'])):
                sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                sender.bind((source, 0))
                for line in batch:
                    sender.sendto(line.encode(), ('127.0.0.1', port))
                sender.close()
            target = work / 'remote' / '127.0.0.31.log'
            for _ in range(50):
                if target.exists() and len(target.read_text().splitlines()) >= 5:
                    break
                time.sleep(0.1)
            written = target.read_text().splitlines()
        finally:
            daemon.terminate()
            daemon.wait(10)
        self.assertEqual(len(written), 5)  # el salto de línea inyectado no crea un segundo evento
        line = {key: next(w for w in written if key in w) for key in ('flow_id', 'filterlog', 'CEF:', 'zenarmor', 'sshd')}
        self.assertEqual(json.loads(line['flow_id'])['http']['url'], eve['http']['url'])  # EVE entero, sin cabecera
        self.assertRegex(line['filterlog'], r'^<134>1 \S+ fw-lab filterlog 777 - - 5,,,1000000103,')
        self.assertTrue(line['CEF:'].endswith('udm-lab CEF:0|Ubiquiti|UniFi Network|9.0.114|400|Internet Down|3|UNIFIcategory=System'))
        self.assertIn(' fw-lab zenarmor[321]: daemon=zenarmor,', line['zenarmor'])
        self.assertIn('Failed password#012Dec 17 00:00:00', line['sshd'])
        self.assertFalse((work / 'remote' / '127.0.0.32.log').exists())  # emisor no registrado: descartado


class ApplyRsyslogTests(SimpleTestCase):
    def setUp(self):
        self.work = Path(tempfile.mkdtemp())
        self.config = self.work / '60-soc-remoto.conf'
        self.agent = self.work / 'ossec.conf'
        self.agent.write_text('<ossec_config>\n' + wazuh5_syslog.AGENT_LOCALFILE + '</ossec_config>\n')
        self.calls = []
        self.answers = {}
        for target, value in ((wazuh5_syslog, ('CONFIG', str(self.config))), (sync, ('AGENT_CONFIG', self.agent))):
            patcher = mock.patch.object(target, *value)
            patcher.start()
            self.addCleanup(patcher.stop)
        for name, side_effect in (('core.management.commands.sync_wazuh_sources.subprocess.run', self.run_command),
                                  ('core.management.commands.sync_wazuh_sources.os.chown', None)):
            patcher = mock.patch(name, side_effect=side_effect)
            patcher.start()
            self.addCleanup(patcher.stop)

    def run_command(self, command, **kwargs):
        self.calls.append(command)
        key = ' '.join(command[-2:]) if command[0].endswith('systemctl') else 'check'
        code, out = self.answers.get(key, (0, 'active\n'))
        return subprocess.CompletedProcess(command, code, out, '')

    def restarts(self):
        return [c for c in self.calls if c[-2:] == ['restart', 'rsyslog']]

    def test_new_senders_are_added_validated_and_rsyslog_restarted_once(self):
        sync.apply_rsyslog(['198.51.100.10'])
        self.assertEqual(wazuh5_syslog.sources_in(self.config.read_text()), {'198.51.100.10'})
        self.assertEqual(self.calls[0], ['/usr/sbin/rsyslogd', '-N1'])
        self.assertEqual(len(self.restarts()), 1)
        # Como `<allowed-ips>`, la lista solo crece; sin cambios no se reinicia nada.
        sync.apply_rsyslog(['198.51.100.11'])
        self.assertEqual(wazuh5_syslog.sources_in(self.config.read_text()), {'198.51.100.10', '198.51.100.11'})
        sync.apply_rsyslog(['198.51.100.11'])
        self.assertEqual(len(self.restarts()), 2)

    def test_a_rejected_configuration_is_restored(self):
        sync.apply_rsyslog(['198.51.100.10'])
        before = self.config.read_text()
        self.answers['check'] = (1, '')
        with self.assertRaisesMessage(CommandError, 'se restauró la anterior'):
            sync.apply_rsyslog(['198.51.100.11'])
        self.assertEqual(self.config.read_text(), before)
        self.config.unlink()
        with self.assertRaises(CommandError):
            sync.apply_rsyslog(['198.51.100.11'])
        self.assertFalse(self.config.exists())  # sin archivo previo, no queda uno a medias

    def test_the_receiver_is_not_ready_without_rsyslog_or_the_agent_reading_the_files(self):
        self.answers['is-active wazuh-agent'] = (3, 'inactive\n')
        with self.assertRaisesMessage(CommandError, 'agente de Wazuh del servidor no está activo'):
            sync.apply_rsyslog(['198.51.100.10'])
        self.answers.pop('is-active wazuh-agent')
        self.answers['is-active rsyslog'] = (3, 'failed\n')
        with self.assertRaisesMessage(CommandError, 'rsyslog no está activo'):
            sync.apply_rsyslog(['198.51.100.10'])
        self.answers.pop('is-active rsyslog')
        self.agent.write_text('<ossec_config></ossec_config>\n')
        with self.assertRaisesMessage(CommandError, 'no lee los archivos de los emisores'):
            sync.apply_rsyslog(['198.51.100.10'])


class SyncCommandWazuh5Tests(TestCase):
    def setUp(self):
        company = Client.objects.create(name='Talleres Ejemplo', code='talleres')
        site = Site.objects.create(client=company, name='Palma', code='palma')
        self.device = Device.objects.create(site=site, name='FW-Palma', vendor='opnsense')
        self.config = ExportConfiguration.objects.create(device=self.device, source_ip='198.51.100.10', status='configured')

    @override_settings(SOC_WAZUH_VERSION=5)
    def test_wazuh5_marks_the_receiver_ready_only_after_rsyslog_is_applied(self):
        with mock.patch('core.management.commands.sync_wazuh_sources.os.geteuid', return_value=0), \
                mock.patch.object(sync, 'apply_rsyslog', side_effect=CommandError('rsyslog no está activo')) as apply, \
                mock.patch.object(sync.Command, 'apply_wazuh4') as wazuh4:
            with self.assertRaises(CommandError):
                call_command('sync_wazuh_sources')
            apply.assert_called_once_with(['198.51.100.10'])
            wazuh4.assert_not_called()  # con Wazuh 5 no se toca ossec.conf
            self.config.refresh_from_db()
            self.assertFalse(self.config.receiver_ready)
            apply.side_effect = None
            call_command('sync_wazuh_sources', stdout=open(os.devnull, 'w'))
        self.config.refresh_from_db()
        self.assertTrue(self.config.receiver_ready)


class OnboardingWazuh5Tests(TestCase):
    def setUp(self):
        company = Client.objects.create(name='Talleres Ejemplo', code='talleres')
        site = Site.objects.create(client=company, name='Palma', code='palma')
        # OPNsense: admite cualquier decodificador, así que solo la comprobación de Wazuh 5 descarta el genérico.
        self.device = Device.objects.create(site=site, name='FW-Palma', vendor='opnsense')
        self.row = FirewallOnboarding.objects.create(device=self.device, step=5, method='manual',
                                                     verification_started_at=timezone.now() - timedelta(seconds=10))
        ExportConfiguration.objects.create(device=self.device, destination='172.20.10.20', source_ip='198.51.100.11',
                                           status='configured', receiver_ready=True)

    def stored(self, integration='soc-unifi'):
        doc = json.loads((FIXTURES / 'almacenado-unifi-caida.json').read_text())['_source']
        doc['@timestamp'] = timezone.now().isoformat()
        doc['wazuh']['integration']['name'] = integration
        return {'_source': doc}

    def answer(self, *docs, timed_out=False):
        return lambda body: {'timed_out': timed_out, '_shards': {'failed': 0}, 'hits': {'hits': list(docs)}}

    @override_settings(SOC_WAZUH_VERSION=5)
    def test_a_classified_wazuh5_event_from_the_sender_file_confirms_the_device(self):
        from .onboarding_verification import confirm_onboarding_events, wazuh5_events
        bodies = []
        search = self.answer(self.stored('wazuh-core'))
        self.assertEqual(confirm_onboarding_events(wazuh5_events(search)), 0)  # sin interpretar no acredita nada
        events = wazuh5_events(lambda body: bodies.append(body) or self.answer(self.stored())(body))
        self.assertEqual(bodies[0]['query']['bool']['filter'][0],
                         {'terms': {'wazuh.protocol.location': ['/var/log/remote/198.51.100.11.log']}})
        self.assertEqual(confirm_onboarding_events(events), 1)
        self.device.refresh_from_db()
        self.assertEqual(self.device.integration, 'connected')

    @override_settings(SOC_WAZUH_VERSION=5)
    def test_an_incomplete_answer_is_reported_and_confirms_nothing(self):
        from . import onboarding_verification
        with mock.patch.object(onboarding_verification, 'wazuh5_events', side_effect=ValueError('incompleta')):
            self.assertEqual(onboarding_verification.verify_pending_onboardings(), 0)
        self.row.refresh_from_db()
        self.assertIn('No se pudo leer la salida de Wazuh', self.row.verification_error)
        self.assertIsNone(self.row.verified_at)
        with self.assertRaises(ValueError):  # invariante 5: incompleta no es «sin eventos»
            onboarding_verification.wazuh5_events(self.answer(self.stored(), timed_out=True))
