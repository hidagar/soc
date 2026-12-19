"""Traslado del portal a una VM nueva (M23, S.5a): exportar, comprobar e importar con archivos y una base SQLite
reales en directorios temporales. Sin systemctl: una función que anota las órdenes."""
import io
import json
import os
import sqlite3
import tarfile
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest import mock

from cryptography.fernet import Fernet
from django.conf import settings
from django.core.management import call_command
from django.core.management.base import CommandError
from django.db import connection
from django.test import SimpleTestCase, TestCase

from core import traslado
from core.models import Client

SECRET = 'SOC_PORTAL_SECRET_KEY=clave-secreta-de-prueba'


class Systemctl:
    def __init__(self, timers=('soc-monitor.timer', 'soc-weekly-reports.timer', 'soc-wazuh-dashboards.timer')):
        self.timers, self.calls = list(timers), []

    def __call__(self, *args):
        self.calls.append(args)
        out = '\n'.join(f'{t} enabled enabled' for t in self.timers) if args[0] == 'list-unit-files' else ''
        return mock.Mock(stdout=out, returncode=0)


@unittest.skipUnless(connection.vendor == 'sqlite', 'el traslado solo admite la base SQLite del portal')
class Base(TestCase):
    @classmethod
    def setUpClass(cls):
        # La base de pruebas, ya migrada, como base de origen: copiada antes de abrir la transacción de cada prueba.
        cls.source = Path(tempfile.mkdtemp()) / 'origen.sqlite3'
        connection.ensure_connection()
        with closing(sqlite3.connect(cls.source)) as target:
            connection.connection.backup(target)
        super().setUpClass()

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.config, self.firewalls, self.share = self.tmp / 'etc-soc-portal', self.tmp / 'firewalls', self.tmp / 'share'
        self.flows = self.tmp / 'flows'
        for folder in (self.config / 'ssh', self.firewalls, self.share, self.flows):
            folder.mkdir(parents=True)
        (self.config / 'portal.env').write_text(f"{SECRET}\nSOC_PORTAL_ALLOWED_HOSTS=172.20.10.20,soc.example.test\n"
                                                "SOC_WAZUH_VERSION=4\nSOC_PORTAL_MAIL_KEY='con $ y espacios'\n")
        (self.config / 'tls.key').write_text('clave privada tls')
        (self.config / 'ssh' / 'id_ed25519').write_text('clave ssh')
        (self.config / 'recovery.key').write_bytes(Fernet.generate_key())
        (self.config / '.portal.env.tmp').write_text('resto')
        (self.config / 'enlace').symlink_to(self.config / 'tls.key')
        (self.firewalls / 'fw-1.socbak').write_bytes(b'cifrado')
        (self.share / 'wg-soc.pub').write_text('clave pública')
        (self.flows / 'flujos.jsonl').write_text('{}')
        self.database = self.tmp / 'portal.sqlite3'
        self.database.write_bytes(self.source.read_bytes())
        self.out = self.tmp / 'traslado'
        roots = ((self.config, 'config/soc-portal'), (self.firewalls, 'firewalls/encrypted'),
                 (self.flows, 'data/flow-observations'), (self.share, 'share/soc-portal'))
        for patcher in (mock.patch.object(traslado, 'ROOTS', roots), mock.patch.object(traslado, 'CONFIG', self.config),
                        mock.patch.object(traslado, 'OUT', self.out), mock.patch.object(traslado, 'REFERENCE', ()),
                        mock.patch.object(traslado, 'SKIP', {self.config / 'recovery.key'}),
                        mock.patch.object(traslado, '_database_path', return_value=self.database),
                        mock.patch('core.recovery.KEY', self.config / 'recovery.key')):
            patcher.start()
            self.addCleanup(patcher.stop)

    def export(self, run=None):
        return traslado.export(out=self.out, run=run or Systemctl())


class ExportTests(Base):
    def test_the_archive_is_encrypted_complete_and_leaves_the_key_out(self):
        path, info = self.export()
        self.assertEqual(oct(path.stat().st_mode & 0o777), '0o600')
        raw = path.read_bytes()
        self.assertNotIn(b'clave-secreta-de-prueba', raw)
        self.assertNotIn(b'clave privada tls', raw)
        self.assertEqual(info['temporizadores'], ['soc-monitor.timer', 'soc-wazuh-dashboards.timer', 'soc-weekly-reports.timer'])
        with tempfile.TemporaryDirectory() as work:
            manifest = traslado.unpack(path, work)
            names = set(manifest['archivos'])
            self.assertEqual(names, {'portal.sqlite3', 'config/soc-portal/portal.env', 'config/soc-portal/tls.key',
                                     'config/soc-portal/ssh/id_ed25519', 'firewalls/encrypted/fw-1.socbak',
                                     'data/flow-observations/flujos.jsonl', 'share/soc-portal/wg-soc.pub'},
                             'sin la clave de copias, temporales ni enlaces')
            self.assertEqual((Path(work) / 'contenido/config/soc-portal/portal.env').read_text().splitlines()[0], SECRET)
        self.assertFalse(list(self.out.glob('build-*')), 'no deja la copia en claro')

    def test_a_foreign_or_altered_archive_is_rejected(self):
        path, _ = self.export()
        data = bytearray(path.read_bytes())
        data[-20] ^= 1
        altered = self.tmp / 'alterado.socbak'
        altered.write_bytes(bytes(data))
        with tempfile.TemporaryDirectory() as work, self.assertRaisesMessage(traslado.TrasladoError, 'descifrar'):
            traslado.unpack(altered, work)
        (self.config / 'recovery.key').write_bytes(Fernet.generate_key())  # otra máquina, otra clave
        with tempfile.TemporaryDirectory() as work, self.assertRaisesMessage(traslado.TrasladoError, 'descifrar'):
            traslado.unpack(path, work)

    def crafted(self, members, manifest):
        """Archivo cifrado con la clave de copias y el contenido dado."""
        from core.copia_cifrada import encrypt_file
        from core.recovery import cipher
        name = f'a-mano-{len(list(self.tmp.glob("a-mano-*")))}'
        plain = self.tmp / (name + '.tar.gz')
        with tarfile.open(plain, 'w:gz') as tar:
            for member, body in [('manifest.json', json.dumps(manifest).encode()), *members]:
                info = tarfile.TarInfo(member)
                info.size = len(body)
                tar.addfile(info, io.BytesIO(body))
        target = self.tmp / (name + '.socbak')
        encrypt_file(plain, target, cipher())
        return target

    def test_entries_outside_the_manifest_or_with_paths_are_rejected(self):
        db = self.database.read_bytes()
        import hashlib
        files = {'portal.sqlite3': {'sha256': hashlib.sha256(db).hexdigest(), 'modo': 0o600}}
        good = {'formato': traslado.FORMAT, 'archivos': files, 'migraciones': [], 'temporizadores': []}
        for members, manifest, message in (
                ([('portal.sqlite3', db), ('../../etc/cron.d/x', b'x')], good, 'entrada no válida'),
                ([('portal.sqlite3', db), ('config/soc-portal/extra', b'x')], good, 'manifiesto'),
                ([('portal.sqlite3', b'no es una base')], good, 'huella'),
                ([('portal.sqlite3', db)], dict(good, formato='otro'), 'no es un traslado')):
            with self.subTest(message=message), tempfile.TemporaryDirectory() as work, \
                    self.assertRaisesMessage(traslado.TrasladoError, message):
                traslado.unpack(self.crafted(members, manifest), work)


class MergeEnvTests(SimpleTestCase):
    def test_secrets_stay_as_they_are_and_only_version_and_hosts_change(self):
        origin = (f"{SECRET}\nSOC_PORTAL_ALLOWED_HOSTS=172.20.10.20,soc.example.test\nSOC_WAZUH_VERSION=4\n"
                  "SOC_PORTAL_MAIL_KEY='con $ y espacios'\n# comentario\nSOC_PORTAL_SETUP_TOKEN_HASH=abc\n")
        local = 'SOC_PORTAL_SECRET_KEY=otra\nSOC_PORTAL_ALLOWED_HOSTS=172.20.10.21,soc.example.test\n'
        merged = traslado.merge_env(origin, local)
        self.assertEqual(merged.splitlines(), [SECRET, 'SOC_PORTAL_ALLOWED_HOSTS=172.20.10.20,soc.example.test,172.20.10.21',
                                               'SOC_WAZUH_VERSION=5', "SOC_PORTAL_MAIL_KEY='con $ y espacios'", '# comentario'])
        self.assertIn('SOC_WAZUH_VERSION=5', traslado.merge_env(SECRET + '\n', ''))
        self.assertNotIn('evil', traslado.merge_env(SECRET + '\n', 'SOC_PORTAL_ALLOWED_HOSTS=a.test,evil host;rm\n'))


class ImportTests(Base):
    def setUp(self):
        super().setUp()
        self.path, _ = self.export()
        self.target = Path(tempfile.mkdtemp())
        self.new_config, self.units = self.target / 'etc-soc-portal', self.target / 'systemd'
        self.new_config.mkdir()
        self.units.mkdir()
        (self.new_config / 'portal.env').write_text('SOC_PORTAL_SECRET_KEY=nueva\nSOC_PORTAL_ALLOWED_HOSTS=172.20.10.21\n')
        self.new_db = self.target / 'portal.sqlite3'
        self.new_db.write_bytes(b'')
        real_install = traslado._install

        def install(source, target, mode, group=None):
            moved = {'/var/lib/soc-recovery/firewalls': self.target / 'firewalls',
                     '/var/lib/soc-portal/flow-observations': self.target / 'flows',
                     '/usr/local/share/soc-portal': self.target / 'share'}
            for prefix, folder in moved.items():
                if str(target).startswith(prefix):
                    target = folder / Path(target).relative_to(prefix)
            return real_install(source, target, mode, None)
        for patcher in (mock.patch.object(traslado, 'CONFIG', self.new_config),
                        mock.patch.object(traslado, 'UNITS_DIR', self.units),
                        mock.patch.object(traslado, 'TIMERS_FILE', self.new_config / 'temporizadores-cambio'),
                        mock.patch.object(traslado, '_database_path', return_value=self.new_db),
                        mock.patch.object(traslado, '_install', side_effect=install),
                        mock.patch('core.traslado.os.chown'),  # en CI no se es root
                        mock.patch('pwd.getpwnam', return_value=mock.Mock(pw_uid=os.getuid())),
                        mock.patch('grp.getgrnam', return_value=mock.Mock(gr_gid=os.getgid())),
                        mock.patch('django.db.connection.close'),
                        mock.patch('django.core.management.call_command')):
            patcher.start()
            self.addCleanup(patcher.stop)
        # La clave de copias se lleva a la VM nueva antes de importar.
        (self.new_config / 'recovery.key').write_bytes((self.config / 'recovery.key').read_bytes())
        patcher = mock.patch('core.recovery.KEY', self.new_config / 'recovery.key')
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_import_installs_everything_stopped_and_keeps_what_was_there(self):
        run = Systemctl(timers=('soc-monitor.timer',))
        done = traslado.import_(self.path, run=run)
        self.assertTrue(done)
        with closing(sqlite3.connect(self.new_db)) as db:
            self.assertTrue(db.execute('SELECT count(*) FROM django_migrations').fetchone()[0])
        env = (self.new_config / 'portal.env').read_text()
        self.assertIn(SECRET, env, 'las claves de origen: sin ellas no se descifra la base')
        self.assertIn('SOC_PORTAL_ALLOWED_HOSTS=172.20.10.20,soc.example.test,172.20.10.21', env)
        self.assertIn('SOC_WAZUH_VERSION=5', env)
        self.assertEqual((self.new_config / 'ssh/id_ed25519').read_text(), 'clave ssh')
        self.assertEqual((self.target / 'firewalls/fw-1.socbak').read_bytes(), b'cifrado')
        self.assertEqual((self.target / 'share/wg-soc.pub').read_text(), 'clave pública')
        before = next(self.out.glob('antes-*'))
        self.assertIn('SOC_PORTAL_SECRET_KEY=nueva', (before / 'soc-portal/portal.env').read_text(), 'lo anterior se guarda')
        installed = {p.name for p in self.units.iterdir()}
        for units in traslado.PORTAL_TIMERS.values():
            self.assertTrue({Path(u).name for u in units} <= installed)
        wanted = (self.new_config / 'temporizadores-cambio').read_text().split()
        self.assertEqual(wanted, sorted({'soc-weekly-reports.timer', 'soc-monitor.timer', *traslado.REMOTE_TIMERS}),
                         'las del origen que son del portal, más las de dos máquinas; nunca los paneles de Wazuh')
        verbs = [c[0] for c in run.calls]
        self.assertNotIn('enable', verbs, 'nada se activa hasta la ventana del cambio')
        self.assertFalse([c for c in run.calls if c[0] == 'start' and any(a.endswith('.timer') for a in c[1:])])
        self.assertIn(('stop', 'soc-portal.service', 'soc-*.timer', 'soc-*.service'), run.calls)
        self.assertIn(('disable', 'soc-monitor.timer'), run.calls)
        self.assertEqual(run.calls[-1], ('start', 'soc-portal.service'))
        from core.models import WorkerState
        self.assertEqual(WorkerState.objects.get(pk='traslado').details['origen'], traslado.summary(
            traslado.unpack(self.path, tempfile.mkdtemp()))['origen'], 'anota el traslado: de él parte el cursor del cambio')

    def test_a_portal_with_data_is_not_replaced_without_asking(self):
        Client.objects.create(name='Ya existe', code='existe')
        run = Systemctl()
        with self.assertRaisesMessage(traslado.TrasladoError, '--sustituir'):
            traslado.import_(self.path, run=run)
        self.assertEqual(run.calls, [], 'no para nada')
        traslado.import_(self.path, replace=True, run=Systemctl())

    def test_older_code_than_the_origin_is_refused_before_stopping_anything(self):
        run = Systemctl()
        with mock.patch.object(traslado, '_known_migrations', return_value=[]), \
                self.assertRaisesMessage(traslado.TrasladoError, 'más antiguo'):
            traslado.import_(self.path, run=run)
        self.assertFalse([c for c in run.calls if c[0] == 'stop'])


class CommandTests(Base):
    def test_root_only_and_the_output_has_no_secrets(self):
        with mock.patch('core.management.commands.trasladar_portal.os.geteuid', return_value=1000), \
                self.assertRaisesMessage(CommandError, 'root'):
            call_command('trasladar_portal', '--exportar')
        out = io.StringIO()
        # Tras parar, ya no queda ninguno activado: el archivo anota los que lo estaban antes de --final.
        with mock.patch('core.management.commands.trasladar_portal.os.geteuid', return_value=0), \
                mock.patch.object(traslado, 'enabled_timers', side_effect=[['soc-monitor.timer'], []]), \
                mock.patch.object(traslado, '_systemctl') as systemctl:
            call_command('trasladar_portal', '--exportar', '--final', stdout=out)
            path = next(self.out.glob('soc-traslado-*.socbak'))
            call_command('trasladar_portal', '--comprobar', str(path), stdout=out)
        text = out.getvalue()
        self.assertIn('Temporizadores activos en el origen: soc-monitor.timer.', text)
        self.assertIn('Archivo íntegro', text)
        self.assertIn('temporizadores desactivados', text)
        self.assertEqual((self.out / 'temporizadores-origen').read_text().split(), ['soc-monitor.timer'])
        self.assertTrue(systemctl.called)
        for secret in ('clave-secreta-de-prueba', 'clave privada tls', 'clave ssh'):
            self.assertNotIn(secret, text)


class UnitsTests(SimpleTestCase):
    def test_every_portal_unit_exists_in_the_repository(self):
        for timer, units in traslado.PORTAL_TIMERS.items():
            self.assertIn(timer, [Path(u).name for u in units])
            for unit in units:
                self.assertTrue((Path(settings.BASE_DIR) / unit).is_file(), unit)
        self.assertLessEqual(set(traslado.REMOTE_TIMERS), set(traslado.PORTAL_TIMERS))
