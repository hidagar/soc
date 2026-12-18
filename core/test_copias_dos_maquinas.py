"""M23, S.4 (b): copia propia de cada máquina. La del portal sin las piezas de Wazuh y con la copia cifrada de la VM de
Wazuh dentro; la de la VM, cifrada con su clave, verificada por partes y subida al portal. Sin red ni root."""
import hashlib
import json
import os
import sqlite3
import tempfile
import time
from contextlib import closing
from pathlib import Path
from unittest import mock

from cryptography.fernet import Fernet, InvalidToken
from django.test import SimpleTestCase, TestCase, override_settings

from core import copia_cifrada, recovery, servicio_soc, wazuh_node
from core.models import BackupRun

TOKEN = 'token-del-servicio-' + 'x' * 24
TOKEN_SHA = hashlib.sha256(TOKEN.encode()).hexdigest()


def now_ms():
    return int(time.time() * 1000)


def write(path, text='x'):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


class EncryptedFormatTests(SimpleTestCase):
    def test_round_trip_and_tampering(self):
        box = Fernet(Fernet.generate_key())
        work = Path(tempfile.mkdtemp())
        plain = write(work / 'plano.bin', 'contenido ' * 300000)
        copia_cifrada.encrypt_file(plain, work / 'copia.socbak', box)
        copia_cifrada.decrypt_file(work / 'copia.socbak', work / 'vuelta.bin', box)
        self.assertEqual((work / 'vuelta.bin').read_bytes(), plain.read_bytes())
        data = (work / 'copia.socbak').read_bytes()
        with self.assertRaises(ValueError):
            copia_cifrada.decrypt_file(data[:-40], work / 'x', box)  # truncada
        with self.assertRaises(InvalidToken):
            copia_cifrada.decrypt_file(data, work / 'x', Fernet(Fernet.generate_key()))  # otra clave

    def test_the_restore_command_leaves_nothing_with_a_wrong_key(self):
        box = Fernet(Fernet.generate_key())
        work = Path(tempfile.mkdtemp())
        copia_cifrada.encrypt_file(write(work / 'p.bin'), work / 'c.socbak', box)
        (work / 'otra.key').write_bytes(Fernet.generate_key())
        with self.assertRaises(SystemExit):
            copia_cifrada.main(['--descifrar', str(work / 'c.socbak'), str(work / 'salida.tar.gz'), str(work / 'otra.key')])
        self.assertFalse((work / 'salida.tar.gz').exists())


class VmCopyTests(SimpleTestCase):
    """La copia de la configuración de la VM de Wazuh, con un sistema de archivos de prueba."""

    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        etc = self.root / 'etc'
        write(etc / 'wazuh-indexer/opensearch.yml', 'cluster.name: prueba')
        write(etc / 'wazuh-dashboard/opensearch_dashboards.yml', 'server.port: 443')
        write(etc / 'wazuh-manager/wazuh-manager.conf', '<ossec_config/>')
        write(etc / 'soc-nodo/nodo.env', 'SOC_NODO_PORTAL_URL=https://10.20.0.10:8443')
        self.key = etc / 'soc-nodo/copia.key'
        self.key.write_bytes(Fernet.generate_key())
        rbac = self.root / 'var/rbac.db'
        rbac.parent.mkdir(parents=True)
        with closing(sqlite3.connect(rbac)) as db:
            db.execute('CREATE TABLE users (id INTEGER)')
            db.commit()
        roots = ((etc / 'wazuh-indexer', 'config/indexer'), (etc / 'wazuh-dashboard', 'config/dashboard'),
                 (etc / 'wazuh-manager', 'config/wazuh-manager'), (etc / 'soc-nodo', 'config/soc-nodo'))
        security = {kind: {f'{kind}-de-prueba': {}} for kind in ('securityconfig', 'roles', 'rolesmapping', 'actiongroups',
                                                                    'internalusers', 'tenants')}
        for patcher in (mock.patch.object(servicio_soc, 'COPY_ROOTS', roots),
                        mock.patch.object(servicio_soc, 'COPY_FILES', ((etc / 'no-existe', 'config/no-existe'),)),
                        mock.patch.object(servicio_soc, 'COPY_RBAC', (rbac, 'config/wazuh-manager-api/security/rbac.db')),
                        mock.patch.object(servicio_soc, 'COPY_KEY', self.key),
                        mock.patch('core.indexer_admin.admin_request',
                                   side_effect=lambda path: security[path.rsplit('/', 1)[1]])):
            patcher.start()
            self.addCleanup(patcher.stop)
        self.state = self.root / 'estado'

    def test_the_copy_is_encrypted_verified_and_never_carries_its_key(self):
        path, manifest = servicio_soc.build_vm_copy(self.state, now_ms(), 'soc-20261218031700')
        self.assertTrue(servicio_soc.COPY_NAME.fullmatch(path.name))
        self.assertEqual(oct(path.stat().st_mode & 0o777), '0o600')
        self.assertTrue(path.read_bytes().startswith(copia_cifrada.MAGIC))
        self.assertNotIn(self.key.read_bytes(), path.read_bytes())
        self.assertNotIn('config/soc-nodo/copia.key', manifest['files'], 'la clave queda fuera de su copia')
        for name in ('config/live-security/internalusers.json', 'config/wazuh-manager-api/security/rbac.db',
                     'config/indexer/opensearch.yml', 'config/soc-nodo/nodo.env'):
            self.assertIn(name, manifest['files'])
        self.assertEqual(manifest['snapshot'], 'soc-20261218031700')
        self.assertGreaterEqual(servicio_soc.verify_vm_copy(path)['archivos'], 10)
        other = self.root / 'otra.key'
        other.write_bytes(Fernet.generate_key())
        with self.assertRaisesMessage(ValueError, 'no se descifra'):
            servicio_soc.verify_vm_copy(path, other)

    def test_a_copy_without_the_essential_pieces_does_not_verify(self):
        (self.root / 'etc/soc-nodo/nodo.env').unlink()
        path, _ = servicio_soc.build_vm_copy(self.state, now_ms())
        with self.assertRaisesMessage(ValueError, 'faltan piezas'):
            servicio_soc.verify_vm_copy(path)

    def test_the_daily_run_makes_the_copy_and_keeps_at_least_the_newest(self):
        (self.state).mkdir()
        (self.state / 'snapshot-deseado.json').write_text(json.dumps({'retencion_dias': 1}))
        old = now_ms() - 3 * 24 * 3600 * 1000
        with mock.patch('core.snapshot_indexador.remove_restore_leftovers'), \
                mock.patch('core.snapshot_indexador.create', return_value=['.kibana_1', 'wazuh-alerts-x']), \
                mock.patch('core.snapshot_indexador.test_restore', return_value={'native_restore': 'ok'}), \
                mock.patch('core.snapshot_indexador.expire'):
            first = servicio_soc.run_snapshot(self.state, old)
            os.utime(self.state / 'copias' / first['copia']['nombre'], (old / 1000, old / 1000))
            info = servicio_soc.run_snapshot(self.state, now_ms())
        self.assertTrue(info['copia']['verificada'])
        self.assertFalse(info['copia']['subida'])
        self.assertEqual(sorted(p.name for p in (self.state / 'copias').glob('*.socbak')), [info['copia']['nombre']],
                         'la copia vieja caduca con la retención; la nueva queda')

    def test_the_minute_run_uploads_the_copy_and_retries_until_it_arrives(self):
        self.state.mkdir()
        path, _ = servicio_soc.build_vm_copy(self.state, now_ms())
        info = {'ultimo': 'soc-20261218031700', 'creado_ms': now_ms(), 'indices': 20, 'prueba': 'ok',
                'copia': {'nombre': path.name, 'creada_ms': now_ms(), 'verificada': True, 'subida': False,
                          'sha256': copia_cifrada.file_hash(path)}}
        (self.state / 'snapshot.json').write_text(json.dumps(info))
        channel = mock.Mock()
        channel.upload_copy.side_effect = OSError('portal caído')
        context = servicio_soc.Context(channel, self.state, now_ms())
        result = servicio_soc._snapshot({'retencion_dias': 15}, context)
        self.assertFalse(result['ok'])
        self.assertIn('aún no ha llegado al portal', result['mensaje'])
        channel.upload_copy.side_effect = None
        result = servicio_soc._snapshot({'retencion_dias': 15}, context)
        channel.upload_copy.assert_called_with(path, path.name, info['copia']['sha256'])
        self.assertTrue(result['ok'])
        self.assertTrue(result['copia_subida'])
        servicio_soc._snapshot({'retencion_dias': 15}, context)
        self.assertEqual(channel.upload_copy.call_count, 2, 'una vez subida, no se repite')
        servicio_soc.check_result('snapshot', result)


@override_settings(SOC_WAZUH_VERSION=5, SOC_WAZUH_REMOTE=True, SOC_NODE_TOKEN_SHA256=TOKEN_SHA)
class PortalReceivesTheVmCopyTests(TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp()) / 'nodo-copias'
        patcher = mock.patch.dict(os.environ, {'SOC_NODO_COPIAS_DIR': str(self.dir)})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.body = copia_cifrada.MAGIC + os.urandom(4000)

    def post(self, name, body=None, sha=None, token=TOKEN):
        body = self.body if body is None else body
        return self.client.post('/nodo/copia/', body, content_type='application/octet-stream', secure=True,
                                HTTP_AUTHORIZATION='Bearer ' + token, HTTP_X_SOC_COPIA=name,
                                HTTP_X_SOC_COPIA_SHA256=sha or hashlib.sha256(body).hexdigest())

    def test_the_copy_is_stored_as_is_only_with_a_matching_digest(self):
        self.assertEqual(self.post('soc-wazuh-20261218T031700Z.socbak', token='otro-token-' + 'y' * 20).status_code, 401)
        for name, body, sha in (('../portal.env', None, None), ('soc-wazuh-20261218T031700Z.socbak', b'no cifrada', None),
                                ('soc-wazuh-20261218T031700Z.socbak', None, 'a' * 64)):
            with self.subTest(name=name):
                self.assertEqual(self.post(name, body, sha).status_code, 400)
        self.assertFalse(list(self.dir.glob('*.socbak')))
        self.assertEqual(self.post('soc-wazuh-20261218T031700Z.socbak').status_code, 200)
        stored = self.dir / 'soc-wazuh-20261218T031700Z.socbak'
        self.assertEqual(stored.read_bytes(), self.body)
        self.assertEqual(oct(stored.stat().st_mode & 0o777), '0o600')
        for day in range(19, 23):
            self.post(f'soc-wazuh-202612{day}T031700Z.socbak')
        self.assertEqual(sorted(p.name for p in self.dir.glob('*.socbak'))[0], 'soc-wazuh-20261220T031700Z.socbak',
                         'se guardan las tres últimas')
        self.assertEqual(wazuh_node.latest_vm_copy().name, 'soc-wazuh-20261222T031700Z.socbak')
        with override_settings(SOC_WAZUH_REMOTE=False):
            self.assertEqual(self.post('soc-wazuh-20261223T031700Z.socbak').status_code, 404)


@override_settings(SOC_WAZUH_VERSION=5, SOC_WAZUH_REMOTE=True)
class PortalBackupTests(TestCase):
    def test_the_portal_copy_has_its_own_profile_and_carries_the_vm_copy(self):
        work = Path(tempfile.mkdtemp())
        conf = work / 'etc/soc-portal'
        for name in ('portal.env', 'nodo-firma.key', 'indexer-reader.json', 'indexer-projection.json'):
            write(conf / name, 'SOC_PORTAL_SECRET_KEY=x' if name == 'portal.env' else '{}')
        write(work / 'srv/manage.py', '# manage')
        write(work / 'etc/nginx/snippets/soc-wazuh-rutas.conf', 'location /wazuh/ {}')
        write(work / 'etc/nginx/sites-available/soc-nodo', 'server {}')
        vm_copy = work / 'nodo-copias/soc-wazuh-20261218T031700Z.socbak'
        vm_copy.parent.mkdir()
        vm_copy.write_bytes(copia_cifrada.MAGIC + b'opaca')
        key = work / 'recovery.key'
        key.write_bytes(Fernet.generate_key())
        database = work / 'portal.sqlite3'
        with closing(sqlite3.connect(database)) as db:
            db.execute('CREATE TABLE django_migrations (id INTEGER)')
            db.execute('INSERT INTO django_migrations VALUES (1)')
            db.commit()
        roots = ((conf, 'config/soc-portal'), (work / 'srv', 'code/portal'), (work / 'etc/nginx', 'config/nginx'))
        run = BackupRun.objects.create()
        with mock.patch.object(recovery, 'ROOT', work / 'copias'), mock.patch.object(recovery, 'KEY', key), \
                mock.patch.object(recovery, 'BACKUP_ROOTS', roots), \
                mock.patch.object(recovery, 'dump_database', return_value={'portal.sqlite3': database}), \
                mock.patch.object(recovery, 'native_snapshot', side_effect=AssertionError('snapshot local')), \
                mock.patch('core.indexer_admin.admin_request', side_effect=AssertionError('certificado de administración')), \
                mock.patch.dict(os.environ, {'SOC_NODO_COPIAS_DIR': str(vm_copy.parent)}):
            recovery.make_backup(run)
        run.refresh_from_db()
        self.assertEqual(run.status, 'local_verified', run.error)
        self.assertEqual(run.details['profile'], 3)
        self.assertEqual(run.details['coverage'], {'portal': True, 'wazuh_vm_copy': True})
        self.assertEqual(run.details['wazuh_vm']['copia'], vm_copy.name)
        self.assertNotIn('indexer_snapshot', run.details)
        plain = work / 'vuelta.tar.gz'
        copia_cifrada.decrypt_file(work / 'copias' / run.filename, plain, Fernet(key.read_bytes()))
        import tarfile
        with tarfile.open(plain) as archive:
            self.assertEqual(archive.extractfile('wazuh-vm/' + vm_copy.name).read(), vm_copy.read_bytes(),
                             'la copia de la VM va tal cual: el portal no tiene su clave')

    def test_a_portal_copy_missing_its_own_keys_does_not_verify(self):
        from core.recovery_components import verify_profile
        manifest = {'profile': 3, 'wazuh_vm': {'copia': None}}
        hashes = {name: 'x' for name in ('config/soc-portal/portal.env', 'code/portal/manage.py', 'portal.sqlite3')}
        with self.assertRaises(ValueError):
            verify_profile(manifest, hashes)
