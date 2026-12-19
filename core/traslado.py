"""Traslado del portal a una VM nueva (M23, S.5a): de `socibred` al portal de dos máquinas.

Un archivo cifrado con la clave de copias del portal (`/etc/soc-portal/recovery.key`, formato SOCBAK2 de
`core/copia_cifrada.py`), que se lleva a mano de una VM a la otra junto con esa clave. Lleva solo lo del portal:
- **la base** (copia consistente con la API de copias de SQLite);
- **`/etc/soc-portal`**, con `portal.env` y sus claves: sin ellas no se descifra lo guardado en la base;
- **las copias cifradas de los firewalls** y los datos de los flujos;
- **la clave pública de la VPN** de las sedes. La privada no viaja aquí: se copia a la VM de Wazuh.
- **Como referencia**, el sitio de Nginx del portal, que no se instala.

No lleva Wazuh 4, su histórico ni sus certificados: el portal nuevo no los usa (decidido el 19/12/2026).

Al importar, en la VM nueva y como root:
- se para el portal y todos los temporizadores `soc-*`;
- se guarda lo que hubiera en `/var/lib/soc-recovery/traslado/antes-*`;
- se instalan la base y la configuración. `portal.env` es el de origen, con `SOC_WAZUH_VERSION=5` y los nombres
  admitidos de las dos máquinas;
- se aplican las migraciones y se instalan desde el repositorio las unidades de trabajos del portal, que se dejan
  paradas: en la VM nueva no debe salir nada (correos, avisos, cambios en firewalls) hasta la ventana del cambio
  (S.5c), que activa las anotadas en `/etc/soc-portal/temporizadores-cambio`.

Sin secretos en pantalla ni en registros: los mensajes dicen qué archivos y cuántos, nunca su contenido.
"""
import hashlib
import io
import json
import os
import re
import shutil
import socket
import sqlite3
import subprocess
import tarfile
import tempfile
from contextlib import closing
from pathlib import Path

from django.conf import settings
from django.utils import timezone

FORMAT = 'soc-traslado-1'
OUT = Path('/var/lib/soc-recovery/traslado')
CONFIG = Path('/etc/soc-portal')
ROOTS = ((CONFIG, 'config/soc-portal'),
         (Path('/var/lib/soc-recovery/firewalls'), 'firewalls/encrypted'),
         (Path('/var/lib/soc-portal/flow-observations'), 'data/flow-observations'),
         (Path('/usr/local/share/soc-portal'), 'share/soc-portal'))
REFERENCE = ((Path('/etc/nginx/sites-available/soc-portal'), 'referencia/nginx/soc-portal'),)
DATABASE = 'portal.sqlite3'
MANIFEST = 'manifest.json'
# Lo que es de la máquina de origen y no se lleva: la clave que cifra el archivo va aparte, y la de la VPN, a Wazuh.
SKIP = {CONFIG / 'recovery.key'}
# Dueño en destino de lo que no es de root (los datos que escribe el portal).
PORTAL_OWNED = ('data/flow-observations/',)
TIMER = re.compile(r'soc-[a-z0-9@-]{1,60}\.timer')
# Trabajos del portal: el temporizador y las unidades del repositorio que necesita. El resto de temporizadores de
# `socibred` (paneles de Wazuh, motor HTTPS) son de la VM de Wazuh o se retiran con Wazuh 4.
PORTAL_TIMERS = {
    'soc-monitor.timer': ('deploy/systemd/soc-monitor.service', 'deploy/systemd/soc-monitor.timer', 'deploy/systemd/soc-job@.service'),
    'soc-backup.timer': ('deploy/systemd/soc-backup.service', 'deploy/systemd/soc-backup.timer'),
    'soc-backup-daily.timer': ('deploy/systemd/soc-backup-daily.service', 'deploy/systemd/soc-backup-daily.timer'),
    'soc-changes.timer': ('deploy/systemd/soc-changes.service', 'deploy/systemd/soc-changes.timer'),
    'soc-weekly-reports.timer': ('deploy/soc-weekly-reports.service', 'deploy/soc-weekly-reports.timer'),
    'soc-urgent-alerts.timer': ('deploy/soc-urgent-alerts.service', 'deploy/soc-urgent-alerts.timer'),
    'soc-wazuh-sources.timer': ('deploy/soc-wazuh-sources.service', 'deploy/soc-wazuh-sources.timer'),
    'soc-vpn.timer': ('deploy/systemd/soc-vpn.service', 'deploy/systemd/soc-vpn.timer'),
    'soc-dns.timer': ('deploy/systemd/soc-dns.service', 'deploy/systemd/soc-dns.timer'),
}
# Con dos máquinas los lee el portal del informe de la VM de Wazuh: van siempre, estuvieran o no en el origen.
REMOTE_TIMERS = ('soc-monitor.timer', 'soc-wazuh-sources.timer', 'soc-vpn.timer', 'soc-dns.timer')
TIMERS_FILE = CONFIG / 'temporizadores-cambio'
UNITS_DIR = Path('/etc/systemd/system')
HOST = re.compile(r'[A-Za-z0-9.:\[\]*-]{1,253}')


class TrasladoError(RuntimeError):
    pass


def _systemctl(*args):
    """Solo las órdenes fijas de este módulo (parar, desactivar, listar, recargar); nunca una unidad del archivo
    sin validar (invariante 8)."""
    return subprocess.run(['/usr/bin/systemctl', *args], capture_output=True, text=True, timeout=120)


def _sha256(path):
    digest = hashlib.sha256()
    with open(path, 'rb') as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b''):
            digest.update(block)
    return digest.hexdigest()


def _database_path():
    if settings.DATABASES['default']['ENGINE'] != 'django.db.backends.sqlite3':
        raise TrasladoError('El traslado solo admite la base SQLite del portal.')
    return Path(settings.DATABASES['default']['NAME'])


def _cipher():
    from . import recovery
    try:
        return recovery.cipher()
    except (OSError, ValueError):
        raise TrasladoError(f'Falta o no es válida la clave de copias ({recovery.KEY}).') from None


def enabled_timers(run=None):
    run = run or _systemctl
    result = run('list-unit-files', '--type=timer', '--state=enabled', '--no-legend', '--plain', 'soc-*')
    names = [line.split()[0] for line in (result.stdout or '').splitlines() if line.split()]
    return sorted(name for name in names if TIMER.fullmatch(name))


def _migrations():
    from django.db import connection
    from django.db.migrations.recorder import MigrationRecorder
    applied = MigrationRecorder(connection).applied_migrations()
    return sorted(f'{app}.{name}' for app, name in applied)


def stop_writers(run=None):
    """Para el portal, los trabajos en curso y los temporizadores `soc-*`, y desactiva estos para que un arranque no
    los vuelva a lanzar. Devuelve los temporizadores que estaban activados."""
    run = run or _systemctl
    timers = enabled_timers(run)
    run('stop', 'soc-portal.service', 'soc-*.timer', 'soc-*.service')
    if timers:
        run('disable', *timers)
    return timers


def collect():
    """{nombre en el archivo: ruta} de lo que se lleva, sin la base."""
    files = {}
    for root, prefix in ROOTS:
        if not root.is_dir():
            continue
        for path in sorted(root.rglob('*')):
            if path.is_symlink() or not path.is_file() or path in SKIP or path.name.startswith('.') \
                    or path.name.endswith(('.tmp', '.part')):
                continue
            files[prefix + '/' + path.relative_to(root).as_posix()] = path
    for path, name in REFERENCE:
        if path.is_file() and not path.is_symlink():
            files[name] = path
    return files


def export(now=None, out=None, run=None, timers=None):
    """Crea el archivo cifrado del traslado. Devuelve (ruta, manifiesto sin secretos). `timers`: los temporizadores
    activados en el origen, si ya se pararon (`--final`); si no, los que lo están ahora."""
    now = now or timezone.now()
    out = Path(out or OUT)
    database = _database_path()
    box = _cipher()
    out.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=out, prefix='build-') as work:
        work = Path(work)
        copy = work / DATABASE
        with closing(sqlite3.connect(f'file:{database}?mode=ro', uri=True)) as source, closing(sqlite3.connect(copy)) as target:
            source.backup(target)
        files = {DATABASE: copy, **collect()}
        manifest = {'formato': FORMAT, 'creado': now.isoformat(), 'origen': socket.gethostname()[:100],
                    'version': (Path(settings.BASE_DIR) / 'VERSION').read_text().strip()[:40] if (Path(settings.BASE_DIR) / 'VERSION').is_file() else '',
                    'migraciones': _migrations(), 'temporizadores': sorted(enabled_timers(run) if timers is None else timers),
                    'archivos': {name: {'sha256': _sha256(path), 'modo': path.stat().st_mode & 0o777} for name, path in files.items()}}
        archive = work / 'traslado.tar.gz'
        with tarfile.open(archive, 'w:gz') as tar:
            data = json.dumps(manifest, ensure_ascii=False, indent=1, sort_keys=True).encode()
            info = tarfile.TarInfo(MANIFEST)
            info.size, info.mode, info.mtime = len(data), 0o600, int(now.timestamp())
            tar.addfile(info, io.BytesIO(data))
            for name, path in files.items():
                tar.add(str(path), arcname=name, recursive=False)
        from .copia_cifrada import encrypt_file
        target = out / f'soc-traslado-{now.strftime("%Y%m%dT%H%M%SZ")}.socbak'
        encrypt_file(archive, target, box)
        os.chmod(target, 0o600)
    return target, summary(manifest)


def summary(manifest):
    names = list(manifest['archivos'])
    return {'creado': manifest['creado'], 'origen': manifest['origen'], 'version': manifest['version'],
            'archivos': len(names), 'configuracion': sum(n.startswith('config/') for n in names),
            'copias_firewalls': sum(n.startswith('firewalls/') for n in names),
            'migraciones': len(manifest['migraciones']), 'temporizadores': manifest['temporizadores']}


def unpack(path, work):
    """Descifra y comprueba el archivo en `work`: formato, nombres, huellas e integridad de la base. Devuelve el
    manifiesto. Un archivo ajeno, alterado o con nombres raros es `TrasladoError` y no deja nada fuera de `work`."""
    from .copia_cifrada import decrypt_file
    from .recovery import verify_database
    work = Path(work)
    archive = work / 'traslado.tar.gz'
    try:
        decrypt_file(path, archive, _cipher())
    except TrasladoError:
        raise
    except Exception:
        raise TrasladoError('No se pudo descifrar el archivo con la clave de copias de esta máquina.') from None
    root = work / 'contenido'
    root.mkdir()
    try:
        with tarfile.open(archive, 'r:gz') as tar:
            members = tar.getmembers()
            for member in members:
                name = member.name
                if not member.isfile() or name.startswith('/') or '..' in Path(name).parts or '\\' in name:
                    raise TrasladoError('El archivo tiene una entrada no válida.')
            manifest = json.loads(tar.extractfile(MANIFEST).read())
            if not isinstance(manifest, dict) or manifest.get('formato') != FORMAT or not isinstance(manifest.get('archivos'), dict):
                raise TrasladoError('El archivo no es un traslado del portal.')
            if {m.name for m in members} != {MANIFEST, *manifest['archivos']} or DATABASE not in manifest['archivos']:
                raise TrasladoError('El archivo no coincide con su manifiesto.')
            for member in members:
                if member.name == MANIFEST:
                    continue
                target = root / member.name
                target.parent.mkdir(parents=True, exist_ok=True)
                with tar.extractfile(member) as source, open(target, 'wb') as handle:
                    shutil.copyfileobj(source, handle)
    except (tarfile.TarError, OSError, ValueError, KeyError):
        raise TrasladoError('El archivo del traslado está dañado.') from None
    finally:
        archive.unlink(missing_ok=True)
    for name, item in manifest['archivos'].items():
        if _sha256(root / name) != item.get('sha256'):
            raise TrasladoError(f'La huella de {name} no coincide con el manifiesto.')
    try:
        verify_database(DATABASE, root / DATABASE)
    except (ValueError, sqlite3.Error):
        raise TrasladoError('La base del archivo no es íntegra.') from None
    return manifest


def _envfile():
    import importlib.util
    path = Path(settings.BASE_DIR) / 'deploy' / 'envfile.py'
    spec = importlib.util.spec_from_file_location('envfile', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def merge_env(origin_text, local_text):
    """`portal.env` del origen (con sus claves), para Wazuh 5 y con los nombres admitidos de las dos máquinas. El resto
    de líneas se conserva tal cual: no se reescriben valores con comillas ni caracteres especiales."""
    envfile = _envfile()
    origin, local = envfile.parse(origin_text), envfile.parse(local_text or '')
    hosts = []
    for value in (origin.get('SOC_PORTAL_ALLOWED_HOSTS', ''), local.get('SOC_PORTAL_ALLOWED_HOSTS', '')):
        for host in value.split(','):
            host = host.strip()
            if host and HOST.fullmatch(host) and host not in hosts:
                hosts.append(host)
    wanted = {'SOC_WAZUH_VERSION': '5'}
    if hosts:
        wanted['SOC_PORTAL_ALLOWED_HOSTS'] = ','.join(hosts)
    lines, seen = [], set()
    for line in origin_text.splitlines():
        key = line.split('=', 1)[0].strip() if '=' in line and not line.lstrip().startswith(('#', ';')) else None
        if key == 'SOC_PORTAL_SETUP_TOKEN_HASH':
            continue  # la base de origen ya está preparada: no hay primer arranque
        if key in wanted:
            if key not in seen:
                lines.append(f'{key}={wanted[key]}')
                seen.add(key)
            continue
        lines.append(line)
    lines += [f'{key}={value}' for key, value in wanted.items() if key not in seen]
    return '\n'.join(lines) + '\n'


def _has_data():
    from django.contrib.auth import get_user_model
    from .models import Client
    try:
        return Client._base_manager.exists() or get_user_model()._base_manager.exists()
    except Exception:  # base vacía o sin migrar
        return False


def _install(source, target, mode, group=None):
    target.parent.mkdir(parents=True, exist_ok=True)
    temp = target.with_name('.' + target.name + '.traslado')
    shutil.copyfile(source, temp)
    os.chown(temp, 0 if group is None else group[0], 0 if group is None else group[1])
    os.chmod(temp, mode)
    os.replace(temp, target)


def import_(path, replace=False, run=None, now=None):
    """Importa el archivo en esta VM. Devuelve las líneas de lo hecho (sin secretos)."""
    import grp
    import pwd
    from django.core.management import call_command
    from django.db import connection
    now = now or timezone.now()
    run = run or _systemctl
    database = _database_path()
    if _has_data() and not replace:
        raise TrasladoError('La base de esta VM ya tiene clientes o usuarios: repetir con --sustituir para reemplazarla.')
    try:
        portal_uid, portal_gid = pwd.getpwnam('socportal').pw_uid, grp.getgrnam('socportal').gr_gid
    except KeyError:
        raise TrasladoError('Falta el usuario socportal: instalar antes el portal (deploy/instalar_soc.sh).') from None
    OUT.mkdir(mode=0o700, parents=True, exist_ok=True)
    done = []
    with tempfile.TemporaryDirectory(dir=OUT, prefix='importar-') as work:
        manifest = unpack(path, work)
        root = Path(work) / 'contenido'
        unknown = sorted(set(manifest['migraciones']) - set(_known_migrations()))
        if unknown:
            raise TrasladoError(f'El código de esta VM es más antiguo que el de origen ({len(unknown)} migraciones '
                                'desconocidas): actualizarlo antes.')
        timers = stop_writers(run)
        done.append(f'Parados el portal, sus trabajos y {len(timers)} temporizadores.')
        before = OUT / f'antes-{now.strftime("%Y%m%dT%H%M%SZ")}'
        before.mkdir(mode=0o700)
        if database.is_file():
            shutil.copy2(database, before / DATABASE)
        if CONFIG.is_dir():
            shutil.copytree(CONFIG, before / 'soc-portal', symlinks=True)
        done.append(f'Lo anterior de esta VM, en {before}.')
        local_env = (CONFIG / 'portal.env').read_text() if (CONFIG / 'portal.env').is_file() else ''
        installed = 0
        for name, item in manifest['archivos'].items():
            mode = int(item.get('modo', 0o600)) & 0o750
            source = root / name
            if name.startswith('config/soc-portal/'):
                target = CONFIG / name[len('config/soc-portal/'):]
                if target.name == 'portal.env':
                    continue
                _install(source, target, mode, (0, portal_gid))
            elif name.startswith('firewalls/encrypted/'):
                _install(source, Path('/var/lib/soc-recovery/firewalls') / name[len('firewalls/encrypted/'):], mode & 0o700)
            elif name.startswith(PORTAL_OWNED):
                _install(source, Path('/var/lib/soc-portal/flow-observations') / name[len('data/flow-observations/'):],
                         mode & 0o700, (portal_uid, portal_gid))
            elif name.startswith('share/soc-portal/'):
                _install(source, Path('/usr/local/share/soc-portal') / name[len('share/soc-portal/'):], 0o644)
            else:
                continue  # la base va aparte; la referencia de Nginx no se instala
            installed += 1
        origin_env = (root / 'config/soc-portal/portal.env').read_text() if 'config/soc-portal/portal.env' in manifest['archivos'] else ''
        if not origin_env:
            raise TrasladoError('El archivo no trae portal.env: sin sus claves no se descifra la base.')
        env_temp = root / 'portal.env.nuevo'
        env_temp.write_text(merge_env(origin_env, local_env))
        _install(env_temp, CONFIG / 'portal.env', 0o640, (0, portal_gid))
        done.append(f'Archivos de configuración y datos instalados: {installed + 1}, con portal.env para Wazuh 5.')
        connection.close()
        _install(root / DATABASE, database, 0o600, (portal_uid, portal_gid))
        for suffix in ('-wal', '-shm', '-journal'):
            Path(str(database) + suffix).unlink(missing_ok=True)
        done.append('Base del portal instalada.')
    call_command('migrate', interactive=False, verbosity=0)
    done.append('Migraciones aplicadas.')
    from .models import WorkerState
    # Momento del traslado: desde él empieza a leer Wazuh 5 en la ventana del cambio (cambio_wazuh5 --empezar).
    WorkerState.objects.update_or_create(pk='traslado', defaults={'last_run_at': now, 'details': {
        'creado': manifest['creado'], 'origen': manifest['origen'], 'importado': now.isoformat()}})
    done += install_units(manifest['temporizadores'], run)
    run('start', 'soc-portal.service')
    done.append('Portal arrancado; los temporizadores siguen parados hasta la ventana del cambio.')
    return done


def _known_migrations():
    from django.db.migrations.loader import MigrationLoader
    return [f'{app}.{name}' for app, name in MigrationLoader(None, ignore_no_migrations=True).disk_migrations]


def install_units(origin_timers, run=None):
    """Unidades de los trabajos del portal desde el repositorio, sin activarlas, y la lista de las que se activan
    en la ventana del cambio: las que el origen tenía activas y son del portal, más las de dos máquinas."""
    run = run or _systemctl
    base = Path(settings.BASE_DIR)
    changed = 0
    for units in PORTAL_TIMERS.values():
        for unit in units:
            source, target = base / unit, UNITS_DIR / Path(unit).name
            if not target.is_file() or target.read_bytes() != source.read_bytes():
                _install(source, target, 0o644)
                changed += 1
    run('daemon-reload')
    wanted = sorted({t for t in origin_timers if t in PORTAL_TIMERS} | set(REMOTE_TIMERS))
    temp = TIMERS_FILE.with_name('.' + TIMERS_FILE.name + '.tmp')
    temp.write_text('\n'.join(wanted) + '\n')
    os.chmod(temp, 0o644)
    os.replace(temp, TIMERS_FILE)
    left = sorted(set(origin_timers) - set(PORTAL_TIMERS))
    lines = [f'Unidades de trabajos del portal: {changed} instaladas o actualizadas, todas paradas.',
             f'En la ventana se activarán {len(wanted)} temporizadores ({TIMERS_FILE}).']
    if left:
        lines.append('No se llevan, porque no son del portal: ' + ', '.join(left) + '.')
    return lines
