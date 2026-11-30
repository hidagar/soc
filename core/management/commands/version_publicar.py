"""Publica una versión firmada desde un checkout Git limpio (quien vende el producto).

    python manage.py version_publicar --clave ~/licencias/clave-privada.pem --numero 2026.12.1 \\
        --notas "Resumen de la versión" [--seguridad] [--url-base https://descargas.ejemplo.es/soc/] --salida dist/

Requisitos: árbol sin cambios y el archivo VERSION con la misma versión (se cambia y se confirma antes). Crea en
`--salida`:
- `soc-VERSIÓN.tar.gz`: el código del commit actual (lo mismo que instala deploy/update.sh);
- `soc-VERSIÓN.manifest`: versión, commit, SHA-256, tamaño, fecha, notas y seguridad, firmado;
- `ultima.manifest`: el mismo, con la dirección del paquete si se da `--url-base`. Es lo que lee el aviso de
  actualización de las instalaciones (SOC_PORTAL_UPDATE_URL). Se publica después del paquete.
"""
import hashlib
import subprocess
from datetime import date
from pathlib import Path

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError

from core import updates

CODE_ITEMS = ('manage.py', 'requirements.txt', 'requirements-postgresql.txt', 'core', 'socportal', 'templates', 'static',
              'deploy', 'VERSION')


class Command(BaseCommand):
    help = 'Crea el paquete y el manifiesto firmado de una versión.'

    def add_arguments(self, parser):
        parser.add_argument('--clave', required=True)
        parser.add_argument('--numero', required=True, help='Número de versión (AAAA.MM.N), igual que VERSION.')
        parser.add_argument('--notas', default='')
        parser.add_argument('--seguridad', action='store_true')
        parser.add_argument('--url-base', default='')
        parser.add_argument('--salida', required=True)

    def git(self, *args):
        return subprocess.run(['git', '-C', str(settings.BASE_DIR), *args], check=True, capture_output=True).stdout

    def handle(self, *args, **o):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        version = o['numero'].strip()
        try:
            updates.parse_version(version)
        except updates.ReleaseError as exc:
            raise CommandError(str(exc)) from None
        if o['url_base'] and not o['url_base'].startswith('https://'):
            raise CommandError('--url-base debe ser HTTPS.')
        try:
            if self.git('status', '--porcelain', '--untracked-files=no').strip():
                raise CommandError('El checkout tiene cambios sin confirmar: se publica exactamente un commit.')
            commit = self.git('rev-parse', 'HEAD').decode().strip()
            in_commit = self.git('show', f'{commit}:VERSION').decode().strip()
        except subprocess.CalledProcessError:
            raise CommandError('Hay que ejecutarlo en el checkout Git del producto, con VERSION confirmado.') from None
        if in_commit != version:
            raise CommandError(f'VERSION del commit es {in_commit}, no {version}: cámbialo y confírmalo antes.')
        try:
            key = serialization.load_pem_private_key(Path(o['clave']).expanduser().read_bytes(), password=None)
        except (OSError, ValueError, TypeError) as exc:
            raise CommandError(f'No se puede leer la clave privada: {exc.__class__.__name__}.') from None
        if not isinstance(key, Ed25519PrivateKey):
            raise CommandError('La clave no es Ed25519.')
        out = Path(o['salida']).expanduser()
        out.mkdir(parents=True, exist_ok=True)
        package = out / f'soc-{version}.tar.gz'
        items = [item for item in CODE_ITEMS if subprocess.run(['git', '-C', str(settings.BASE_DIR), 'cat-file', '-e',
                                                                 f'{commit}:{item}'], capture_output=True).returncode == 0]
        package.write_bytes(self.git('archive', '--format=tar.gz', commit, *items))
        data = package.read_bytes()
        payload = {'version': version, 'commit': commit, 'sha256': hashlib.sha256(data).hexdigest(), 'size': len(data),
                   'published': date.today().isoformat(), 'notes': o['notas'].strip()[:2000], 'security': o['seguridad']}
        (out / f'soc-{version}.manifest').write_text(updates.sign_manifest(payload, key))
        latest = dict(payload)
        if o['url_base']:
            latest['url'] = o['url_base'].rstrip('/') + '/' + package.name
        (out / 'ultima.manifest').write_text(updates.sign_manifest(latest, key))
        self.stdout.write(f'Versión {version} ({commit[:12]}) publicada en {out}: {package.name}, '
                          f'soc-{version}.manifest y ultima.manifest. SHA-256 {payload["sha256"]}.')
