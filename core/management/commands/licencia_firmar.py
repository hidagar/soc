"""Firma una licencia con la clave privada del fabricante.

    python manage.py licencia_firmar --clave /ruta/privada/licencias.pem --titular "Integrador S.L." \\
        --hasta 2027-12-31 --modulos equipos,cumplimiento --clientes 50 --empresas 5 \\
        [--instalacion UUID] [--gracia 30] [--salida licencia.txt]

Sin `--modulos`, todos. `--clientes` y `--empresas` 0 es sin límite. Con `--instalacion` (el identificador que muestra
«Administración › Licencia»), solo vale en esa instalación. Muestra el texto o lo guarda en `--salida`.
"""
import uuid
from datetime import date
from pathlib import Path

from django.core.management.base import BaseCommand, CommandError

from core import licensing


class Command(BaseCommand):
    help = 'Firma una licencia (titular, fecha, módulos y límites).'

    def add_arguments(self, parser):
        parser.add_argument('--clave', required=True)
        parser.add_argument('--titular', required=True)
        parser.add_argument('--hasta', required=True)
        parser.add_argument('--modulos', default='')
        parser.add_argument('--clientes', type=int, default=0)
        parser.add_argument('--empresas', type=int, default=0)
        parser.add_argument('--gracia', type=int, default=30)
        parser.add_argument('--instalacion', default='')
        parser.add_argument('--salida', default='')

    def handle(self, *args, **o):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        try:
            key = serialization.load_pem_private_key(Path(o['clave']).expanduser().read_bytes(), password=None)
        except (OSError, ValueError, TypeError) as exc:
            raise CommandError(f'No se puede leer la clave privada: {exc.__class__.__name__}.') from None
        if not isinstance(key, Ed25519PrivateKey):
            raise CommandError('La clave no es Ed25519.')
        try:
            expires = date.fromisoformat(o['hasta'])
        except ValueError:
            raise CommandError('--hasta debe ser AAAA-MM-DD.') from None
        modules = [m.strip() for m in o['modulos'].split(',') if m.strip()] or list(licensing.MODULES)
        unknown = [m for m in modules if m not in licensing.MODULES]
        if unknown:
            raise CommandError(f'Módulos desconocidos: {", ".join(unknown)}. Válidos: {", ".join(licensing.MODULES)}.')
        if min(o['clientes'], o['empresas'], o['gracia']) < 0:
            raise CommandError('Los límites y la gracia no pueden ser negativos.')
        payload = {'licensee': o['titular'].strip()[:120], 'issued': date.today().isoformat(), 'expires': expires.isoformat(),
                   'modules': sorted(modules), 'max_clients': o['clientes'], 'max_tenants': o['empresas'],
                   'grace_days': o['gracia'], 'id': str(uuid.uuid4())}
        if o['instalacion']:
            try:
                payload['installation'] = str(uuid.UUID(o['instalacion']))
            except ValueError:
                raise CommandError('--instalacion debe ser el identificador (UUID) de la instalación.') from None
        text = licensing.sign(payload, key)
        if o['salida']:
            Path(o['salida']).write_text(text)
            self.stdout.write(f'Licencia {payload["id"]} guardada en {o["salida"]}.')
        else:
            self.stdout.write(text)
