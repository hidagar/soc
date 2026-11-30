"""Genera el par de claves Ed25519 del fabricante para firmar licencias.

    python manage.py licencia_claves --salida /ruta/privada/licencias.pem

Escribe la clave privada (PEM, permisos 0600) en `--salida`, que no puede estar dentro del repositorio ni existir ya,
y muestra la clave pública para copiarla en core/license_keys.py. La privada no se sube nunca ni se pega en chats:
quien la tenga puede firmar licencias. Guardar una copia cifrada fuera del ordenador.
"""
import base64
import os
from pathlib import Path

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError


class Command(BaseCommand):
    help = 'Genera la clave privada del fabricante (archivo 0600) y muestra la pública.'

    def add_arguments(self, parser):
        parser.add_argument('--salida', required=True)

    def handle(self, *args, **options):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        path = Path(options['salida']).expanduser().resolve()
        repo = Path(settings.BASE_DIR).resolve()
        if path == repo or repo in path.parents:
            raise CommandError('La clave privada no puede guardarse dentro del repositorio.')
        if path.exists():
            raise CommandError(f'{path} ya existe: no se sobrescribe una clave.')
        key = Ed25519PrivateKey.generate()
        pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'wb') as handle:
            handle.write(pem)
        public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.stdout.write(f'Clave privada guardada en {path} (0600). No la subas ni la compartas.')
        self.stdout.write('Clave pública para core/license_keys.py (VENDOR_PUBLIC_KEYS):')
        self.stdout.write(base64.b64encode(public).decode())
