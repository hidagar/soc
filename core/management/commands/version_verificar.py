"""Comprueba un paquete de versión con su manifiesto firmado (lo usa deploy/update.sh --paquete).

    python manage.py version_verificar --paquete soc-2026.12.1.tar.gz --manifiesto soc-2026.12.1.manifest

Escribe «VERSIÓN COMMIT» si la firma (claves de esta instalación) y la huella coinciden; si no, falla con el motivo.
"""
from pathlib import Path

from django.core.management.base import BaseCommand, CommandError

from core import updates


class Command(BaseCommand):
    help = 'Comprueba firma y huella de un paquete de versión.'

    def add_arguments(self, parser):
        parser.add_argument('--paquete', required=True)
        parser.add_argument('--manifiesto', required=True)

    def handle(self, *args, **o):
        try:
            text = Path(o['manifiesto']).read_text(encoding='utf-8')
            payload = updates.verify_package(text, o['paquete'])
        except (OSError, UnicodeError) as exc:
            raise CommandError(f'No se puede leer el paquete o el manifiesto: {exc.__class__.__name__}.') from None
        except updates.ReleaseError as exc:
            raise CommandError(str(exc)) from None
        self.stdout.write(f"{payload['version']} {payload['commit']}")
