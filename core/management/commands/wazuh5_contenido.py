"""Contenido propio de Wazuh 5 (M22, 22.6): comprobar o aplicar decodificadores, reglas y detectores.

    sudo -u root manage.py wazuh5_contenido --comprobar   dice qué falta o difiere (no cambia nada)
    sudo -u root manage.py wazuh5_contenido --aplicar     lo lleva al espacio propio y crea los detectores

Usa el certificado de administración del indexador: solo como root, nunca desde una vista (invariante 8).
"""
import os

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError


class Command(BaseCommand):
    help = 'Comprueba o aplica el contenido propio de Wazuh 5 (decodificadores, reglas y detectores).'

    def add_arguments(self, parser):
        mode = parser.add_mutually_exclusive_group(required=True)
        mode.add_argument('--comprobar', action='store_true')
        mode.add_argument('--aplicar', action='store_true')

    def handle(self, *args, **options):
        if getattr(settings, 'SOC_WAZUH_VERSION', 4) != 5:
            raise CommandError('Solo con Wazuh 5 (SOC_WAZUH_VERSION=5).')
        if os.geteuid() != 0:
            raise CommandError('Ejecutar como root: usa el certificado de administración del indexador.')
        from core import wazuh5_content, wazuh5_loader
        if wazuh5_content.stale():
            raise CommandError('Los JSON de deploy/wazuh5/contenido no coinciden con core/wazuh5_content.py.')
        if options['aplicar']:
            changed = wazuh5_loader.apply()
            self.stdout.write('Aplicado: ' + (', '.join(changed) if changed else 'nada que cambiar') + '.')
            if changed:
                self.stdout.write('El gestor recoge el espacio propio cada 6 minutos: hasta entonces procesa con lo anterior.')
        bad = wazuh5_loader.problems()
        for line in bad:
            self.stdout.write('  - ' + line)
        if bad:
            raise CommandError('El contenido propio no está como en el repositorio.')
        self.stdout.write('Contenido propio de Wazuh 5 correcto: decodificadores, reglas, raíz y detectores.')
