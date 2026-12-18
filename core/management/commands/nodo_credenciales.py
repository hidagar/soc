"""Credenciales del portal en el indexador para el modo de dos máquinas (M23, S.2).

    manage.py nodo_credenciales --comprobar   dice qué falta (no cambia nada)
    manage.py nodo_credenciales --aplicar     (root) crea el usuario de la proyección y añade el hash a los archivos

Nunca muestra contraseñas ni hashes ni cambia una contraseña existente.
"""
import os

from django.core.management.base import BaseCommand, CommandError


class Command(BaseCommand):
    help = 'Credenciales del portal en el indexador (lector y proyección) con su hash, para la VM de Wazuh (M23).'

    def add_arguments(self, parser):
        mode = parser.add_mutually_exclusive_group(required=True)
        mode.add_argument('--comprobar', action='store_true')
        mode.add_argument('--aplicar', action='store_true')

    def handle(self, *args, **options):
        from core import credenciales_indexador
        if options['aplicar']:
            if os.geteuid() != 0:
                raise CommandError('Ejecutar como root: escribe en /etc/soc-portal.')
            for path, action in credenciales_indexador.ensure():
                self.stdout.write(f'{path}: {action}.')
        bad = credenciales_indexador.problems()
        for line in bad:
            self.stdout.write('  - ' + line)
        if bad:
            raise CommandError('Faltan credenciales del portal en el indexador.')
        self.stdout.write('Credenciales del portal listas: la VM de Wazuh crea los usuarios con su hash.')
