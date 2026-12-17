"""Seguridad del indexador para el SSO del panel de Wazuh 5 (M22, 22.6).

    manage.py wazuh5_sso --comprobar   dice qué falta (no cambia nada)
    manage.py wazuh5_sso --aplicar     roles y asignaciones por la API; dominio por proxy, XFF y multitenencia con
                                       securityadmin.sh (la API no deja cambiarlos)

Solo como root, con el certificado de administración del indexador; nunca desde una vista (invariante 8).
"""
import os
from urllib.parse import urlsplit

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError


class Command(BaseCommand):
    help = 'Comprueba o aplica la seguridad del indexador para el SSO del panel de Wazuh 5.'

    def add_arguments(self, parser):
        mode = parser.add_mutually_exclusive_group(required=True)
        mode.add_argument('--comprobar', action='store_true')
        mode.add_argument('--aplicar', action='store_true')

    def handle(self, *args, **options):
        if getattr(settings, 'SOC_WAZUH_VERSION', 4) != 5:
            raise CommandError('Solo con Wazuh 5 (SOC_WAZUH_VERSION=5).')
        if os.geteuid() != 0:
            raise CommandError('Ejecutar como root: usa el certificado de administración del indexador.')
        from core import indexer_admin, wazuh5_sso
        if options['aplicar']:
            changed = wazuh5_sso.apply()
            if wazuh5_sso.load_config(urlsplit(indexer_admin.URL).hostname):
                changed.append('configuración de seguridad (proxy, XFF y multitenencia)')
            self.stdout.write('Aplicado: ' + (', '.join(changed) if changed else 'nada que cambiar') + '.')
        bad = wazuh5_sso.problems()
        for line in bad:
            self.stdout.write('  - ' + line)
        if bad:
            raise CommandError('El indexador no está listo para el SSO del panel.')
        self.stdout.write('Indexador listo para el SSO: dominio por proxy, XFF, multitenencia y roles.')
