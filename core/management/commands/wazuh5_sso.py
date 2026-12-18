"""Seguridad del indexador para el SSO del panel de Wazuh 5 (M22, 22.6; JWT desde M23, S.6), con una sola máquina.

    manage.py wazuh5_sso --comprobar   dice qué falta (no cambia nada)
    manage.py wazuh5_sso --aplicar     clave del JWT del portal si falta; roles y asignaciones por la API; dominio JWT,
                                       proxy desactivado y multitenencia con securityadmin.sh (la API no deja cambiarlos)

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
        from core import indexer_admin, jwt_soc, wazuh5_sso
        if options['aplicar'] and jwt_soc.ensure_key(settings.SOC_WAZUH_JWT_KEY, group='socportal'):
            self.stdout.write(f'Clave del JWT del portal creada: {settings.SOC_WAZUH_JWT_KEY} (root:socportal, 0640).')
        try:
            keys = {jwt_soc.PORTAL_ISSUER: jwt_soc.public_pem(jwt_soc.load_private(settings.SOC_WAZUH_JWT_KEY))}
        except (OSError, ValueError):
            raise CommandError(f'Falta la clave del JWT del portal ({settings.SOC_WAZUH_JWT_KEY}): ejecutar --aplicar.') from None
        if options['aplicar']:
            changed = wazuh5_sso.apply()
            if wazuh5_sso.load_config(urlsplit(indexer_admin.URL).hostname, keys):
                changed.append('configuración de seguridad (JWT, proxy desactivado y multitenencia)')
            self.stdout.write('Aplicado: ' + (', '.join(changed) if changed else 'nada que cambiar') + '.')
        bad = wazuh5_sso.problems(keys)
        for line in bad:
            self.stdout.write('  - ' + line)
        if bad:
            raise CommandError('El indexador no está listo para el SSO del panel.')
        self.stdout.write('Indexador listo para el SSO: JWT del portal, proxy desactivado, multitenencia y roles.')
