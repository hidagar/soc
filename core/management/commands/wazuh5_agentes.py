"""Agentes y grupos de los clientes con Wazuh 5 y una sola máquina (M22, 22.5; M23, S.2).

    manage.py wazuh5_agentes --comprobar   dice qué falta (no cambia nada) y resume los agentes
    manage.py wazuh5_agentes --aplicar     crea, si falta, el archivo del usuario del portal en la API
                                           (SOC_WAZUH_API_FILE); el usuario con su rol de solo lectura; y el grupo
                                           soc-CODIGO de cada cliente activo con la configuración del SOC

Solo como root, con la cuenta de administración de la API (`SOC_WAZUH_API_ADMIN_FILE`); nunca desde una vista
(invariante 8). Con dos máquinas lo hace el servicio del SOC de la VM de Wazuh (acción `agentes`). Nunca borra un
grupo ni mueve un agente, y no muestra contraseñas.
"""
import os

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError


class Command(BaseCommand):
    help = 'Comprueba o aplica el usuario del portal en la API de Wazuh 5 y los grupos de agentes de los clientes.'

    def add_arguments(self, parser):
        mode = parser.add_mutually_exclusive_group(required=True)
        mode.add_argument('--comprobar', action='store_true')
        mode.add_argument('--aplicar', action='store_true')

    def handle(self, *args, **options):
        if getattr(settings, 'SOC_WAZUH_VERSION', 4) != 5:
            raise CommandError('Solo con Wazuh 5 (SOC_WAZUH_VERSION=5).')
        if os.geteuid() != 0:
            raise CommandError('Ejecutar como root: usa la cuenta de administración de la API de Wazuh.')
        from core import credenciales_indexador, wazuh5_agentes, wazuh_api, wazuh_node
        if wazuh_node.enabled():
            raise CommandError('Con dos máquinas lo aplica el servicio del SOC de la VM de Wazuh (acción agentes).')
        if options['aplicar']:
            self.stdout.write(f'{credenciales_indexador.api_file()}: {credenciales_indexador.ensure_api_file()}.')
        password = credenciales_indexador.api_password()
        if password is None:
            raise CommandError(f'Falta el usuario del portal en la API ({credenciales_indexador.api_file()}): ejecutar --aplicar.')
        codes = wazuh_node.agent_groups_spec()
        try:
            admin = wazuh_api.admin_client()
            if options['aplicar']:
                changed = wazuh5_agentes.apply_user(admin, password) + wazuh5_agentes.apply_groups(admin, codes)
                self.stdout.write('Aplicado: ' + (', '.join(changed) if changed else 'nada que cambiar') + '.')
            bad = wazuh5_agentes.user_problems(admin, password) + wazuh5_agentes.group_problems(admin, codes)
            summary = wazuh5_agentes.agent_summary(wazuh_api.client())
        except wazuh_api.ApiError as exc:
            raise CommandError(str(exc)) from None
        states = ', '.join(f'{name} {count}' for name, count in sorted(summary['estados'].items())) or 'ninguno'
        self.stdout.write(f'Agentes: {summary["total"]} ({states}); con Wazuh 4: {summary["wazuh4"]}; '
                          f'sin grupo de cliente: {summary["sin_grupo"]}.')
        bad += wazuh5_agentes.summary_problems(summary)
        for line in bad:
            self.stdout.write('  - ' + line)
        if bad:
            raise CommandError('Agentes o grupos de Wazuh 5 por revisar.')
        self.stdout.write(f'Usuario del portal en la API y {len(codes)} grupos de clientes correctos.')
