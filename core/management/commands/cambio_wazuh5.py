"""La ventana del cambio a dos máquinas (M23, S.5c), en el portal nuevo. Solo como root.

    manage.py cambio_wazuh5 --comprobar   lista de «sí o no» antes de abrir el tráfico (no cambia nada)
    manage.py cambio_wazuh5 --empezar     con la lista sin bloqueos: lectura de Wazuh 5 desde el traslado final y
                                          trabajos del portal activados
    manage.py cambio_wazuh5 --parar       vuelta atrás: el portal nuevo deja de enviar nada

Procedimiento completo, con la vuelta atrás de socibred: docs/deployment.md («Ventana del cambio»).
"""
import os

from django.core.management.base import BaseCommand, CommandError

MARKS = {'correcto': 'sí ', 'aviso': 'aviso', 'bloqueo': 'NO '}


class Command(BaseCommand):
    help = 'Comprueba, empieza o para la ventana del cambio a dos máquinas (M23, S.5c).'

    def add_arguments(self, parser):
        mode = parser.add_mutually_exclusive_group(required=True)
        mode.add_argument('--comprobar', action='store_true')
        mode.add_argument('--empezar', action='store_true')
        mode.add_argument('--parar', action='store_true')

    def handle(self, *args, **options):
        from core import cambio_wazuh5
        if os.geteuid() != 0 and not options['comprobar']:
            raise CommandError('Ejecutar como root: activa o para los temporizadores del portal.')
        if options['comprobar']:
            found = cambio_wazuh5.checks()
            for item in found:
                self.stdout.write(f'  [{MARKS[item["estado"]]}] {item["punto"]}: {item["detalle"]}')
            bad = cambio_wazuh5.blocked(found)
            if bad:
                raise CommandError(f'No: {len(bad)} bloqueos. Resolverlos antes de abrir el tráfico.')
            self.stdout.write('Sí: se puede abrir el tráfico y empezar (--empezar).')
            return
        try:
            lines = cambio_wazuh5.start() if options['empezar'] else cambio_wazuh5.stop()
        except ValueError as exc:
            raise CommandError(str(exc)) from None
        for line in lines:
            self.stdout.write(line)
