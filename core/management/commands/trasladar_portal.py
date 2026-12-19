"""Traslado del portal a una VM nueva (M23, S.5a). Solo como root.

    manage.py trasladar_portal --exportar            en socibred: archivo cifrado con la clave de copias (ensayo)
    manage.py trasladar_portal --exportar --final    igual, parando y desactivando antes el portal y sus trabajos
    manage.py trasladar_portal --comprobar ARCHIVO   en la VM nueva: descifra y comprueba, sin cambiar nada
    manage.py trasladar_portal --importar ARCHIVO [--sustituir]
                                                     en la VM nueva: base, configuración y unidades, todo parado

El archivo y la clave de copias (/etc/soc-portal/recovery.key) se llevan de una VM a otra por separado, de root a
root. No muestra contraseñas, claves ni datos de clientes. Ver docs/deployment.md («Traslado del portal»).
"""
import os

from django.core.management.base import BaseCommand, CommandError


class Command(BaseCommand):
    help = 'Exporta, comprueba o importa el traslado del portal a una VM nueva (M23, S.5a).'

    def add_arguments(self, parser):
        mode = parser.add_mutually_exclusive_group(required=True)
        mode.add_argument('--exportar', action='store_true')
        mode.add_argument('--comprobar', metavar='ARCHIVO')
        mode.add_argument('--importar', metavar='ARCHIVO')
        parser.add_argument('--final', action='store_true', help='con --exportar: para y desactiva antes el portal')
        parser.add_argument('--sustituir', action='store_true', help='con --importar: reemplaza una base con datos')

    def handle(self, *args, **options):
        import tempfile
        from core import traslado
        if os.geteuid() != 0:
            raise CommandError('Ejecutar como root: lee la clave de copias y la configuración del portal.')
        try:
            if options['exportar']:
                timers = None
                if options['final']:
                    timers = traslado.stop_writers()
                    traslado.OUT.mkdir(mode=0o700, parents=True, exist_ok=True)
                    (traslado.OUT / 'temporizadores-origen').write_text('\n'.join(timers) + '\n')
                    self.stdout.write(f'Parados el portal y sus trabajos; {len(timers)} temporizadores desactivados '
                                      f'(lista en {traslado.OUT / "temporizadores-origen"}, para volver atrás).')
                path, info = traslado.export(timers=timers)
                self._summary(info)
                self.stdout.write(f'Archivo: {path} (0600). Llevarlo a la VM nueva con la clave de copias, de root a root.')
            elif options['comprobar']:
                with tempfile.TemporaryDirectory(dir=self._work(), prefix='comprobar-') as work:
                    self._summary(traslado.summary(traslado.unpack(options['comprobar'], work)))
                self.stdout.write('Archivo íntegro: se puede importar.')
            else:
                if options['final']:
                    raise CommandError('--final solo va con --exportar.')
                for line in traslado.import_(options['importar'], replace=options['sustituir']):
                    self.stdout.write(line)
                self.stdout.write('Siguiente: manage.py comprobar_restauracion y, con dos máquinas, '
                                  'deploy/wazuh5/nodo/preparar_portal.sh --aplicar.')
        except traslado.TrasladoError as exc:
            raise CommandError(str(exc)) from None

    def _work(self):
        from core import traslado
        traslado.OUT.mkdir(mode=0o700, parents=True, exist_ok=True)
        return traslado.OUT

    def _summary(self, info):
        self.stdout.write(f'Creado {info["creado"]} en {info["origen"]} (versión {info["version"] or "sin versión"}): '
                          f'{info["archivos"]} archivos ({info["configuracion"]} de configuración, '
                          f'{info["copias_firewalls"]} copias de firewalls), {info["migraciones"]} migraciones.')
        self.stdout.write('Temporizadores activos en el origen: ' + (', '.join(info['temporizadores']) or 'ninguno') + '.')
