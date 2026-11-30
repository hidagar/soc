"""Datos ficticios de una instalación de demostración (core/demo.py). Solo con SOC_PORTAL_DEMO=1.

    python manage.py demo_datos --crear [--dias 14]   crea clientes, empresa, detecciones, casos y cuentas
    python manage.py demo_datos --borrar              borra solo lo que creó
    python manage.py demo_datos --ver                 resume lo que hay

Las contraseñas de las cuentas de demostración se muestran una sola vez al crearlas; entran con MFA como el resto.
"""
from django.core.management.base import BaseCommand, CommandError

from core import demo


class Command(BaseCommand):
    help = 'Crea, borra o resume los datos de demostración (solo con SOC_PORTAL_DEMO=1).'

    def add_arguments(self, parser):
        group = parser.add_mutually_exclusive_group(required=True)
        group.add_argument('--crear', action='store_true')
        group.add_argument('--borrar', action='store_true')
        group.add_argument('--ver', action='store_true')
        parser.add_argument('--dias', type=int, default=14)

    def handle(self, *args, **options):
        try:
            if options['crear']:
                if not 1 <= options['dias'] <= 90:
                    raise CommandError('--dias entre 1 y 90.')
                passwords = demo.create(days=options['dias'])
                self.stdout.write('Datos de demostración creados. Cuentas (contraseña mostrada solo ahora; MFA al entrar):')
                for username, password in passwords.items():
                    self.stdout.write(f'  {username}@demo.test  {password}')
            elif options['borrar']:
                self.stdout.write(f'Borrados {demo.delete()} clientes de demostración, sus datos, cuentas y empresa.')
            else:
                info = demo.summary()
                self.stdout.write(f"Clientes: {info['clients']} · cuentas: {info['users']} · empresas: {info['tenants']}"
                                  + (f" · creados el {info['created_at'][:16]}" if info['created_at'] else ''))
        except demo.DemoError as exc:
            raise CommandError(str(exc)) from None
