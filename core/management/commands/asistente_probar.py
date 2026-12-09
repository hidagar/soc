"""Mide el asistente de IA en este servidor: una respuesta corta cronometrada (tiempo y tokens por segundo)."""
from django.core.management.base import BaseCommand, CommandError

from core import assistant


class Command(BaseCommand):
    help = 'Mide el modelo local del asistente de IA y guarda el resultado en sus ajustes.'

    def handle(self, *args, **options):
        row = assistant.config()
        if row is None:
            raise CommandError('El asistente no está configurado («Administración › Asistente de IA»).')
        try:
            seconds, rate = assistant.measure(row)
        except assistant.AssistantError as exc:
            raise CommandError(str(exc)) from None
        self.stdout.write(f'Modelo {row.model}: {seconds:.1f} s' + (f', {rate:.1f} tokens por segundo.' if rate else '.'))
        if rate is not None and rate < 5:
            self.stdout.write('Por debajo de 5 tokens/s un resumen tarda minutos: valora una GPU o un modelo más pequeño.')
