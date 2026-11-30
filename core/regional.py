"""Datos regionales de cada empresa: zona horaria y países habituales de sus clientes.

- Zona horaria (`Tenant.time_zone`, IANA): la del panel y el portal de sus usuarios y la de los correos, avisos,
  informes y PDF de sus clientes (`tenancy.using` y el middleware la activan). Vacía: la de la instalación
  (`SOC_PORTAL_TIME_ZONE`, por defecto Europe/Madrid). Los avisos dicen «hora de …» con la zona que se aplica.
- Países habituales (`Tenant.home_countries`, códigos ISO de dos letras): los que las políticas propuestas no cuentan
  como «extranjeros». Vacío: `SOC_PORTAL_POLICY_HOME_COUNTRIES` o ES.
- Los festivos y el horario laboral son de cada empresa en «Plazos de atención» (core/business_hours.py).
"""
import os
import re
from functools import lru_cache

from django.conf import settings
from django.utils import timezone

COMMON_ZONES = [
    ('Europe/Madrid', 'España (península y Baleares)'), ('Atlantic/Canary', 'España (Canarias)'),
    ('Europe/Lisbon', 'Portugal'), ('Europe/Andorra', 'Andorra'), ('Europe/Paris', 'Francia'), ('Europe/Rome', 'Italia'),
    ('Europe/Berlin', 'Alemania'), ('Europe/London', 'Reino Unido'), ('America/Mexico_City', 'México (centro)'),
    ('America/Bogota', 'Colombia'), ('America/Lima', 'Perú'), ('America/Guayaquil', 'Ecuador'),
    ('America/Caracas', 'Venezuela'), ('America/Santiago', 'Chile'), ('America/Argentina/Buenos_Aires', 'Argentina'),
    ('America/Montevideo', 'Uruguay'), ('America/Asuncion', 'Paraguay'), ('America/La_Paz', 'Bolivia'),
    ('America/Panama', 'Panamá'), ('America/Costa_Rica', 'Costa Rica'), ('America/Guatemala', 'Guatemala'),
    ('America/Santo_Domingo', 'República Dominicana'), ('America/New_York', 'Estados Unidos (este)'), ('UTC', 'UTC'),
]
LABELS = {'Europe/Madrid': 'Madrid', 'Atlantic/Canary': 'Canarias', 'Europe/Lisbon': 'Lisboa', 'Europe/London': 'Londres',
          'America/Mexico_City': 'Ciudad de México', 'America/Bogota': 'Bogotá', 'America/Argentina/Buenos_Aires': 'Buenos Aires',
          'America/Asuncion': 'Asunción', 'America/Panama': 'Panamá', 'America/New_York': 'Nueva York'}
COUNTRY = re.compile(r'^[A-Z]{2}$')


@lru_cache(maxsize=1)
def _available():
    import zoneinfo
    return frozenset(zoneinfo.available_timezones())


def valid_zone(name):
    return bool(name) and name in _available()


def default_zone():
    return settings.TIME_ZONE


def zone_for(tenant):
    """Zona de una empresa (o la de la instalación si no tiene una válida)."""
    name = getattr(tenant, 'time_zone', '') or ''
    return name if valid_zone(name) else default_zone()


def label(zone=None):
    """«Madrid», «Canarias», «Bogotá»… de una zona (por defecto, la activa)."""
    zone = zone or timezone.get_current_timezone_name()
    if zone == 'UTC':
        return 'UTC'
    return LABELS.get(zone) or zone.rsplit('/', 1)[-1].replace('_', ' ')


def hour_phrase(zone=None):
    """«hora de Madrid»; «hora UTC» con UTC."""
    name = label(zone)
    return 'hora UTC' if name == 'UTC' else f'hora de {name}'


def parse_countries(text):
    """Lista de códigos ISO de dos letras («ES, PT»). Lanza ValueError si alguno no lo es."""
    codes = [c.strip().upper() for c in re.split(r'[,\s]+', text or '') if c.strip()]
    bad = [c for c in codes if not COUNTRY.match(c)]
    if bad:
        raise ValueError(f'Códigos de país no válidos: {", ".join(bad[:5])} (dos letras, como ES o PT).')
    if len(codes) > 20:
        raise ValueError('Como mucho 20 países.')
    return list(dict.fromkeys(codes))


def home_countries(tenant=None):
    """Países habituales de los clientes de una empresa: los suyos, los del entorno o ES."""
    own = getattr(tenant, 'home_countries', '') or ''
    for source in (own, os.environ.get('SOC_PORTAL_POLICY_HOME_COUNTRIES', '')):
        try:
            codes = set(parse_countries(source))
        except ValueError:
            codes = set()
        if codes:
            return codes
    return {'ES'}


def zone_choices(current=''):
    choices = list(COMMON_ZONES)
    if current and valid_zone(current) and current not in dict(choices):
        choices.append((current, current))
    return choices
