"""Reputación de IP, dominios, URL y hashes en VirusTotal, bajo demanda (M8).

- **Licencia:** cada empresa usa su propia clave. Solo se puede activar confirmando que es de una licencia comercial:
  la API pública y gratuita de VirusTotal no permite uso comercial.
- **Qué se envía:** solo el indicador que consulta un analista, uno a uno, y nunca de forma automática ni masiva. Nunca
  archivos ni URL para analizar: solo se piden informes ya existentes (`GET` a la API v3). Las IP internas, las URL con
  usuario, parámetros o fragmento (pueden llevar datos del cliente) y lo que no es un indicador se rechazan antes.
- **Caché y cupo:** una consulta se reutiliza durante unos días (7 por defecto) y hay un límite diario por empresa.
  Cada llamada real queda registrada (`VirusTotalQuery`) y en la auditoría.
- **Lectura** (invariante 4): «N de M motores lo marcan como malicioso». Una mala reputación no prueba una infección ni un
  ataque; cero detecciones no prueba que sea seguro; «no conocido» es solo eso, nunca «limpio».
- **Respuesta:** se guarda solo un resumen (cifras del último análisis, fechas, reputación y pocos datos descriptivos),
  nunca la respuesta cruda.
"""
import base64
import ipaddress
import json
import re
import ssl
from datetime import datetime, timedelta, timezone as dt_timezone
from urllib import error as url_error
from urllib import request as url_request
from urllib.parse import urlsplit

from django.utils import timezone

from .virustotal_models import VirusTotalLookup, VirusTotalQuery, VirusTotalSettings

API = 'https://www.virustotal.com/api/v3'
MAX_RESPONSE = 2 * 1024 * 1024
HASH = re.compile(r'^(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})$')
DOMAIN = re.compile(r'^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$')
PATHS = {'ip': 'ip_addresses', 'domain': 'domains', 'url': 'urls', 'file': 'files'}
NOTE = ('Una mala reputación no prueba una infección ni un ataque, y cero detecciones no prueba que sea seguro. '
        'Que VirusTotal no lo conozca no significa que esté limpio.')


class VirusTotalError(Exception):
    pass


def config(tenant):
    from .tenancy import own_row
    return own_row(VirusTotalSettings, tenant)


def ready(settings_row):
    return bool(settings_row and settings_row.enabled and settings_row.encrypted_key and settings_row.commercial_confirmed_at)


def normalize(raw):
    """(kind, value) de un indicador; VirusTotalError si no lo es o si podría llevar datos del cliente."""
    value = (raw or '').strip().replace('[.]', '.').replace('hxxp', 'http')
    if not value:
        raise VirusTotalError('Escribe una IP, un dominio, una URL o un hash.')
    lowered = value.lower()
    if HASH.match(lowered):
        return 'file', lowered
    try:
        address = ipaddress.ip_address(lowered)
    except ValueError:
        address = None
    if address is not None:
        if not address.is_global:
            raise VirusTotalError('Es una IP interna o reservada: no se consulta fuera.')
        return 'ip', str(address)
    if lowered.startswith(('http://', 'https://')):
        parts = urlsplit(value)
        if parts.username or parts.password or parts.query or parts.fragment:
            raise VirusTotalError('Quita el usuario, los parámetros (?…) y el fragmento (#…) de la URL: pueden llevar datos del cliente.')
        host = (parts.hostname or '').lower()
        try:
            if not ipaddress.ip_address(host).is_global:
                raise VirusTotalError('La URL apunta a una dirección interna: no se consulta fuera.')
        except ValueError:
            if not DOMAIN.match(host):
                raise VirusTotalError('La URL no tiene un dominio válido.') from None
        return 'url', f'{parts.scheme.lower()}://{parts.netloc.lower()}{parts.path or "/"}'
    if DOMAIN.match(lowered.rstrip('.')):
        return 'domain', lowered.rstrip('.')
    raise VirusTotalError('No es una IP pública, un dominio, una URL ni un hash MD5, SHA-1 o SHA-256.')


def object_id(kind, value):
    if kind == 'url':
        return base64.urlsafe_b64encode(value.encode()).decode().rstrip('=')
    return value


def key(settings_row):
    from .chat_alerts import decrypt_target
    try:
        return decrypt_target(settings_row.encrypted_key)
    except Exception:
        raise VirusTotalError('No se puede leer la clave guardada; vuelve a pegarla.') from None


def fetch(kind, value, api_key, timeout=20):
    """Informe existente de VirusTotal: dict de atributos, o None si no lo conoce (404)."""
    from .mail_delivery import _NoRedirect
    url = f'{API}/{PATHS[kind]}/{object_id(kind, value)}'
    req = url_request.Request(url, headers={'x-apikey': api_key, 'Accept': 'application/json'})
    # Sin redirecciones: urllib reenviaría la cabecera con la clave a la dirección nueva.
    opener = url_request.build_opener(_NoRedirect(), url_request.HTTPSHandler(context=ssl.create_default_context()))
    try:
        with opener.open(req, timeout=timeout) as response:
            data = response.read(MAX_RESPONSE + 1)
    except url_error.HTTPError as exc:
        if exc.code == 404:
            return None
        if exc.code in (401, 403):
            raise VirusTotalError('VirusTotal rechazó la clave.') from None
        if exc.code == 429:
            raise VirusTotalError('Se ha agotado el cupo de la clave de VirusTotal: prueba más tarde.') from None
        if 300 <= exc.code < 400:
            raise VirusTotalError('VirusTotal respondió con una redirección: no se sigue para no reenviar la clave.') from None
        raise VirusTotalError(f'VirusTotal respondió HTTP {exc.code}.') from None
    except (url_error.URLError, TimeoutError, OSError):
        raise VirusTotalError('No se pudo conectar con VirusTotal.') from None
    if len(data) > MAX_RESPONSE:
        raise VirusTotalError('Respuesta de VirusTotal demasiado grande.')
    try:
        return (json.loads(data).get('data') or {}).get('attributes') or {}
    except (ValueError, AttributeError):
        raise VirusTotalError('VirusTotal no devolvió JSON.') from None


def _date(stamp):
    if not isinstance(stamp, int):
        return ''
    return datetime.fromtimestamp(stamp, tz=dt_timezone.utc).isoformat()


def summarize(kind, attributes):
    """Solo lo necesario para decidir: cifras del último análisis, fechas y pocos datos descriptivos."""
    stats = attributes.get('last_analysis_stats') or {}
    numbers = {k: int(stats.get(k) or 0) for k in ('malicious', 'suspicious', 'harmless', 'undetected', 'timeout')}
    engines = sum(numbers.values())
    summary = {**numbers, 'engines': engines, 'reputation': attributes.get('reputation'),
               'last_analysis': _date(attributes.get('last_analysis_date')), 'first_seen': '', 'details': []}
    details = []
    if kind == 'ip':
        details = [('Red', attributes.get('as_owner')), ('País', attributes.get('country'))]
    elif kind == 'domain':
        details = [('Registrador', attributes.get('registrar')), ('Creado', _date(attributes.get('creation_date'))[:10])]
    elif kind == 'file':
        details = [('Tipo', attributes.get('type_description')), ('Nombre más común', attributes.get('meaningful_name'))]
        summary['first_seen'] = _date(attributes.get('first_submission_date'))
    elif kind == 'url':
        details = [('Título', attributes.get('title'))]
        summary['first_seen'] = _date(attributes.get('first_submission_date'))
    summary['details'] = [[label, str(value)[:200]] for label, value in details if value]
    return summary


def verdict(lookup):
    """Frase para la persona, sin convertir una reputación en un diagnóstico (invariante 4)."""
    if not lookup.found:
        return 'unknown', 'VirusTotal no lo conoce: no hay informe. No significa que esté limpio.'
    s = lookup.summary
    if s['malicious']:
        return 'bad', f"{s['malicious']} de {s['engines']} motores lo marcan como malicioso" + (
            f" y {s['suspicious']} como sospechoso" if s['suspicious'] else '') + '.'
    if s['suspicious']:
        return 'doubt', f"{s['suspicious']} de {s['engines']} motores lo marcan como sospechoso."
    return 'none', f"Ninguno de los {s['engines']} motores lo marca como malicioso en el último análisis."


def used_today(tenant, now=None):
    now = timezone.localtime(now or timezone.now())
    start = now.replace(hour=0, minute=0, second=0, microsecond=0)
    return VirusTotalQuery.objects.filter(tenant=tenant, at__gte=start).exclude(status='error').count()


def lookup(tenant, raw, user, refresh=False, now=None, fetcher=None):
    """Consulta (o reutiliza de la caché) un indicador para la empresa. Devuelve (VirusTotalLookup, desde_caché)."""
    from .security import audit
    now = now or timezone.now()
    settings_row = config(tenant)
    if not ready(settings_row):
        raise VirusTotalError('VirusTotal no está activado para vuestra empresa.')
    kind, value = normalize(raw)
    cached = VirusTotalLookup.objects.filter(tenant=tenant, kind=kind, value=value).first()
    if cached and not refresh and cached.looked_up_at >= now - timedelta(days=settings_row.cache_days):
        return cached, True
    if used_today(tenant, now) >= settings_row.daily_limit:
        raise VirusTotalError(f'Se ha llegado al límite de {settings_row.daily_limit} consultas de hoy.')
    try:
        attributes = (fetcher or fetch)(kind, value, key(settings_row))
    except VirusTotalError as exc:
        VirusTotalQuery.objects.create(tenant=tenant, user=user, kind=kind, value=value, status='error', at=now)
        VirusTotalSettings.objects.filter(pk=settings_row.pk).update(last_error=str(exc)[:250])
        raise
    found = attributes is not None
    VirusTotalQuery.objects.create(tenant=tenant, user=user, kind=kind, value=value, status='found' if found else 'unknown', at=now)
    row, _ = VirusTotalLookup.objects.update_or_create(tenant=tenant, kind=kind, value=value, defaults={
        'found': found, 'summary': summarize(kind, attributes) if found else {}, 'looked_up_at': now, 'looked_up_by': user})
    VirusTotalSettings.objects.filter(pk=settings_row.pk).update(last_error='')
    audit('virustotal.lookup', None, {'status': kind, 'count': 1})
    return row, False
