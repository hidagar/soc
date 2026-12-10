"""MISP de cada empresa como fuente de indicadores del barrido (solo lectura).

- Configuración en «Administración › MISP» (`MispSource`): dirección HTTPS, clave de API (cifrada, nunca se muestra),
  CA propia opcional (la verificación TLS nunca se desactiva), etiquetas y días.
- Se piden los atributos `ip-src`, `ip-dst`, `ip-src|port` e `ip-dst|port` marcados para detección (`to_ids`)
  publicados en los últimos N días (`/attributes/restSearch`), por páginas. A MISP no se le envía nada de los clientes.
- Una empresa que no es la plataforma solo puede usar una MISP publicada en Internet: el nombre se resuelve y se conecta
  a la IP comprobada (como el webhook), para que el panel no sirva para llegar a la red interna del SOC. La plataforma
  puede usar una MISP interna.
- Tras una lectura completa se quitan los indicadores que MISP ya no publica en esa ventana; si la lectura falla, no se
  quita nada.
"""
import http.client
import ipaddress
import json
import socket
import ssl
from urllib.parse import urlsplit

from django.utils import timezone

TYPES = ['ip-src', 'ip-dst', 'ip-src|port', 'ip-dst|port']
PAGE = 1000
CHUNK = 1000  # valores por consulta IN: SQLite admite como mucho 32 766 parámetros y una MISP puede dar 50 000
MAX_PAGES = 50
MAX_RESPONSE = 16 * 1024 * 1024


class MispError(Exception):
    pass


def validate_url(value, platform):
    value = (value or '').strip().rstrip('/')
    parts = urlsplit(value)
    if parts.scheme != 'https' or not parts.hostname or parts.username or parts.password or parts.query or parts.fragment:
        raise MispError('La dirección de MISP debe empezar por https:// y no llevar usuario, contraseña ni parámetros.')
    try:
        address = ipaddress.ip_address(parts.hostname)
    except ValueError:
        address = None
    if address is not None and not address.is_global and not platform:
        raise MispError('La dirección apunta a una red interna: solo se admite una MISP publicada en Internet.')
    return value


def _resolve(host, port, platform):
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError, OSError):
        raise MispError('No se encuentra el servidor de MISP (DNS).') from None
    addresses = [ipaddress.ip_address(info[4][0].split('%')[0]) for info in infos]
    if not addresses:
        raise MispError('No se encuentra el servidor de MISP (DNS).')
    if not platform and any(not a.is_global for a in addresses):
        raise MispError('El nombre de MISP resuelve a una red interna: no se conecta.')
    return str(addresses[0])


class _Pinned(http.client.HTTPSConnection):
    def __init__(self, host, port, address, **kwargs):
        super().__init__(host, port, **kwargs)
        self._address = address

    def connect(self):
        sock = socket.create_connection((self._address, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


def _key(source):
    from .chat_alerts import decrypt_target
    try:
        return decrypt_target(source.encrypted_key)
    except Exception:
        raise MispError('No se puede leer la clave de MISP guardada; vuelve a pegarla.') from None


def _post(source, path, payload, platform):
    """POST JSON a MISP con TLS verificado (y la CA propia si la hay), sin redirecciones. Devuelve el JSON."""
    url = validate_url(source.url, platform)
    parts = urlsplit(url)
    port = parts.port or 443
    address = _resolve(parts.hostname, port, platform)
    try:  # sin CA propia, las del sistema; con ella, solo esa
        context = ssl.create_default_context(cadata=source.ca_certificate.strip() or None)
    except (ssl.SSLError, ValueError):
        raise MispError('El certificado de la CA guardado no es válido; vuelve a pegarlo.') from None
    body = json.dumps(payload).encode()
    connection = _Pinned(parts.hostname, port, address, timeout=60, context=context)
    try:
        connection.request('POST', (parts.path or '') + path, body=body, headers={
            'Authorization': _key(source), 'Accept': 'application/json', 'Content-Type': 'application/json',
            'User-Agent': 'SOC-MISP/1'})
        response = connection.getresponse()
        data = response.read(MAX_RESPONSE + 1)
    except ssl.SSLCertVerificationError:
        raise MispError('El certificado de MISP no es válido (o falta su CA): no se conecta.') from None
    except (OSError, http.client.HTTPException):
        raise MispError('No se pudo conectar con MISP.') from None
    finally:
        connection.close()
    if response.status in (401, 403):
        raise MispError('MISP rechazó la clave de API (HTTP %d).' % response.status)
    if response.status != 200:
        raise MispError(f'MISP respondió HTTP {response.status}.')
    if len(data) > MAX_RESPONSE:
        raise MispError('Respuesta de MISP demasiado grande: reduce los días o filtra por etiquetas.')
    try:
        return json.loads(data)
    except ValueError:
        raise MispError('MISP no devolvió JSON.') from None


def fetch(source, platform, post=None):
    """Atributos de IP de la ventana. Lanza MispError si alguna página falla: la lectura no cuenta."""
    post = post or _post
    attributes = []
    for page in range(1, MAX_PAGES + 1):
        payload = {'returnFormat': 'json', 'type': TYPES, 'to_ids': 1, 'publish_timestamp': f'{source.days}d',
                   'limit': PAGE, 'page': page, 'includeEventTags': 0}
        tags = [t.strip() for t in source.tags.split(',') if t.strip()]
        if tags:
            payload['tags'] = tags
        data = post(source, '/attributes/restSearch', payload, platform)
        rows = ((data or {}).get('response') or {}).get('Attribute') if isinstance(data, dict) else None
        if rows is None:
            raise MispError('Respuesta de MISP con un formato inesperado.')
        attributes.extend(r for r in rows if isinstance(r, dict))
        if len(rows) < PAGE:
            return attributes
    raise MispError(f'MISP devolvió más de {PAGE * MAX_PAGES} atributos: reduce los días o filtra por etiquetas.')


def sync(source, now=None, post=None):
    """Lee la MISP de una empresa y actualiza sus indicadores. Devuelve cuántos hay."""
    from .ioc_sweep import normalize
    from .models import MispSource, SweepIndicator
    now = now or timezone.now()
    platform = source.tenant.is_platform
    MispSource.objects.filter(pk=source.pk).update(last_sync_at=now)
    try:
        attributes = fetch(source, platform, post)
    except MispError as exc:
        MispSource.objects.filter(pk=source.pk).update(last_error=str(exc)[:240])
        return 0
    found, ignored = {}, 0
    for item in attributes:
        raw = str(item.get('value', '')).split('|')[0]
        kind, value = normalize(raw)
        if not value:
            ignored += 1
            continue
        event = item.get('Event') if isinstance(item.get('Event'), dict) else {}
        found[value] = (kind, str(event.get('info') or f"MISP, evento {item.get('event_id', '?')}")[:200])
    wanted, existing = list(found), set()
    for start in range(0, len(wanted), CHUNK):
        existing.update(SweepIndicator.objects.filter(tenant=source.tenant, source='misp', value__in=wanted[start:start + CHUNK])
                        .values_list('value', flat=True))
    SweepIndicator.objects.bulk_create([SweepIndicator(tenant=source.tenant, source='misp', kind=kind, value=value, label=label,
                                                       added_at=now, seen_at=now)
                                        for value, (kind, label) in found.items() if value not in existing], batch_size=1000)
    values = list(existing)
    for start in range(0, len(values), CHUNK):
        SweepIndicator.objects.filter(tenant=source.tenant, source='misp', value__in=values[start:start + CHUNK]).update(seen_at=now)
    # Lectura completa: lo que MISP ya no publica en la ventana deja de barrerse.
    SweepIndicator.objects.filter(tenant=source.tenant, source='misp', seen_at__lt=now).delete()
    MispSource.objects.filter(pk=source.pk).update(last_ok_at=now, last_error='', last_count=len(found), ignored=ignored)
    return len(found)


def sync_all(now=None, post=None):
    from .models import MispSource
    from .tenancy import using
    total = 0
    for source in MispSource.objects.filter(active=True).exclude(encrypted_key='').select_related('tenant'):
        if not source.tenant.active:
            continue
        with using(source.tenant):
            total += sync(source, now, post)
    return total
