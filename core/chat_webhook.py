"""Avisos urgentes por webhook: un POST JSON firmado a una URL HTTPS del cliente (Slack, n8n, PagerDuty, su SIEM…).

- Firma: `X-SOC-Signature: sha256=<HMAC-SHA256(secreto, "<X-SOC-Timestamp>.<cuerpo>")>`, con un secreto propio de cada
  cliente que genera el SOC y se muestra una sola vez. `X-SOC-Delivery` es el mismo en los reintentos de un aviso:
  el receptor puede descartar repetidos. El contenido es el mismo que el del correo urgente (invariante 3).
- Para no convertir el portal en una puerta hacia la red interna (SSRF): solo HTTPS a los puertos 443 u 8443, sin
  usuario en la URL, sin redirecciones y solo a IP públicas. La dirección se resuelve, se comprueba y la conexión va a
  esa IP ya comprobada (con el nombre para el certificado), de modo que un DNS que cambie entre medias no cuela una IP
  interna. El certificado se verifica siempre (invariante 9).
- 2xx: aceptado por el receptor. 5xx, tiempo agotado o corte: «por comprobar», sin reintento solo (invariante 6).
  429: se reintenta más tarde. Otros 4xx: error con su código.
"""
import hashlib
import hmac
import http.client
import ipaddress
import json
import secrets
import socket
import ssl
import time
import uuid
from .branding import get as brand
from urllib.parse import urlsplit

from django.utils import timezone

PORTS = (443, 8443)
MAX_URL = 2048


def _errors():
    from .chat_alerts import ChatConfigurationError, ChatDeliveryError
    return ChatConfigurationError, ChatDeliveryError


def validate_url(value):
    ChatConfigurationError, _ = _errors()
    value = (value or '').strip()
    if not value or len(value) > MAX_URL or any(c.isspace() for c in value):
        raise ChatConfigurationError('Pega la URL completa del webhook, sin espacios.')
    try:
        parts = urlsplit(value)
        port = parts.port
    except ValueError:
        raise ChatConfigurationError('La URL del webhook no es válida.') from None
    if parts.scheme != 'https' or not parts.hostname or parts.username or parts.password:
        raise ChatConfigurationError('La URL debe empezar por https:// y no llevar usuario ni contraseña.')
    if (port or 443) not in PORTS:
        raise ChatConfigurationError('Solo se admiten los puertos 443 y 8443.')
    try:
        address = ipaddress.ip_address(parts.hostname)
    except ValueError:
        address = None
    if address is not None and not address.is_global:
        raise ChatConfigurationError('La URL apunta a una dirección interna: el webhook debe estar publicado en Internet.')
    return value


def resolve(host, port):
    """Primera IP pública del nombre; si alguna de sus direcciones es interna, se rechaza entero."""
    ChatConfigurationError, _ = _errors()
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError, OSError):
        raise ChatConfigurationError('No se encuentra el servidor del webhook (DNS).') from None
    addresses = []
    for info in infos:
        address = ipaddress.ip_address(info[4][0].split('%')[0])
        if not address.is_global:
            raise ChatConfigurationError('El nombre del webhook resuelve a una dirección interna: no se envía.')
        addresses.append(str(address))
    if not addresses:
        raise ChatConfigurationError('No se encuentra el servidor del webhook (DNS).')
    return addresses[0]


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """Conecta a una IP ya comprobada y verifica el certificado con el nombre del servidor."""

    def __init__(self, host, port, address, **kwargs):
        super().__init__(host, port, **kwargs)
        self._address = address

    def connect(self):
        sock = socket.create_connection((self._address, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


def new_secret():
    return 'whsec_' + secrets.token_urlsafe(32)


def sign(secret, timestamp, body):
    return 'sha256=' + hmac.new(secret.encode(), f'{timestamp}.'.encode() + body, hashlib.sha256).hexdigest()


def alert_payload(alert):
    from .chat_alerts import facts
    from .urgent_alerts import content
    info = content(alert)
    return {'version': 1, 'type': 'urgent_alert', 'id': alert.event_uid[:32],
            'kind': alert.kind, 'kind_label': alert.get_kind_display(), 'headline': info['headline'],
            'client': alert.client.name, 'site': alert.site_name or None,
            'observed_at': timezone.localtime(alert.observed_at).isoformat(),
            'priority': (alert.interpretation or {}).get('priority_label') or None,
            'facts': [{'label': k, 'value': v} for k, v in facts(alert, info)],
            'meaning': info['meaning'], 'actions': list(info['actions'])}


def test_payload(client):
    return {'version': 1, 'type': 'test', 'id': uuid.uuid4().hex, 'client': client.name,
            'observed_at': timezone.localtime().isoformat(),
            'headline': f'Prueba del {brand().product_name}: los avisos urgentes llegarán a este webhook'}


def post(url, secret, event, delivery, payload, timeout=15):
    """Envía el JSON firmado. Devuelve el código HTTP 2xx o lanza el error con su significado."""
    ChatConfigurationError, ChatDeliveryError = _errors()
    url = validate_url(url)
    parts = urlsplit(url)
    port = parts.port or 443
    address = resolve(parts.hostname, port)
    body = json.dumps(payload, ensure_ascii=False, separators=(',', ':')).encode('utf-8')
    stamp = str(int(time.time()))
    headers = {'Content-Type': 'application/json', 'User-Agent': 'centro-soc-webhook/1', 'X-SOC-Event': event,
               'X-SOC-Delivery': delivery, 'X-SOC-Timestamp': stamp, 'X-SOC-Signature': sign(secret, stamp, body)}
    path = (parts.path or '/') + (f'?{parts.query}' if parts.query else '')
    try:
        status, retry_after = _request(parts.hostname, port, address, path, body, headers, timeout)
    except ssl.SSLCertVerificationError:
        raise ChatConfigurationError('El certificado del webhook no es válido para ese nombre: no se envía.') from None
    except (OSError, http.client.HTTPException):
        raise ChatDeliveryError('No se pudo completar la conexión con el webhook; puede haberse recibido.', uncertain=True) from None
    if 200 <= status < 300:
        return status
    if 300 <= status < 400:
        raise ChatDeliveryError(f'El webhook respondió con una redirección (HTTP {status}): usa la URL final.')
    if status == 429:
        raise ChatDeliveryError('El webhook pidió esperar (HTTP 429).', retry_after=retry_after or 60)
    if status >= 500 or status == 408:
        raise ChatDeliveryError(f'El webhook respondió HTTP {status}; puede haberse recibido.', uncertain=True)
    raise ChatDeliveryError(f'El webhook rechazó el aviso: HTTP {status}.')


def _request(host, port, address, path, body, headers, timeout):
    conn = _PinnedHTTPSConnection(host, port, address, timeout=timeout, context=ssl.create_default_context())
    try:
        conn.request('POST', path, body=body, headers=headers)
        response = conn.getresponse()
        response.read(4096)
        retry = response.getheader('Retry-After') or ''
        return response.status, (max(1, min(int(retry), 3600)) if retry.isdigit() else None)
    finally:
        conn.close()


def _secrets(channel):
    from .chat_alerts import decrypt_target
    ChatConfigurationError, _ = _errors()
    try:
        return decrypt_target(channel.encrypted_target), decrypt_target(channel.encrypted_secret)
    except ChatConfigurationError:
        raise ChatConfigurationError('No se puede leer la URL o el secreto del webhook guardados; vuelve a guardarlos.') from None


def send_alert(channel, alert):
    url, secret = _secrets(channel)
    post(url, secret, 'urgent_alert', 'alert-' + alert.event_uid[:32], alert_payload(alert))
    return ''


def send_test(channel):
    url, secret = _secrets(channel)
    payload = test_payload(channel.client)
    post(url, secret, 'test', 'test-' + payload['id'], payload)
    return ''
