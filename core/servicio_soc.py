"""Servicio del SOC en la VM de Wazuh (M23, entrega S.1).

Con el portal y Wazuh en dos máquinas, la VM pública del portal no entra en la de Wazuh: es este servicio, root en
la VM de Wazuh, el que cada minuto pide al portal por la red privada el estado deseado, lo aplica y devuelve un
informe. El portal solo marca el receptor como listo con lo que confirma ese informe.

- **Canal:** HTTPS verificado contra la CA del portal (`SOC_NODO_PORTAL_CA`), con certificado de cliente propio y un
  token cuyo resumen SHA-256 guarda el portal. Sin proxies: solo la IP privada del portal.
- **Firma:** el portal firma el documento con Ed25519 (`core.wazuh_node`). Un estado sin firma válida, mal formado,
  con una acción fuera de la lista, caducado o más antiguo que el último aplicado no se aplica: se informa del
  rechazo y lo aplicado sigue como estaba.
- **Lista cerrada** (invariante 8): solo las acciones de `ACTIONS`, cada una con su esquema y su función fija. Nada
  genérico: el documento no lleva comandos, rutas ni nombres de unidades.
- **Idempotente** (invariante 6): aplicar dos veces el mismo estado no cambia nada.
- **Sin el portal:** si no responde, no se toca nada (lo último aplicado sigue en vigor), se anota el error en
  `SOC_NODO_ESTADO_DIR` y el servicio termina con error; el portal ve la falta de informe como un aviso.

No importa Django ni la base del portal: en la VM de Wazuh solo están el código, la clave pública de firma y las
credenciales del canal. Se ejecuta con `python -m core.servicio_soc` (unidad `deploy/wazuh5/nodo/soc-nodo.service`).
"""
import base64
import binascii
import ipaddress
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

FORMAT = 1
ACTIONS = ('emisores',)  # lista cerrada, en orden de aplicación
MAX_STATE = 4 * 1024 * 1024
MAX_AGE_MS = 10 * 60 * 1000  # un estado más viejo no se aplica (copia repetida o reloj desfasado)
MAX_SKEW_MS = 2 * 60 * 1000
MAX_SOURCES = 4096
MESSAGE = 240
GENERIC_ERROR = 'La acción no terminó; revisar el diario del servicio del SOC en la VM de Wazuh.'


class Rejected(ValueError):
    """El estado deseado no se aplica. El mensaje es apto para el informe."""


def _text(value, limit=MESSAGE):
    return ''.join(c if c.isprintable() else ' ' for c in str(value))[:limit]


def _int(value, low, high):
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise Rejected('Número fuera de rango.')
    return value


def _sources(values):
    if not isinstance(values, list) or len(values) > MAX_SOURCES:
        raise Rejected('Lista de emisores no válida.')
    result = set()
    for value in values:
        try:
            ip = ipaddress.ip_address(value if isinstance(value, str) else '')
        except ValueError:
            raise Rejected('IP de emisor no válida.') from None
        if ip.version != 4 or ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_reserved:
            raise Rejected('IP de emisor no admitida.')
        result.add(str(ip))
    return sorted(result, key=ipaddress.ip_address)


def _check_emisores(spec):
    if not isinstance(spec, dict) or set(spec) != {'ips', 'puerto'}:
        raise Rejected('Acción emisores mal formada.')
    return {'ips': _sources(spec['ips']), 'puerto': _int(spec['puerto'], 1, 65535)}


SCHEMAS = {'emisores': _check_emisores}


def verify(raw, public_key):
    """Documento del estado deseado si la firma Ed25519 es válida; si no, `Rejected`. `raw`: respuesta del portal."""
    from cryptography.exceptions import InvalidSignature
    if len(raw) > MAX_STATE:
        raise Rejected('Estado deseado demasiado grande.')
    try:
        envelope = json.loads(raw)
        text, signature = envelope['documento'], base64.b64decode(envelope['firma'], validate=True)
        if not isinstance(text, str) or set(envelope) != {'documento', 'firma'}:
            raise ValueError
        public_key.verify(signature, text.encode('utf-8'))
    except InvalidSignature:
        raise Rejected('Estado deseado con firma no válida.') from None
    except (ValueError, KeyError, TypeError, binascii.Error, UnicodeError):
        raise Rejected('Estado deseado mal formado.') from None
    try:
        return json.loads(text)
    except ValueError:
        raise Rejected('Estado deseado mal formado.') from None


def validate(document, last_issued_ms=None, now_ms=None):
    """Estado validado: formato, fecha y cada acción de la lista cerrada con su esquema. Si no, `Rejected`."""
    now_ms = int(time.time() * 1000) if now_ms is None else now_ms
    if not isinstance(document, dict) or set(document) != {'formato', 'emitido_ms', 'acciones'}:
        raise Rejected('Estado deseado mal formado.')
    if document['formato'] != FORMAT:
        raise Rejected('Formato de estado desconocido; actualizar el servicio del SOC.')
    issued = _int(document['emitido_ms'], 0, 2 ** 53)
    if issued > now_ms + MAX_SKEW_MS or issued < now_ms - MAX_AGE_MS:
        raise Rejected('Estado deseado caducado o con fecha futura; comprobar la hora de las dos máquinas.')
    if last_issued_ms is not None and issued < last_issued_ms:
        raise Rejected('Estado deseado más antiguo que el último aplicado.')
    actions = document['acciones']
    if not isinstance(actions, dict):
        raise Rejected('Estado deseado mal formado.')
    unknown = set(actions) - set(ACTIONS)
    if unknown:
        raise Rejected('El estado pide una acción fuera de la lista cerrada.')
    return {'emitido_ms': issued, 'acciones': {name: SCHEMAS[name](actions[name]) for name in ACTIONS if name in actions}}


def _emisores(spec):
    from . import wazuh5_syslog
    ips = wazuh5_syslog.apply(spec['ips'], spec['puerto'])
    return {'ok': True, 'mensaje': f'rsyslog admite {len(ips)} emisores.', 'ips': ips}


HANDLERS = {'emisores': _emisores}


def apply(state, handlers=None):
    """Aplica cada acción por separado: un fallo no impide las demás. Devuelve {acción: resultado}."""
    handlers = handlers or HANDLERS
    results = {}
    for name in ACTIONS:
        if name not in state['acciones']:
            continue
        try:
            results[name] = handlers[name](state['acciones'][name])
        except Exception as exc:  # cualquier fallo es un «no aplicado», nunca un éxito
            from . import wazuh5_syslog
            known = isinstance(exc, (wazuh5_syslog.ApplyError, Rejected))
            results[name] = {'ok': False, 'mensaje': _text(exc) if known else GENERIC_ERROR}
            print(f'{name}: {results[name]["mensaje"]} ({type(exc).__name__})', file=sys.stderr)
    return results


class Config:
    """Configuración del servicio (`/etc/soc-nodo/nodo.env`)."""

    def __init__(self, environ=None):
        env = os.environ if environ is None else environ
        self.portal = env.get('SOC_NODO_PORTAL_URL', '').rstrip('/')
        if not self.portal.startswith('https://'):
            raise SystemExit('SOC_NODO_PORTAL_URL debe ser la dirección https privada del portal.')
        self.portal_ca = env.get('SOC_NODO_PORTAL_CA', '/etc/soc-nodo/portal-ca.pem')
        self.cert = env.get('SOC_NODO_CERT', '/etc/soc-nodo/nodo.crt')
        self.key = env.get('SOC_NODO_CLAVE', '/etc/soc-nodo/nodo.key')
        self.token_file = env.get('SOC_NODO_TOKEN_FILE', '/etc/soc-nodo/token')
        self.signing_public = env.get('SOC_NODO_FIRMA_PUB', '/etc/soc-nodo/portal-firma.pub')
        self.state_dir = Path(env.get('SOC_NODO_ESTADO_DIR', '/var/lib/soc-nodo'))


class Channel:
    """HTTPS hacia el portal: CA propia, nombre comprobado, certificado de cliente y token. Sin proxies."""

    def __init__(self, config):
        context = ssl.create_default_context(cafile=config.portal_ca)
        context.load_cert_chain(config.cert, config.key)
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context))
        self.base = config.portal
        self.token = Path(config.token_file).read_text(encoding='utf-8').strip()

    def _call(self, path, body=None):
        headers = {'Authorization': 'Bearer ' + self.token, 'Accept': 'application/json'}
        if body is not None:
            headers['Content-Type'] = 'application/json'
        request = urllib.request.Request(self.base + path, data=body, headers=headers, method='POST' if body is not None else 'GET')
        with self.opener.open(request, timeout=30) as response:
            return response.read(MAX_STATE + 1)

    def state(self):
        return self._call('/nodo/estado/')

    def report(self, payload):
        self._call('/nodo/informe/', json.dumps(payload, separators=(',', ':')).encode('utf-8'))


def _load_public_key(path):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.hazmat.primitives.serialization import load_pem_public_key
    key = load_pem_public_key(Path(path).read_bytes())
    if not isinstance(key, Ed25519PublicKey):
        raise SystemExit('La clave pública de firma del portal no es Ed25519.')
    return key


def _read_json(path):
    try:
        return json.loads(path.read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return {}


def _write_json(path, data):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    temp = path.with_name('.' + path.name + '.tmp')
    temp.write_text(json.dumps(data, ensure_ascii=False, separators=(',', ':')), encoding='utf-8')
    os.chmod(temp, 0o600)
    os.replace(temp, path)


def run_once(config, channel, public_key, now_ms=None, handlers=None):
    """Una vuelta: pedir, verificar, aplicar e informar. Devuelve el informe enviado (o el error local)."""
    last = _read_json(config.state_dir / 'aplicado.json')
    try:
        raw = channel.state()
    except (OSError, urllib.error.URLError, ssl.SSLError) as exc:
        # Un 401 o un 429 no es «sin respuesta»: es el token o el certificado de esta VM.
        message = (f'El portal rechazó la petición (HTTP {exc.code}); se conserva lo último aplicado.'
                   if isinstance(exc, urllib.error.HTTPError) and exc.code in (401, 403, 429)
                   else 'El portal no responde; se conserva lo último aplicado.')
        error = {'error': message, 'tipo': type(exc).__name__, 'momento_ms': int(time.time() * 1000)}
        _write_json(config.state_dir / 'ultimo-error.json', error)
        raise SystemExit(error['error']) from None
    report = {'formato': FORMAT, 'emitido_ms': None, 'rechazo': '', 'acciones': {}}
    try:
        state = validate(verify(raw, public_key), last.get('emitido_ms'), now_ms)
    except Rejected as exc:
        report['rechazo'] = _text(exc)
        print('Estado deseado rechazado: ' + report['rechazo'], file=sys.stderr)
    else:
        report['emitido_ms'] = state['emitido_ms']
        report['acciones'] = apply(state, handlers)
        _write_json(config.state_dir / 'aplicado.json', {'emitido_ms': state['emitido_ms'], 'acciones': report['acciones']})
    try:
        channel.report(report)
    except (OSError, urllib.error.URLError, ssl.SSLError) as exc:
        _write_json(config.state_dir / 'ultimo-error.json', {'error': 'No se pudo enviar el informe al portal.',
                                                             'tipo': type(exc).__name__, 'momento_ms': int(time.time() * 1000)})
        raise SystemExit('No se pudo enviar el informe al portal.') from None
    (config.state_dir / 'ultimo-error.json').unlink(missing_ok=True)
    return report


def main():
    import fcntl
    if os.geteuid() != 0:
        raise SystemExit('Ejecutar como root mediante la unidad soc-nodo.service.')
    config = Config()
    with open('/run/soc-nodo.lock', 'a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return
        report = run_once(config, Channel(config), _load_public_key(config.signing_public))
    if report['rechazo'] or not all(item['ok'] for item in report['acciones'].values()):
        raise SystemExit('Estado deseado no aplicado del todo; ver el informe en Salud del SOC.')
    print('Estado deseado aplicado.')


if __name__ == '__main__':
    main()
