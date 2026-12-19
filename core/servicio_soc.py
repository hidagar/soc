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
import hashlib
import ipaddress
import re
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

FORMAT = 1
# Lista cerrada, en orden: `usuarios` antes de `sso`, que exige el rol del lector; `clientes` tras el SSO.
ACTIONS = ('emisores', 'vpn', 'dns', 'contenido', 'usuarios', 'agentes', 'sso', 'clientes', 'paneles', 'snapshot', 'salud')
# `clientes` verifica el aislamiento con el JWT de esta VM: necesita antes el SSO (dominio de verificación).
MAX_STATE = 4 * 1024 * 1024
MAX_PEERS = 1000
MAX_ZONES = 500
MAX_DOMAINS = 250_000  # el máximo de una lista DNS de Q-Feeds (qfeeds_distribution.DNS_MAX)
MAX_ZONE_BYTES = 32 * 1024 * 1024
EMPTY_SHA256 = hashlib.sha256(b'').hexdigest()
DNS_HISTORY_DAYS = 35
TIME_ZONE = re.compile(r'[A-Za-z]+(/[A-Za-z0-9_+-]+){0,2}|UTC')
MAX_CLIENTS = 5000
CHECK_EVERY_MS = 30 * 60 * 1000  # contenido y SSO: como la comprobación de Salud de una sola máquina
CLIENT_EVERY_MS = 5 * 60 * 1000  # cada cliente, como `wazuh_scoped.synchronize`
CLIENTS_PER_RUN = 3
WAZUH_VERSION = 5  # el modo de dos máquinas solo existe con Wazuh 5
SNAPSHOT_STALE_MS = 36 * 3600 * 1000  # el snapshot es diario: más viejo que esto es un aviso
RESTORE_EVERY_MS = 30 * 24 * 3600 * 1000  # como la copia de una sola máquina: prueba al cambiar las familias o cada 30 días
SLUG = re.compile(r'[-a-zA-Z0-9_]{1,50}')
# Salud de la VM de Wazuh (S.4): unidades que deben estar activas (lista cerrada) y las que dependen de lo instalado.
UNITS = ('wazuh-manager', 'wazuh-indexer', 'wazuh-dashboard', 'wazuh-dashboard-sso', 'wazuh-agent', 'rsyslog',
         'wg-quick@wg-soc', 'soc-puertos', 'soc-nodo-snapshot.timer')
OPTIONAL_UNITS = {'unbound': '/etc/unbound/unbound.conf.d/soc-base.conf'}  # solo con el DNS del SOC instalado
DISKS = {'raiz': '/', 'indexador': '/var/lib/wazuh-indexer'}
DISK_MIN_FREE = 15  # %, como la comprobación de una sola máquina
# Copia propia de la VM de Wazuh (S.4): configuración, cifrada con su clave, que queda fuera del archivo.
COPY_KEY = Path('/etc/soc-nodo/copia.key')
COPY_NAME = re.compile(r'soc-wazuh-\d{8}T\d{6}Z\.socbak')
COPY_ROOTS = ((Path('/etc/wazuh-indexer'), 'config/indexer'), (Path('/etc/wazuh-dashboard'), 'config/dashboard'),
              (Path('/etc/wazuh-manager'), 'config/wazuh-manager'),
              (Path('/var/wazuh-manager/api/configuration'), 'config/wazuh-manager-api'),
              (Path('/var/ossec/etc'), 'config/wazuh-agent'), (Path('/etc/wireguard'), 'config/wireguard'),
              (Path('/etc/unbound/unbound.conf.d'), 'config/unbound'), (Path('/etc/soc-nodo'), 'config/soc-nodo'))
COPY_FILES = ((Path('/etc/rsyslog.d/60-soc-remoto.conf'), 'config/wazuh5-ingesta/60-soc-remoto.conf'),
              (Path('/etc/logrotate.d/soc-remoto'), 'config/wazuh5-ingesta/soc-remoto'),
              (Path('/home/deploy/soc-setup/wazuh-install-files.tar'), 'config/bootstrap/wazuh-install-files.tar'))
COPY_RBAC = (Path('/var/wazuh-manager/api/configuration/security/rbac.db'), 'config/wazuh-manager-api/security/rbac.db')
COPY_PROFILE = 'wazuh-vm-1'
MAX_AGE_MS = 10 * 60 * 1000  # un estado más viejo no se aplica (copia repetida o reloj desfasado)
MAX_SKEW_MS = 2 * 60 * 1000
MAX_SOURCES = 4096
MESSAGE = 240
GENERIC_ERROR = 'La acción no terminó; revisar el diario del servicio del SOC en la VM de Wazuh.'


class Rejected(ValueError):
    """El estado deseado no se aplica. El mensaje es apto para el informe."""


class ServiceError(RuntimeError):
    """Una acción no terminó por un motivo conocido. El mensaje es nuestro, nunca la salida de un comando."""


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


def _addresses(values, limit=MAX_PEERS):
    from . import vpn_sistema
    if not isinstance(values, list) or len(values) > limit or not all(vpn_sistema.valid_address(v) for v in values):
        raise Rejected('Lista de direcciones de la VPN no válida.')
    return [str(ipaddress.ip_address(v)) for v in values]


def _check_vpn(spec):
    from . import vpn_sistema
    if not isinstance(spec, dict) or set(spec) != {'pares', 'retiradas', 'dns', 'puerto'}:
        raise Rejected('Acción vpn mal formada.')
    peers = spec['pares']
    if not isinstance(peers, list) or len(peers) > MAX_PEERS:
        raise Rejected('Acción vpn mal formada.')
    clean = []
    for peer in peers:
        if not isinstance(peer, dict) or set(peer) != {'clave', 'psk', 'direccion'}:
            raise Rejected('Par de la VPN mal formado.')
        if not vpn_sistema.valid_key(peer['clave']) or not vpn_sistema.valid_key(peer['psk']) \
                or not vpn_sistema.valid_address(peer['direccion']):
            raise Rejected('Par de la VPN con clave o dirección no válida.')
        clean.append({'clave': peer['clave'], 'psk': peer['psk'], 'direccion': str(ipaddress.ip_address(peer['direccion']))})
    if len({p['clave'] for p in clean}) != len(clean) or len({p['direccion'] for p in clean}) != len(clean):
        raise Rejected('Pares de la VPN repetidos.')
    dns = _addresses(spec['dns'])
    if not set(dns) <= {p['direccion'] for p in clean}:
        raise Rejected('El DNS se abre a una dirección sin par de la VPN.')
    return {'pares': clean, 'retiradas': _addresses(spec['retiradas'], 4 * MAX_PEERS), 'dns': dns,
            'puerto': _int(spec['puerto'], 1, 65535)}


def _sha256(value):
    if not isinstance(value, str) or not re.fullmatch(r'[0-9a-f]{64}', value):
        raise Rejected('Resumen no válido.')
    return value


def _check_dns(spec):
    from . import dns_sistema
    if not isinstance(spec, dict) or set(spec) != {'zonas', 'zona_horaria'}:
        raise Rejected('Acción dns mal formada.')
    if not isinstance(spec['zona_horaria'], str) or not TIME_ZONE.fullmatch(spec['zona_horaria']):
        raise Rejected('Zona horaria no válida.')
    zones = spec['zonas']
    if not isinstance(zones, list) or len(zones) > MAX_ZONES:
        raise Rejected('Acción dns mal formada.')
    clean = []
    for zone in zones:
        if not isinstance(zone, dict) or set(zone) != {'zona', 'sedes', 'sha256', 'dominios'} \
                or not isinstance(zone['zona'], str) or not dns_sistema.ZONE_NAME.fullmatch(zone['zona']):
            raise Rejected('Zona del DNS mal formada.')
        sites = _addresses(zone['sedes'])
        if not sites:
            raise Rejected('Zona del DNS sin sedes.')
        clean.append({'zona': zone['zona'], 'sedes': sites, 'sha256': _sha256(zone['sha256']),
                      'dominios': _int(zone['dominios'], 0, MAX_DOMAINS)})
    if len({z['zona'] for z in clean}) != len(clean):
        raise Rejected('Zonas del DNS repetidas.')
    return {'zonas': clean, 'zona_horaria': spec['zona_horaria']}


def _check_empty(name):
    def check(spec):
        if spec != {}:
            raise Rejected(f'Acción {name} mal formada.')
        return {}
    return check


def _check_contenido(spec):
    if not isinstance(spec, dict) or set(spec) != {'sha256'}:
        raise Rejected('Acción contenido mal formada.')
    return {'sha256': _sha256(spec['sha256'])}


def _plain(value, limit):
    """Texto de una línea sin caracteres de control (va al título y al texto de los paneles del cliente)."""
    if not isinstance(value, str) or not 1 <= len(value) <= limit or not value.isprintable():
        raise Rejected('Texto no válido.')
    return value


def _https(value, origin_only=False):
    from urllib.parse import urlsplit
    if not isinstance(value, str) or len(value) > 500 or re.search(r'[\s()\[\]<>"\'`]', value):
        raise Rejected('Dirección no válida.')
    parts = urlsplit(value)
    if parts.scheme != 'https' or not parts.hostname or parts.username or parts.password or parts.query or parts.fragment \
            or (origin_only and parts.path):
        raise Rejected('Dirección no válida.')
    return value


def check_client(item):
    """Un cliente del estado: identificador, nombre y la marca de su empresa (logo y dirección pública)."""
    if not isinstance(item, dict) or set(item) != {'id', 'nombre', 'marca', 'logo', 'origen'}:
        raise Rejected('Cliente mal formado.')
    return {'id': _int(item['id'], 1, 10 ** 9), 'nombre': _plain(item['nombre'], 200), 'marca': _plain(item['marca'], 100),
            'logo': _https(item['logo']), 'origen': _https(item['origen'], origin_only=True)}


def _check_clientes(spec):
    if not isinstance(spec, dict) or set(spec) != {'clientes'} or not isinstance(spec['clientes'], list) \
            or len(spec['clientes']) > MAX_CLIENTS:
        raise Rejected('Acción clientes mal formada.')
    clients = [check_client(item) for item in spec['clientes']]
    if len({c['id'] for c in clients}) != len(clients):
        raise Rejected('Clientes repetidos.')
    return {'clientes': clients}


def _check_paneles(spec):
    """Clientes (código, nombre) y fuentes (código, IP) de los paneles internos: lo que leía de la base del portal."""
    if not isinstance(spec, dict) or set(spec) != {'clientes', 'fuentes'} or not isinstance(spec['clientes'], list) \
            or not isinstance(spec['fuentes'], list) or len(spec['clientes']) > MAX_CLIENTS or len(spec['fuentes']) > MAX_SOURCES:
        raise Rejected('Acción paneles mal formada.')
    clients = []
    for row in spec['clientes']:
        if not isinstance(row, list) or len(row) != 2 or not isinstance(row[0], str) or not SLUG.fullmatch(row[0]):
            raise Rejected('Cliente de los paneles mal formado.')
        clients.append([row[0], _plain(row[1], 180)])
    codes = {code for code, _ in clients}
    if len(codes) != len(clients):
        raise Rejected('Clientes de los paneles repetidos.')
    sources = []
    for row in spec['fuentes']:
        if not isinstance(row, list) or len(row) != 2 or row[0] not in codes:
            raise Rejected('Fuente de los paneles mal formada.')
        sources.append([row[0], _sources([row[1]])[0]])
    return {'clientes': clients, 'fuentes': sources}


def _check_snapshot(spec):
    if not isinstance(spec, dict) or set(spec) != {'retencion_dias'}:
        raise Rejected('Acción snapshot mal formada.')
    return {'retencion_dias': _int(spec['retencion_dias'], 1, 3650)}


def _check_usuarios(spec):
    """Hashes bcrypt de los usuarios del portal en el indexador (lector y proyección). Nombres y roles, fijos."""
    from . import usuarios_indexador
    if not isinstance(spec, dict) or not spec or set(spec) - set(usuarios_indexador.KEYS):
        raise Rejected('Acción usuarios mal formada.')
    for value in spec.values():
        if not isinstance(value, str) or not usuarios_indexador.HASH.fullmatch(value):
            raise Rejected('Hash de usuario no válido.')
    return dict(spec)


def _check_agentes(spec):
    """Usuario del portal en la API del servidor y grupos de agentes de los clientes (`wazuh5_agentes`). La
    contraseña viaja como las claves de la VPN: la API de Wazuh no acepta un hash. Nunca va al informe."""
    from . import wazuh5_agentes
    if not isinstance(spec, dict) or set(spec) != {'clave', 'grupos'} or not isinstance(spec['grupos'], list) \
            or len(spec['grupos']) > MAX_CLIENTS or not wazuh5_agentes.valid_password(spec['clave']):
        raise Rejected('Acción agentes mal formada.')
    codes = spec['grupos']
    if not all(isinstance(code, str) and wazuh5_agentes.CODE.fullmatch(code) for code in codes) or len(set(codes)) != len(codes):
        raise Rejected('Grupos de agentes no válidos.')
    return {'clave': spec['clave'], 'grupos': list(codes)}


def _check_sso(spec):
    """Clave pública del JWT del portal (S.6). La de la verificación de aislamiento es de esta VM y no viaja."""
    from . import jwt_soc
    if not isinstance(spec, dict) or set(spec) != {'clave_jwt'} or not jwt_soc.valid_public_pem(spec['clave_jwt']):
        raise Rejected('Acción sso mal formada.')
    return dict(spec)


SCHEMAS = {'emisores': _check_emisores, 'vpn': _check_vpn, 'dns': _check_dns, 'contenido': _check_contenido,
           'sso': _check_sso, 'usuarios': _check_usuarios, 'agentes': _check_agentes, 'clientes': _check_clientes, 'paneles': _check_paneles,
           'snapshot': _check_snapshot, 'salud': _check_empty('salud')}


def _bool_or_none(value):
    if value is not None and not isinstance(value, bool):
        raise Rejected('Valor no válido.')
    return value


def _zone_map(value, check, limit=MAX_ZONES):
    from . import dns_sistema
    if not isinstance(value, dict) or len(value) > limit:
        raise Rejected('Valor no válido.')
    for key in value:
        if not isinstance(key, str) or not dns_sistema.ZONE_NAME.fullmatch(key):
            raise Rejected('Zona no válida.')
    return {key: check(item) for key, item in value.items()}


def _days(value):
    if not isinstance(value, dict) or len(value) > DNS_HISTORY_DAYS + 2:
        raise Rejected('Recuento no válido.')
    for day in value:
        if not isinstance(day, str) or not re.fullmatch(r'20[0-9]{2}-[01][0-9]-[0-3][0-9]', day):
            raise Rejected('Día no válido.')
    return {day: _int(n, 0, 10 ** 9) for day, n in value.items()}


def _peer_counters(value):
    if not isinstance(value, list) or len(value) != 3:
        raise Rejected('Medida de la VPN no válida.')
    return [_int(n, 0, 2 ** 62) for n in value]


RESULT_FIELDS = {
    'emisores': {'ips': _sources},
    'vpn': {'clave_servidor': lambda v: _server_public_key(v),
            'medido_ms': lambda v: _int(v, 0, 2 ** 53),
            'pares': lambda v: _peer_map(v)},
    'dns': {'configurado': lambda v: v if isinstance(v, bool) else _fail(),
            'unbound': _bool_or_none,
            'zonas_cargadas': lambda v: None if v is None else _zone_list(v),
            'dominios': lambda v: _zone_map(v, lambda n: _int(n, 0, MAX_DOMAINS)),
            'recuentos': lambda v: _zone_map(v, _days),
            'ultimo_bloqueo_ms': lambda v: _zone_map(v, lambda n: _int(n, 0, 2 ** 53)),
            'formato_desconocido': lambda v: _int(v, 0, 10 ** 9),
            'error_diario': lambda v: v if isinstance(v, bool) else _fail(),
            'aplicado_ms': lambda v: None if v is None else _int(v, 0, 2 ** 53)},
    'contenido': {'problemas': lambda v: _texts(v, 20), 'cambios': lambda v: _texts(v, 50),
                  'comprobado_ms': lambda v: _int(v, 0, 2 ** 53)},
    'sso': {'problemas': lambda v: _texts(v, 20), 'cambios': lambda v: _texts(v, 50),
            'comprobado_ms': lambda v: _int(v, 0, 2 ** 53)},
    'usuarios': {'cambios': lambda v: _texts(v, 20), 'comprobado_ms': lambda v: _int(v, 0, 2 ** 53)},
    'agentes': {'problemas': lambda v: _texts(v, 20), 'cambios': lambda v: _texts(v, 50),
                'comprobado_ms': lambda v: _int(v, 0, 2 ** 53)},
    'salud': {'servicios': lambda v: _unit_states(v), 'disco': lambda v: _disks(v)},
    'clientes': {'listos': lambda v: _id_map(v), 'fallos': lambda v: _ids(v), 'indices_nuevos': lambda v: _id_map(v)},
    'paneles': {'paneles': lambda v: _int(v, 0, MAX_CLIENTS + 1), 'objetos': lambda v: _int(v, 0, 10 ** 6),
                'comprobado_ms': lambda v: _int(v, 0, 2 ** 53)},
    'snapshot': {'ultimo': lambda v: v if v is None or (isinstance(v, str) and re.fullmatch(r'soc-\d{14}', v)) else _fail(),
                 'creado_ms': lambda v: None if v is None else _int(v, 0, 2 ** 53),
                 'indices': lambda v: _int(v, 0, 10 ** 5),
                 'prueba': lambda v: v if v in (None, 'ok', 'pospuesta', 'fallo') else _fail(),
                 'prueba_ms': lambda v: None if v is None else _int(v, 0, 2 ** 53),
                 'prueba_motivo': lambda v: _text(v) if isinstance(v, str) else _fail(),
                 'copia': lambda v: v if v is None or (isinstance(v, str) and COPY_NAME.fullmatch(v)) else _fail(),
                 'copia_ms': lambda v: None if v is None else _int(v, 0, 2 ** 53),
                 'copia_verificada': lambda v: v if isinstance(v, bool) else _fail(),
                 'copia_subida': lambda v: v if isinstance(v, bool) else _fail()},
}


def _texts(value, limit):
    if not isinstance(value, list) or len(value) > limit or not all(isinstance(v, str) for v in value):
        raise Rejected('Lista no válida.')
    return [_text(v) for v in value]


def _ids(value):
    if not isinstance(value, list) or len(value) > MAX_CLIENTS:
        raise Rejected('Lista no válida.')
    return [_int(v, 1, 10 ** 9) for v in value]


def _id_map(value):
    if not isinstance(value, dict) or len(value) > MAX_CLIENTS:
        raise Rejected('Lista no válida.')
    for key in value:
        if not isinstance(key, str) or not re.fullmatch(r'[1-9][0-9]{0,9}', key):
            raise Rejected('Cliente no válido.')
    return {key: _int(v, 0, 2 ** 53) for key, v in value.items()}


def _fail():
    raise Rejected('Valor no válido.')


def _unit_states(value):
    known = set(UNITS) | set(OPTIONAL_UNITS)
    if not isinstance(value, dict) or set(value) - known:
        raise Rejected('Servicios no válidos.')
    for state in value.values():
        if not isinstance(state, str) or not re.fullmatch(r'[a-z-]{1,20}', state):
            raise Rejected('Estado de servicio no válido.')
    return dict(value)


def _disks(value):
    if not isinstance(value, dict) or set(value) - set(DISKS):
        raise Rejected('Discos no válidos.')
    return {key: _int(free, 0, 100) for key, free in value.items()}


def _server_public_key(value):
    from . import vpn_sistema
    return value if vpn_sistema.valid_key(value) else _fail()


def _peer_map(value):
    from . import vpn_sistema
    if not isinstance(value, dict) or len(value) > MAX_PEERS or not all(vpn_sistema.valid_key(k) for k in value):
        raise Rejected('Medida de la VPN no válida.')
    return {key: _peer_counters(item) for key, item in value.items()}


def _zone_list(value):
    from . import dns_sistema
    if not isinstance(value, list) or len(value) > MAX_ZONES or \
            not all(isinstance(v, str) and dns_sistema.ZONE_NAME.fullmatch(v) for v in value):
        raise Rejected('Zonas no válidas.')
    return list(value)


def check_result(name, item):
    """Resultado de una acción, validado campo a campo (lo usa el portal al recibir el informe). Si no, `Rejected`."""
    fields = RESULT_FIELDS.get(name)
    if fields is None or not isinstance(item, dict) or not isinstance(item.get('ok'), bool) \
            or not isinstance(item.get('mensaje'), str) or set(item) - {'ok', 'mensaje', *fields}:
        raise Rejected('Resultado mal formado.')
    clean = {'ok': item['ok'], 'mensaje': _text(item['mensaje'])}
    for key, check in fields.items():
        if key in item:
            clean[key] = check(item[key])
    return clean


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


class Context:
    """Lo que necesita una acción además de su parte del estado: el canal (zonas del DNS) y el directorio de estado."""

    def __init__(self, channel=None, state_dir=None, now_ms=None):
        self.channel, self.state_dir = channel, Path(state_dir) if state_dir else None
        self.now_ms = int(time.time() * 1000) if now_ms is None else now_ms


def _emisores(spec, context):
    from . import wazuh5_syslog
    ips = wazuh5_syslog.apply(spec['ips'], spec['puerto'])
    return {'ok': True, 'mensaje': f'rsyslog admite {len(ips)} emisores.', 'ips': ips}


def _vpn(spec, context):
    """Pares y reglas de la VPN de sedes; devuelve la clave pública del servidor y lo que mide `wg show`."""
    import subprocess
    from . import vpn_sistema
    try:
        key = vpn_sistema.server_key()
    except (OSError, ValueError):
        raise ServiceError('Falta o no es válida la clave del servidor WireGuard (/etc/wireguard/wg-soc.key).') from None
    try:
        vpn_sistema.apply([(p['clave'], p['psk'], p['direccion']) for p in spec['pares']], spec['puerto'], spec['dns'],
                          spec['retiradas'])
    except (OSError, subprocess.SubprocessError):
        raise ServiceError('WireGuard o nft no aceptaron la configuración de la VPN de sedes; revisar la interfaz wg-soc.') from None
    try:
        times, totals = vpn_sistema.read_status()
    except (OSError, ValueError, IndexError, subprocess.SubprocessError):
        raise ServiceError('VPN aplicada, pero no se pudo leer su estado con wg show.') from None
    measured = int(time.time() * 1000)
    wanted = [p['clave'] for p in spec['pares']]
    return {'ok': True, 'mensaje': f'{len(wanted)} pares de la VPN aplicados.', 'clave_servidor': vpn_sistema.public_key(key),
            'medido_ms': measured, 'pares': {k: [times.get(k, 0), *totals.get(k, (0, 0))] for k in wanted}}


def _zone_domains(zone, context):
    """Dominios de una zona, comprobados contra el resumen firmado. Se guardan para no descargarlos cada minuto."""
    from . import dns_sistema
    if zone['sha256'] == EMPTY_SHA256:
        return []
    cache = context.state_dir / 'zonas' / f"{zone['zona']}.txt"
    raw = cache.read_bytes() if cache.exists() else b''
    if hashlib.sha256(raw).hexdigest() != zone['sha256']:
        raw = context.channel.zone(zone['zona'])
        if hashlib.sha256(raw).hexdigest() != zone['sha256']:
            raise ServiceError('La lista de dominios recibida no coincide con el estado firmado; no se aplica el DNS.')
        cache.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        temp = cache.with_name('.' + cache.name + '.tmp')
        temp.write_bytes(raw)
        os.replace(temp, cache)
    domains = raw.decode('utf-8').split('\n') if raw else []
    if len(domains) != zone['dominios'] or not all(dns_sistema.DOMAIN.fullmatch(d) for d in domains):
        raise ServiceError('La lista de dominios de una zona no es válida; no se aplica el DNS.')
    return domains


def _dns_day(now_ms, zone_name):
    from datetime import datetime, timezone
    try:
        from zoneinfo import ZoneInfo
        zone = ZoneInfo(zone_name)
    except (ImportError, KeyError, ValueError, OSError):
        zone = timezone.utc
    return datetime.fromtimestamp(now_ms / 1000, zone).date()


def _dns(spec, context):
    """Zonas RPZ y acceso de las sedes en Unbound, y recuento de lo bloqueado con un cursor propio (invariante 5).

    Los recuentos se informan como totales por día, no como incrementos: repetir un informe no infla nada.
    """
    import subprocess
    from datetime import timedelta
    from . import dns_sistema
    if not dns_sistema.configured():
        return {'ok': True, 'configurado': False,
                'mensaje': 'DNS del SOC sin instalar en esta VM (deploy/configurar_dns_soc.sh).'}
    entries, zones, digest = [], {}, hashlib.sha256()
    for zone in spec['zonas']:
        path = dns_sistema.ZONE_DIR / f"{zone['zona']}.rpz"  # se lee al llamar: las pruebas lo cambian
        zones[path] = dns_sistema.zone_text(zone['zona'], _zone_domains(zone, context))
        entries.append((zone['zona'], zone['sedes'], path))
        digest.update(f"{zone['zona']} {' '.join(zone['sedes'])} {zone['sha256']}\n".encode())
    conf = dns_sistema.conf_text(entries)
    applied = _read_json(context.state_dir / 'dns.json')
    result = {'ok': True, 'configurado': True, 'aplicado_ms': applied.get('aplicado_ms')}
    if digest.hexdigest() != applied.get('digest') or not (dns_sistema.CONF_DIR / dns_sistema.OWN).exists():
        try:
            dns_sistema.apply(conf, zones)
        except (OSError, subprocess.SubprocessError):
            result.update(ok=False, mensaje='Unbound no aceptó la configuración del SOC; se mantiene la anterior.')
        else:
            applied.update(digest=digest.hexdigest(), aplicado_ms=context.now_ms)
            result['aplicado_ms'] = context.now_ms
    result['unbound'], result['zonas_cargadas'] = dns_sistema.unbound_health(zones)
    result['dominios'] = {zone['zona']: zone['dominios'] for zone in spec['zonas']}
    names = [zone['zona'] for zone in spec['zonas']]
    counts = applied.get('recuentos') or {}
    last_block = applied.get('ultimo_bloqueo_ms') or {}
    try:
        lines, cursor = dns_sistema.read_journal(applied.get('cursor'))
    except (OSError, subprocess.SubprocessError):
        result['error_diario'] = True  # el cursor no se mueve: se reanuda desde el mismo punto
    else:
        found = dns_sistema.count_blocked(lines, names)
        result['formato_desconocido'] = found.pop('_rpz_other')
        day = _dns_day(context.now_ms, spec['zona_horaria'])
        for name, blocked in found.items():
            if blocked:
                days = counts.setdefault(name, {})
                days[day.isoformat()] = days.get(day.isoformat(), 0) + blocked
                last_block[name] = context.now_ms
        cutoff = (day - timedelta(days=DNS_HISTORY_DAYS)).isoformat()
        counts = {name: {d: n for d, n in days.items() if d >= cutoff} for name, days in counts.items() if name in names}
        applied.update(cursor=cursor, recuentos=counts, ultimo_bloqueo_ms={k: v for k, v in last_block.items() if k in names})
        result['error_diario'] = False
    _write_json(context.state_dir / 'dns.json', applied)
    result['recuentos'] = {name: days for name, days in counts.items() if name in names and days}
    result['ultimo_bloqueo_ms'] = {k: v for k, v in last_block.items() if k in names}
    result['mensaje'] = result.get('mensaje') or f'{len(names)} zonas del DNS del SOC.'
    return result


def _periodic(context, name, key, run):
    """Comprobación pesada (contenido, SSO) cada `CHECK_EVERY_MS` o en cuanto cambia `key`; entretanto, el último
    resultado. Un fallo no se guarda: se reintenta en la siguiente vuelta."""
    path = context.state_dir / 'comprobaciones.json'
    cache = _read_json(path)
    item = cache.get(name) or {}
    if item.get('clave') == key and 0 <= context.now_ms - item.get('comprobado_ms', 0) < CHECK_EVERY_MS:
        return item['resultado']
    result = run()
    result['comprobado_ms'] = context.now_ms
    cache[name] = {'clave': key, 'comprobado_ms': context.now_ms, 'resultado': result}
    _write_json(path, cache)
    return result


INDEXER_ERRORS = (OSError, ValueError, KeyError, TypeError, RuntimeError)  # incluye URLError/HTTPError (OSError)


def _contenido(spec, context):
    """Contenido propio y detectores (`wazuh5_loader`): se comprueba y, si algo falta o difiere, se aplica."""
    from . import wazuh5_content, wazuh5_loader
    if wazuh5_content.digest() != spec['sha256']:
        raise ServiceError('El contenido propio de esta VM no es el de la versión del portal: actualizar el servicio del SOC.')

    def run():
        try:
            bad, changed = wazuh5_loader.problems(), []
            if bad:
                changed = wazuh5_loader.apply()
                bad = wazuh5_loader.problems()
        except INDEXER_ERRORS:
            # El Content Manager devuelve sus propios mensajes: no van al informe.
            raise ServiceError('No se pudo comprobar o aplicar el contenido propio con el certificado de administración.') from None
        return {'ok': not bad, 'mensaje': 'Contenido propio y detectores correctos.' if not bad else 'Contenido propio incompleto.',
                'problemas': bad[:20], 'cambios': changed[:50]}
    return _periodic(context, 'contenido', spec['sha256'], run)


def _sso(spec, context):
    """Roles, asignaciones y configuración de seguridad del SSO (`wazuh5_sso`), como `manage.py wazuh5_sso --aplicar`:
    dominio JWT del portal (su clave pública viene en el estado) y de la verificación de esta VM, y proxy desactivado."""
    from urllib.parse import urlsplit
    from . import indexer_admin, jwt_soc, wazuh5_sso
    try:
        key, issuer = jwt_soc.signer_from_environment()
    except (OSError, ValueError):
        raise ServiceError('Falta la clave de verificación del JWT de esta VM (instalar_servicio_soc.sh).') from None
    if issuer != jwt_soc.VERIFY_ISSUER:
        raise ServiceError('La verificación de esta VM debe firmar como centro-soc-verificacion (nodo.env).')
    keys = {jwt_soc.PORTAL_ISSUER: spec['clave_jwt'], jwt_soc.VERIFY_ISSUER: jwt_soc.public_pem(key)}

    def run():
        try:
            bad, changed = wazuh5_sso.problems(keys), []
            if bad:
                changed = wazuh5_sso.apply()
                if wazuh5_sso.load_config(urlsplit(indexer_admin.URL).hostname, keys):
                    changed.append('configuración de seguridad')
                bad = wazuh5_sso.problems(keys)
        except INDEXER_ERRORS:
            raise ServiceError('No se pudo comprobar o aplicar la seguridad del SSO con el certificado de administración.') from None
        return {'ok': not bad, 'mensaje': 'Seguridad del SSO correcta.' if not bad else 'Seguridad del SSO incompleta.',
                'problemas': bad[:20], 'cambios': changed[:50]}
    return _periodic(context, 'sso', hashlib.sha256(json.dumps(keys, sort_keys=True).encode()).hexdigest(), run)


def _usuarios(spec, context):
    """Lector y usuario de la proyección del portal (`usuarios_indexador`), con el hash que manda el portal. Cada 30
    minutos o en cuanto cambia un hash. El informe no lleva los hashes."""
    from . import indexer_admin, usuarios_indexador
    key = hashlib.sha256(json.dumps(spec, sort_keys=True).encode()).hexdigest()

    def run():
        try:
            changed = usuarios_indexador.apply(spec, indexer_admin.admin_request)
        except INDEXER_ERRORS:
            raise ServiceError('No se pudieron crear o comprobar los usuarios del portal en el indexador.') from None
        return {'ok': True, 'mensaje': f'{len(spec)} usuarios del portal en el indexador, con su rol.', 'cambios': changed}
    return _periodic(context, 'usuarios', key, run)


def _agentes(spec, context):
    """Como `manage.py wazuh5_agentes --aplicar`: el usuario del portal en la API (solo lectura de agentes y grupos)
    y el grupo de cada cliente con la configuración del SOC, con la cuenta de administración de la API de esta VM
    (`SOC_WAZUH_API_ADMIN_FILE`). Cada 30 minutos o en cuanto cambian la contraseña o los clientes."""
    from . import wazuh5_agentes, wazuh_api
    key = hashlib.sha256(json.dumps(spec, sort_keys=True).encode()).hexdigest()

    def run():
        try:
            admin = wazuh_api.admin_client()
            changed = wazuh5_agentes.apply_user(admin, spec['clave']) + wazuh5_agentes.apply_groups(admin, spec['grupos'])
            bad = wazuh5_agentes.user_problems(admin, spec['clave']) + wazuh5_agentes.group_problems(admin, spec['grupos'])
        except wazuh_api.ApiError as exc:  # mensajes propios, sin la respuesta de Wazuh
            raise ServiceError(f'Agentes y grupos: {exc}') from None
        except INDEXER_ERRORS:
            raise ServiceError('No se pudieron comprobar el usuario del portal ni los grupos en la API de Wazuh.') from None
        return {'ok': not bad, 'mensaje': (f'Usuario del portal y {len(spec["grupos"])} grupos de clientes correctos.'
                                           if not bad else 'Usuario del portal o grupos de clientes incompletos.'),
                'problemas': bad[:20], 'cambios': changed[:50]}
    return _periodic(context, 'agentes', key, run)


def _clientes(spec, context):
    """Índice, tenant, rol, objetos y verificación de aislamiento de cada cliente (`wazuh_clientes`). Como mucho
    `CLIENTS_PER_RUN` por vuelta, el que lleve más tiempo sin comprobar, y cada uno cada `CLIENT_EVERY_MS`."""
    from . import indexer_admin, wazuh_clientes, wazuh_isolation
    path = context.state_dir / 'clientes.json'
    wanted = {str(c['id']): c for c in spec['clientes']}
    state = {key: row for key, row in _read_json(path).items() if key in wanted}
    order = sorted(wanted, key=lambda key: (state.get(key, {}).get('comprobado_ms', 0), int(key)))
    checked = 0
    for key in order:
        row = state.setdefault(key, {})
        if checked >= CLIENTS_PER_RUN or 0 <= context.now_ms - row.get('comprobado_ms', 0) < CLIENT_EVERY_MS:
            continue
        checked += 1
        client = wanted[key]
        revision = wazuh_clientes.objects_revision(client['nombre'])
        row['comprobado_ms'] = context.now_ms

        def objects(client=client):
            wazuh_clientes.sync_objects(client['id'], client['nombre'], client['marca'], client['logo'], client['origen'])
        try:
            wazuh_clientes.provision(client['id'], f"{client['marca']} · cliente {client['id']}", indexer_admin.admin_request,
                                     on_created=lambda row=row: row.update(creado_ms=context.now_ms),
                                     objects=objects if row.get('revision') != revision else None,
                                     verify=lambda cid: wazuh_isolation.verify_isolation(cid, WAZUH_VERSION))
            row.update(ok=True, verificado_ms=context.now_ms, revision=revision)
        except Exception as exc:  # no listo: el portal deja de mostrar su panel cuando caduca la última verificación
            row['ok'] = False
            print(f'clientes: el cliente {key} no quedó verificado ({type(exc).__name__}).', file=sys.stderr)
    _write_json(path, state)
    ready = {key: row['verificado_ms'] for key, row in state.items() if row.get('ok') and row.get('verificado_ms')}
    failed = sorted(int(key) for key, row in state.items() if row.get('ok') is False)
    created = {key: row['creado_ms'] for key, row in state.items()
               if row.get('creado_ms') and 0 <= context.now_ms - row['creado_ms'] < 24 * 3600 * 1000}
    return {'ok': not failed, 'mensaje': f'{len(ready)} clientes verificados; {len(failed)} sin confirmar.',
            'listos': ready, 'fallos': failed, 'indices_nuevos': created}


def _paneles(spec, context):
    """Paneles internos del SOC (`deploy/soc_dashboard_design.py`) con los clientes y fuentes del estado, sin leer la
    base del portal. Cada 30 minutos o en cuanto cambian los clientes o las fuentes."""
    from . import wazuh_clientes
    key = hashlib.sha256(json.dumps(spec, sort_keys=True).encode()).hexdigest()

    def run():
        try:
            sync, design = wazuh_clientes.load('sync_wazuh_dashboards'), wazuh_clientes.load('soc_dashboard_design')
            clients = sync.group_sources(spec['clientes'], spec['fuentes'])
            dashboards, objects = design.sync(sync, clients=clients, version=WAZUH_VERSION, keep_originals=False)
        except INDEXER_ERRORS:
            # Una IP en dos clientes, el panel caído o sin su patrón: el panel devuelve sus propios mensajes.
            raise ServiceError('No se pudieron actualizar los paneles internos del SOC; revisar el diario del servicio.') from None
        return {'ok': True, 'mensaje': f'{dashboards} paneles internos actualizados.', 'paneles': dashboards, 'objetos': objects}
    return _periodic(context, 'paneles', key, run)


def _snapshot(spec, context):
    """El snapshot diario y su prueba los hace `soc-nodo-snapshot` (`run_snapshot`), aparte para no retrasar el resto
    de acciones. Aquí se deja la retención que pide el portal y se informa del último resultado."""
    _write_json(context.state_dir / 'snapshot-deseado.json', {'retencion_dias': spec['retencion_dias']})
    info = _read_json(context.state_dir / 'snapshot.json')
    created = info.get('creado_ms')
    if info.get('error'):
        ok, message = False, info['error']
    elif not created:
        ok, message = False, 'Todavía no hay snapshot del indexador en esta VM (soc-nodo-snapshot).'
    elif context.now_ms - created > SNAPSHOT_STALE_MS:
        ok, message = False, 'El último snapshot del indexador tiene más de 36 horas.'
    elif info.get('prueba') == 'fallo':
        ok, message = False, 'La prueba de restauración del último snapshot falló.'
    elif info.get('prueba') == 'pospuesta':
        # Como en una sola máquina (aviso platform:restore-test): sin prueba, el snapshot no está verificado.
        ok, message = False, 'Snapshot al día, pero la prueba de restauración está pospuesta: ' + info.get('prueba_motivo', '')
    else:
        ok, message = True, 'Snapshot del indexador al día y restauración probada.'
    copy = info.get('copia') or {}
    if ok:
        if not copy.get('nombre') or context.now_ms - copy.get('creada_ms', 0) > SNAPSHOT_STALE_MS:
            ok, message = False, 'Snapshot al día, pero falta la copia de la configuración de esta VM de las últimas 36 horas.'
        elif not copy.get('verificada'):
            ok, message = False, 'La copia de la configuración de esta VM no pasó su verificación.'
    if copy.get('nombre') and copy.get('verificada') and not copy.get('subida') and context.channel is not None:
        path = context.state_dir / 'copias' / copy['nombre']
        try:
            context.channel.upload_copy(path, copy['nombre'], copy['sha256'])
        except (OSError, urllib.error.URLError, ssl.SSLError, ServiceError):
            print('snapshot: la copia de la VM no se pudo subir al portal; se reintenta en la siguiente vuelta.', file=sys.stderr)
        else:
            info['copia'] = {**copy, 'subida': True}
            _write_json(context.state_dir / 'snapshot.json', info)
            copy = info['copia']
    if ok and copy.get('nombre') and not copy.get('subida'):
        ok, message = False, 'La copia de la configuración de esta VM aún no ha llegado al portal (sale de la VM con su copia).'
    return {'ok': ok, 'mensaje': message, 'ultimo': info.get('ultimo'), 'creado_ms': created, 'indices': info.get('indices', 0),
            'prueba': info.get('prueba'), 'prueba_ms': info.get('prueba_ms'), 'prueba_motivo': info.get('prueba_motivo', ''),
            'copia': copy.get('nombre'), 'copia_ms': copy.get('creada_ms'), 'copia_verificada': bool(copy.get('verificada')),
            'copia_subida': bool(copy.get('subida'))}


def build_vm_copy(state_dir, now_ms, snapshot_name=None):
    """Copia de la configuración de esta VM: archivo tar con manifiesto de huellas, cifrado con `COPY_KEY` (formato
    SOCBAK2, `core/copia_cifrada.py`). Lleva la seguridad viva del indexador exportada, el `rbac.db` de la API copiado de
    forma consistente y `wazuh-install-files.tar`; la clave de la copia queda fuera. Devuelve (ruta, manifiesto)."""
    import io
    import sqlite3
    import tarfile
    import tempfile
    from contextlib import closing
    from datetime import datetime, timezone
    from cryptography.fernet import Fernet
    from . import copia_cifrada, indexer_admin
    from .recovery_components import export_live_security
    box = Fernet(COPY_KEY.read_bytes().strip())
    target_dir = Path(state_dir) / 'copias'
    target_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    name = 'soc-wazuh-' + datetime.fromtimestamp(now_ms / 1000, timezone.utc).strftime('%Y%m%dT%H%M%SZ') + '.socbak'
    with tempfile.TemporaryDirectory(dir=target_dir, prefix='build-') as directory:
        files = {}
        for root, prefix in COPY_ROOTS:
            for path in sorted(root.rglob('*')) if root.is_dir() else []:
                if path.is_symlink() or not path.is_file() or path == COPY_KEY or path.name.startswith('rbac.db'):
                    continue
                files[prefix + '/' + path.relative_to(root).as_posix()] = path
        for path, arcname in COPY_FILES:
            if path.is_file() and not path.is_symlink():
                files[arcname] = path
        for path in sorted(Path('/etc/systemd/system').glob('soc-*')) + [Path('/etc/systemd/system/wazuh-dashboard-sso.service')]:
            if path.is_file() and not path.is_symlink():
                files['config/systemd/' + path.name] = path
        rbac, arcname = COPY_RBAC
        if rbac.is_file():
            copy = Path(directory) / 'rbac.db'
            with closing(sqlite3.connect(f'file:{rbac}?mode=ro', uri=True)) as source, closing(sqlite3.connect(copy)) as dest:
                source.backup(dest)
            files[arcname] = copy
        files.update(export_live_security(directory, indexer_admin.admin_request))
        manifest = {'perfil': COPY_PROFILE, 'creada_ms': now_ms, 'snapshot': snapshot_name, 'files': {}}
        tar_path = Path(directory) / 'copia.tar.gz'
        with tarfile.open(tar_path, mode='w:gz') as archive:
            for arcname, source_path in files.items():
                manifest['files'][arcname] = copia_cifrada.file_hash(source_path)
                archive.add(str(source_path), arcname=arcname, recursive=False)
            content = json.dumps(manifest, sort_keys=True).encode()
            entry = tarfile.TarInfo('manifest.json')
            entry.size, entry.mode = len(content), 0o600
            archive.addfile(entry, io.BytesIO(content))
        path = target_dir / name
        copia_cifrada.encrypt_file(tar_path, path, box)
    return path, manifest


COPY_REQUIRED = tuple('config/live-security/' + kind + '.json' for kind in
                      ('securityconfig', 'roles', 'rolesmapping', 'actiongroups', 'internalusers', 'tenants')) + \
    ('config/soc-nodo/nodo.env',)
COPY_REQUIRED_PREFIXES = ('config/indexer/', 'config/dashboard/', 'config/wazuh-manager/')


def verify_vm_copy(path, key=None):
    """Restauración por partes, sin tocar el sistema: descifrar, leer el tar entero, comparar cada huella con el
    manifiesto, exigir las piezas imprescindibles y comprobar la integridad del `rbac.db`. Si no, ValueError."""
    import sqlite3
    import tarfile
    import tempfile
    from contextlib import closing
    from cryptography.fernet import Fernet, InvalidToken
    from . import copia_cifrada
    box = Fernet((key or COPY_KEY).read_bytes().strip())
    with tempfile.TemporaryDirectory(prefix='soc-copia-check-') as directory:
        plain = Path(directory) / 'copia.tar.gz'
        try:
            copia_cifrada.decrypt_file(path, plain, box)
        except InvalidToken:
            raise ValueError('La copia no se descifra con la clave de esta VM.') from None
        hashes, manifest = {}, None
        with tarfile.open(plain, mode='r|gz') as archive:
            for entry in archive:
                parts = Path(entry.name).parts
                if entry.name.startswith('/') or '..' in parts or not entry.isfile():
                    raise ValueError('Contenido de copia no permitido.')
                stream = archive.extractfile(entry)
                if entry.name == 'manifest.json':
                    if entry.size > 4 * 1024 * 1024:
                        raise ValueError('Manifiesto demasiado grande.')
                    manifest = json.loads(stream.read())
                    continue
                digest = hashlib.sha256()
                check = Path(directory) / 'rbac.db' if entry.name == COPY_RBAC[1] else None
                with (check.open('wb') if check else open(os.devnull, 'wb')) as output:
                    while chunk := stream.read(1024 * 1024):
                        digest.update(chunk)
                        output.write(chunk)
                hashes[entry.name] = digest.hexdigest()
                if check:
                    with closing(sqlite3.connect(f'file:{check}?mode=ro', uri=True)) as db:
                        if db.execute('PRAGMA integrity_check').fetchone()[0] != 'ok':
                            raise ValueError('El rbac.db de la copia no es íntegro.')
        if not isinstance(manifest, dict) or manifest.get('perfil') != COPY_PROFILE or hashes != manifest.get('files'):
            raise ValueError('Las huellas de la copia no coinciden con su manifiesto.')
        missing = [n for n in COPY_REQUIRED if n not in hashes] + \
            [p for p in COPY_REQUIRED_PREFIXES if not any(n.startswith(p) for n in hashes)]
        if missing:
            raise ValueError('A la copia le faltan piezas: ' + ', '.join(missing[:5]) + '.')
        return {'archivos': len(hashes)}


def expire_vm_copies(state_dir, cutoff_ms):
    """Retira las copias de la VM más viejas que la retención; siempre queda la más reciente."""
    copies = sorted(p for p in (Path(state_dir) / 'copias').glob('soc-wazuh-*.socbak') if COPY_NAME.fullmatch(p.name))
    removed = 0
    for path in copies[:-1]:
        if path.stat().st_mtime * 1000 < cutoff_ms:
            path.unlink()
            removed += 1
    return removed


def run_snapshot(state_dir, now_ms=None):
    """`soc-nodo-snapshot` (a diario): snapshot, prueba de restauración si cambian las familias o cada 30 días, y
    retirada de los antiguos con la retención del último estado aplicado. Sin estado del portal, no hace nada."""
    from datetime import datetime, timezone
    from . import snapshot_indexador as snap
    state_dir = Path(state_dir)
    wanted = _read_json(state_dir / 'snapshot-deseado.json')
    if not wanted.get('retencion_dias'):
        raise SystemExit('Sin estado aplicado del portal: el snapshot espera a la primera vuelta de soc-nodo.')
    now_ms = int(time.time() * 1000) if now_ms is None else now_ms
    info = _read_json(state_dir / 'snapshot.json')
    try:
        snap.remove_restore_leftovers()
        name = 'soc-' + datetime.fromtimestamp(now_ms / 1000, timezone.utc).strftime('%Y%m%d%H%M%S')
        indices = snap.create(name)
    except INDEXER_ERRORS:
        info['error'] = 'No se pudo hacer el snapshot del indexador; revisar el repositorio soc_recovery y el espacio.'
        _write_json(state_dir / 'snapshot.json', info)
        raise SystemExit(info['error']) from None
    info.update(ultimo=name, creado_ms=now_ms, indices=len(indices), error='')
    inventory = snap.restore_inventory(indices)
    if info.get('prueba') != 'ok' or info.get('inventario') != inventory or now_ms - (info.get('prueba_ms') or 0) > RESTORE_EVERY_MS:
        try:
            result = snap.test_restore(name)
        except INDEXER_ERRORS:
            info.update(prueba='fallo', prueba_motivo='La restauración de prueba no terminó; revisar el diario del servicio.')
        else:
            if result.get('native_restore') == 'ok':
                info.update(prueba='ok', prueba_ms=now_ms, inventario=inventory, prueba_motivo='')
            else:
                info.update(prueba='pospuesta', prueba_motivo=result.get('native_restore_reason', ''))
    try:
        snap.expire(now_ms - wanted['retencion_dias'] * 24 * 3600 * 1000)
    except INDEXER_ERRORS:
        print('snapshot: no se pudieron retirar los snapshots antiguos; se reintenta mañana.', file=sys.stderr)
    # Copia de la configuración de esta VM (S.4), verificada al momento; la sube al portal la vuelta de cada minuto.
    try:
        path, _ = build_vm_copy(state_dir, now_ms, info.get('ultimo'))
        checked = verify_vm_copy(path)
    except (OSError, ValueError, KeyError, TypeError, RuntimeError) as exc:
        info['copia'] = {'nombre': None, 'creada_ms': now_ms, 'verificada': False,
                         'error': 'No se pudo hacer o verificar la copia de la configuración de esta VM.'}
        print(f'snapshot: copia de la VM sin terminar ({type(exc).__name__}).', file=sys.stderr)
    else:
        from . import copia_cifrada
        info['copia'] = {'nombre': path.name, 'creada_ms': now_ms, 'verificada': True, 'subida': False,
                         'sha256': copia_cifrada.file_hash(path), 'archivos': checked['archivos']}
        expire_vm_copies(state_dir, now_ms - wanted['retencion_dias'] * 24 * 3600 * 1000)
    _write_json(state_dir / 'snapshot.json', info)
    return info


def _salud(spec, context):
    """Estado de las unidades de la lista cerrada (`systemctl is-active`) y espacio libre. Sin datos crudos."""
    import shutil
    import subprocess
    states = {}
    units = list(UNITS) + [unit for unit, marker in OPTIONAL_UNITS.items() if Path(marker).exists()]
    for unit in units:
        try:
            result = subprocess.run(['/usr/bin/systemctl', 'is-active', unit], capture_output=True, text=True, timeout=10)
            state = result.stdout.strip()
        except (OSError, subprocess.SubprocessError):
            state = 'unknown'
        states[unit] = state if re.fullmatch(r'[a-z-]{1,20}', state or '') else 'unknown'
    disks = {}
    for label, path in DISKS.items():
        try:
            usage = shutil.disk_usage(path)
        except OSError:
            continue
        disks[label] = int(usage.free * 100 / usage.total) if usage.total else 0
    stopped = sorted(unit for unit, state in states.items() if state != 'active')
    full = sorted(label for label, free in disks.items() if free < DISK_MIN_FREE)
    parts = ([f'Sin activar: {", ".join(stopped)}.'] if stopped else []) + ([f'Poco espacio: {", ".join(full)}.'] if full else [])
    return {'ok': not stopped and not full, 'mensaje': ' '.join(parts) or 'Servicios activos y espacio suficiente.',
            'servicios': states, 'disco': disks}


HANDLERS = {'salud': _salud, 'emisores': _emisores, 'vpn': _vpn, 'dns': _dns, 'contenido': _contenido, 'sso': _sso, 'usuarios': _usuarios, 'agentes': _agentes,
            'clientes': _clientes, 'paneles': _paneles, 'snapshot': _snapshot}


def apply(state, handlers=None, context=None):
    """Aplica cada acción por separado: un fallo no impide las demás. Devuelve {acción: resultado}."""
    handlers = handlers or HANDLERS
    context = context or Context()
    results = {}
    for name in ACTIONS:
        if name not in state['acciones']:
            continue
        try:
            results[name] = handlers[name](state['acciones'][name], context)
        except Exception as exc:  # cualquier fallo es un «no aplicado», nunca un éxito
            from . import wazuh5_syslog
            known = isinstance(exc, (wazuh5_syslog.ApplyError, Rejected, ServiceError))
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

    def _call(self, path, body=None, limit=MAX_STATE):
        headers = {'Authorization': 'Bearer ' + self.token, 'Accept': 'application/json'}
        if body is not None:
            headers['Content-Type'] = 'application/json'
        request = urllib.request.Request(self.base + path, data=body, headers=headers, method='POST' if body is not None else 'GET')
        with self.opener.open(request, timeout=30) as response:
            data = response.read(limit + 1)
        if len(data) > limit:
            raise ServiceError('Respuesta del portal demasiado grande.')
        return data

    def state(self):
        return self._call('/nodo/estado/')

    def report(self, payload):
        self._call('/nodo/informe/', json.dumps(payload, separators=(',', ':')).encode('utf-8'))

    def upload_copy(self, path, name, sha256):
        """Sube la copia cifrada de esta VM al portal, que la guarda tal cual (no tiene su clave) y la incluye en su
        copia diaria, que sale al destino externo. El portal comprueba la huella."""
        headers = {'Authorization': 'Bearer ' + self.token, 'Content-Type': 'application/octet-stream',
                   'X-SOC-Copia': name, 'X-SOC-Copia-SHA256': sha256}
        with Path(path).open('rb') as body:
            request = urllib.request.Request(self.base + '/nodo/copia/', data=body, headers=headers, method='POST')
            request.add_header('Content-Length', str(Path(path).stat().st_size))
            with self.opener.open(request, timeout=300) as response:
                response.read(4096)

    def zone(self, name):
        """Lista de dominios de una zona del DNS (texto, un dominio por línea). Se comprueba contra el estado firmado."""
        return self._call(f'/nodo/dns/{name}/', limit=MAX_ZONE_BYTES)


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
    except (OSError, urllib.error.URLError, ssl.SSLError, ServiceError) as exc:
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
        report['acciones'] = apply(state, handlers, Context(channel, config.state_dir, now_ms))
        _write_json(config.state_dir / 'aplicado.json', {'emitido_ms': state['emitido_ms'], 'acciones': report['acciones']})
    try:
        channel.report(report)
    except (OSError, urllib.error.URLError, ssl.SSLError, ServiceError) as exc:
        _write_json(config.state_dir / 'ultimo-error.json', {'error': 'No se pudo enviar el informe al portal.',
                                                             'tipo': type(exc).__name__, 'momento_ms': int(time.time() * 1000)})
        raise SystemExit('No se pudo enviar el informe al portal.') from None
    (config.state_dir / 'ultimo-error.json').unlink(missing_ok=True)
    return report


def main():
    import fcntl
    if os.geteuid() != 0:
        raise SystemExit('Ejecutar como root mediante la unidad soc-nodo.service.')
    if sys.argv[1:] == ['--snapshot']:
        with open('/run/soc-nodo-snapshot.lock', 'a') as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                return
            info = run_snapshot(os.environ.get('SOC_NODO_ESTADO_DIR', '/var/lib/soc-nodo'))
        print(f"Snapshot {info['ultimo']}: {info['indices']} índices; prueba de restauración: {info.get('prueba') or 'sin hacer'}.")
        return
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
