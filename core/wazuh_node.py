"""Estado deseado e informes del servicio del SOC de la VM de Wazuh (M23, entrega S.1).

Con `SOC_WAZUH_REMOTO=1`, Wazuh vive en su propia VM y el portal no entra en ella: publica por la red privada el
estado deseado firmado y el servicio del SOC de esa VM (`core.servicio_soc`) lo pide, lo aplica y devuelve un informe.

- **Estado deseado:** se recalcula en cada petición de lo que ya tiene el portal: emisores Syslog, pares de la VPN de
  sedes (con sus claves precompartidas, que solo viajan por este canal), zonas del DNS del SOC, la huella del contenido
  propio, la seguridad del SSO, los clientes activos con la marca de su empresa (índice, tenant, rol y panel), los
  clientes y fuentes de los paneles internos y la retención del snapshot diario del indexador. Las listas de dominios
  no van dentro: van su SHA-256 y su tamaño, y la VM de Wazuh las descarga de `/nodo/dns/<zona>/` y las comprueba.
  Se firma con Ed25519 (`SOC_NODO_FIRMA_KEY`); la VM de Wazuh solo tiene la clave pública.
- **Canal:** solo en el servidor privado de Nginx con certificado de cliente (`deploy/wazuh5/nodo`); el público
  responde 404 en `/nodo/`. Además, token del servicio comparado con su SHA-256 (`SOC_NODO_TOKEN_SHA256`). Son vistas
  de máquina sin sesión ni cookies, como `central.report`: sin CSRF porque no hay sesión que suplantar.
- **Informe:** se valida y se guarda (`WazuhNodeReport`, 7 días). El receptor se marca listo solo con las IP que el
  servicio confirma (`confirmed_sources`), y la falta de informe es un aviso, nunca un «correcto» (invariante 4).

Datos de toda la instalación: ninguna vista de empresa los muestra (invariante 1, `platform_access`).
"""
import base64
import hashlib
import hmac
import ipaddress
import json
from datetime import datetime, timedelta, timezone as dt_timezone

from django.conf import settings
from django.http import Http404, HttpResponse, JsonResponse
from django.utils import timezone
from django.views.decorators.cache import never_cache
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_GET, require_POST

from . import servicio_soc

REPORT_FRESH = timedelta(minutes=10)  # un informe más viejo no confirma nada
REPORT_LATE = timedelta(minutes=5)  # sin informe en este tiempo: aviso en Salud del SOC
HISTORY = timedelta(days=7)
MAX_REPORT = 256 * 1024
HEALTH_KEY = 'platform:wazuh-node'
CREDENTIALS_HEALTH = 'platform:wazuh-node-credentials'


def enabled():
    return bool(getattr(settings, 'SOC_WAZUH_REMOTE', False))


def syslog_sources():
    """IP de los emisores Syslog registrados: la misma lista que aplica `sync_wazuh_sources` en una sola máquina."""
    from .models import ExportConfiguration
    result = set()
    for value in ExportConfiguration.objects.filter(status=ExportConfiguration.Status.CONFIGURED).values_list('source_ip', flat=True):
        if not value:
            continue
        ip = ipaddress.ip_address(value)
        if ip.version == 4:
            result.add(str(ip))
    return sorted(result, key=ipaddress.ip_address)


def vpn_spec():
    """Pares activos de la VPN de sedes, direcciones retiradas y sedes con DNS del SOC (lo que aplicaba `vpn.synchronize`)."""
    from .models import VpnPeer
    from .provisioning import PORT
    from .security import decrypt
    from .vpn import active_peers, dns_peer_addresses
    peers = list(active_peers())
    removed = sorted(VpnPeer._base_manager.exclude(pk__in=[p.pk for p in peers]).values_list('address', flat=True))
    return {'pares': [{'clave': p.public_key, 'psk': decrypt(p.encrypted_preshared_key), 'direccion': p.address} for p in peers],
            'retiradas': removed, 'dns': dns_peer_addresses(), 'puerto': PORT}


def dns_spec():
    """Zonas del DNS del SOC: sedes al momento (un freno vacía la zona en el minuto) y listas del último cálculo."""
    from .dns_resolver import published_zones, served, zone_name
    published = published_zones()
    zones = []
    for feed, peers, live in served():
        name = zone_name(feed)
        cached = published.get(name) if live else None
        zones.append({'zona': name, 'sedes': peers, 'sha256': cached['sha256'] if cached else servicio_soc.EMPTY_SHA256,
                      'dominios': cached['dominios'] if cached else 0})
    return {'zonas': zones, 'zona_horaria': settings.TIME_ZONE}


_CONTENT_DIGEST = []


def content_spec():
    """Huella del contenido propio de esta versión: la VM de Wazuh solo aplica el suyo si coincide."""
    if not _CONTENT_DIGEST:
        from .wazuh5_content import digest
        _CONTENT_DIGEST.append(digest())
    return {'sha256': _CONTENT_DIGEST[0]}


def clients_spec():
    """Clientes activos con la marca de su empresa (nombre, logo del panel y dirección pública) para su tenant.

    Cada uno se valida con el mismo esquema que aplicará la VM: uno que no lo cumpla (p. ej. una dirección pública mal
    configurada) se deja fuera, su panel no se verifica y caduca, en lugar de que todo el estado se rechace."""
    from .branding import dashboard_logo_url, get as brand_get
    from .invitations import origin
    from .models import Client
    from .tenancy import for_client
    result = []
    for client in Client._base_manager.filter(active=True).order_by('pk'):
        try:
            with for_client(client):
                item = {'id': client.pk, 'nombre': ' '.join(client.name.split())[:200], 'marca': brand_get().name[:100],
                        'logo': dashboard_logo_url(), 'origen': origin()}
            result.append(servicio_soc.check_client(item))
        except (ValueError, servicio_soc.Rejected):
            continue
    return {'clientes': result}


def dashboards_spec():
    """Clientes activos y fuentes con el receptor listo para los paneles internos: la misma selección que
    `manage.py dashboard_sources` y la lectura directa de SQLite de `deploy/sync_wazuh_dashboards.py`."""
    from .models import Client, ExportConfiguration
    clients = [[code, ' '.join(name.split())[:180]] for code, name in
               Client._base_manager.filter(active=True).order_by('name').values_list('code', 'name')]
    sources = [[code, ip] for code, ip in ExportConfiguration._base_manager.filter(
        device__active=True, device__site__active=True, device__site__client__active=True,
        source_ip__isnull=False, receiver_ready=True).order_by('pk').values_list('device__site__client__code', 'source_ip')]
    return {'clientes': clients, 'fuentes': sources}


def agent_groups_spec():
    """Códigos de los clientes activos que tienen grupo de agentes en Wazuh 5 (`soc-CODIGO`, 22.5)."""
    from .models import Client
    from .wazuh5_agentes import group_name
    codes = Client._base_manager.filter(active=True).values_list('code', flat=True)
    return sorted({code.lower() for code in codes if group_name(code)})


def snapshot_spec():
    from .models import RecoverySettings
    settings_row = RecoverySettings.objects.filter(pk=1).first()
    return {'retencion_dias': settings_row.retention_days if settings_row else 30}


def desired_state(now=None):
    from .provisioning import PORT
    now = now or timezone.now()
    from .credenciales_indexador import hashes
    actions = {'emisores': {'ips': syslog_sources(), 'puerto': PORT}, 'vpn': vpn_spec(), 'dns': dns_spec(),
               'contenido': content_spec(), 'clientes': clients_spec(), 'paneles': dashboards_spec(),
               'snapshot': snapshot_spec(), 'salud': {}}
    users = hashes()  # solo el hash bcrypt: la contraseña no sale del portal (S.2)
    if users:
        actions['usuarios'] = users
    from .credenciales_indexador import jwt_public
    jwt = jwt_public()  # solo la clave pública del JWT del SSO (S.6); sin ella no se pide el SSO
    if jwt:
        actions['sso'] = {'clave_jwt': jwt}
    from .credenciales_indexador import api_password
    password = api_password()  # usuario del portal en la API de Wazuh (S.2): la API no acepta un hash
    if password:
        actions['agentes'] = {'clave': password, 'grupos': agent_groups_spec()}
    return {'formato': servicio_soc.FORMAT, 'emitido_ms': int(now.timestamp() * 1000), 'acciones': actions}


def _signing_key():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import load_pem_private_key
    with open(settings.SOC_NODE_SIGNING_KEY, 'rb') as handle:
        key = load_pem_private_key(handle.read(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError('La clave de firma del estado deseado no es Ed25519.')
    return key


def envelope(document, key=None):
    """{'documento': texto JSON, 'firma': Ed25519 del texto en base64}. Se firma el texto exacto que se envía."""
    text = json.dumps(document, ensure_ascii=False, sort_keys=True, separators=(',', ':'))
    signature = (key or _signing_key()).sign(text.encode('utf-8'))
    return {'documento': text, 'firma': base64.b64encode(signature).decode('ascii')}


def _authorized(request):
    from .security import failed_attempt, throttled
    if throttled(request, 'wazuh-node', limit=20):
        return JsonResponse({'error': 'demasiados intentos'}, status=429)
    header = request.headers.get('Authorization', '')
    token = header[7:].strip() if header.startswith('Bearer ') else ''
    expected = getattr(settings, 'SOC_NODE_TOKEN_SHA256', '')
    if not (expected and 20 <= len(token) <= 200 and
            hmac.compare_digest(hashlib.sha256(token.encode()).hexdigest(), expected.lower())):
        failed_attempt(request, 'wazuh-node')
        return JsonResponse({'error': 'no autorizado'}, status=401)
    return None


@never_cache
@require_GET
def state(request):
    """Estado deseado firmado para el servicio del SOC. Sin el modo de dos máquinas, no existe."""
    if not enabled():
        raise Http404
    refused = _authorized(request)
    if refused:
        return refused
    from .scope import customer_scope
    # El token es del servicio de la plataforma, no de un usuario: el estado es de toda la instalación (invariante 1,
    # sin filtro explícito y solo tras autorizar), como los trabajos root de una sola máquina.
    token = customer_scope.set(None)
    try:
        return JsonResponse(envelope(desired_state()))
    except (OSError, ValueError, TypeError):
        return JsonResponse({'error': 'estado no disponible; revisar la clave de firma del portal'}, status=503)
    finally:
        customer_scope.reset(token)


def parse_report(data):
    """Informe validado {issued_at, ok, rejected, actions}. Solo lo que conoce la lista cerrada; si no, ValueError."""
    if not isinstance(data, dict) or set(data) != {'formato', 'emitido_ms', 'rechazo', 'acciones'} \
            or data['formato'] != servicio_soc.FORMAT:
        raise ValueError
    issued = data['emitido_ms']
    if issued is not None:
        issued = servicio_soc._int(issued, 0, 2 ** 53)
    rejected = data['rechazo']
    actions = data['acciones']
    if not isinstance(rejected, str) or not isinstance(actions, dict) or set(actions) - set(servicio_soc.ACTIONS):
        raise ValueError
    clean = {name: servicio_soc.check_result(name, item) for name, item in actions.items()}
    if rejected and (clean or issued is not None):
        raise ValueError
    issued_at = datetime.fromtimestamp(issued / 1000, tz=dt_timezone.utc) if issued is not None else None
    return {'issued_at': issued_at, 'ok': not rejected and bool(clean) and all(i['ok'] for i in clean.values()),
            'rejected': servicio_soc._text(rejected), 'actions': clean}


@never_cache
@require_GET
def zone(request, name):
    """Lista de dominios de una zona del DNS del SOC, un dominio por línea. La VM de Wazuh la comprueba con el SHA-256
    del estado firmado, así que esta respuesta no necesita firma propia."""
    from . import dns_sistema
    from .dns_resolver import zone_text_published
    if not enabled() or not dns_sistema.ZONE_NAME.fullmatch(name):
        raise Http404
    refused = _authorized(request)
    if refused:
        return refused
    text = zone_text_published(name)
    if text is None:
        raise Http404
    return HttpResponse(text.encode('utf-8'), content_type='text/plain; charset=utf-8')


MAX_VM_COPY = 1024 * 1024 * 1024
VM_COPIES_KEPT = 3


def vm_copies_dir():
    from pathlib import Path
    import os
    return Path(os.environ.get('SOC_NODO_COPIAS_DIR', str(Path(settings.BASE_DIR) / 'data' / 'nodo-copias')))


def latest_vm_copy():
    """La última copia de la VM de Wazuh recibida (cifrada con la clave de esa VM), o None."""
    copies = sorted(p for p in vm_copies_dir().glob('soc-wazuh-*.socbak') if servicio_soc.COPY_NAME.fullmatch(p.name)) \
        if vm_copies_dir().is_dir() else []
    return copies[-1] if copies else None


def vm_backup_summary():
    """Lo que informó la VM de Wazuh de su snapshot y su copia, para el manifiesto de la copia del portal."""
    item = result('snapshot') or {}
    summary = {key: item.get(key) for key in ('ultimo', 'creado_ms', 'prueba', 'prueba_ms', 'copia_ms', 'copia_verificada')}
    summary['copia_informada'] = item.get('copia')  # la que dice la VM; la incluida es `copia` en el manifiesto
    return summary


@csrf_exempt
@never_cache
@require_POST
def vm_copy(request):
    """Copia cifrada de la configuración de la VM de Wazuh (S.4). El portal no tiene su clave: comprueba el nombre, el
    formato y la huella, la guarda tal cual (0600) y la incluye en su copia diaria. Se lee por bloques, sin cargarla."""
    import hashlib
    import os
    import re
    from .copia_cifrada import MAGIC
    if not enabled():
        raise Http404
    refused = _authorized(request)
    if refused:
        return refused
    name = request.headers.get('X-SOC-Copia', '')
    expected = request.headers.get('X-SOC-Copia-SHA256', '').lower()
    try:
        size = int(request.META.get('CONTENT_LENGTH') or 0)
    except ValueError:
        size = 0
    if not servicio_soc.COPY_NAME.fullmatch(name) or not re.fullmatch(r'[0-9a-f]{64}', expected) or not 0 < size <= MAX_VM_COPY:
        return JsonResponse({'error': 'copia no válida'}, status=400)
    folder = vm_copies_dir()
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    final = folder / name
    temp = folder / ('.' + name + '.tmp')
    digest, received = hashlib.sha256(), 0
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, 'wb') as output:
            for chunk in iter(lambda: request.read(1024 * 1024), b''):
                if received == 0 and not chunk.startswith(MAGIC):
                    raise ValueError
                received += len(chunk)
                if received > MAX_VM_COPY:
                    raise ValueError
                digest.update(chunk)
                output.write(chunk)
        if received != size or digest.hexdigest() != expected:
            raise ValueError
        os.replace(temp, final)
    except (ValueError, OSError):
        temp.unlink(missing_ok=True)
        return JsonResponse({'error': 'copia no válida'}, status=400)
    copies = sorted(p for p in folder.glob('soc-wazuh-*.socbak') if servicio_soc.COPY_NAME.fullmatch(p.name))
    for old in copies[:-VM_COPIES_KEPT]:
        old.unlink(missing_ok=True)
    return JsonResponse({'ok': True})


@csrf_exempt
@never_cache
@require_POST
def report(request):
    """Informe del servicio del SOC. Sin token, 401; fuera de formato, 400. Solo guarda; no aplica nada."""
    from .models import WazuhNodeReport
    if not enabled():
        raise Http404
    refused = _authorized(request)
    if refused:
        return refused
    if len(request.body) > MAX_REPORT:
        return JsonResponse({'error': 'informe demasiado grande'}, status=413)
    try:
        values = parse_report(json.loads(request.body))
    except (ValueError, TypeError, servicio_soc.Rejected):
        return JsonResponse({'error': 'informe no válido'}, status=400)
    now = timezone.now()
    WazuhNodeReport.objects.create(received_at=now, **values)
    WazuhNodeReport.objects.filter(received_at__lt=now - HISTORY).delete()
    return JsonResponse({'ok': True})


def latest(now=None):
    from .models import WazuhNodeReport
    now = now or timezone.now()
    return WazuhNodeReport.objects.filter(received_at__gte=now - REPORT_FRESH, received_at__lte=now + timedelta(minutes=1)).first()


def result(name, now=None):
    """Resultado de una acción en el último informe reciente (no rechazado), o None: sin dato."""
    row = latest(now)
    if row is None or row.rejected:
        return None
    return row.actions.get(name)


def vpn_measurement(now=None):
    """({clave: handshake epoch}, {clave: (recibidos, enviados)}, momento de la medida) del último informe, o None."""
    item = result('vpn', now)
    if not item or not item.get('ok') or 'medido_ms' not in item:
        return None
    pairs = item.get('pares') or {}
    measured = datetime.fromtimestamp(item['medido_ms'] / 1000, tz=dt_timezone.utc)
    return {k: v[0] for k, v in pairs.items()}, {k: (v[1], v[2]) for k, v in pairs.items()}, measured


def confirmed_sources(now=None):
    """IP que rsyslog admite según el último informe reciente, o None si no hay confirmación (nada se marca listo)."""
    row = latest(now)
    item = (row.actions.get('emisores') if row and not row.rejected else None) or {}
    if not item.get('ok'):
        return None
    return set(item.get('ips') or [])


def health(now=None):
    """Aviso de plataforma sin informe reciente, con un estado rechazado o con una acción sin aplicar."""
    from .models import OperationalIssue, WazuhNodeReport
    from .operations import set_issue
    now = now or timezone.now()
    if not enabled():
        OperationalIssue.objects.filter(key__in=[HEALTH_KEY, VPN_KEY_HEALTH, CREDENTIALS_HEALTH], active=True).update(active=False, resolved_at=now)
        return
    from .credenciales_indexador import problems as credential_problems
    missing = credential_problems()
    if missing:
        set_issue(CREDENTIALS_HEALTH, 'Faltan las credenciales del portal en el indexador', severity='critical', now=now,
                  details=' '.join(missing)[:900])
    else:
        OperationalIssue.objects.filter(key=CREDENTIALS_HEALTH, active=True).update(active=False, resolved_at=now)
    row = WazuhNodeReport.objects.first()
    if row is None or now - row.received_at > REPORT_LATE:
        set_issue(HEALTH_KEY, 'Sin informe del servicio del SOC de la VM de Wazuh', severity='critical', now=now,
                  details='Los cambios de emisores, de la VPN de sedes y del DNS del SOC no se aplican ni se confirman. '
                          'Comprobar soc-nodo.timer en la VM de Wazuh y la red privada entre las dos máquinas.')
    elif row.rejected:
        set_issue(HEALTH_KEY, 'La VM de Wazuh rechazó el estado deseado', severity='critical', now=now,
                  details=(row.rejected + ' Lo último aplicado sigue en vigor.')[:900])
    elif not row.ok:
        failed = [f'{name}: {item["mensaje"]}' for name, item in row.actions.items() if not item.get('ok')]
        set_issue(HEALTH_KEY, 'El servicio del SOC no aplicó todo el estado deseado', now=now,
                  details=' '.join(failed)[:900] or 'El informe no trae acciones aplicadas.')
    else:
        OperationalIssue.objects.filter(key=HEALTH_KEY, active=True).update(active=False, resolved_at=now)
    vpn_key_health(row, now)


VPN_KEY_HEALTH = 'platform:wazuh-node-vpn-key'


def vpn_key_health(row, now):
    """Las sedes llevan la clave pública del servidor que da el portal: si la VM de Wazuh usa otra, no conectarán."""
    from .models import OperationalIssue
    from .operations import set_issue
    from .vpn import PUBLIC_KEY
    reported = ((row.actions.get('vpn') or {}).get('clave_servidor') if row and not row.rejected else None)
    try:
        local = PUBLIC_KEY.read_text().strip()
    except OSError:
        local = ''
    if reported and local and reported != local:
        set_issue(VPN_KEY_HEALTH, 'La VPN de la VM de Wazuh usa otra clave de servidor', now=now,
                  details='Las configuraciones de las sedes llevan la clave pública del portal y no conectarán. Copiar a la '
                          'VM de Wazuh la clave del servidor de la VPN actual (/etc/wireguard/wg-soc.key) en el cambio.')
    else:
        OperationalIssue.objects.filter(key=VPN_KEY_HEALTH, active=True).update(active=False, resolved_at=now)


ACTION_LABELS = {'emisores': 'Emisores Syslog', 'vpn': 'VPN de sedes', 'dns': 'DNS del SOC', 'contenido': 'Contenido propio y detectores',
                 'usuarios': 'Usuarios del portal en el indexador', 'agentes': 'Usuario de la API y grupos de agentes',
                 'sso': 'Seguridad del SSO',
                 'clientes': 'Clientes: índice, rol y panel', 'paneles': 'Paneles internos', 'snapshot': 'Snapshot del indexador',
                 'salud': 'Servicios y disco'}
DISK_LABELS = {'raiz': 'Sistema', 'indexador': 'Datos del indexador'}
UNIT_STATES = {'active': 'Activo', 'failed': 'Fallido', 'inactive': 'Detenido', 'activating': 'Arrancando',
               'deactivating': 'Deteniéndose', 'reloading': 'Recargando'}  # `systemctl is-active`, en español


def wazuh_units_health(now=None):
    """Con dos máquinas (S.4), los servicios de Wazuh de la VM de Wazuh, del informe del servicio del SOC: un aviso por
    unidad sin activar (`platform:wazuh-vm:<unidad>`) y otro por poco espacio. Sin informe reciente no se resuelve nada:
    ya avisa `platform:wazuh-node` y no se da por bueno lo que no se ha comprobado."""
    from .models import OperationalIssue
    from .operations import set_issue
    now = now or timezone.now()
    item = result('salud', now)
    if item is None:
        return
    for unit, state in (item.get('servicios') or {}).items():
        key = 'platform:wazuh-vm:' + unit
        if state != 'active':
            set_issue(key, 'Servicio detenido en la VM de Wazuh: ' + unit, severity='critical', now=now,
                      details=f'Estado: {state}. Revisar systemctl status {unit} en la VM de Wazuh.')
        else:
            OperationalIssue.objects.filter(key=key, active=True).update(active=False, resolved_at=now)
    disks = item.get('disco') or {}
    low = [DISK_LABELS.get(k, k) + f' ({v} % libre)' for k, v in disks.items() if v < servicio_soc.DISK_MIN_FREE]
    if low:
        set_issue('platform:wazuh-vm:disk', 'Espacio libre inferior al 15 % en la VM de Wazuh', severity='critical', now=now,
                  details=', '.join(low))
    elif disks:
        OperationalIssue.objects.filter(key='platform:wazuh-vm:disk', active=True).update(active=False, resolved_at=now)


def panel(now=None):
    """Resumen de la VM de Wazuh para Salud del SOC (solo quien opera la plataforma). None con una sola máquina."""
    from .models import WazuhNodeReport
    if not enabled():
        return None
    now = now or timezone.now()
    row = WazuhNodeReport.objects.first()
    fresh = bool(row and now - row.received_at <= REPORT_LATE)
    actions = []
    if row and not row.rejected:
        for name in servicio_soc.ACTIONS:
            item = row.actions.get(name)
            if item is not None:
                actions.append({'label': ACTION_LABELS.get(name, name), 'ok': item.get('ok'), 'message': item.get('mensaje', '')})
    health = (row.actions.get('salud') or {}) if row and not row.rejected else {}
    snapshot = (row.actions.get('snapshot') or {}) if row and not row.rejected else {}
    created = snapshot.get('creado_ms')
    return {'report': row, 'fresh': fresh, 'actions': actions,
            'services': [(unit, state, UNIT_STATES.get(state, f'Desconocido ({state})'))
                         for unit, state in sorted((health.get('servicios') or {}).items())],
            'disks': [(DISK_LABELS.get(k, k), v, v < servicio_soc.DISK_MIN_FREE) for k, v in sorted((health.get('disco') or {}).items())],
            'snapshot': snapshot.get('ultimo'), 'snapshot_at': datetime.fromtimestamp(created / 1000, tz=dt_timezone.utc) if created else None,
            'restore': snapshot.get('prueba')}
