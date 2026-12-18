"""Estado deseado e informes del servicio del SOC de la VM de Wazuh (M23, entrega S.1).

Con `SOC_WAZUH_REMOTO=1`, Wazuh vive en su propia VM y el portal no entra en ella: publica por la red privada el
estado deseado firmado y el servicio del SOC de esa VM (`core.servicio_soc`) lo pide, lo aplica y devuelve un informe.

- **Estado deseado:** se recalcula en cada petición de lo que ya tiene el portal. Hoy, la lista de emisores Syslog.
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
from django.http import Http404, JsonResponse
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


def desired_state(now=None):
    from .provisioning import PORT
    now = now or timezone.now()
    return {'formato': servicio_soc.FORMAT, 'emitido_ms': int(now.timestamp() * 1000),
            'acciones': {'emisores': {'ips': syslog_sources(), 'puerto': PORT}}}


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
    clean = {}
    for name, item in actions.items():
        if not isinstance(item, dict) or not isinstance(item.get('ok'), bool) or not isinstance(item.get('mensaje'), str) \
                or set(item) - {'ok', 'mensaje', 'ips'}:
            raise ValueError
        clean[name] = {'ok': item['ok'], 'mensaje': servicio_soc._text(item['mensaje'])}
        if 'ips' in item:
            if name != 'emisores':
                raise ValueError
            clean[name]['ips'] = servicio_soc._sources(item['ips'])
    if rejected and (clean or issued is not None):
        raise ValueError
    issued_at = datetime.fromtimestamp(issued / 1000, tz=dt_timezone.utc) if issued is not None else None
    return {'issued_at': issued_at, 'ok': not rejected and bool(clean) and all(i['ok'] for i in clean.values()),
            'rejected': servicio_soc._text(rejected), 'actions': clean}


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
        OperationalIssue.objects.filter(key=HEALTH_KEY, active=True).update(active=False, resolved_at=now)
        return
    row = WazuhNodeReport.objects.first()
    if row is None or now - row.received_at > REPORT_LATE:
        set_issue(HEALTH_KEY, 'Sin informe del servicio del SOC de la VM de Wazuh', severity='critical', now=now,
                  details='Los cambios de emisores no se aplican ni se confirman. Comprobar soc-nodo.timer en la VM de '
                          'Wazuh y la red privada entre las dos máquinas.')
    elif row.rejected:
        set_issue(HEALTH_KEY, 'La VM de Wazuh rechazó el estado deseado', severity='critical', now=now,
                  details=(row.rejected + ' Lo último aplicado sigue en vigor.')[:900])
    elif not row.ok:
        failed = [f'{name}: {item["mensaje"]}' for name, item in row.actions.items() if not item.get('ok')]
        set_issue(HEALTH_KEY, 'El servicio del SOC no aplicó todo el estado deseado', now=now,
                  details=' '.join(failed)[:900] or 'El informe no trae acciones aplicadas.')
    else:
        OperationalIssue.objects.filter(key=HEALTH_KEY, active=True).update(active=False, resolved_at=now)
