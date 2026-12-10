"""Licencia de la instalación y módulos por empresa.

Una licencia es un texto firmado con Ed25519 por quien vende el producto (`licencia_firmar`). Contiene:
- `licensee`: titular; `expires`: fecha de fin (AAAA-MM-DD); `grace_days`: días de gracia (30 por defecto);
- `modules`: módulos contratados (`MODULES`); `max_clients` y `max_tenants`: límites (0, sin límite);
- `installation` (opcional): el identificador de una instalación concreta («Administración › Licencia»).

Estados:
- `own`: sin licencia y sin `SOC_PORTAL_LICENSE_REQUIRED=1` (la instalación de quien vende): todo, sin límites.
- `evaluation`: se exige licencia y no hay una válida: todos los módulos, hasta `EVALUATION_CLIENTS` clientes y
  ninguna empresa además de la plataforma.
- `valid`; `grace`: caducada, dentro de los días de gracia (aviso); `expired`: no deja crecer (clientes, empresas).

Lo que una licencia nunca hace: detener la recepción de registros, las detecciones, las listas que ya se sirven a
los firewalls ni los avisos ya configurados. Un módulo fuera de la licencia o de la empresa solo oculta sus páginas.

Una verificación local no puede impedir que el administrador de un servidor propio cambie el código; la licencia
es un control contractual y de configuración, no una protección contra el titular del servidor.
"""
import base64
import json
import time
from datetime import date, timedelta
from types import SimpleNamespace

from django.conf import settings

MODULES = {
    'equipos': 'Equipos (antivirus, accesos, configuración, integridad y vulnerabilidades de PC y servidores)',
    'cumplimiento': 'Evidencias de cumplimiento (NIS2 y ENS), plan de seguridad y plan de respuesta',
    'avisos_chat': 'Avisos por Teams, Telegram, WhatsApp y webhook',
    'informe_mensual': 'Informe mensual',
    'listas_bloqueo': 'Inteligencia y listas de bloqueo (Q-Feeds, CrowdSec, MISP, VirusTotal y barrido de indicadores)',
    'vulnerabilidades': 'Vulnerabilidades de los firewalls y superficie externa',
    'microsoft365': 'Microsoft 365 y Entra ID (inicios de sesión, administradores, aplicaciones y correo)',
}
# Páginas de cada módulo. Las rutas públicas que sirven listas a firewalls y los informes ya enviados no están aquí.
VIEW_MODULES = {
    **dict.fromkeys(('endpoints', 'endpoint_vulnerabilities', 'endpoint_access', 'endpoint_hardening', 'endpoint_integrity',
                     'customer_endpoints', 'customer_exception_decision', 'customer_preview_endpoints'), 'equipos'),
    **dict.fromkeys(('compliance', 'compliance_snapshot', 'customer_compliance', 'customer_compliance_snapshot',
                     'customer_preview_compliance', 'security_plans', 'security_plan', 'customer_plan',
                     'customer_preview_plan', 'response_plan', 'response_plan_version', 'incident_nis2',
                     'customer_response', 'customer_response_version', 'customer_preview_response'), 'cumplimiento'),
    **dict.fromkeys(('client_chat_channels', 'whatsapp_settings'), 'avisos_chat'),
    **dict.fromkeys(('monthly_summary', 'monthly_preview', 'monthly_publish', 'monthly_rectify', 'monthly_send',
                     'monthly_link'), 'informe_mensual'),
    **dict.fromkeys(('blocklists', 'blocklist_detail', 'blocklist_qfeeds', 'crowdsec_lists', 'crowdsec_list_action',
                     'sweep', 'misp_settings', 'virustotal', 'virustotal_settings'), 'listas_bloqueo'),
    **dict.fromkeys(('vulnerabilities', 'customer_vulnerabilities', 'customer_preview_vulnerabilities', 'surface_list', 'surface',
                     'customer_surface', 'customer_surface_authorize', 'customer_surface_revoke', 'customer_preview_surface'),
                    'vulnerabilidades'),
    **dict.fromkeys(('m365_settings', 'client_m365', 'm365_detections', 'customer_m365', 'customer_preview_m365'), 'microsoft365'),
}
EVALUATION_CLIENTS = 2
HEADER, FOOTER = '-----BEGIN SOC LICENSE-----', '-----END SOC LICENSE-----'
STATE_LABELS = {'own': 'Instalación propia', 'evaluation': 'Evaluación', 'valid': 'Válida',
                'grace': 'Caducada, en periodo de gracia', 'expired': 'Caducada'}
TTL = 60
_cache = {'at': 0.0, 'value': None}


class LicenseError(ValueError):
    pass


def _b64(data):
    return base64.urlsafe_b64encode(data).decode('ascii').rstrip('=')


def _unb64(text):
    return base64.urlsafe_b64decode(text + '=' * (-len(text) % 4))


def public_keys():
    from .license_keys import VENDOR_PUBLIC_KEYS
    extra = [k.strip() for k in str(getattr(settings, 'SOC_LICENSE_PUBLIC_KEYS', '') or '').split(',') if k.strip()]
    return list(VENDOR_PUBLIC_KEYS) + extra


def sign(payload, private_key):
    """Texto de licencia para `payload` (dict) firmado con una clave privada Ed25519 de `cryptography`."""
    body = json.dumps(payload, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode('utf-8')
    signature = private_key.sign(b'soc-license-v1|' + body)
    return f'{HEADER}\n{_b64(body)}.{_b64(signature)}\n{FOOTER}\n'


def verify(text, installation_id=None):
    """Payload de una licencia firmada por una de `public_keys()`. Lanza LicenseError con el motivo."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    raw = (text or '').strip()
    if raw.startswith(HEADER) and raw.endswith(FOOTER):
        raw = raw[len(HEADER):-len(FOOTER)]
    raw = ''.join(raw.split())
    if len(raw) > 20000 or raw.count('.') != 1:
        raise LicenseError('No es un archivo de licencia.')
    try:
        body, signature = (_unb64(part) for part in raw.split('.'))
    except (ValueError, TypeError):
        raise LicenseError('No es un archivo de licencia.') from None
    keys = public_keys()
    if not keys:
        raise LicenseError('Esta versión no tiene la clave pública del fabricante (core/license_keys.py).')
    for key in keys:
        try:
            Ed25519PublicKey.from_public_bytes(base64.b64decode(key)).verify(signature, b'soc-license-v1|' + body)
            break
        except (InvalidSignature, ValueError, TypeError):
            continue
    else:
        raise LicenseError('La firma no es válida: la licencia no es de este fabricante o se ha modificado.')
    try:
        payload = json.loads(body)
        date.fromisoformat(payload['expires'])
        modules = payload.get('modules') or []
        assert isinstance(modules, list) and all(m in MODULES for m in modules)
        for name in ('max_clients', 'max_tenants', 'grace_days'):
            assert isinstance(payload.get(name, 0), int) and payload.get(name, 0) >= 0
    except (ValueError, KeyError, TypeError, AssertionError):
        raise LicenseError('La licencia está firmada pero su contenido no es válido.') from None
    if payload.get('installation') and installation_id and str(payload['installation']) != str(installation_id):
        raise LicenseError('La licencia es de otra instalación.')
    return payload


def _row():
    from .models import LicenseState
    row = LicenseState.objects.filter(pk=1).first()
    if row is None:
        row, _ = LicenseState.objects.get_or_create(pk=1)
    return row


def _compute(today=None):
    today = today or date.today()
    required = bool(getattr(settings, 'SOC_LICENSE_REQUIRED', False))
    row = _row()
    base = {'installation_id': str(row.installation_id), 'error': '', 'payload': None, 'licensee': '', 'expires': None,
            'modules': list(MODULES), 'max_clients': 0, 'max_tenants': 0, 'grace_until': None}
    if row.license_text:
        try:
            payload = verify(row.license_text, row.installation_id)
        except LicenseError as exc:
            base['error'] = str(exc)
        else:
            expires = date.fromisoformat(payload['expires'])
            grace_until = expires + timedelta(days=payload.get('grace_days', 30))
            state = 'valid' if today <= expires else 'grace' if today <= grace_until else 'expired'
            return SimpleNamespace(**{**base, 'state': state, 'payload': payload, 'licensee': payload.get('licensee', ''),
                                      'expires': expires, 'grace_until': grace_until, 'modules': payload.get('modules') or [],
                                      'max_clients': payload.get('max_clients', 0), 'max_tenants': payload.get('max_tenants', 0)})
    if not required:
        return SimpleNamespace(**base, state='own')
    return SimpleNamespace(**{**base, 'max_clients': EVALUATION_CLIENTS, 'max_tenants': 0}, state='evaluation')


def status():
    now = time.monotonic()
    if _cache['value'] is None or now - _cache['at'] > TTL:
        try:
            _cache['value'] = _compute()
        except Exception:  # base no disponible: sin restricciones (la licencia nunca para el servicio)
            return SimpleNamespace(state='own', modules=list(MODULES), max_clients=0, max_tenants=0, error='',
                                   installation_id='', licensee='', expires=None, grace_until=None, payload=None)
        _cache['at'] = now
    return _cache['value']


def invalidate():
    _cache['value'] = None


def unlimited_tenants(info):
    """En evaluación no hay empresas además de la plataforma; con licencia, las que diga (0: sin límite)."""
    return info.state in ('own',) or (info.state in ('valid', 'grace') and info.max_tenants == 0)


def modules_for(tenant):
    """Módulos que puede usar una empresa: los de la licencia y, si la plataforma los acotó, solo esos."""
    licensed = set(status().modules)
    chosen = getattr(tenant, 'modules', None)
    if tenant is None or tenant.is_platform or chosen is None:
        return licensed
    return licensed & set(chosen)


def module_allowed(tenant, module):
    return module in modules_for(tenant)


def view_allowed(tenant, url_name):
    module = VIEW_MODULES.get(url_name)
    return module is None or module_allowed(tenant, module)


def limit_error(kind):
    """Mensaje si la licencia no deja crear un cliente (`clients`) o una empresa (`tenants`); '' si se puede."""
    from .models import Client, Tenant
    info = status()
    if info.state == 'own':
        return ''
    if info.state == 'expired':
        return (f'La licencia caducó el {info.expires:%d/%m/%Y} y terminó el periodo de gracia: el SOC sigue vigilando, '
                'pero no se pueden añadir clientes ni empresas hasta renovarla.')
    if kind == 'clients':
        used = Client._base_manager.filter(active=True).count()
        if info.max_clients and used >= info.max_clients:
            what = 'la evaluación' if info.state == 'evaluation' else 'la licencia'
            return f'La instalación ya tiene {used} clientes activos, el máximo de {what}.'
    else:
        used = Tenant.objects.filter(is_platform=False, active=True).count()
        if info.state == 'evaluation':
            return 'En evaluación no se pueden crear empresas: sube una licencia en «Administración › Licencia».'
        if info.max_tenants and used >= info.max_tenants:
            return f'La instalación ya tiene {used} empresas activas, el máximo de la licencia.'
    return ''


def notice():
    """Aviso para quien opera la plataforma (barra superior), o ''."""
    info = status()
    if info.state == 'evaluation':
        return (f'Instalación en evaluación (hasta {EVALUATION_CLIENTS} clientes).' +
                (f' La licencia subida no vale: {info.error}' if info.error else ' Sube la licencia en «Administración › Licencia».'))
    if info.state == 'grace':
        return f'La licencia caducó el {info.expires:%d/%m/%Y}. Periodo de gracia hasta el {info.grace_until:%d/%m/%Y}: renuévala.'
    if info.state == 'expired':
        return 'La licencia ha caducado: el SOC sigue vigilando, pero no se pueden añadir clientes ni empresas.'
    if info.state == 'valid' and info.expires and info.expires - date.today() <= timedelta(days=30):
        return f'La licencia caduca el {info.expires:%d/%m/%Y}.'
    return ''
