"""Microsoft 365 y Entra ID: registros de auditoría por cliente y detecciones para revisar.

- **Aplicación de la empresa** (`M365App`): multiinquilino en Entra ID, con el permiso de aplicación
  `ActivityFeed.Read` de «Office 365 Management APIs». Identificador y secreto en «Administración › Microsoft 365»
  (cifrado). Cada empresa usa la suya: nunca la de la plataforma.
- **Alta de un cliente** (`M365Connection`): un administrador global del cliente aprueba la aplicación con el enlace de
  consentimiento; Microsoft vuelve a `/m365/consentimiento/` con el identificador de su inquilino, que queda ligado al
  cliente desde ese momento (`assigned_at`): lo anterior no se atribuye a nadie. Un inquilino solo puede ser de un
  cliente. También se puede escribir el identificador a mano.
- **Recogida** (trabajo `m365`, cada 5 minutos): Office 365 Management Activity API, contenidos
  `Audit.AzureActiveDirectory` y `Audit.Exchange`, por ventanas de una hora. El cursor de cada contenido solo avanza
  cuando la ventana se ha leído entera (invariante 5). Solo se descarga de `manage.office.com` (las direcciones que
  devuelve la API se comprueban), por HTTPS verificado, sin redirecciones y con tamaño acotado. No se guardan los
  eventos: solo las detecciones, con la operación y los datos mínimos.
- **Detecciones** (`M365Detection`, para revisar; ninguna acredita compromiso, invariante 4): acceso desde un país no
  habitual para ese usuario, viaje imposible, muchos inicios fallidos, MFA desactivado o métodos borrados, nuevo
  administrador, consentimiento a una aplicación, reglas o reenvío de correo hacia fuera y acceso total a un buzón.
  El país sale de la base GeoIP local; sin ella, las reglas de país no se aplican (no se supone nada).
"""
import json
import os
import secrets
import time
from datetime import datetime, timedelta, timezone as dt_timezone
from urllib.parse import urlencode, urlsplit

from django.utils import timezone

CONTENT_TYPES = ('Audit.AzureActiveDirectory', 'Audit.Exchange')
LOGIN_HOST = 'login.microsoftonline.com'
API_HOST = 'manage.office.com'
WINDOW = timedelta(hours=1)
MAX_WINDOWS = 12          # por contenido y pasada: se pone al día en unas horas sin bloquear el resto
LAG = timedelta(minutes=5)
RETENTION = timedelta(days=7)  # la API solo lista los últimos 7 días
MAX_RESPONSE = 20 * 1024 * 1024
TRAVEL_WINDOW = timedelta(hours=2)
FAILURES_THRESHOLD = 20
MFA_OPERATIONS = {'Disable Strong Authentication.', 'User deleted security info', 'Admin deleted security info',
                  'Delete user registered security info'}
FORWARD_PARAMS = {'forwardto', 'forwardasattachmentto', 'redirectto'}
MAILBOX_FORWARD_PARAMS = {'forwardingsmtpaddress', 'forwardingaddress'}


class M365Error(Exception):
    pass


# --- Conexión ---------------------------------------------------------------------------------------------------

def _check_url(url, host):
    parts = urlsplit(url)
    if parts.scheme != 'https' or parts.hostname != host or parts.username or parts.password or parts.port not in (None, 443):
        raise M365Error('Microsoft devolvió una dirección inesperada; no se sigue.')
    return url


def _request(method, url, token=None, form=None):
    """(json, cabeceras) de una llamada a Microsoft. Sin redirecciones; nunca muestra la respuesta cruda."""
    from urllib import request
    from urllib.error import HTTPError, URLError
    from .mail_delivery import _NoRedirect
    headers = {'User-Agent': 'SOC-M365/1', 'Accept': 'application/json'}
    data = None
    if token:
        headers['Authorization'] = 'Bearer ' + token
    if form is not None:
        data = urlencode(form).encode()
        headers['Content-Type'] = 'application/x-www-form-urlencoded'
    elif method == 'POST':
        data = b''
    req = request.Request(url, data=data, method=method, headers=headers)
    try:
        with request.build_opener(_NoRedirect()).open(req, timeout=30) as response:
            body = response.read(MAX_RESPONSE + 1)
            if len(body) > MAX_RESPONSE:
                raise M365Error('Respuesta de Microsoft demasiado grande.')
            return (json.loads(body) if body else None), dict(response.headers)
    except HTTPError as exc:
        code = ''
        try:
            payload = json.loads(exc.read(8192) or b'{}')
            code = str((payload.get('error') or {}).get('code') if isinstance(payload.get('error'), dict)
                       else payload.get('error') or '')[:40]
        except (ValueError, AttributeError):
            pass
        raise M365Error(f'Microsoft respondió HTTP {exc.code}{" (" + code + ")" if code else ""}.') from None
    except (URLError, TimeoutError, OSError, ValueError):
        raise M365Error('No se pudo conectar con Microsoft.') from None


def app_for(client):
    """Aplicación de la empresa del cliente, o None. Nunca la de otra empresa."""
    from .models import M365App
    return M365App.objects.filter(tenant_id=client.tenant_id).first()


def _secret(app):
    from .chat_alerts import decrypt_target
    try:
        return decrypt_target(app.encrypted_secret)
    except Exception:
        raise M365Error('No se puede leer el secreto de la aplicación; vuelve a guardarlo.') from None


def token(app, ms_tenant_id, http=_request):
    url = _check_url(f'https://{LOGIN_HOST}/{ms_tenant_id}/oauth2/v2.0/token', LOGIN_HOST)
    data, _ = http('POST', url, form={'client_id': app.client_id, 'client_secret': _secret(app),
                                      'scope': f'https://{API_HOST}/.default', 'grant_type': 'client_credentials'})
    value = (data or {}).get('access_token')
    if not value:
        raise M365Error('Microsoft no entregó el token de acceso.')
    return value


def consent_url(connection, redirect_uri):
    """Enlace para que un administrador global del cliente apruebe la aplicación (un solo uso)."""
    from django.core import signing
    app = app_for(connection.client)
    if app is None:
        raise M365Error('Falta la aplicación de Microsoft 365 de la empresa («Administración › Microsoft 365»).')
    connection.consent_nonce = secrets.token_urlsafe(16)
    connection.save(update_fields=['consent_nonce'])
    state = signing.dumps({'c': connection.pk, 'n': connection.consent_nonce}, salt='soc-m365-consent')
    return f'https://{LOGIN_HOST}/organizations/adminconsent?' + urlencode(
        {'client_id': app.client_id, 'redirect_uri': redirect_uri, 'state': state})


# --- Recogida ---------------------------------------------------------------------------------------------------

def _stamp(value):
    return value.astimezone(dt_timezone.utc).strftime('%Y-%m-%dT%H:%M:%S')


def _parse_time(value):
    try:
        stamp = datetime.fromisoformat(str(value).replace('Z', '+00:00'))
    except ValueError:
        return None
    return stamp if stamp.tzinfo else stamp.replace(tzinfo=dt_timezone.utc)


def subscribe(connection, access, http=_request):
    base = f'https://{API_HOST}/api/v1.0/{connection.ms_tenant_id}/activity/feed/subscriptions/start'
    for content_type in CONTENT_TYPES:
        try:
            http('POST', _check_url(f'{base}?contentType={content_type}', API_HOST), token=access)
        except M365Error as exc:
            if 'AF20024' not in str(exc):  # «ya activada» no es un error
                raise


def window_events(connection, access, content_type, start, end, http=_request):
    """Todos los eventos de una ventana. Si falla cualquier página o contenido, lanza: la ventana no cuenta."""
    url = _check_url(f'https://{API_HOST}/api/v1.0/{connection.ms_tenant_id}/activity/feed/subscriptions/content?'
                     + urlencode({'contentType': content_type, 'startTime': _stamp(start), 'endTime': _stamp(end)}), API_HOST)
    events = []
    while url:
        listing, headers = http('GET', url, token=access)
        for item in listing or []:
            blob, _ = http('GET', _check_url(str(item.get('contentUri', '')), API_HOST), token=access)
            events.extend(e for e in (blob or []) if isinstance(e, dict))
        next_page = headers.get('NextPageUri') or headers.get('nextpageuri') or ''
        url = _check_url(next_page, API_HOST) if next_page else ''
    return events


def collect(now=None, http=_request, deadline=None):
    """Trabajo `m365`: lee las ventanas pendientes de cada cliente activo. Devuelve cuántas detecciones nuevas hay."""
    from .models import M365Connection
    from .tenancy import for_client
    now = now or timezone.now()
    deadline = deadline or (time.monotonic() + 150)
    created = 0
    for connection in M365Connection._base_manager.filter(status__in=('active', 'error'), ms_tenant_id__isnull=False,
                                                           client__active=True).select_related('client'):
        if time.monotonic() > deadline:
            break
        with for_client(connection.client):  # países habituales y auditoría de la empresa del cliente
            created += _collect_one(connection, now, http, deadline)
    return created


def _collect_one(connection, now, http, deadline):
    from .models import M365Connection
    app = app_for(connection.client)
    try:
        if app is None:
            raise M365Error('Falta la aplicación de Microsoft 365 de la empresa.')
        access = token(app, connection.ms_tenant_id, http)
        if not connection.subscribed_at:
            subscribe(connection, access, http)
            connection.subscribed_at = now
        created = 0
        for content_type in CONTENT_TYPES:
            start = _parse_time(connection.cursors.get(content_type)) or connection.assigned_at or now
            start = max(start, now - RETENTION + timedelta(minutes=30))
            for _ in range(MAX_WINDOWS):
                end = min(start + WINDOW, now - LAG)
                if end <= start or time.monotonic() > deadline:
                    break
                events = window_events(connection, access, content_type, start, end, http)
                created += process(connection, events, now)
                connection.cursors = {**connection.cursors, content_type: end.isoformat()}  # ventana leída entera
                M365Connection._base_manager.filter(pk=connection.pk).update(cursors=connection.cursors, state=connection.state)
                start = end
        M365Connection._base_manager.filter(pk=connection.pk).update(
            status='active', last_ok_at=now, last_error='', subscribed_at=connection.subscribed_at)
        return created
    except M365Error as exc:
        M365Connection._base_manager.filter(pk=connection.pk).update(status='error', last_error=str(exc)[:240])
        return 0


# --- Detecciones ------------------------------------------------------------------------------------------------

_reader = {'value': None, 'path': None}


def country_of(ip):
    """Código ISO del país de una IP pública con la base GeoIP local, o '' si no se sabe."""
    import ipaddress
    try:
        if not ip or not ipaddress.ip_address(ip).is_global:
            return ''
    except ValueError:
        return ''
    from .threat_map import GEO_DB
    path = os.environ.get('SOC_GEOIP_DATABASE', GEO_DB)
    try:
        if _reader['value'] is None or _reader['path'] != path:
            import maxminddb
            _reader['value'], _reader['path'] = maxminddb.open_database(path), path
        row = _reader['value'].get(ip) or {}
    except Exception:
        return ''
    country = row.get('country') or row.get('registered_country') or {}
    code = str(country.get('iso_code') or '')
    return code if len(code) == 2 else ''


def _ip(event):
    import ipaddress
    raw = str(event.get('ClientIP') or event.get('ActorIpAddress') or '').strip()
    if raw.startswith('[') and ']' in raw:
        raw = raw[1:raw.index(']')]
    elif raw.count(':') == 1:
        raw = raw.split(':')[0]
    try:
        return str(ipaddress.ip_address(raw))
    except ValueError:
        return None


def _props(items, key='Name', value='Value'):
    out = {}
    for item in items or []:
        if isinstance(item, dict) and item.get(key):
            out[str(item[key]).lower()] = str(item.get(value) if value in item else item.get('NewValue', ''))[:300]
    return out


def _detect(connection, key, kind, severity, event, user, ip, country, details):
    from .models import M365Detection
    row, created = M365Detection.objects.get_or_create(
        connection=connection, detection_key=key[:120],
        defaults={'client_scope_id': connection.client_id, 'kind': kind, 'severity': severity,
                  'observed_at': _parse_time(event.get('CreationTime')) or timezone.now(), 'user': user[:254],
                  'ip': ip, 'country': country, 'details': details})
    if created and severity == 'high':
        queue_urgent(connection, row)
    return int(created)


# Lo que el aviso y el portal enseñan al cliente de cada detección: nunca la IP ni los datos internos del SOC.
CUSTOMER_DETAILS = {'impossible_travel': ('from_country', 'minutes'), 'admin_role': ('role', 'target'),
                    'mfa_removed': ('target',), 'app_consent': ('application',), 'mail_forwarding': ('mailbox', 'destinations'),
                    'mailbox_access': ('mailbox', 'grantee'), 'login_failures': ('count',)}


def customer_details(row):
    return {k: row.details[k] for k in CUSTOMER_DETAILS.get(row.kind, ()) if k in row.details}


def queue_urgent(connection, row, now=None):
    """Aviso urgente (correo y chat) de una detección grave, si el cliente los tiene activados. Uno por detección."""
    import hashlib
    from django.core.exceptions import ValidationError
    from django.core.validators import validate_email
    from .licensing import module_allowed
    from .models import UrgentAlert
    from .tenancy import client_tenant
    from .urgent_alerts import MAX_AGE
    client = connection.client
    if not client.active or not client.urgent_alerts_enabled or not module_allowed(client_tenant(client), 'microsoft365'):
        return None
    recipient = client.urgent_email or client.report_email
    try:
        validate_email(recipient)
    except ValidationError:
        return None
    now = now or timezone.now()
    uid = hashlib.sha256(f'm365\x00{connection.pk}\x00{row.detection_key}'.encode()).hexdigest()
    fingerprint = hashlib.sha256(f'{client.pk}\x00m365\x00{row.kind}\x00{row.user.lower()}'.encode()).hexdigest()
    alert, _ = UrgentAlert._base_manager.get_or_create(event_uid=uid, defaults={
        'client': client, 'fingerprint': fingerprint, 'kind': UrgentAlert.Kind.M365,
        'status': UrgentAlert.Status.EXPIRED if now - row.observed_at > MAX_AGE else UrgentAlert.Status.PENDING,
        'observed_at': row.observed_at, 'asset_name': row.user[:160] or 'Cuenta sin identificar',
        'signature': row.get_kind_display()[:240], 'action': row.kind, 'recipient': recipient,
        'interpretation': {'engine': 'microsoft365', 'm365_kind': row.kind, 'country': row.country,
                           'details': customer_details(row), 'soc_priority': 'critical', 'priority_label': 'Crítica'}})
    return alert


def process(connection, events, now=None):
    """Aplica las reglas a los eventos de una ventana. Idempotente: repetir una ventana no duplica detecciones."""
    from .regional import home_countries
    from .tenancy import client_tenant
    home = home_countries(client_tenant(connection.client))
    state = connection.state or {}
    known, last = state.setdefault('countries', {}), state.setdefault('last_login', {})
    failures = {}
    created = 0
    tenant = str(connection.ms_tenant_id).lower()
    for event in sorted(events, key=lambda e: str(e.get('CreationTime', ''))):
        when = _parse_time(event.get('CreationTime'))
        if when is None or (connection.assigned_at and when < connection.assigned_at):
            continue  # antes del alta: no es de este cliente (invariante 2)
        if str(event.get('OrganizationId', tenant)).lower() != tenant:
            continue
        operation = str(event.get('Operation', ''))
        user = str(event.get('UserId', ''))[:254]
        ip = _ip(event)
        ident = str(event.get('Id') or '')[:60]
        if operation == 'UserLoggedIn' and user:
            country = country_of(ip)
            if country:
                seen = known.setdefault(user.lower(), {})
                previous = last.get(user.lower())
                if previous and previous[1] and previous[1] != country:
                    gap = when - (_parse_time(previous[0]) or when)
                    if timedelta(0) <= gap <= TRAVEL_WINDOW:
                        created += _detect(connection, f'travel:{ident}', 'impossible_travel', 'high', event, user, ip, country,
                                           {'operation': operation, 'from_country': previous[1], 'minutes': int(gap.total_seconds() // 60)})
                if country not in home and country not in seen:
                    created += _detect(connection, f'country:{user.lower()}:{country}', 'foreign_login', 'medium', event, user,
                                       ip, country, {'operation': operation})
                seen[country] = when.isoformat()
                last[user.lower()] = [when.isoformat(), country]
        elif operation == 'UserLoginFailed' and user:
            bucket = f'{user.lower()}:{when:%Y%m%d%H}'
            failures.setdefault(bucket, [0, event, ip])[0] += 1
        elif operation in MFA_OPERATIONS or (operation == 'Update user.' and any(
                p.get('Name') == 'StrongAuthenticationRequirement' and str(p.get('NewValue', '')).strip() in ('', '[]')
                for p in event.get('ModifiedProperties') or [] if isinstance(p, dict))):
            target = _target(event)
            created += _detect(connection, f'mfa:{ident}', 'mfa_removed', 'high', event, user, ip, country_of(ip),
                               {'operation': operation, 'target': target})
        elif operation == 'Add member to role.':
            role = _props(event.get('ModifiedProperties'), value='NewValue').get('role.displayname', '').strip('"')
            if 'admin' in role.lower() or 'administrador' in role.lower():
                created += _detect(connection, f'role:{ident}', 'admin_role', 'high', event, user, ip, country_of(ip),
                                   {'operation': operation, 'role': role[:120], 'target': _target(event)})
        elif operation == 'Consent to application.':
            created += _detect(connection, f'consent:{ident}', 'app_consent', 'medium', event, user, ip, country_of(ip),
                               {'operation': operation, 'application': _target(event)})
        elif operation in ('New-InboxRule', 'Set-InboxRule', 'Set-Mailbox', 'UpdateInboxRules'):
            params = _props(event.get('Parameters'))
            params.update(_props(event.get('OperationProperties')))
            hits = {k: v for k, v in params.items() if (k in FORWARD_PARAMS or (operation == 'Set-Mailbox' and k in MAILBOX_FORWARD_PARAMS)
                                                         or 'forwardtorecipientsaction' in k or 'redirecttorecipientsaction' in k)
                    and v.strip() and v.strip() not in ('$null', 'null')}
            if hits:
                created += _detect(connection, f'forward:{ident}', 'mail_forwarding', 'high', event, user, ip, country_of(ip),
                                   {'operation': operation, 'mailbox': str(event.get('ObjectId', ''))[:200],
                                    'destinations': {k: v[:200] for k, v in hits.items()}})
        elif operation == 'Add-MailboxPermission':
            params = _props(event.get('Parameters'))
            if 'fullaccess' in params.get('accessrights', '').lower():
                created += _detect(connection, f'mailbox:{ident}', 'mailbox_access', 'medium', event, user, ip, country_of(ip),
                                   {'operation': operation, 'mailbox': params.get('identity', '')[:200],
                                    'grantee': params.get('user', '')[:200]})
    for bucket, (count, event, ip) in failures.items():
        if count >= FAILURES_THRESHOLD:
            user = bucket.rsplit(':', 1)[0]
            created += _detect(connection, f'failures:{bucket}', 'login_failures', 'medium', event, user, ip, country_of(ip),
                               {'operation': 'UserLoginFailed', 'count': count})
    for user in list(known)[:-2000]:  # estado acotado: los 2000 usuarios más recientes
        known.pop(user, None)
        last.pop(user, None)
    connection.state = state
    return created


def _target(event):
    for item in event.get('Target') or []:
        if isinstance(item, dict) and item.get('Type') in (5, '5', 'UserPrincipalName', 'Other') and item.get('ID'):
            return str(item['ID'])[:200]
    return str(event.get('ObjectId', ''))[:200]


# --- Portal del cliente -----------------------------------------------------------------------------------------

PORTAL_DAYS = 30
PORTAL_REVIEW = {'pending': 'En revisión por el SOC', 'reviewed': 'Revisada por el SOC', 'incident': 'Incidencia abierta'}


def detail_text(row):
    """Detalle de una detección para el cliente, en una línea."""
    d, parts = customer_details(row), []
    if row.country:
        parts.append(f'País: {row.country}')
    if d.get('from_country'):
        parts.append(f"antes en {d['from_country']} hace {d.get('minutes', '?')} min")
    if d.get('role'):
        parts.append(d['role'] + (f" para {d['target']}" if d.get('target') else ''))
    elif d.get('target'):
        parts.append(f"Cuenta afectada: {d['target']}")
    if d.get('application'):
        parts.append(f"Aplicación: {d['application']}")
    if d.get('mailbox'):
        parts.append(f"Buzón: {d['mailbox']}")
    for value in (d.get('destinations') or {}).values():
        parts.append(f'destino {value}')
    if d.get('grantee'):
        parts.append(f"acceso para {d['grantee']}")
    if d.get('count'):
        parts.append(f"{d['count']} intentos fallidos en una hora")
    return ' · '.join(parts)


def portal_enabled(client):
    from .licensing import module_allowed
    from .models import M365Connection
    from .tenancy import client_tenant
    return bool(client.customer_m365_enabled and module_allowed(client_tenant(client), 'microsoft365')
                and M365Connection._base_manager.filter(client=client, ms_tenant_id__isnull=False).exists())


def customer_context(client, preview=False, now=None):
    """Lo que ve el cliente de su Microsoft 365: estado de la conexión y sus detecciones de 30 días, con la cuenta, el país
    y el estado de revisión. Sin direcciones IP, claves de detección ni notas internas (invariante 3)."""
    from collections import Counter
    from .models import M365Connection, M365Detection
    from .service_development import _portal_base
    now = now or timezone.now()
    connection = M365Connection._base_manager.filter(client=client).first()
    rows = list(M365Detection._base_manager.filter(client_scope_id=client.pk, observed_at__gte=now - timedelta(days=PORTAL_DAYS))
                .order_by('-observed_at')[:100])
    detections = [{'observed_at': r.observed_at, 'kind': r.get_kind_display(), 'high': r.severity == 'high', 'user': r.user,
                   'country': r.country, 'review': PORTAL_REVIEW.get(r.review, ''), 'detail': detail_text(r)} for r in rows]
    counts = Counter(r.get_kind_display() for r in rows)
    return {**_portal_base(client, preview, 'm365'), 'connection_state': (
                'Conectado' if connection and connection.status in ('active', 'error') else 'En pausa' if connection else 'Sin conectar'),
            'last_ok_at': connection.last_ok_at if connection else None, 'detections': detections,
            'counts': sorted(counts.items(), key=lambda kv: -kv[1]), 'high': sum(1 for d in detections if d['high']),
            'pending': sum(1 for r in rows if r.review == 'pending'), 'portal_days': PORTAL_DAYS}


def month_summary(client, start, end):
    """Para el informe mensual: cuántas detecciones de Microsoft 365 hubo y de qué tipo, y cuántas acabaron en incidencia.
    Solo si el cliente ve Microsoft 365 en su portal; sin cuentas ni direcciones."""
    from collections import Counter
    from .models import M365Detection
    if not portal_enabled(client):
        return None
    rows = list(M365Detection._base_manager.filter(client_scope_id=client.pk, observed_at__gte=start, observed_at__lt=end))
    kinds = Counter(r.get_kind_display() for r in rows)
    return {'total': len(rows), 'high': sum(1 for r in rows if r.severity == 'high'),
            'incidents': sum(1 for r in rows if r.review == 'incident'),
            'by_kind': sorted(kinds.items(), key=lambda kv: -kv[1])}
