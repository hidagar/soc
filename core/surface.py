"""Superficie de ataque externa de cada cliente (M5): revisión desde fuera, solo de lo autorizado.

- **Objetivos** (`SurfaceTarget`): IP públicas (hasta 16) y dominios (hasta 10) que declara el SOC con el cliente. Nunca
  direcciones internas ni redes enteras.
- **Autorización** (`SurfaceAuthorization`): el cliente autoriza una lista cerrada de objetivos durante 12 meses, en su
  portal (con verificación en dos pasos reciente) o por escrito (el SOC registra quién, cargo y documento). Un objetivo
  añadido después no se revisa hasta que se autorice. El cliente o el SOC pueden retirarla; desde ese momento no se
  revisa nada de esa lista.
- **Qué se comprueba:**
  - IP: conexión TCP a una lista fija de puertos (servicios de riesgo, administración y publicados), con 2 s de espera,
    pocas conexiones a la vez y nada más: ni versiones, ni contraseñas, ni explotación.
  - Dominios: el certificado del HTTPS (válido y días hasta caducar) y los registros SPF y DMARC en el DNS. Los puertos
    de las IP a las que apunta un dominio no se revisan: pueden ser de un hosting compartido, no del cliente.
- **Sin falsos «sin riesgo»** (invariante 4): lo que no se pudo comprobar (sin respuesta de ningún puerto, DNS caído,
  HTTPS inalcanzable) se dice así, no como correcto. Un hallazgo solo se da por corregido cuando la misma comprobación
  se completa y ya no aparece; si vuelve, se reabre.
- **Frecuencia** (trabajo `surface`, cada 15 minutos): cada semana o cada mes por cliente, o al pulsar «Comprobar ahora».
  Cada pasada dura como mucho unos 100 s; una revisión larga continúa en la siguiente.
"""
import errno
import ipaddress
import re
import socket
import ssl
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta

from django.db import transaction
from django.utils import timezone

from .surface_models import SurfaceAuthorization, SurfaceFinding, SurfaceRun, SurfaceSettings, SurfaceTarget

MAX_IPS = 16
MAX_DOMAINS = 10
AUTH_MONTHS = 12
TIMEOUT = 2.0
WORKERS = 6
BUDGET = 100
DOMAIN_RE = re.compile(r'^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$')

RISK = 'Si no hace falta desde Internet, cerradlo en el firewall o limitadlo a las IP que lo usan; si hace falta, mejor detrás de la VPN.'
PORTS = {
    21: ('FTP', 'medium', 'Envía contraseñas sin cifrar. ' + RISK),
    22: ('SSH', 'medium', 'Limitadlo a las IP de administración y usad claves en lugar de contraseñas.'),
    23: ('Telnet', 'high', 'Sin cifrar y muy atacado: cerradlo.'),
    25: ('Correo (SMTP)', 'info', 'Normal si es vuestro servidor de correo.'),
    80: ('Web (HTTP)', 'info', 'Normal si publicáis una web; mejor que redirija a HTTPS.'),
    443: ('Web segura (HTTPS)', 'info', 'Normal si publicáis una web o una VPN SSL.'),
    445: ('Compartir archivos de Windows (SMB)', 'high', 'Muy atacado por ransomware: cerradlo.'),
    1433: ('SQL Server', 'high', 'Una base de datos no debe estar abierta a Internet. ' + RISK),
    1723: ('VPN PPTP', 'medium', 'Cifrado obsoleto: cambiad a WireGuard, IPsec u OpenVPN.'),
    3306: ('MySQL o MariaDB', 'high', 'Una base de datos no debe estar abierta a Internet. ' + RISK),
    3389: ('Escritorio remoto (RDP)', 'high', 'Es la entrada más usada por el ransomware. ' + RISK),
    4443: ('Administración web', 'medium', RISK),
    5432: ('PostgreSQL', 'high', 'Una base de datos no debe estar abierta a Internet. ' + RISK),
    5900: ('VNC', 'high', 'Control remoto con contraseñas débiles a menudo. ' + RISK),
    6379: ('Redis', 'high', 'Suele no tener contraseña. ' + RISK),
    8080: ('Web alternativa', 'low', 'Comprobad qué es: a menudo un panel de administración.'),
    8291: ('MikroTik Winbox', 'high', 'Administración del router. ' + RISK),
    8443: ('Administración web', 'medium', RISK),
    9200: ('Elasticsearch', 'high', 'Suele exponer datos sin contraseña. ' + RISK),
    10443: ('Administración web o VPN SSL', 'medium', 'Mantened el equipo actualizado: estas VPN tienen fallos explotados a menudo.'),
    27017: ('MongoDB', 'high', 'Suele exponer datos sin contraseña. ' + RISK),
}


class SurfaceError(ValueError):
    pass


# --- Objetivos y autorización ------------------------------------------------------------------

def normalize(raw):
    """(kind, value) de una IP pública o un dominio; SurfaceError si no es ninguno de los dos."""
    value = (raw or '').strip().lower().rstrip('.').replace('[.]', '.')
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        if '/' in value:
            raise SurfaceError(f'{value}: solo direcciones sueltas, no redes.') from None
        if not DOMAIN_RE.match(value):
            raise SurfaceError(f'{value}: no es una IP ni un dominio.') from None
        return 'domain', value
    if not address.is_global:
        raise SurfaceError(f'{value}: no es una IP pública.')
    return 'ip', str(address)


def add_targets(client, text, label, user):
    """Añade objetivos (uno por línea o por comas). Devuelve (añadidos, errores)."""
    added, errors = [], []
    counts = {k: SurfaceTarget.objects.filter(client=client, kind=k).count() for k in ('ip', 'domain')}
    for raw in [r for r in re.split(r'[\s,;]+', text or '') if r][:50]:
        try:
            kind, value = normalize(raw)
        except SurfaceError as exc:
            errors.append(str(exc))
            continue
        if counts[kind] >= (MAX_IPS if kind == 'ip' else MAX_DOMAINS):
            errors.append(f'{value}: como mucho {MAX_IPS} IP y {MAX_DOMAINS} dominios por cliente.')
            continue
        _, created = SurfaceTarget.objects.get_or_create(client=client, value=value,
                                                         defaults={'kind': kind, 'label': label[:150], 'created_by': user})
        if created:
            counts[kind] += 1
            added.append(value)
    return added, errors


def active_authorizations(client, today=None):
    today = today or timezone.localdate()
    return SurfaceAuthorization.objects.filter(client=client, revoked_at__isnull=True, valid_until__gte=today)


def authorized(client, today=None):
    """Objetivos actuales cubiertos por una autorización vigente."""
    covered = set()
    for row in active_authorizations(client, today):
        covered.update(row.targets)
    return [t for t in SurfaceTarget.objects.filter(client=client) if t.value in covered]


def target_rows(client, today=None):
    """Cada objetivo con la autorización que lo cubre (la que dura más) o None."""
    today = today or timezone.localdate()
    auths = list(active_authorizations(client, today).order_by('-valid_until'))
    rows = []
    for target in SurfaceTarget.objects.filter(client=client):
        target.authorization = next((a for a in auths if target.value in a.targets), None)
        rows.append(target)
    return rows


def authorize(client, name, role='', method='portal', user=None, reference='', valid_until=None, recorded_by=None, now=None):
    """Autoriza todos los objetivos actuales del cliente."""
    from .security import audit
    from .security_plan import add_months
    now = now or timezone.now()
    values = list(SurfaceTarget.objects.filter(client=client).values_list('value', flat=True))
    if not values:
        raise SurfaceError('No hay direcciones que autorizar.')
    limit = add_months(timezone.localdate(now), AUTH_MONTHS)
    until = min(valid_until, limit) if valid_until else limit
    row = SurfaceAuthorization.objects.create(client=client, targets=values, method=method, granted_name=name[:150],
                                              granted_role=role[:150], granted_by=user, reference=reference[:200],
                                              granted_at=now, valid_until=until, recorded_by=recorded_by)
    audit('surface.authorize', client, {'count': len(values), 'until': until.isoformat(), 'status': method})
    return row


def revoke(row, user, now=None):
    from .security import audit
    SurfaceAuthorization.objects.filter(pk=row.pk, revoked_at__isnull=True).update(revoked_at=now or timezone.now(), revoked_by=user)
    audit('surface.revoke', row.client, {'count': len(row.targets)})


# --- Comprobaciones (inyectables en las pruebas) ------------------------------------------------

def probe_port(ip, port, timeout=TIMEOUT):
    """'open', 'closed' (rechazada: respuesta clara) o 'filtered' (sin respuesta)."""
    family = socket.AF_INET6 if ':' in ip else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        try:
            code = sock.connect_ex((ip, port))
        except OSError:
            return 'filtered'
    return 'open' if code == 0 else 'closed' if code == errno.ECONNREFUSED else 'filtered'


def _public_address(domain):
    infos = socket.getaddrinfo(domain, 443, type=socket.SOCK_STREAM)
    addresses = [ipaddress.ip_address(info[4][0].split('%')[0]) for info in infos]
    if not addresses:
        raise socket.gaierror('sin direcciones')
    if any(not a.is_global for a in addresses):
        return None
    return str(addresses[0])


def probe_tls(domain, timeout=5.0):
    """Certificado del HTTPS: {'state': ok|invalid|unreachable|internal|nodns, 'days': n, 'error': texto}."""
    try:
        address = _public_address(domain)
    except (socket.gaierror, UnicodeError, OSError):
        return {'state': 'nodns'}
    if address is None:
        return {'state': 'internal'}
    context = ssl.create_default_context()
    try:
        with socket.create_connection((address, 443), timeout) as sock, context.wrap_socket(sock, server_hostname=domain) as tls:
            cert = tls.getpeercert()
    except ssl.SSLCertVerificationError as exc:
        return {'state': 'invalid', 'error': (exc.verify_message or 'no se puede verificar')[:200]}
    except (OSError, ssl.SSLError):
        return {'state': 'unreachable'}
    days = int((ssl.cert_time_to_seconds(cert['notAfter']) - time.time()) // 86400)
    return {'state': 'ok', 'days': days}


def _resolver():
    """Resolvedor del sistema con 5 s de margen. Sin configuración DNS lanza DNSException (no comprobado, no un fallo)."""
    import dns.resolver
    resolver = dns.resolver.Resolver()
    resolver.lifetime = 5.0
    return resolver


def lookup_txt(name):
    """Registros TXT; [] si no hay o el nombre no existe; None si el DNS no respondió (no comprobado)."""
    import dns.exception
    import dns.resolver
    try:
        answer = _resolver().resolve(name, 'TXT')
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    except (dns.exception.DNSException, OSError):
        return None
    return [b''.join(r.strings).decode('utf-8', 'replace') for r in answer]


def has_mx(domain):
    import dns.exception
    import dns.resolver
    try:
        return bool(_resolver().resolve(domain, 'MX'))
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return False
    except (dns.exception.DNSException, OSError):
        return None


PROBES = {'port': probe_port, 'tls': probe_tls, 'txt': lookup_txt, 'mx': has_mx}


def _finding(kind, key, title, severity, detail='', advice=''):
    return {'kind': kind, 'key': str(key), 'title': title, 'severity': severity, 'detail': detail, 'advice': advice}


def check_ip(ip, probes):
    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        states = dict(zip(PORTS, pool.map(lambda port: probes['port'](ip, port), PORTS)))
    definitive = any(s != 'filtered' for s in states.values())
    findings = [_finding('port', port, f'{PORTS[port][0]} abierto (puerto {port})', PORTS[port][1], advice=PORTS[port][2])
                for port, state in states.items() if state == 'open']
    note = '' if definitive else 'Ningún puerto respondió: puede estar todo filtrado o la revisión no llegó. No se da por bueno.'
    return {'target': ip, 'kind': 'ip', 'done': {'port': definitive}, 'findings': findings, 'note': note,
            'open': sorted(p for p, s in states.items() if s == 'open')}


def check_domain(domain, probes):
    done, findings, notes = {}, [], []
    tls = probes['tls'](domain)
    if tls['state'] == 'ok':
        done['tls'] = True
        if tls['days'] <= 30:
            findings.append(_finding('tls', 'cert', f'El certificado caduca en {max(tls["days"], 0)} días',
                                     'high' if tls['days'] <= 14 else 'medium',
                                     advice='Renovadlo o comprobad que la renovación automática funciona.'))
    elif tls['state'] == 'invalid':
        done['tls'] = True
        findings.append(_finding('tls', 'cert', 'El certificado no es válido', 'high', tls.get('error', ''),
                                 'Los navegadores avisan a quien entra: instalad un certificado válido para este nombre.'))
    else:
        done['tls'] = False
        notes.append({'nodns': 'El dominio no resuelve.', 'internal': 'El dominio apunta a una red interna: no se comprueba.',
                      'unreachable': 'No hay HTTPS accesible (o no respondió): certificado no comprobado.'}[tls['state']])
    mx = probes['mx'](domain)
    spf = probes['txt'](domain)
    done['spf'] = spf is not None
    if spf is None:
        notes.append('El DNS no respondió: SPF y DMARC no comprobados.')
    else:
        records = [r for r in spf if r.lower().startswith('v=spf1')]
        severity = 'low' if mx is False else 'medium'
        if not records:
            findings.append(_finding('spf', 'spf', 'Sin registro SPF', severity,
                                     advice='Publicad un SPF con los servidores que envían vuestro correo (o «v=spf1 -all» si el dominio no envía).'))
        elif len(records) > 1:
            findings.append(_finding('spf', 'spf', 'Varios registros SPF (no es válido)', 'medium', advice='Dejad un único registro SPF.'))
        else:
            text = records[0].lower()
            if re.search(r'(^|\s)\+?all(\s|$)', text):
                findings.append(_finding('spf', 'spf', 'El SPF permite enviar a cualquiera («+all»)', 'high',
                                         advice='Terminadlo en «-all» o «~all».'))
            elif not re.search(r'[~-]all(\s|$)', text) and 'redirect=' not in text:
                findings.append(_finding('spf', 'spf', 'El SPF no rechaza a nadie («?all» o sin «all»)', 'low',
                                         advice='Terminadlo en «-all» o «~all» cuando estén todos los servidores.'))
    dmarc = probes['txt'](f'_dmarc.{domain}') if spf is not None else None
    done['dmarc'] = dmarc is not None
    if dmarc is not None:
        records = [r for r in dmarc if r.lower().replace(' ', '').startswith('v=dmarc1')]
        if not records:
            findings.append(_finding('dmarc', 'dmarc', 'Sin registro DMARC', 'low' if mx is False else 'medium',
                                     advice='Publicad DMARC, al menos «p=none» con informes, y endurecedlo a «quarantine» o «reject».'))
        elif re.search(r'p\s*=\s*none', records[0].lower()):
            findings.append(_finding('dmarc', 'dmarc', 'DMARC solo vigila («p=none»)', 'low',
                                     advice='Cuando los informes estén limpios, pasad a «quarantine» y luego a «reject».'))
    return {'target': domain, 'kind': 'domain', 'done': done, 'findings': findings, 'note': ' '.join(notes)}


# --- Revisión -----------------------------------------------------------------------------------

def _apply(client, result, now):
    """Guarda lo visto y da por corregido lo que no apareció en una comprobación completada."""
    seen = set()
    for item in result['findings']:
        seen.add((item['kind'], item['key']))
        row, created = SurfaceFinding.objects.get_or_create(
            client=client, target=result['target'], kind=item['kind'], key=item['key'],
            defaults={**{k: item[k] for k in ('title', 'severity', 'detail', 'advice')}, 'first_seen': now, 'last_seen': now})
        if not created:
            reopened = row.resolved_at is not None
            SurfaceFinding.objects.filter(pk=row.pk).update(
                title=item['title'], severity=item['severity'], detail=item['detail'], advice=item['advice'], last_seen=now,
                resolved_at=None, **({'review': 'pending', 'first_seen': now} if reopened else {}))
    for kind, completed in result['done'].items():
        if not completed:
            continue
        for row in SurfaceFinding.objects.filter(client=client, target=result['target'], kind=kind, resolved_at__isnull=True):
            if (row.kind, row.key) not in seen:
                SurfaceFinding.objects.filter(pk=row.pk).update(resolved_at=now)


def run(client, now=None, probes=None, budget=BUDGET):
    """Revisa (o continúa revisando) los objetivos autorizados del cliente. Devuelve la revisión."""
    probes = probes or PROBES
    now = now or timezone.now()
    started = time.monotonic()
    current = SurfaceRun.objects.filter(client=client, finished_at__isnull=True).first()
    if current is None:
        current = SurfaceRun.objects.create(client=client, started_at=now)
    done = {r['target'] for r in current.results}
    pending = [t for t in authorized(client) if t.value not in done]
    for target in pending:
        if time.monotonic() - started > budget:
            break
        result = check_ip(target.value, probes) if target.kind == 'ip' else check_domain(target.value, probes)
        result['findings_count'] = len(result['findings'])
        with transaction.atomic():
            _apply(client, result, timezone.now())
            current.results = current.results + [{k: v for k, v in result.items() if k != 'findings'}]
            current.save(update_fields=['results'])
    else:
        finished = timezone.now()
        current.finished_at = finished
        current.complete = all(all(r['done'].values()) for r in current.results)
        current.save(update_fields=['finished_at', 'complete'])
        SurfaceSettings.objects.filter(client=client).update(last_run_at=finished, requested_at=None)
    return current


def due(now=None):
    """Clientes con algo autorizado y una revisión pedida, a medias o que toca por su frecuencia (si está activa)."""
    now = now or timezone.now()
    rows = []
    from django.db.models import F, Q
    from .models import Client
    unfinished = set(SurfaceRun.objects.filter(finished_at__isnull=True).values_list('client_id', flat=True))
    for client in Client.objects.filter(active=True, pk__in=unfinished):  # primero, las revisiones a medias
        if authorized(client):
            rows.append(client)
    for settings_row in SurfaceSettings.objects.filter(Q(active=True) | Q(requested_at__isnull=False)).exclude(
            client_id__in=unfinished).select_related('client').order_by(
            F('requested_at').asc(nulls_last=True), F('last_run_at').asc(nulls_first=True)):
        late = settings_row.active and (not settings_row.last_run_at
                                        or settings_row.last_run_at <= now - timedelta(days=settings_row.frequency_days))
        if settings_row.client.active and (settings_row.requested_at or late) and authorized(settings_row.client):
            rows.append(settings_row.client)
    return rows


def run_due(now=None, probes=None):
    """Trabajo `surface`: un cliente por pasada (el más antiguo primero), dentro del tiempo del trabajo."""
    clients = due(now)
    if not clients:
        return 'Nada que revisar.'
    client = clients[0]
    revision = run(client, now, probes)
    return f'{client.code}: {len(revision.results)} objetivos revisados' + ('' if revision.finished_at else ' (continúa en la siguiente pasada)')


# --- Para el SOC y el cliente ------------------------------------------------------------------

def with_target():
    """Hallazgos de direcciones que siguen en la lista del cliente. Los de una dirección quitada no se muestran: no se
    revisan, pero tampoco se dan por corregidos (nadie lo ha comprobado)."""
    from django.db.models import Exists, OuterRef
    return SurfaceFinding.objects.filter(Exists(SurfaceTarget.objects.filter(client=OuterRef('client'), value=OuterRef('target'))))


def summary(client):
    findings = with_target().filter(client=client)
    checked = {t.value for t in authorized(client)}
    open_rows = list(findings.filter(resolved_at__isnull=True))
    for row in open_rows:
        row.unchecked = row.target not in checked  # sin autorización vigente: ya no se revisa, no es «sigue igual»
    return {'open': [r for r in open_rows if r.severity != 'info'], 'published': [r for r in open_rows if r.severity == 'info'],
            'resolved': findings.filter(resolved_at__gte=timezone.now() - timedelta(days=90)).order_by('-resolved_at'),
            'last_run': SurfaceRun.objects.filter(client=client, finished_at__isnull=False).first(),
            'running': SurfaceRun.objects.filter(client=client, finished_at__isnull=True).first()}


def portal_enabled(client):
    from .licensing import module_allowed
    from .tenancy import client_tenant
    return module_allowed(client_tenant(client), 'vulnerabilidades') and SurfaceTarget.objects.filter(client=client).exists()


def customer_pending(client):
    """Para el inicio del portal: objetivos sin autorizar (algo que el cliente debe decidir)."""
    if not portal_enabled(client):
        return 0
    return sum(1 for t in target_rows(client) if t.authorization is None)


def customer_context(client, preview=False):
    from .service_development import _portal_base
    targets = target_rows(client)
    return {**_portal_base(client, preview, 'surface'), 'targets': targets, **summary(client),
            'pending': sum(1 for t in targets if t.authorization is None),
            'settings': SurfaceSettings.objects.filter(client=client).first(),
            'authorizations': list(SurfaceAuthorization.objects.filter(client=client)[:10]), 'auth_months': AUTH_MONTHS}


def review_queue(client_id=None):
    rows = with_target().filter(resolved_at__isnull=True, review='pending', severity__in=('high', 'medium')).select_related('client')
    if client_id:
        rows = rows.filter(client_id=client_id)
    return list(rows.order_by('severity', 'first_seen')[:20])
