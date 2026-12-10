"""Listas de bloqueo del SOC para los firewalls de cada cliente (hoja de ruta 7A/C2, fase 1).

El SOC hace de puente entre CrowdSec y los firewalls, con frenos:
- Solo entran IPs que han atacado a algún cliente del SOC en los últimos 7 días y que
  CrowdSec tiene en una lista (dato de menos de 24 h) o califica de maliciosas en la CTI
  (dato vigente). Nunca ruido de fondo, posibles falsos positivos, IPs no públicas, IPs
  de clientes o del SOC, ni las excepciones del cliente. Con un máximo de entradas.
- Observación: sin tocar el firewall, se calcula qué habría bloqueado con las detecciones
  reales del cliente.
- El firewall descarga la lista con un token propio del cliente. El freno de emergencia
  sirve una lista vacía. La regla de bloqueo se crea con el control de cambios (borrador
  desactivado, aprobación, savepoint y reversión), nunca desde esta página directamente.

Fase 2: el SOC orquesta también decisiones propias, siempre con las mismas excepciones:
- Bloqueos manuales del analista (`ManualBlock`): IP o red pública acotada, motivo y caducidad.
- Atacantes detectados por el motor CrowdSec del propio SOC (opcional por cliente).
- Lista de salida (C2): destinos a los que los equipos del cliente no deben conectarse, con su
  propia URL y plantilla (regla de salida en WAN). Fuentes: bloqueos manuales de salida y destinos
  de detecciones salientes de malware/control remoto que se repiten (2 días o 2 clientes). Por
  privacidad no se consulta a CrowdSec por destinos de conexiones salientes (docs/security.md).

Q-Feeds es otra fuente, con el mismo criterio que CrowdSec (acuerdo de redistribución equivalente):
- entrada: IPs que han atacado a algún cliente en 7 días y figuran en las listas vigentes de Q-Feeds;
- salida (opcional): destinos de Q-Feeds a los que han conectado equipos de clientes, salvo los que el
  SOC haya marcado «Sin riesgo» en la revisión.
En esta lista no entra la lista de Q-Feeds entera. Las entradas que solo vienen de Q-Feeds se marcan
(`qfeeds_only`): dejan de servirse al momento si se desactiva la opción del cliente y desaparecen en el
recálculo si las listas de Q-Feeds dejan de estar vigentes. Excepciones y frenos se aplican igual.
La lista preventiva (Q-Feeds entera, con su propia URL y regla) y los dominios para el DNS están en
`qfeeds_distribution`. Cada entrada guarda en `sources` las fuentes que la justifican (medición por fuente).
"""
import hashlib
import hmac
import ipaddress
import secrets
from datetime import timedelta

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.db import transaction
from django.db.models import Count, F, Q
from django.db.models.functions import TruncDate
from django.http import Http404, HttpResponse, HttpResponseForbidden
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_GET, require_http_methods

from .integration_settings import value as integration_value
from .models import BlocklistFeed, ChangePlan, Client, Device, IpReputation, ManualBlock, SecurityEvidence, WorkerState
from .qfeeds_distribution import PREVENTIVE_LIMIT as PREVENTIVE_LIMIT_VIEW, TEMPLATES as QFEEDS_TEMPLATES
from .reputation import TTL, protected_addresses
from .security import audit, decrypt, encrypt, mfa_redirect

WINDOW = timedelta(days=7)
LISTS_FRESH = timedelta(hours=24)
FEED_MAX_AGE = timedelta(hours=24)  # una lista sin recalcular más tiempo se sirve vacía (estado seguro)
FETCH_STALE = timedelta(hours=2)
MAX_ALLOWLIST = 200
TEMPLATE = 'crowdsec'
TEMPLATE_OUT = 'crowdsec_out'
TEMPLATES = (TEMPLATE, TEMPLATE_OUT)
ALL_TEMPLATES = TEMPLATES + QFEEDS_TEMPLATES  # todas las reglas del SOC que usan una tabla por URL
SERVE_ROUTES = {'in': 'blocklist_serve', 'out': 'blocklist_serve_out', 'preventive': 'blocklist_serve_qfeeds',
                'dns': 'blocklist_serve_dns'}
TITLE_OUT = 'Bloqueo de salida (C2) del SOC'
C2_MIN_DAYS = 2      # un destino visto un solo día en un solo cliente puede ser un falso positivo de firma
C2_MIN_CLIENTS = 2
MANUAL_MAX_DAYS = 90
MANUAL_LIMIT = 500  # bloqueos manuales vigentes por alcance
MIN_PREFIX = {4: 24, 6: 48}  # una red más amplia bloquearía a demasiada gente por error
REPEAT_MIN_EVENTS = 5  # detecciones de una misma IP contra un cliente en 7 días…
REPEAT_MIN_DAYS = 2    # …y en días distintos: un pico de un solo día puede ser un error de firma
SOC_STATE = 'soc-detections'
SOC_STALE = timedelta(hours=1)  # si el motor no responde, la última lectura vale una hora
SOC_LIMIT = 5000
TITLE = 'Bloqueo CrowdSec del SOC'
VERSION = '1.1'  # 1.1: tabla por URL cada ~15 min (antes ~1 h); ver core/template_updates.py
URL_UPDATEFREQ = '0.01'  # días: ~14 minutos


def qfeeds_configured():
    """Q-Feeds está configurado en el SOC (lo indica su trabajo; la clave no la lee la web)."""
    from .threat_intel import details
    return bool(details().get('configured'))


def _qfeeds_reason(categories):
    return 'Q-Feeds' + (': ' + ', '.join(categories[:3]) if categories else '')


def qfeeds_sources(now):
    """IPs que atacaron a algún cliente (7 días) y están en las listas vigentes de Q-Feeds: {ip: categorías}.

    Se apoya en las coincidencias del trabajo «Inteligencia Q-Feeds», que solo existen con listas vigentes.
    El ruido de fondo y los posibles falsos positivos de la CTI se descartan igual que en el resto.
    """
    from .models import ThreatIntelMatch
    result = {}
    for ip, categories in ThreatIntelMatch._base_manager.filter(role='source').values_list('ip', 'categories'):
        result.setdefault(ip, [])
        result[ip] = sorted(set(result[ip]) | set(categories or []))
    noisy = set()
    ips = sorted(result)
    for start in range(0, len(ips), 1000):
        noisy |= {ip for ip, noise, fps in IpReputation.objects.filter(ip__in=ips[start:start + 1000], cti_found=True)
                  .values_list('ip', 'background_noise', 'false_positives') if noise == 'high' or fps}
    return {ip: cats for ip, cats in result.items() if ip not in noisy}


def qfeeds_destinations():
    """Destinos de Q-Feeds a los que han conectado equipos de clientes (7 días), sin los revisados «Sin riesgo».

    Un destino descartado para cualquier cliente no entra en la lista de nadie: suele ser un servicio compartido.
    """
    from .models import ThreatIntelMatch, ThreatIntelReview
    dismissed = set(ThreatIntelReview._base_manager.filter(decision='dismissed').values_list('ip', flat=True))
    result = {}
    for ip, client_id, events, allowed, categories in ThreatIntelMatch._base_manager.filter(role='destination').values_list(
            'ip', 'client_id', 'events', 'allowed', 'categories'):
        if ip in dismissed:
            continue
        row = result.setdefault(ip, {'clients': set(), 'events': 0, 'categories': set(), 'by_client': {}})
        row['clients'].add(client_id)
        row['events'] += events
        row['categories'] |= set(categories or [])
        row['by_client'][client_id] = (events, allowed)
    return {ip: {'clients': len(r['clients']), 'events': r['events'], 'categories': sorted(r['categories']),
                 'by_client': r['by_client']} for ip, r in result.items()}


def parse_allowlist(text):
    """Excepciones del cliente: IPs o redes CIDR, una por línea. ValueError si alguna no es válida."""
    networks = []
    for line in (text or '').splitlines():
        value = line.split('#', 1)[0].strip()
        if not value:
            continue
        try:
            networks.append(ipaddress.ip_network(value, strict=False))
        except ValueError:
            raise ValueError(f'Excepción no válida: {value[:60]}') from None
    if len(networks) > MAX_ALLOWLIST:
        raise ValueError(f'Como máximo {MAX_ALLOWLIST} excepciones.')
    return networks


def parse_manual(value):
    """Red de un bloqueo manual: pública y no más amplia que /24 (IPv4) o /48 (IPv6)."""
    try:
        network = ipaddress.ip_network((value or '').strip(), strict=False)
    except ValueError:
        raise ValueError('Indica una IP o una red CIDR válida.') from None
    if not network.is_global:
        raise ValueError('Solo se pueden bloquear direcciones públicas.')
    if network.prefixlen < MIN_PREFIX[network.version]:
        raise ValueError(f'Red demasiado amplia: como máximo /{MIN_PREFIX[4]} en IPv4 y /{MIN_PREFIX[6]} en IPv6.')
    return network


def _label(network):
    """IP sola si es una dirección; CIDR si es una red. Es lo que descarga el firewall."""
    return str(network.network_address) if network.num_addresses == 1 else str(network)


def conflict(network, allow, protected):
    """Motivo por el que no se puede bloquear esa red; '' si se puede."""
    if any(network.version == item.version and network.overlaps(item) for item in allow):
        return 'coincide con una excepción del cliente'
    if any(network.version == item.version and network.overlaps(item) for item in getattr(protected, 'networks', [])):
        return 'coincide con una excepción de un cliente'
    if network.num_addresses == 1:
        if str(network.network_address) in protected:
            return 'es una IP de un cliente o del SOC'
    elif any(address.version == network.version and address in network
             for address in (ipaddress.ip_address(ip) for ip in protected)):
        return 'contiene una IP de un cliente o del SOC'
    return ''


def active_manual(client, now, direction=None):
    """Bloqueos manuales vigentes que afectan a un cliente: los suyos y los de todos los clientes.

    `direction` 'in' o 'out' filtra los que aplican a esa lista ('both' aplica a las dos).
    """
    rows = ManualBlock._base_manager.filter(Q(client=client) | Q(client=None), revoked_at=None, expires_at__gt=now)
    if direction:
        rows = rows.filter(direction__in=(direction, 'both'))
    return rows.order_by('created_at', 'pk')


def manual_entries(feed, now, allow, protected, direction):
    """Entradas de los bloqueos manuales de una dirección y las redes que cubren."""
    manual, covered = [], []
    for block in active_manual(feed.client, now, direction):
        network = ipaddress.ip_network(block.network, strict=False)
        if conflict(network, allow, protected) or any(network.subnet_of(n) for n in covered if n.version == network.version):
            continue
        covered.append(network)
        manual.append({'ip': _label(network), 'reasons': ['Bloqueo manual: ' + block.reason[:80]], 'manual': block.pk,
                       'sources': ['manual'],
                       'scope': 'todos' if block.client_id is None else 'cliente', 'until': block.expires_at.isoformat(),
                       'clients': 0, 'events': 0, 'here': 0, 'here_allowed': 0})
    return manual, covered


def c2_destinations(now):
    """Destinos externos de detecciones salientes de malware o control remoto (7 días), con su recurrencia.

    Solo datos del propio SOC: no se consulta a terceros por destinos de conexiones salientes.
    """
    rows = (SecurityEvidence._base_manager.filter(observed_at__gte=now - WINDOW, client_scope_id__isnull=False,
                                                  destination_ip__isnull=False, geography__direction='outbound',
                                                  interpretation__event_family='malware')
            .values('destination_ip')
            .annotate(events=Count('uid'), days=Count(TruncDate('observed_at'), distinct=True),
                      clients=Count('client_scope_id', distinct=True)))
    result = {}
    for row in rows.order_by().iterator(chunk_size=1000):
        if row['days'] >= C2_MIN_DAYS or row['clients'] >= C2_MIN_CLIENTS:
            result[row['destination_ip']] = row
    return result


def build_outbound(feed, c2, protected, now, qfeeds=None):
    """Lista de salida de un cliente: bloqueos manuales de salida y, si se activa, destinos C2 recurrentes
    y destinos de Q-Feeds (plan C)."""
    allow = parse_allowlist(feed.allowlist)
    manual, covered = manual_entries(feed, now, allow, protected, 'out')
    automatic = []
    if feed.include_c2_detections:
        for ip, row in c2.items():
            address = ipaddress.ip_address(ip)
            if not address.is_global or conflict(ipaddress.ip_network(ip), allow, protected) or any(
                    address.version == n.version and address in n for n in covered):
                continue
            automatic.append({'ip': ip, 'reasons': [f'Destino C2/malware: {row["events"]} detecciones en {row["days"]} días'],
                              'c2': True, 'sources': ['soc'], 'clients': row['clients'], 'events': row['events'], 'here': 0, 'here_allowed': 0})
    if feed.include_qfeeds_c2 and qfeeds:
        known = {e['ip']: e for e in automatic}
        for ip, row in qfeeds.items():
            reason = _qfeeds_reason(row['categories']) + f' (destino de {row["clients"]} cliente{"s" if row["clients"] != 1 else ""})'
            if ip in known:
                known[ip]['reasons'].append(reason)
                known[ip]['sources'] = sorted(set(known[ip]['sources']) | {'qfeeds'})
                continue
            address = ipaddress.ip_address(ip)
            if not address.is_global or conflict(ipaddress.ip_network(ip), allow, protected) or any(
                    address.version == n.version and address in n for n in covered):
                continue
            here = row.get('by_client', {}).get(feed.client_id, (0, 0))
            automatic.append({'ip': ip, 'reasons': [reason], 'qfeeds_only': True, 'sources': ['qfeeds'], 'clients': row['clients'],
                              'events': row['events'], 'here': here[0], 'here_allowed': here[1]})
    automatic.sort(key=lambda e: (-e['clients'], -e['events'], e['ip']))
    return manual + automatic[:feed.max_entries]


def soc_detections(now):
    """{IP o red: escenario} detectados por el motor CrowdSec del propio SOC (origen `crowdsec`).

    Si el motor no responde, se usa la última lectura correcta durante una hora; después no se
    incluye nada (estado seguro: dejar de bloquear antes que bloquear con datos viejos).
    """
    from django.utils.dateparse import parse_datetime
    from .reputation import EngineUnavailable, KeyRejected, _read, lapi_url
    from urllib import error as urlerror, parse as urlparse, request as urlrequest
    state = WorkerState.objects.filter(name=SOC_STATE).first()
    previous = state.details if state else {}
    key = integration_value('SOC_PORTAL_CROWDSEC_LAPI_KEY', '').strip()
    items, error = None, ''
    if not key:
        error = 'Falta SOC_PORTAL_CROWDSEC_LAPI_KEY: no se pueden leer las detecciones del motor del SOC.'
    else:
        try:
            req = urlrequest.Request(lapi_url() + '/v1/decisions?' + urlparse.urlencode({'origins': 'crowdsec'}),
                                     headers={'X-Api-Key': key, 'User-Agent': 'ib-red-SOC/1'})
            try:
                data = _read(req, 'LAPI')
            except urlerror.HTTPError as exc:
                raise KeyRejected() if exc.code in (401, 403) else exc
            except (urlerror.URLError, ConnectionError, TimeoutError):
                raise EngineUnavailable() from None
            if data is not None and not isinstance(data, list):
                raise ValueError('Respuesta no válida')
            items = {}
            for decision in (data or [])[:SOC_LIMIT]:
                if not isinstance(decision, dict) or str(decision.get('type', 'ban')).lower() != 'ban':
                    continue
                try:
                    network = ipaddress.ip_network(str(decision.get('value', '')), strict=False)
                except ValueError:
                    continue
                if network.is_global and network.prefixlen >= MIN_PREFIX[network.version]:
                    items[_label(network)] = str(decision.get('scenario') or 'detección local')[:120]
        except KeyRejected:
            error = 'El motor CrowdSec del SOC rechazó la clave.'
        except (EngineUnavailable, ValueError, OSError):
            error = 'El motor CrowdSec del SOC no responde.'
    if items is None:
        at = parse_datetime(previous.get('at') or '')
        items = previous.get('items', {}) if at and now - at <= SOC_STALE else {}
        details = {**previous, 'error': error}
    else:
        details = {'at': now.isoformat(), 'items': items, 'error': ''}
    with transaction.atomic():
        WorkerState.reserve(SOC_STATE)
        WorkerState.objects.filter(name=SOC_STATE).update(details=details)
    return items


REPUTATION_FRESH = timedelta(hours=2)  # el trabajo es horario: un cálculo más viejo no es motivo para bloquear


def soc_reputation_sources(now):
    """{IP: (nivel, clientes atacados)} con reputación propia bloqueable («Confirmada» o «Propia») y recalculada hace
    menos de 2 horas. Si el trabajo «Reputación propia del SOC» deja de funcionar, no entra nada (estado seguro)."""
    from .models import SocReputation
    from .soc_reputation import BLOCKABLE
    rows = SocReputation.objects.filter(level__in=BLOCKABLE, updated_at__gte=now - REPUTATION_FRESH)
    return {ip: (level, clients) for ip, level, clients in rows.values_list('ip', 'level', 'clients')}


def qualifying(now, any_qfeeds=False):
    """IPs con motivo vigente para bloquear y su motivo. La reputación sola no basta: ver `build`.

    Con `any_qfeeds` (algún cliente usa Q-Feeds) se añaden los atacantes que figuran en sus listas.
    """
    rows = IpReputation.objects.filter(
        Q(listed=True, lists_checked_at__gte=now - LISTS_FRESH) |
        Q(cti_found=True, reputation='malicious', cti_checked_at__gte=now - TTL))
    result = {}
    for row in rows.iterator(chunk_size=1000):
        if row.cti_found and (row.background_noise == 'high' or row.false_positives):
            continue  # Ruido de fondo de Internet o posible falso positivo: nunca se bloquea.
        # Cada fuente cuenta solo con su dato vigente: un dato caducado no es motivo para bloquear.
        listed = bool(row.listed and row.lists_checked_at and row.lists_checked_at >= now - LISTS_FRESH)
        malicious = bool(row.cti_found and row.reputation == 'malicious' and row.cti_checked_at
                         and row.cti_checked_at >= now - TTL)
        reasons = list(row.list_origins or ['Lista CrowdSec']) if listed else []
        if malicious:
            reasons.append('CTI: maliciosa')
        if reasons:
            result[row.ip] = {'reasons': reasons[:4], 'listed': listed, 'cti': malicious}
    if any_qfeeds:
        for ip, categories in qfeeds_sources(now).items():
            info = result.setdefault(ip, {'reasons': [], 'listed': False, 'cti': False})
            info.update(qfeeds=True, qfeeds_reason=_qfeeds_reason(categories))
    return result


def activity(ips, now):
    """Detecciones de los últimos 7 días de esas IPs, por cliente (propietario histórico)."""
    stats = {}
    wanted = sorted(ips)
    for start in range(0, len(wanted), 1000):
        rows = (SecurityEvidence._base_manager.filter(observed_at__gte=now - WINDOW, source_ip__in=wanted[start:start + 1000],
                                                      client_scope_id__isnull=False)
                .values('source_ip', 'client_scope_id')
                .annotate(count=Count('uid'), allowed=Count('uid', filter=Q(action='allowed'))))
        for row in rows.order_by():
            item = stats.setdefault(row['source_ip'], {'count': 0, 'clients': {}})
            item['count'] += row['count']
            item['clients'][row['client_scope_id']] = (row['count'], row['allowed'])
    return stats


def repeat_attackers(now, client_ids):
    """Por cliente, IPs que le atacan repetidamente aunque CrowdSec no las conozca: {cliente: {ip: (eventos, días, permitidas)}}.

    Solo cuenta lo que llega de su propio firewall (propietario histórico), en 7 días, con un
    mínimo de detecciones y de días distintos. El ruido de fondo y los posibles falsos positivos
    de la CTI se descartan igual que en el resto de la lista.
    """
    result = {}
    if not client_ids:
        return result
    rows = (SecurityEvidence._base_manager
            .filter(observed_at__gte=now - WINDOW, observed_at__lte=now, client_scope_id__in=client_ids,
                    client_scope_id=F('device__site__client_id'))
            .exclude(category='application_policy').exclude(source_ip=None)
            .values('client_scope_id', 'source_ip')
            .annotate(events=Count('uid'), days=Count(TruncDate('observed_at'), distinct=True),
                      allowed=Count('uid', filter=Q(action='allowed')))
            .filter(events__gte=REPEAT_MIN_EVENTS, days__gte=REPEAT_MIN_DAYS))
    noisy = set()
    for row in rows.order_by():
        result.setdefault(row['client_scope_id'], {})[row['source_ip']] = (row['events'], row['days'], row['allowed'])
    ips = {ip for items in result.values() for ip in items}
    for start in range(0, len(ips), 1000):
        chunk = sorted(ips)[start:start + 1000]
        # Filtrado en Python: la comparación exacta de JSON no es portable entre SQLite y PostgreSQL.
        noisy |= {ip for ip, noise, fps in IpReputation.objects.filter(ip__in=chunk, cti_found=True).values_list(
            'ip', 'background_noise', 'false_positives') if noise == 'high' or fps}
    for items in result.values():
        for ip in noisy & set(items):
            items.pop(ip)
    return result


def build(feed, candidates, stats, protected, now, soc=None, repeat=None, reputation=None):
    """Entradas de un cliente: primero los bloqueos manuales vigentes, después lo detectado por el
    propio SOC y lo que atacó a algún cliente (le atacaron a él, a más clientes, más veces), hasta el máximo."""
    allow = parse_allowlist(feed.allowlist)
    manual, covered = manual_entries(feed, now, allow, protected, 'in')

    def inside(ip):
        address = ipaddress.ip_address(ip)
        return any(address.version == n.version and address in n for n in covered)

    detected = []
    if feed.include_soc_detections:
        for value, scenario in sorted((soc or {}).items()):
            network = ipaddress.ip_network(value, strict=False)
            if conflict(network, allow, protected) or any(network.subnet_of(n) for n in covered if n.version == network.version):
                continue
            item = stats.get(value, {'count': 0, 'clients': {}})
            here = item['clients'].get(feed.client_id, (0, 0))
            detected.append({'ip': value, 'reasons': ['Detectado por el SOC: ' + scenario], 'soc': True, 'sources': ['soc'],
                             'clients': len(item['clients']), 'events': item['count'], 'here': here[0], 'here_allowed': here[1]})
    seen = {e['ip'] for e in detected}
    entries = []
    for ip, info in candidates.items():
        if ip in seen or inside(ip):
            continue
        via_crowdsec = (feed.include_lists and info['listed']) or (feed.include_cti and info['cti'])
        via_qfeeds = bool(feed.include_qfeeds and info.get('qfeeds'))
        if not via_crowdsec and not via_qfeeds:
            continue
        item = stats.get(ip)
        address = ipaddress.ip_address(ip)
        if not item or not address.is_global or ip in protected or any(address in network for network in allow):
            continue
        here = item['clients'].get(feed.client_id, (0, 0))
        reasons = (list(info['reasons']) if via_crowdsec else []) + ([info['qfeeds_reason']] if via_qfeeds else [])
        entry = {'ip': ip, 'reasons': reasons, 'clients': len(item['clients']), 'events': item['count'],
                 'here': here[0], 'here_allowed': here[1],
                 'sources': (['crowdsec'] if via_crowdsec else []) + (['qfeeds'] if via_qfeeds else [])}
        if via_qfeeds and not via_crowdsec:
            entry['qfeeds_only'] = True
        entries.append(entry)
    if feed.include_repeat_attackers:
        listed = {e['ip']: e for e in entries}
        for ip, (events, days, allowed) in sorted((repeat or {}).items()):
            reason = f'Ataques repetidos a este cliente: {events} detecciones en {days} días'
            if ip in listed:
                listed[ip]['reasons'] = listed[ip]['reasons'] + [reason]
                listed[ip]['sources'] = sorted(set(listed[ip]['sources']) | {'soc'})
                listed[ip].pop('qfeeds_only', None)  # también lo justifica el propio SOC
                continue
            try:
                address = ipaddress.ip_address(ip)
            except ValueError:
                continue
            if (ip in seen or inside(ip) or not address.is_global or ip in protected
                    or any(address.version == n.version and address in n for n in allow)):
                continue
            item = stats.get(ip, {'count': events, 'clients': {feed.client_id: (events, allowed)}})
            entries.append({'ip': ip, 'reasons': [reason], 'repeat': True, 'sources': ['soc'], 'clients': len(item['clients']),
                            'events': item['count'], 'here': events, 'here_allowed': allowed})
    if feed.include_soc_reputation:
        listed = {e['ip']: e for e in entries}
        for ip, (level, clients) in sorted((reputation or {}).items()):
            reason = (f'Reputación del SOC: ataca a {clients} clientes'
                      + (' (confirmada por CrowdSec o Q-Feeds)' if level == 'confirmed' else ''))
            if ip in listed:
                listed[ip]['reasons'] = listed[ip]['reasons'] + [reason]
                listed[ip]['sources'] = sorted(set(listed[ip]['sources']) | {'soc'})
                listed[ip].pop('qfeeds_only', None)  # también lo justifica el propio SOC
                continue
            try:
                address = ipaddress.ip_address(ip)
            except ValueError:
                continue
            if (ip in seen or inside(ip) or not address.is_global or ip in protected
                    or any(address.version == n.version and address in n for n in allow)):
                continue
            item = stats.get(ip, {'count': 0, 'clients': {}})
            here = item['clients'].get(feed.client_id, (0, 0))
            entries.append({'ip': ip, 'reasons': [reason], 'reputation': True, 'sources': ['soc'],
                            'clients': max(clients, len(item['clients'])), 'events': item['count'],
                            'here': here[0], 'here_allowed': here[1]})
    entries.sort(key=lambda e: (-e['here'], -e['clients'], -e['events'], e['ip']))
    # Los manuales no cuentan para el máximo: son decisiones explícitas y con caducidad.
    return manual + (detected + entries)[:feed.max_entries]


def observation(entries, now):
    """Qué habría bloqueado la lista: detecciones del propio cliente desde esas IPs en 7 días."""
    hits = [e for e in entries if e['here']]
    return {'at': now.isoformat(), 'ips': len(hits), 'events': sum(e['here'] for e in hits),
            'allowed': sum(e['here_allowed'] for e in hits), 'protective': sum(1 for e in entries if not e['here'])}


def refresh_feeds(now=None):
    """Trabajo `blocklists`: recalcula la lista de cada cliente con la lista activada."""
    now = now or timezone.now()
    feeds = list(BlocklistFeed.objects.filter(enabled=True, client__active=True))
    if not feeds:
        return 0
    candidates = qualifying(now, any(f.include_qfeeds for f in feeds))
    soc = soc_detections(now) if any(f.include_soc_detections for f in feeds) else {}
    c2 = c2_destinations(now) if any(f.outbound_enabled for f in feeds) else {}
    qfeeds = qfeeds_destinations() if any(f.outbound_enabled and f.include_qfeeds_c2 for f in feeds) else {}
    reputation = soc_reputation_sources(now) if any(f.include_soc_reputation for f in feeds) else {}
    stats = activity(set(candidates) | {ip for ip in soc if '/' not in ip} | set(reputation), now)
    protected = protected_addresses()
    repeat = repeat_attackers(now, [f.client_id for f in feeds if f.include_repeat_attackers])
    from .qfeeds_distribution import refresh_counts
    counts = refresh_counts(feeds)
    for feed in feeds:
        try:
            entries = build(feed, candidates, stats, protected, now, soc, repeat.get(feed.client_id), reputation)
            outbound = build_outbound(feed, c2, protected, now, qfeeds) if feed.outbound_enabled else []
        except ValueError:
            continue  # Excepciones no válidas: se conserva la última lista buena y se avisa en su página.
        before = {e['ip'] for e in feed.entries}
        after = {e['ip'] for e in entries}
        # Solo si la configuración no cambió mientras se calculaba; si cambió, se recalcula en la próxima pasada.
        if not BlocklistFeed.objects.filter(pk=feed.pk, updated_at=feed.updated_at).update(
                entries=entries, outbound_entries=outbound, generated_at=now, observation=observation(entries, now),
                preventive_count=counts[feed.pk][0], dns_count=counts[feed.pk][1]):
            continue
        if before != after:
            audit('blocklist.generated', feed.client, {'count': len(after),
                                                       'status': f'+{len(after - before)} -{len(before - after)}'})
    return len(feeds)


def _hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


def rotate_token(feed):
    token = secrets.token_urlsafe(32)
    if feed.token_hash:
        feed.previous_token_hash, feed.token_rotated_at, feed.previous_token_fetch_at = feed.token_hash, timezone.now(), None
    feed.token_hash, feed.encrypted_token = _hash(token), encrypt(token)
    feed.save(update_fields=['token_hash', 'encrypted_token', 'previous_token_hash', 'token_rotated_at',
                             'previous_token_fetch_at', 'updated_at'])
    return token


def servable(feed, now=None, outbound=False):
    """IPs que se sirven ahora: vacía si está desactivada, detenida o sin recalcular; sin excepciones ni protegidas.

    Las excepciones y las IPs protegidas se vuelven a aplicar al servir: un cambio del operador
    surte efecto en la siguiente descarga aunque la lista aún no se haya recalculado.
    """
    now = now or timezone.now()
    if not (feed.enabled and not feed.stopped and feed.client.active and feed.generated_at
            and now - feed.generated_at <= FEED_MAX_AGE) or (outbound and not feed.outbound_enabled):
        return []
    try:
        allow = parse_allowlist(feed.allowlist)
    except ValueError:
        allow = []  # La lista guardada ya se calculó con las últimas excepciones válidas.
    protected = protected_addresses()
    stamp = now.isoformat()
    result = []
    for entry in (feed.outbound_entries if outbound else feed.entries):
        if entry.get('until') and entry['until'] <= stamp:
            continue  # Bloqueo manual caducado desde el último recálculo.
        if entry.get('qfeeds_only') and not (feed.include_qfeeds_c2 if outbound else feed.include_qfeeds):
            continue  # Opción desactivada: lo que solo viene de Q-Feeds deja de servirse ya, sin esperar al recálculo.
        if not conflict(ipaddress.ip_network(entry['ip'], strict=False), allow, protected):
            result.append(entry['ip'])
    return result


def feed_url(feed, outbound=False, kind=None):
    """URL completa con el token, para el firewall. Solo se construye para quien gestiona conexiones.

    `kind`: 'in' (lista de entrada), 'out' (salida C2), 'preventive' (Q-Feeds preventiva) o 'dns' (dominios).
    """
    from .invitations import installation_origin as origin
    if not feed.encrypted_token:
        return ''
    kind = kind or ('out' if outbound else 'in')
    return origin() + reverse(SERVE_ROUTES[kind], args=[feed.client_id, decrypt(feed.encrypted_token)])


FETCH_SOURCES_PER_LIST = 10


def record_source(feed, kind, request):
    """Anota desde qué IP se descarga cada lista (las 10 más recientes): sirve para comprobar el modo guiado.

    Es la IP pública del firewall del cliente, dato del propio cliente; solo lo ve el SOC.
    """
    from .security import client_ip
    sources = {k: dict(v) for k, v in (feed.fetch_sources or {}).items() if isinstance(v, dict)}
    ip = client_ip(request)
    if not ip:
        return sources
    items = sources.setdefault(kind, {})
    items[ip] = timezone.now().isoformat()
    sources[kind] = dict(sorted(items.items(), key=lambda item: item[1], reverse=True)[:FETCH_SOURCES_PER_LIST])
    return sources


FETCH_LABELS = {'in': 'Lista de entrada', 'out': 'Lista de salida (C2)', 'preventive': 'Lista preventiva', 'dns': 'Dominios'}


def device_addresses(client):
    """{IP: [equipos]} con las IP conocidas de los equipos del cliente: origen de sus registros, gestión y canal seguro."""
    from .models import ExportConfiguration, SecureLogChannel
    result = {}

    def add(value, name):
        try:
            result.setdefault(str(ipaddress.ip_address((value or '').strip())), set()).add(name)
        except ValueError:
            pass
    for device in Device.objects.filter(site__client=client, active=True):
        add(device.management_address, device.name)
    for ip, name in ExportConfiguration._base_manager.filter(device__site__client=client).values_list('source_ip', 'device__name'):
        add(ip, name)
    for ip, name in SecureLogChannel._base_manager.filter(device__site__client=client).values_list('last_transport_ip', 'device__name'):
        add(ip, name)
    return {ip: sorted(names) for ip, names in result.items()}


def fetch_rows(feed):
    """Descargas por lista e IP, con el equipo del cliente al que corresponde esa IP (si se conoce)."""
    from django.utils.dateparse import parse_datetime
    known = device_addresses(feed.client)
    rows = []
    for kind, label in FETCH_LABELS.items():
        for ip, at in sorted((feed.fetch_sources or {}).get(kind, {}).items(), key=lambda item: item[1], reverse=True):
            rows.append({'kind': kind, 'label': label, 'ip': ip, 'at': parse_datetime(at), 'devices': known.get(ip, [])})
    return rows


FETCH_FIELDS = {'in': 'last_fetch_at', 'out': 'last_fetch_at', 'preventive': 'preventive_fetch_at', 'dns': 'dns_fetch_at'}


@never_cache
@require_GET
def serve(request, client_pk, token, outbound=False, kind=None):
    """Descarga del firewall: una IP (o un dominio) por línea. Vacía si la lista está desactivada o detenida.

    La lista de salida, la preventiva de Q-Feeds y la de dominios usan el mismo token y el mismo freno de emergencia.
    """
    from .qfeeds_distribution import servable_dns, servable_preventive
    kind = kind or ('out' if outbound else 'in')
    feed = BlocklistFeed._base_manager.filter(client_id=client_pk).select_related('client').first()
    digest = _hash(token)
    if feed and feed.previous_token_hash and hmac.compare_digest(feed.previous_token_hash, digest):
        # URL anterior a una rotación: lista vacía, para que ese firewall deje de bloquear y se vea en la página.
        BlocklistFeed._base_manager.filter(pk=feed.pk).update(previous_token_fetch_at=timezone.now())
        body = ''
    elif not feed or not feed.token_hash or not hmac.compare_digest(feed.token_hash, digest):
        raise Http404
    else:
        BlocklistFeed._base_manager.filter(pk=feed.pk).update(**{FETCH_FIELDS[kind]: timezone.now(),
                                                                  'fetch_sources': record_source(feed, kind, request)})
        if kind == 'preventive':
            values = servable_preventive(feed)
        elif kind == 'dns':
            values = servable_dns(feed)
        else:
            values = servable(feed, outbound=kind == 'out')
        body = ''.join(value + '\n' for value in values)
    response = HttpResponse(body, content_type='text/plain; charset=utf-8')
    response['X-Content-Type-Options'] = 'nosniff'
    return response


@never_cache
@require_GET
def serve_outbound(request, client_pk, token):
    return serve(request, client_pk, token, kind='out')


@never_cache
@require_GET
def serve_preventive(request, client_pk, token):
    return serve(request, client_pk, token, kind='preventive')


@never_cache
@require_GET
def serve_dns(request, client_pk, token):
    return serve(request, client_pk, token, kind='dns')


def plan_kind(plan):
    """Lista que descarga la tabla de una regla del SOC: 'in', 'out' o 'preventive'."""
    if plan.template == TEMPLATE_OUT:
        return 'out'
    return 'preventive' if plan.template in QFEEDS_TEMPLATES else 'in'


def alias_name(plan):
    if plan.template == TEMPLATE_OUT:
        return f'SOC_C2_{plan.pk}'
    if plan.template in QFEEDS_TEMPLATES:
        return f'SOC_QFEEDS_{plan.pk}'
    return f'SOC_CROWDSEC_{plan.pk}'


def plan_preview(device):
    """Vista previa de la plantilla: tabla de IPs descargada del SOC y regla de bloqueo de entrada en WAN."""
    return {'profile': TITLE, 'version': VERSION, 'networks': [], 'interface': 'wan',
            'alias': {'type': 'urltable', 'updatefreq': URL_UPDATEFREQ, 'description': 'Lista de bloqueo del SOC (CrowdSec)'},
            'rules': [{'enabled': '0', 'sequence': '1', 'action': 'block', 'quick': '1', 'interface': 'wan',
                       'direction': 'in', 'ipprotocol': 'inet46', 'protocol': 'any', 'source_net': 'Lista del SOC',
                       'destination_net': 'any', 'destination_port': '', 'log': '1'}],
            'checks': ['Revisar en «Listas de bloqueo» la observación: qué habría bloqueado y si incluye algún proveedor o socio.',
                       'Completar las excepciones del cliente (oficinas remotas, proveedores, servicios en la nube) antes de activar.',
                       'La regla bloquea conexiones entrantes en WAN desde las IPs de la lista; no afecta al tráfico saliente.',
                       'El firewall debe poder descargar la URL del SOC por HTTPS; la tabla se actualiza aproximadamente cada 15 minutos.',
                       'Freno de emergencia: detener la lista en el SOC vacía la tabla en la siguiente descarga; revertir la regla la retira.'],
            'zenarmor': [], 'suricata': []}


def plan_preview_outbound(device):
    """Plantilla de salida: tabla de destinos del SOC y regla que bloquea conexiones salientes hacia ellos."""
    return {'profile': TITLE_OUT, 'version': VERSION, 'networks': [], 'interface': 'wan',
            'alias': {'type': 'urltable', 'updatefreq': URL_UPDATEFREQ, 'description': 'Lista de salida del SOC (C2)'},
            'rules': [{'enabled': '0', 'sequence': '1', 'action': 'block', 'quick': '1', 'interface': 'wan',
                       'direction': 'out', 'ipprotocol': 'inet46', 'protocol': 'any', 'source_net': 'any',
                       'destination_net': 'Lista de salida del SOC', 'destination_port': '', 'log': '1'}],
            'checks': ['Revisar en la lista de salida cada destino: un servidor compartido (CDN, nube) puede alojar también servicios legítimos.',
                       'Añadir a las excepciones del cliente los proveedores, servicios en la nube y socios imprescindibles.',
                       'La regla bloquea conexiones salientes por WAN hacia las IPs de la lista, desde cualquier red interna.',
                       'Un equipo que intente conectar con un destino bloqueado puede estar infectado: revisar la detección asociada.',
                       'Freno de emergencia: detener la lista en el SOC vacía también la tabla de salida; revertir la regla la retira.'],
            'zenarmor': [], 'suricata': []}


def _unifi_devices(client):
    return Device.objects.filter(site__client=client, active=True, vendor=Device.Vendor.UNIFI,
                                 unifi_cloud__isnull=False).exclude(unifi_cloud__remote_host_id='').select_related('site')


def sync_unifi(client):
    """Escribe ya las listas UniFi de un cliente (freno de emergencia, vincular, desvincular)."""
    from .models import UnifiBlocklistBinding
    from .unifi_blocklist import sync
    for binding in UnifiBlocklistBinding._base_manager.filter(device__site__client=client).select_related('device__site',
                                                                                                          'device__unifi_cloud'):
        sync(binding, force=True)


def _posted_pk(request, name):
    """Identificador numérico de un formulario; 0 (no encontrado, 404) si no lo es. Antes daba un error 500."""
    from .request_values import posted_id
    return posted_id(request, name)


def unifi_action(request, client, feed, action):
    """Buscar listas «SOC…» en la consola, vincular una o dejar de gestionarla. None = volver a pintar la página."""
    from .models import UnifiBlocklistBinding
    from .unifi_blocklist import candidates, create_list, create_policies, delete_policies, move_first, set_policies, sync
    from .unifi_cloud import UnifiCloudError
    if action == 'unifi_policy_first':
        binding = get_object_or_404(UnifiBlocklistBinding.objects.filter(device__site__client=client).exclude(policies=[]),
                                    pk=_posted_pk(request, 'binding'))
        try:
            moved = move_first(binding)
        except UnifiCloudError as exc:
            messages.error(request, f'No se pudo cambiar el orden en UniFi: {exc}')
            return redirect('blocklist_detail', client_pk=client.pk)
        audit('blocklist.unifi_policy_first', client, {'status': binding.direction, 'count': moved})
        messages.success(request, 'Las políticas del SOC ya son las primeras de su cruce de zonas.' if moved else
                         'Las políticas del SOC ya estaban las primeras; no se ha cambiado nada.')
        return redirect('blocklist_detail', client_pk=client.pk)
    if action in ('unifi_policy_enable', 'unifi_policy_disable'):
        binding = get_object_or_404(UnifiBlocklistBinding.objects.filter(device__site__client=client).exclude(policies=[]),
                                    pk=_posted_pk(request, 'binding'))
        enabled = action == 'unifi_policy_enable'
        try:
            set_policies(binding, enabled)
        except UnifiCloudError as exc:
            messages.error(request, f'No se pudo cambiar la política en UniFi: {exc}')
            return redirect('blocklist_detail', client_pk=client.pk)
        UnifiBlocklistBinding.objects.filter(pk=binding.pk).update(policies_enabled=enabled,
                                                                    policies_enabled_at=timezone.now() if enabled else None)
        if enabled:
            from .unifi_blocklist import store_efficacy
            binding.refresh_from_db()
            store_efficacy(binding)
        audit('blocklist.unifi_policy_' + ('enable' if enabled else 'disable'), client, {'status': binding.direction})
        messages.success(request, 'Política de bloqueo activada en UniFi.' if enabled else
                         'Política de bloqueo desactivada en UniFi: deja de bloquear al momento.')
        return redirect('blocklist_detail', client_pk=client.pk)
    if action == 'unifi_unbind':
        binding = get_object_or_404(UnifiBlocklistBinding.objects.filter(device__site__client=client),
                                    pk=_posted_pk(request, 'binding'))
        # Primero se retiran las políticas que creó el SOC; después se vacía la lista: una lista
        # abandonada seguiría bloqueando sin control.
        try:
            delete_policies(binding)
        except UnifiCloudError as exc:
            messages.error(request, f'No se pudieron retirar las políticas del SOC en UniFi: {exc}')
            return redirect('blocklist_detail', client_pk=client.pk)
        UnifiBlocklistBinding.objects.filter(pk=binding.pk).update(enabled=False, policies=[], policies_enabled=False)
        binding.refresh_from_db()
        if not sync(binding, force=True):
            messages.error(request, 'No se pudo vaciar la lista en UniFi; sigue vinculada y desactivada. Revisa el error.')
            return redirect('blocklist_detail', client_pk=client.pk)
        audit('blocklist.unifi_unbind', client, {'status': binding.direction})
        binding.delete()
        messages.success(request, 'Políticas del SOC retiradas y lista de UniFi vaciada y desvinculada.')
        return redirect('blocklist_detail', client_pk=client.pk)
    device = get_object_or_404(_unifi_devices(client), pk=_posted_pk(request, 'device'))
    direction = request.POST.get('direction', 'in')
    if direction not in ('in', 'out', 'qfeeds', 'qout', 'dns'):
        raise Http404
    if direction == 'dns':
        return unifi_create_domains(request, client, feed, device) if action == 'unifi_create' else _unifi_dns_only(request)
    if direction == 'out' and action == 'unifi_create' and not feed.outbound_enabled:
        request.unifi_error = 'Activa primero la lista de salida (C2) de este cliente.'
        return None
    if direction in ('qfeeds', 'qout') and action != 'unifi_lists' and not feed.qfeeds_preventive:
        request.unifi_error = 'Activa primero la lista preventiva de Q-Feeds de este cliente.'
        return None
    try:
        if action == 'unifi_create':
            created = create_list(device, direction)
            audit('blocklist.unifi_create', client, {'status': direction})
            found = [created]
        else:
            found = candidates(device)
    except UnifiCloudError as exc:
        request.unifi_error = str(exc)
        return None
    if action == 'unifi_lists':
        request.unifi_candidates, request.unifi_device = found, device
        return None
    chosen = found[0] if action == 'unifi_create' else next((c for c in found if c['id'] == request.POST.get('list_id')), None)
    if not chosen:
        raise Http404
    if not chosen['format']:
        request.unifi_error = ('La lista no tiene una IP de prueba con formato reconocible. Añade una IP en UniFi '
                               'para que el SOC aprenda el formato y vuelve a intentarlo.')
        return None
    if direction == 'out' and not feed.outbound_enabled:
        request.unifi_error = 'Activa primero la lista de salida (C2) de este cliente.'
        return None
    current = UnifiBlocklistBinding.objects.filter(list_id=chosen['id']).first()
    if current and not (action == 'unifi_create' and current.device_id == device.pk and current.direction == direction):
        request.unifi_error = 'Esa lista de UniFi ya está vinculada.'
        return None
    binding = current or UnifiBlocklistBinding.objects.update_or_create(device=device, direction=direction, defaults={
        'site_id': chosen['site'], 'list_id': chosen['id'], 'list_name': chosen['name'], 'item_format': chosen['format'],
        'enabled': True, 'pushed_fingerprint': '', 'error': ''})[0]
    if not current:
        audit('blocklist.unifi_bind', client, {'status': direction})
    if not sync(binding, force=True):
        messages.error(request, 'Lista vinculada, pero la escritura falló. Revisa el error en esta página.')
        return redirect('blocklist_detail', client_pk=client.pk)
    if action != 'unifi_create':
        messages.success(request, f'Lista «{chosen["name"]}» vinculada y actualizada en UniFi. Comprueba en UniFi que la '
                                  'política de bloqueo que la usa está activa.')
        return redirect('blocklist_detail', client_pk=client.pk)
    # «Crear lista y política»: las políticas nacen desactivadas; activarlas es otro paso con MFA.
    try:
        created = binding.policies or create_policies(binding)
    except UnifiCloudError as exc:
        messages.error(request, f'Lista creada y actualizada, pero no se pudo crear la política en UniFi: {exc}')
        return redirect('blocklist_detail', client_pk=client.pk)
    UnifiBlocklistBinding.objects.filter(pk=binding.pk).update(policies=created)
    audit('blocklist.unifi_policy_create', client, {'status': direction, 'count': len(created)})
    messages.success(request, f'Lista «{chosen["name"]}» creada con las IPs del SOC y {len(created)} política(s) de bloqueo '
                              'creadas DESACTIVADAS en UniFi. Revisa el orden de las políticas en UniFi y pulsa «Activar».')
    return redirect('blocklist_detail', client_pk=client.pk)


def _unifi_dns_only(request):
    request.unifi_error = 'Los dominios no van en una lista de UniFi sino en la política del SOC: usa «Crear lista y política».'
    return None


def unifi_create_domains(request, client, feed, device):
    """Dominios de Q-Feeds en UniFi: una política de bloqueo por dominios del SOC, creada DESACTIVADA.

    UniFi no tiene listas de dominios: los dominios van dentro de la política (filtro de destino DOMAINS).
    El trabajo de las listas UniFi los mantiene al día como el resto.
    """
    from .models import UnifiBlocklistBinding
    from .unifi_blocklist import DNS, NAMES, create_policies, default_site, sync
    from .unifi_cloud import UnifiCloudError, decrypt_api_key
    if not feed.qfeeds_dns:
        request.unifi_error = 'Activa primero los dominios de Q-Feeds para el DNS de este cliente.'
        return None
    binding = UnifiBlocklistBinding.objects.filter(device=device, direction=DNS).first()
    try:
        if not binding:
            connection = device.unifi_cloud
            site = default_site(decrypt_api_key(connection.encrypted_api_key), connection.remote_host_id)
            binding = UnifiBlocklistBinding.objects.create(device=device, direction=DNS, site_id=site, list_id='',
                                                           list_name=NAMES[DNS], item_format='domains', enabled=True)
            audit('blocklist.unifi_create', client, {'status': DNS})
        created = binding.policies or create_policies(binding)
    except UnifiCloudError as exc:
        request.unifi_error = f'No se pudo crear la política de dominios en UniFi: {exc}'
        return None
    UnifiBlocklistBinding.objects.filter(pk=binding.pk).update(policies=created)
    binding.refresh_from_db()
    audit('blocklist.unifi_policy_create', client, {'status': DNS, 'count': len(created)})
    if not sync(binding, force=True):
        messages.error(request, 'Política creada, pero la escritura de los dominios falló. Revisa el error en esta página.')
        return redirect('blocklist_detail', client_pk=client.pk)
    binding.refresh_from_db()
    messages.success(request, f'Política de bloqueo por dominios creada DESACTIVADA en UniFi con {binding.pushed_count} dominios. '
                              'Revisa su orden en UniFi y pulsa «Activar».')
    return redirect('blocklist_detail', client_pk=client.pk)


def _devices(client):
    return Device.objects.filter(site__client=client, active=True, vendor=Device.Vendor.OPNSENSE,
                                 management_method='api').select_related('site')


def exclude_entry(request, client, feed):
    """Añade a las excepciones del cliente una IP que está ahora en su lista (revisión del piloto). Devuelve un error o ''."""
    value = request.POST.get('ip', '').strip()
    current = {e['ip'] for e in feed.entries} | {e['ip'] for e in feed.outbound_entries}
    if value not in current:
        return 'Esa IP ya no está en la lista del cliente.'
    allowlist = feed.allowlist.strip()
    try:
        networks = parse_allowlist(allowlist)
    except ValueError as exc:
        return str(exc)
    network = ipaddress.ip_network(value, strict=False)
    if any(network.version == n.version and network.subnet_of(n) for n in networks):
        return ''
    if len(networks) >= MAX_ALLOWLIST:
        return f'Como máximo {MAX_ALLOWLIST} excepciones.'
    label = 'Q-Feeds' if any(e['ip'] == value and e.get('qfeeds_only') for e in feed.entries + feed.outbound_entries) else 'lista'
    with transaction.atomic():
        BlocklistFeed.objects.filter(pk=feed.pk).update(
            allowlist=(allowlist + '\n' if allowlist else '') + f'{value}  # excluida en la revisión ({label}) por {request.user.get_username()}'[:200],
            updated_at=timezone.now())
        audit('blocklist.exclusion', client, {'count': len(networks) + 1})
    return ''


def capability_rows(client, feed):
    """Cómo llega cada lista a cada equipo del cliente (automático, guiado o por comprobar) y si su descarga
    desde ese equipo está comprobada."""
    from .vendor_capabilities import device_rows
    if not feed.enabled:
        return {}
    devices = list(Device.objects.filter(site__client=client, active=True).select_related('site').order_by('name'))
    fetched = {}
    for row in fetch_rows(feed):
        for name in row['devices']:
            key = (row['kind'], name)
            fetched[key] = max(fetched.get(key) or row['at'], row['at'])
    lists = {'blocklist': 'in', 'blocklist_out': 'out', 'preventive': 'preventive', 'dns': 'dns'}
    wanted = {'blocklist': True, 'blocklist_out': feed.outbound_enabled, 'preventive': feed.qfeeds_preventive,
              'dns': feed.qfeeds_dns}
    result = {}
    for feature, kind in lists.items():
        if not wanted[feature]:
            continue
        rows = device_rows(devices, feature)
        for row in rows:
            row['fetched_at'] = fetched.get((kind, row['device'].name))
        result[feature] = rows
    return result


def resolver_status(feed):
    from .dns_resolver import client_status
    return client_status(feed) if feed.dns_resolver else None


def global_access(user):
    """Bloqueos para todos los clientes: solo quien tiene acceso global al SOC."""
    from .models import StaffAccess
    access = StaffAccess.objects.filter(user=user).first()
    return user.is_superuser or bool(access and access.all_clients and access.role != 'customer')


def platform_access(user):
    """Bloqueos para todos los clientes de la instalación: solo quien opera la plataforma (multiempresa)."""
    from .tenancy import platform_access as platform
    return platform(user)


def add_manual(request, client):
    """Crea un bloqueo manual desde el formulario. Devuelve un error legible o ''."""
    try:
        network = parse_manual(request.POST.get('network', ''))
        days = int(request.POST.get('days', '7'))
        if not 1 <= days <= MANUAL_MAX_DAYS:
            raise ValueError(f'La caducidad debe estar entre 1 y {MANUAL_MAX_DAYS} días.')
    except ValueError as exc:
        return str(exc)
    reason = ' '.join(request.POST.get('reason', '').split())[:300]
    if len(reason) < 5:
        return 'Indica el motivo del bloqueo (se mostrará en la lista y en la auditoría del SOC).'
    target = None if request.POST.get('scope') == 'all' else client
    if target is None and not platform_access(request.user):
        return 'Bloquear para todos los clientes requiere acceso global al SOC.'
    now = timezone.now()
    current = ManualBlock._base_manager.filter(client=target, revoked_at=None, expires_at__gt=now)
    if current.count() >= MANUAL_LIMIT:
        return f'Hay {MANUAL_LIMIT} bloqueos manuales vigentes en este alcance; retira alguno antes de añadir otro.'
    # Las excepciones de este cliente (y las IPs protegidas) mandan: se avisa en lugar de crear un bloqueo inútil.
    problem = conflict(network, parse_allowlist(client.blocklist_feed.allowlist) if target else [], protected_addresses())
    if problem:
        return f'No se puede bloquear {_label(network)}: {problem}.'
    direction = request.POST.get('direction', 'in')
    if direction not in ('in', 'out', 'both'):
        return 'Dirección no válida.'
    block = ManualBlock.objects.create(client=target, network=_label(network), reason=reason, created_by=request.user,
                                       direction=direction, expires_at=now + timedelta(days=days))
    audit('blocklist.manual_add', block, {'status': 'todos' if target is None else 'cliente',
                                          'until': block.expires_at.isoformat()})
    return ''


def revoke_manual(request, client):
    block = get_object_or_404(ManualBlock._base_manager.filter(Q(client=client) | Q(client=None), revoked_at=None),
                              pk=_posted_pk(request, 'block'))
    if block.client_id is None and not platform_access(request.user):
        return HttpResponseForbidden('Retirar un bloqueo de todos los clientes requiere acceso global al SOC.')
    ManualBlock._base_manager.filter(pk=block.pk, revoked_at=None).update(revoked_at=timezone.now(), revoked_by=request.user)
    audit('blocklist.manual_revoke', block, {'status': 'todos' if block.client_id is None else 'cliente'})
    return None


@login_required
@require_GET
def overview(request):
    if not request.user.has_perm('core.manage_operations'):
        return HttpResponseForbidden('Permiso de operaciones requerido.')
    from .blocklist_efficacy import summary
    feeds = {f.client_id: f for f in BlocklistFeed.objects.all()}
    now = timezone.now()
    blocked = {}
    for plan in ChangePlan.objects.filter(template__in=TEMPLATES, status='active').select_related('device__site'):
        measured = summary(plan, now)
        if measured:
            blocked[plan.device.site.client_id] = blocked.get(plan.device.site.client_id, 0) + measured['week']
    rows = [{'client': c, 'feed': feeds.get(c.pk), 'blocked_week': blocked.get(c.pk)}
            for c in Client.objects.filter(active=True).order_by('name')]
    shared = ManualBlock._base_manager.filter(client=None, revoked_at=None, expires_at__gt=now).select_related('created_by')
    from .propagation import overview_rows
    propagation, propagation_at = overview_rows(now)
    return render(request, 'blocklists.html', {'rows': rows, 'shared_blocks': shared, 'propagation': propagation,
                                               'propagation_at': propagation_at,
                                               'global_access': platform_access(request.user)})  # quién creó lo común: solo la plataforma


@login_required
@require_http_methods(['GET', 'POST'])
def detail(request, client_pk):
    from .security import mfa_fresh
    if not request.user.has_perm('core.manage_operations'):
        return HttpResponseForbidden('Permiso de operaciones requerido.')
    client = get_object_or_404(Client, pk=client_pk, active=True)
    feed, _ = BlocklistFeed.objects.get_or_create(client=client)
    error = ''
    if request.method == 'POST':
        action = request.POST.get('action', '')
        # Detener o retirar un bloqueo solo deja de bloquear: no exige repetir el MFA para no retrasar una emergencia.
        if action not in ('stop', 'manual_revoke', 'unifi_unbind', 'unifi_policy_disable') and not mfa_fresh(request):
            return mfa_redirect(request)
        if action == 'settings':
            from .qfeeds_distribution import PREVENTIVE_LIMIT, parse_domains
            try:
                parse_allowlist(request.POST.get('allowlist', ''))
                parse_domains(request.POST.get('dns_allowlist', ''))
                maximum = int(request.POST.get('max_entries', '2000'))
                if not 1 <= maximum <= 20000:
                    raise ValueError('El máximo de entradas debe estar entre 1 y 20000.')
                preventive_max = int(request.POST.get('preventive_max', feed.preventive_max))
                if not 1 <= preventive_max <= PREVENTIVE_LIMIT:
                    raise ValueError(f'El máximo de la lista preventiva debe estar entre 1 y {PREVENTIVE_LIMIT}.')
            except ValueError as exc:
                error = str(exc)
            else:
                feed.allowlist = request.POST.get('allowlist', '').strip()[:20000]
                feed.max_entries = maximum
                feed.include_lists = request.POST.get('include_lists') == 'on'
                feed.include_cti = request.POST.get('include_cti') == 'on'
                feed.include_soc_detections = request.POST.get('include_soc_detections') == 'on'
                feed.include_repeat_attackers = request.POST.get('include_repeat_attackers') == 'on'
                feed.include_soc_reputation = request.POST.get('include_soc_reputation') == 'on'
                feed.outbound_enabled = request.POST.get('outbound_enabled') == 'on'
                feed.include_c2_detections = request.POST.get('include_c2_detections') == 'on'
                feed.include_qfeeds = request.POST.get('include_qfeeds') == 'on'
                feed.include_qfeeds_c2 = request.POST.get('include_qfeeds_c2') == 'on'
                preventive_off = feed.qfeeds_preventive and request.POST.get('qfeeds_preventive') != 'on'
                turned_off = feed.enabled and request.POST.get('enabled') != 'on'
                feed.qfeeds_preventive = request.POST.get('qfeeds_preventive') == 'on'
                feed.preventive_max = preventive_max
                feed.qfeeds_dns = request.POST.get('qfeeds_dns') == 'on'
                feed.dns_allowlist = request.POST.get('dns_allowlist', '').strip()[:20000]
                resolver_off = feed.dns_resolver and request.POST.get('dns_resolver') != 'on'
                feed.dns_resolver = request.POST.get('dns_resolver') == 'on'
                feed.enabled = request.POST.get('enabled') == 'on'
                feed.save(update_fields=['allowlist', 'max_entries', 'include_lists', 'include_cti', 'include_soc_detections',
                                         'include_repeat_attackers', 'include_soc_reputation',
                                         'outbound_enabled', 'include_c2_detections', 'include_qfeeds', 'include_qfeeds_c2',
                                         'qfeeds_preventive', 'preventive_max', 'qfeeds_dns', 'dns_allowlist', 'dns_resolver',
                                         'enabled', 'updated_at'])
                if feed.enabled and not feed.token_hash:
                    rotate_token(feed)
                audit('blocklist.settings', client, {'status': 'enabled' if feed.enabled else 'disabled',
                                                     'count': feed.max_entries})
                refresh_feeds()
                if preventive_off or turned_off:
                    sync_unifi(client)  # UniFi no descarga: se vacía ya lo que deja de servirse
                messages.success(request, 'Configuración guardada y lista recalculada.'
                                 + (' DNS del SOC desactivado: sus sedes dejarán de poder usarlo en unos minutos; '
                                    'comprueba que su firewall ya no le reenvía el DNS.' if resolver_off else ''))
                return redirect('blocklist_detail', client_pk=client.pk)
        elif action == 'exclude':
            error = exclude_entry(request, client, feed)
            if not error:
                refresh_feeds()
                messages.success(request, 'Añadida a las excepciones del cliente: deja de servirse en la próxima descarga.')
                return redirect(reverse('blocklist_detail', args=[client.pk]) + ('?solo=qfeeds' if request.POST.get('solo') else ''))
        elif action == 'manual_add':
            error = add_manual(request, client)
            if not error:
                refresh_feeds()
                messages.success(request, 'Bloqueo añadido. Los firewalls lo aplicarán en su próxima descarga (aprox. 1 h).')
                return redirect('blocklist_detail', client_pk=client.pk)
        elif action == 'manual_revoke':
            denied = revoke_manual(request, client)
            if denied:
                return denied
            refresh_feeds()
            messages.success(request, 'Bloqueo retirado. Los firewalls dejarán de aplicarlo en su próxima descarga.')
            return redirect('blocklist_detail', client_pk=client.pk)
        elif action in ('stop', 'resume'):
            with transaction.atomic():
                stopped = action == 'stop'
                BlocklistFeed.objects.filter(pk=feed.pk).update(stopped=stopped, stopped_at=timezone.now() if stopped else None)
            audit('blocklist.' + action, client)
            sync_unifi(client)  # UniFi no descarga: se escribe ya (vacía al detener)
            messages.success(request, 'Lista detenida: los firewalls recibirán una lista vacía en su próxima descarga.'
                             if action == 'stop' else 'Lista reanudada.')
            return redirect('blocklist_detail', client_pk=client.pk)
        elif action == 'rotate':
            if not request.user.has_perm('core.manage_connections'):
                return HttpResponseForbidden('Permiso de conexiones requerido.')
            rotate_token(feed)
            audit('blocklist.token_rotated', client)
            messages.success(request, 'Token nuevo. Actualiza la URL en los firewalls: la anterior deja de funcionar.')
            return redirect('blocklist_detail', client_pk=client.pk)
        elif action in ('unifi_lists', 'unifi_bind', 'unifi_unbind', 'unifi_create', 'unifi_policy_enable', 'unifi_policy_disable',
                        'unifi_policy_first'):
            if not request.user.has_perm('core.manage_connections'):
                return HttpResponseForbidden('Permiso de conexiones requerido.')
            result = unifi_action(request, client, feed, action)
            if result is not None:
                return result
            error = getattr(request, 'unifi_error', '')
        elif action == 'plan_dns':
            from .qfeeds_distribution import create_dns_draft
            if not request.user.has_perm('core.manage_connections'):
                return HttpResponseForbidden('Permiso de conexiones requerido.')
            device = get_object_or_404(_devices(client), pk=_posted_pk(request, 'device'))
            if not feed.enabled or not feed.token_hash or not feed.qfeeds_dns:
                messages.error(request, 'Activa primero la lista del cliente y sus dominios de Q-Feeds para el DNS.')
                return redirect('blocklist_detail', client_pk=client.pk)
            plan = create_dns_draft(feed, device, request.user)
            return redirect('change_detail', pk=plan.pk)
        elif action in ('plan_q', 'plan_q_out'):
            from .qfeeds_distribution import create_draft
            if not request.user.has_perm('core.manage_connections'):
                return HttpResponseForbidden('Permiso de conexiones requerido.')
            device = get_object_or_404(_devices(client), pk=_posted_pk(request, 'device'))
            if not feed.enabled or not feed.token_hash or not feed.qfeeds_preventive:
                messages.error(request, 'Activa primero la lista del cliente y su lista preventiva de Q-Feeds.')
                return redirect('blocklist_detail', client_pk=client.pk)
            plan = create_draft(feed, device, request.user, outbound=action == 'plan_q_out')
            return redirect('change_detail', pk=plan.pk)
        elif action in ('plan', 'plan_out'):
            if not request.user.has_perm('core.manage_connections'):
                return HttpResponseForbidden('Permiso de conexiones requerido.')
            device = get_object_or_404(_devices(client), pk=_posted_pk(request, 'device'))
            outbound = action == 'plan_out'
            if not feed.enabled or not feed.token_hash or (outbound and not feed.outbound_enabled):
                messages.error(request, 'Activa primero la lista (y la de salida, para el bloqueo C2) y revisa sus entradas.')
                return redirect('blocklist_detail', client_pk=client.pk)
            template = TEMPLATE_OUT if outbound else TEMPLATE
            plan = ChangePlan.objects.create(device=device, template=template, template_version=VERSION,
                                             title=TITLE_OUT if outbound else TITLE, parameters={'client': client.pk},
                                             preview=plan_preview_outbound(device) if outbound else plan_preview(device),
                                             requested_by=request.user)
            audit('change.draft', plan, {'template': template})
            return redirect('change_detail', pk=plan.pk)
        else:
            raise Http404
    feed.refresh_from_db()
    show_url = request.user.has_perm('core.manage_connections')
    from .qfeeds_distribution import TEMPLATES as Q_TEMPLATES, parse_domains, source_counts
    try:
        parse_allowlist(feed.allowlist)
        parse_domains(feed.dns_allowlist)
        allowlist_error = ''
    except ValueError as exc:
        allowlist_error = str(exc)
    from .blocklist_efficacy import summary
    from .qfeeds_distribution import DNS_TEMPLATE
    plans = list(ChangePlan.objects.filter(template__in=ALL_TEMPLATES + (DNS_TEMPLATE,), device__site__client=client)
                 .select_related('device').order_by('-pk')[:20])
    now = timezone.now()
    warnings = []
    for plan in plans:
        plan.efficacy = summary(plan, now) if plan.status == 'active' else None
        plan.preventive = plan.template in Q_TEMPLATES
        published = feed.preventive_count if plan.preventive else len(feed.entries)
        if plan.efficacy and plan.efficacy['loaded'] == 0 and published and not feed.stopped:
            warnings.append(f'{plan.device.name} tiene la regla «{plan.title}» activa pero su tabla del SOC está vacía: '
                            'revisa que el firewall descarga la URL de la lista.')
        elif plan.preventive and plan.efficacy and plan.efficacy['loaded'] and plan.efficacy['loaded'] < published * 0.9:
            warnings.append(f'{plan.device.name} solo ha cargado {plan.efficacy["loaded"]} de las {published} entradas de la '
                            'lista preventiva: puede superar el máximo de entradas de tablas del firewall '
                            '(Firewall › Ajustes › Avanzado). Sube ese máximo o baja el de la lista preventiva.')
    if feed.enabled and feed.generated_at and now - feed.generated_at > FEED_MAX_AGE:
        warnings.append('La lista no se recalcula desde el ' + timezone.localtime(feed.generated_at).strftime('%d/%m %H:%M')
                        + ': se sirve vacía hasta que el trabajo «Listas de bloqueo del SOC» vuelva a funcionar.')
    if feed.previous_token_fetch_at:
        warnings.append('Un firewall sigue usando la URL anterior al cambio de token (última descarga el '
                        + timezone.localtime(feed.previous_token_fetch_at).strftime('%d/%m %H:%M')
                        + '): recibe una lista vacía hasta que se actualice su URL.')
    if (feed.enabled and any(p.status == 'active' and not p.preventive for p in plans)
            and (not feed.last_fetch_at or now - feed.last_fetch_at > FETCH_STALE)):
        warnings.append('Hay una regla activa, pero ningún firewall ha descargado la lista en las últimas 2 horas. '
                        'Revisa la conexión del firewall con el SOC.')
    if (feed.enabled and feed.qfeeds_preventive and any(p.status == 'active' and p.preventive for p in plans)
            and (not feed.preventive_fetch_at or now - feed.preventive_fetch_at > FETCH_STALE)):
        warnings.append('Hay una regla preventiva activa, pero ningún firewall ha descargado la lista preventiva en las '
                        'últimas 2 horas. Revisa la conexión del firewall con el SOC.')
    if (feed.qfeeds_preventive or feed.qfeeds_dns) and not qfeeds_configured():
        warnings.append('Q-Feeds no está configurado en el SOC: la lista preventiva y la de dominios se sirven vacías.')
    if feed.include_soc_detections:
        state = WorkerState.objects.filter(name=SOC_STATE).first()
        if state and state.details.get('error'):
            warnings.append(state.details['error'] + ' Las detecciones del SOC se dejan de incluir una hora después de la última lectura correcta.')
    manual = active_manual(client, now).select_related('created_by')
    unifi_devices = list(_unifi_devices(client))
    unifi_unlinked = list(Device.objects.filter(site__client=client, active=True, vendor=Device.Vendor.UNIFI)
                          .exclude(pk__in=[d.pk for d in unifi_devices]).order_by('name').values_list('name', flat=True))
    from .models import UnifiBlocklistBinding
    from .unifi_blocklist import stored_efficacy
    unifi_bindings = list(UnifiBlocklistBinding.objects.filter(device__site__client=client).select_related('device__site'))
    for binding in unifi_bindings:
        # Medida del trabajo horario: calcularla aquí recorría 7 días de eventos del equipo en cada visita.
        binding.efficacy = stored_efficacy(binding)
        binding.efficacy_pending = binding.policies_enabled and binding.policies_enabled_at and not binding.efficacy
    only_qfeeds = request.GET.get('solo') == 'qfeeds'
    q_in = [e for e in feed.entries if e.get('qfeeds_only')]
    q_out = [e for e in feed.outbound_entries if e.get('qfeeds_only')]
    pilot = None
    if feed.include_qfeeds or feed.include_qfeeds_c2 or q_in or q_out:
        pilot = {'inbound': len(q_in), 'inbound_here': sum(1 for e in q_in if e['here']),
                 'inbound_allowed': sum(e['here_allowed'] for e in q_in),
                 'outbound': len(q_out), 'outbound_here': sum(1 for e in q_out if e['here']),
                 'outbound_allowed': sum(e['here_allowed'] for e in q_out)}
    return render(request, 'blocklist_detail.html', {
        'warnings': warnings, 'manual_blocks': manual, 'global_access': platform_access(request.user),
        'prefill_network': request.GET.get('network', '')[:64],
        'unifi_devices': unifi_devices, 'unifi_bindings': unifi_bindings, 'unifi_unlinked': unifi_unlinked,
        'unifi_candidates': getattr(request, 'unifi_candidates', None), 'unifi_device': getattr(request, 'unifi_device', None),
        'manual_max_days': MANUAL_MAX_DAYS,
        'client': client, 'feed': feed, 'count': len(feed.entries), 'only_qfeeds': only_qfeeds,
        'entries': [e for e in feed.entries if e.get('qfeeds_only') or not only_qfeeds][:300],
        'pilot': pilot, 'can_exclude': request.user.has_perm('core.manage_operations'),
        'url': feed_url(feed) if show_url and feed.enabled else '', 'error': error or allowlist_error,
        'url_out': feed_url(feed, outbound=True) if show_url and feed.enabled and feed.outbound_enabled else '',
        'outbound': [e for e in feed.outbound_entries if e.get('qfeeds_only') or not only_qfeeds][:300],
        'outbound_count': len(feed.outbound_entries),
        'devices': _devices(client), 'plans': plans, 'observation': feed.observation, 'qfeeds_configured': qfeeds_configured(),
        'qfeeds_count': sum(1 for e in feed.entries if e.get('qfeeds_only')),
        'qfeeds_out_count': sum(1 for e in feed.outbound_entries if e.get('qfeeds_only')),
        'sources': source_counts(feed.entries),
        'url_q': feed_url(feed, kind='preventive') if show_url and feed.enabled and feed.qfeeds_preventive else '',
        'url_dns': feed_url(feed, kind='dns') if show_url and feed.enabled and feed.qfeeds_dns else '',
        'preventive_limit': PREVENTIVE_LIMIT_VIEW,
        'capability_rows': capability_rows(client, feed), 'fetch_rows': fetch_rows(feed),
        'resolver': resolver_status(feed)})
