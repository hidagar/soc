"""Barrido retrospectivo de indicadores (M2): ¿apareció ya en algún cliente un indicador que acabamos de conocer?

- **Fuentes** (IP y redes; las evidencias no tienen dominios ni hashes):
  - Q-Feeds: la copia local vigente (`threat_intel`), de toda la instalación. Solo crea hallazgos que no estén ya en la
    revisión de 7 días de «Inteligencia» (`ThreatIntelMatch`), para no revisar dos veces lo mismo.
  - MISP: la instancia de cada empresa (`MispSource`, core/misp.py), solo lectura.
  - Indicadores añadidos a mano (un boletín), de cada empresa.
- **Barrido** (trabajo `ioc_sweep`, cada hora, y al añadir indicadores a mano): cruza los indicadores con las IPs de las
  evidencias de los últimos 90 días y con las de las detecciones de Microsoft 365. Una empresa solo barre a sus
  clientes; Q-Feeds, a todos.
- **Qué se guarda** (`SweepHit`): conexiones salientes de un equipo del cliente hacia el indicador, tráfico entrante que
  el firewall dejó pasar e inicios de sesión de Microsoft 365. Un escaneo bloqueado no se guarda: sería ruido. Repetir
  el barrido actualiza las cifras sin duplicar; un hallazgo ya revisado vuelve a la cola si hay tráfico nuevo después.
- Un hallazgo es contexto para investigar: no acredita ataque, infección ni compromiso (invariante 4).
"""
import ipaddress
from collections import defaultdict
from datetime import timedelta

from django.db.models import Count, Max, Min, Q
from django.utils import timezone

WINDOW = timedelta(days=90)
MIN_PREFIX = {4: 16, 6: 32}  # una red más grande no es un indicador, es media Internet
MAX_MANUAL = 5000
BUCKET = {4: 16, 6: 32}


class SweepError(ValueError):
    pass


def normalize(raw):
    """(tipo, valor) de una IP o red pública acotada, o (None, None)."""
    text = str(raw or '').strip().strip('[]').lower()
    if not text or len(text) > 64:
        return None, None
    if text.count(':') == 1 and '.' in text:  # 203.0.113.5:443
        text = text.split(':')[0]
    try:
        network = ipaddress.ip_network(text, strict=False)
    except ValueError:
        return None, None
    if not network.is_global or network.prefixlen < MIN_PREFIX[network.version]:
        return None, None
    if network.num_addresses == 1:
        return 'ip', str(network.network_address)
    return 'net', str(network)


def parse_manual(text):
    """Indicadores de un texto pegado (uno por línea, comas o espacios). Devuelve (válidos, ignorados)."""
    import re
    found, ignored = {}, 0
    for token in re.split(r'[\s,;]+', text or ''):
        if not token:
            continue
        kind, value = normalize(token.replace('[.]', '.').replace('(.)', '.'))  # IoC «desactivados» de los boletines
        if value:
            found[value] = kind
        else:
            ignored += 1
        if len(found) > MAX_MANUAL:
            raise SweepError(f'Como mucho {MAX_MANUAL} indicadores cada vez.')
    return found, ignored


def add_manual(tenant, text, label, user, now=None):
    """Guarda indicadores pegados a mano para una empresa. Devuelve (nuevos, ya estaban, ignorados)."""
    from .models import SweepIndicator
    now = now or timezone.now()
    found, ignored = parse_manual(text)
    existing = set(SweepIndicator.objects.filter(tenant=tenant, source='manual', value__in=list(found)).values_list('value', flat=True))
    SweepIndicator.objects.bulk_create([SweepIndicator(tenant=tenant, source='manual', kind=kind, value=value, label=label[:200],
                                                       added_at=now, seen_at=now, added_by=user)
                                        for value, kind in found.items() if value not in existing])
    return len(found) - len(existing), len(existing), ignored


# --- Índices de indicadores --------------------------------------------------------------------------------------

class Index:
    """IPs exactas y redes (por cubos) con su etiqueta; `match(ip)` devuelve [(indicador, etiqueta)]."""

    def __init__(self):
        self.exact, self.nets = {}, defaultdict(list)

    def add(self, kind, value, label=''):
        if kind == 'ip':
            self.exact[value] = label
        else:
            network = ipaddress.ip_network(value)
            self.nets[(network.version, int(network.network_address) >> (network.max_prefixlen - BUCKET[network.version]))].append(
                (network, value, label))

    def __bool__(self):
        return bool(self.exact or self.nets)

    def match(self, ip):
        found = [(ip, self.exact[ip])] if ip in self.exact else []
        if self.nets:
            address = ipaddress.ip_address(ip)
            key = (address.version, int(address) >> (address.max_prefixlen - BUCKET[address.version]))
            found += [(value, label) for network, value, label in self.nets.get(key, ()) if address in network]
        return found


def _qfeeds_index(now):
    from . import threat_intel
    from .models import ThreatIndicator
    feeds = threat_intel.usable_feeds(threat_intel.details(), now)
    index = Index()
    for value, kind, feed in (ThreatIndicator.objects.filter(feed__in=feeds, kind__in=('ip', 'net'))
                              .values_list('value', 'kind', 'feed').iterator(chunk_size=10000)):
        index.add(kind, value, threat_intel.LABELS.get(feed, feed))
    return index


def _tenant_indexes(tenants=None):
    from .models import SweepIndicator
    indexes = defaultdict(lambda: defaultdict(Index))  # empresa → fuente → índice
    rows = SweepIndicator.objects.all()
    if tenants is not None:
        rows = rows.filter(tenant__in=tenants)
    for tenant_id, source, kind, value, label in rows.values_list('tenant_id', 'source', 'kind', 'value', 'label').iterator(chunk_size=10000):
        indexes[tenant_id][source].add(kind, value, label)
    return indexes


# --- Barrido -----------------------------------------------------------------------------------------------------

def _candidates(since):
    """{ip: {(cliente, papel)}} de lo que merece revisión en 90 días: salientes, entrantes permitidas y Microsoft 365."""
    from .models import M365Detection, SecurityEvidence
    from .reputation import protected_addresses
    protected = protected_addresses()
    out = defaultdict(set)
    base = SecurityEvidence._base_manager.filter(observed_at__gte=since, client_scope_id__isnull=False)
    queries = (('destination', base.exclude(destination_ip=None), 'destination_ip'),
               ('source', base.filter(action='allowed').exclude(source_ip=None), 'source_ip'))
    for role, rows, field in queries:
        for client_id, ip in rows.order_by().values_list('client_scope_id', field).distinct().iterator(chunk_size=5000):
            if ip not in protected and ipaddress.ip_address(ip).is_global:
                out[ip].add((client_id, role))
    for client_id, ip in (M365Detection._base_manager.filter(observed_at__gte=since).exclude(ip=None)
                          .values_list('client_scope_id', 'ip').distinct()):
        out[ip].add((client_id, 'm365'))
    return out


def _stats(ip, client_id, role, since):
    from .models import M365Detection, SecurityEvidence
    if role == 'm365':
        rows = M365Detection._base_manager.filter(client_scope_id=client_id, ip=ip, observed_at__gte=since)
        data = rows.aggregate(events=Count('pk'), first=Min('observed_at'), last=Max('observed_at'))
        data['allowed'] = 0
        return data
    field = 'destination_ip' if role == 'destination' else 'source_ip'
    rows = SecurityEvidence._base_manager.filter(client_scope_id=client_id, observed_at__gte=since, **{field: ip})
    return rows.aggregate(events=Count('uid'), allowed=Count('uid', filter=Q(action='allowed')),
                          first=Min('observed_at'), last=Max('observed_at'))


def _save(source, indicator, label, ip, client_id, role, stats, now):
    """Crea o actualiza un hallazgo. Si ya se revisó y hay tráfico nuevo después, vuelve a la cola."""
    from .models import SweepHit
    if not stats.get('events'):
        return 0
    hit, created = SweepHit._base_manager.get_or_create(
        source=source, indicator=indicator, ip=ip, client_scope_id=client_id, role=role,
        defaults={'label': label[:200], 'events': stats['events'], 'allowed': stats['allowed'] or 0,
                  'first_seen': stats['first'], 'last_seen': stats['last'], 'created_at': now, 'updated_at': now})
    if created:
        return 1
    changes = {}
    if stats['last'] > hit.last_seen:
        changes.update(last_seen=stats['last'], events=stats['events'], allowed=stats['allowed'] or 0, updated_at=now)
        if hit.review != 'pending' and hit.reviewed_at and stats['last'] > hit.reviewed_at:
            changes['review'] = 'pending'  # tráfico nuevo tras la revisión
    if changes:
        SweepHit._base_manager.filter(pk=hit.pk).update(**changes)
    return 0


def sweep(now=None, tenants=None):
    """Cruza los indicadores con 90 días de datos. Con `tenants`, solo los indicadores de esas empresas (sin Q-Feeds).
    Devuelve cuántos hallazgos nuevos hay."""
    from .models import Client, ThreatIntelMatch
    now = now or timezone.now()
    since = now - WINDOW
    candidates = _candidates(since)
    if not candidates:
        return 0
    tenant_of = dict(Client._base_manager.values_list('pk', 'tenant_id'))
    sources = []  # (fuente, índice, empresa o None para todas)
    if tenants is None:
        qfeeds = _qfeeds_index(now)
        if qfeeds:
            sources.append(('qfeeds', qfeeds, None))
    for tenant_id, by_source in _tenant_indexes(tenants).items():
        for source, index in by_source.items():
            sources.append((source, index, tenant_id))
    live = set(ThreatIntelMatch._base_manager.values_list('client_id', 'ip', 'role'))
    created = 0
    for ip, places in candidates.items():
        for source, index, tenant_id in sources:
            matches = index.match(ip)
            if not matches:
                continue
            for client_id, role in places:
                if tenant_id is not None and tenant_of.get(client_id) != tenant_id:
                    continue  # el indicador de una empresa solo se barre en sus clientes
                if source == 'qfeeds' and (client_id, ip, role) in live:
                    continue  # ya en la revisión de 7 días de «Inteligencia»
                stats = _stats(ip, client_id, role, since)
                for indicator, label in matches:
                    created += _save(source, indicator, label, ip, client_id, role, stats, now)
    return created


def run(now=None):
    """Trabajo `ioc_sweep`: actualiza las MISP de las empresas y barre."""
    from . import misp
    now = now or timezone.now()
    misp.sync_all(now)
    return sweep(now)
