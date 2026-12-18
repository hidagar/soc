"""DNS del SOC para las sedes por la VPN de sedes: bloqueo de dominios para equipos sin listas DNS propias.

Pensado para Grandstream GCC (sin listas por URL ni escritura por API), sirve para cualquier sede con la VPN:
- la sede se conecta por WireGuard a la VPN de sedes y su firewall reenvía el DNS a 10.255.251.1;
- un Unbound del SOC, que escucha solo en esa dirección, responde con la lista de dominios de Q-Feeds de su
  cliente (sin sus excepciones). Cada cliente tiene su zona RPZ y solo la aplican las direcciones VPN de sus
  sedes (etiquetas de Unbound); cualquier otra dirección recibe REFUSED;
- el trabajo protegido `operate_soc dns` (cada 15 minutos, root) escribe las zonas y la configuración propia,
  comprueba la configuración con `unbound-checkconf` y recarga Unbound solo si algo cambió. Si la comprobación
  falla, restaura lo anterior. Comandos fijos: nunca un ejecutor genérico (invariante 8);
- el freno de emergencia, detener o despublicar la lista o desactivar los dominios de Q-Feeds dejan la zona del
  cliente vacía: sus consultas se resuelven con normalidad. Solo desactivar «DNS del SOC» retira el acceso de sus
  sedes, así que antes hay que devolver el DNS del firewall de la sede a su valor anterior;
- medición: Unbound anota cada consulta bloqueada (`rpz-log`); el trabajo cuenta las de cada cliente en el
  diario de systemd con un cursor propio, que solo avanza si la lectura terminó (invariante 5). No se guardan
  dominios ni consultas: solo el número por día. Unbound no registra las consultas resueltas.

Sin `deploy/configurar_dns_soc.sh` (Unbound instalado y la configuración base del SOC) el trabajo no hace nada.
"""
import hashlib
import subprocess
from datetime import timedelta

from django.db import transaction
from django.utils import timezone

from . import dns_sistema
from .dns_sistema import ADDRESS, BASE, OWN, conf_text, count_blocked, read_journal, unbound_health, zone_text  # noqa: F401
from .models import BlocklistFeed, VpnPeer, WorkerState

# Las pruebas los cambian aquí; `apply` los pasa a dns_sistema.
CONF_DIR = dns_sistema.CONF_DIR
ZONE_DIR = dns_sistema.ZONE_DIR
STATE = 'dns-resolver'
HISTORY_DAYS = 35


def zone_name(feed):
    return f'soc-c{feed.client_id}'


def served():
    """[(lista del cliente, direcciones VPN de sus sedes, aplica la lista)] con el DNS del SOC activado.

    Solo desactivar «DNS del SOC» retira el acceso de sus sedes: desactivar los dominios de Q-Feeds, detener la
    lista o despublicarla deja la zona vacía y las sedes siguen resolviendo (si no, se quedarían sin DNS).
    """
    from .qfeeds_distribution import publishing
    result = []
    for feed in BlocklistFeed._base_manager.filter(dns_resolver=True).select_related('client'):
        peers = sorted(VpnPeer._base_manager.filter(site__client_id=feed.client_id, enabled=True, site__active=True,
                                                    site__client__active=True).values_list('address', flat=True))
        if peers:
            result.append((feed, peers, publishing(feed) and feed.qfeeds_dns))
    return result


def dns_peers():
    """Direcciones VPN que pueden consultar el DNS del SOC (reglas nft de la VPN de sedes)."""
    return sorted({address for _, peers, _ in served() for address in peers})


def desired():
    """(configuración, {archivo de zona: contenido}) a partir de las listas actuales."""
    from .qfeeds_distribution import servable_dns
    entries, zones = [], {}
    for feed, peers, live in served():
        name = zone_name(feed)
        path = ZONE_DIR / f'{name}.rpz'
        # Detenida o despublicada: zona vacía, las consultas de sus sedes se resuelven con normalidad.
        zones[path] = zone_text(name, servable_dns(feed) if live else [])
        entries.append((name, peers, path))
    return conf_text(entries), zones


def _digest(conf, zones):
    data = conf + ''.join(f'{path}\n{text}' for path, text in sorted(zones.items(), key=lambda item: str(item[0])))
    return hashlib.sha256(data.encode()).hexdigest()


def apply(conf, zones):
    return dns_sistema.apply(conf, zones, CONF_DIR, ZONE_DIR)


def record(counts, now):
    day = timezone.localtime(now).date().isoformat()
    cutoff = (timezone.localtime(now).date() - timedelta(days=HISTORY_DAYS)).isoformat()
    for client_id, blocked in counts.items():
        name = f'{STATE}:{client_id}'
        state = WorkerState.objects.filter(name=name).first()
        details = dict(state.details) if state else {}
        history = {d: v for d, v in (details.get('history') or {}).items() if d >= cutoff}
        history[day] = history.get(day, 0) + blocked
        details.update(history=history, checked_at=now.isoformat(), since=details.get('since') or now.isoformat(),
                       total_queries=details.get('total_queries', 0) + blocked)
        if blocked:
            details['last_block_at'] = now.isoformat()
        with transaction.atomic():
            WorkerState.reserve(name)
            WorkerState.objects.filter(name=name).update(details=details)


ZONES_STATE = 'dns-resolver:zonas'  # con Wazuh en otra VM (M23): resumen de las listas publicadas
ZONE_ROW = 'dns-resolver:zona:'  # + nombre de la zona: su lista de dominios, para /nodo/dns/<zona>/


def _save(name, details):
    with transaction.atomic():
        WorkerState.reserve(name)
        WorkerState.objects.filter(name=name).update(details=details)


def publish_zones(now):
    """Con Wazuh en otra VM: calcula la lista de dominios de cada cliente con DNS del SOC en marcha y la deja para que
    la descargue el servicio del SOC. Es lo pesado (hasta 250 000 dominios); el resto del estado es al momento."""
    from .qfeeds_distribution import servable_dns
    summary = {}
    for feed, _, live in served():
        if not live:
            continue
        name = zone_name(feed)
        domains = [d for d in servable_dns(feed) if dns_sistema.DOMAIN.fullmatch(d)]  # lo que la VM admitirá
        text = '\n'.join(domains)
        summary[name] = {'sha256': hashlib.sha256(text.encode('utf-8')).hexdigest(), 'dominios': len(domains)}
        _save(ZONE_ROW + name, {'sha256': summary[name]['sha256'], 'texto': text})
    WorkerState.objects.filter(name__startswith=ZONE_ROW).exclude(name__in=[ZONE_ROW + n for n in summary]).delete()
    _save(ZONES_STATE, {'zonas': summary, 'calculado': now.isoformat()})
    return summary


def published_zones():
    row = WorkerState.objects.filter(name=ZONES_STATE).first()
    return (row.details.get('zonas') or {}) if row else {}


def zone_text_published(name):
    row = WorkerState.objects.filter(name=ZONE_ROW + name).first()
    return row.details.get('texto', '') if row else None


def record_totals(client_id, days, last_block_ms, now):
    """Totales por día que informa la VM de Wazuh. Se guarda el mayor de lo guardado y lo informado: repetir un
    informe no suma (invariante 6) y una VM que pierda su recuento no borra lo ya medido."""
    from datetime import datetime, timezone as utc
    name = f'{STATE}:{client_id}'
    state = WorkerState.objects.filter(name=name).first()
    details = dict(state.details) if state else {}
    cutoff = (timezone.localtime(now).date() - timedelta(days=HISTORY_DAYS)).isoformat()
    history = {d: v for d, v in (details.get('history') or {}).items() if d >= cutoff}
    added = 0
    for day, count in days.items():
        if day >= cutoff and count > history.get(day, 0):
            added += count - history.get(day, 0)
            history[day] = count
    details.update(history=history, checked_at=now.isoformat(), since=details.get('since') or now.isoformat(),
                   total_queries=details.get('total_queries', 0) + added)
    if last_block_ms:
        stamp = datetime.fromtimestamp(last_block_ms / 1000, utc.utc).isoformat()
        details['last_block_at'] = max(stamp, details.get('last_block_at') or '')
    _save(name, details)


def synchronize_remote(now):
    """Con Wazuh en otra VM (M23): Unbound lo aplica el servicio del SOC de esa VM. Aquí se publican las listas y se
    registra lo que dice su último informe; sin informe reciente, «sin dato» (nunca «Unbound responde»)."""
    from . import wazuh_node
    publish_zones(now)
    details = status()
    item = wazuh_node.result('dns', now)
    details['checked_at'] = now.isoformat()
    if item is None:
        details.update(unbound_ok=None, loaded_zones=None,
                       error='La VM de Wazuh no ha informado del DNS del SOC: sin dato hasta el siguiente informe.')
    else:
        from datetime import datetime, timezone as utc
        details.update(configured=item.get('configurado', False), error='' if item['ok'] else item['mensaje'],
                       unbound_ok=item.get('unbound'), loaded_zones=item.get('zonas_cargadas'),
                       zone_domains=item.get('dominios') or {},
                       journal_error='No se pudo leer el diario de Unbound en la VM de Wazuh; el recuento se reanudará '
                                     'desde el mismo punto.' if item.get('error_diario') else '')
        if item.get('aplicado_ms'):
            details['applied_at'] = datetime.fromtimestamp(item['aplicado_ms'] / 1000, utc.utc).isoformat()
        if item.get('formato_desconocido'):
            details['format_warning'] = (f"{item['formato_desconocido']} línea(s) de bloqueo del SOC en el diario de Unbound con "
                                         'un formato que no se reconoce: el recuento puede quedarse corto.')
            details['format_warning_at'] = now.isoformat()
        last_block = item.get('ultimo_bloqueo_ms') or {}
        for name, days in (item.get('recuentos') or {}).items():
            record_totals(int(name[len('soc-c'):]), days, last_block.get(name), now)
    _save(STATE, details)
    return details


def synchronize(now=None):
    """Trabajo protegido: genera y aplica la configuración y cuenta lo bloqueado. Sin Unbound del SOC, nada."""
    now = now or timezone.now()
    from . import wazuh_node
    if wazuh_node.enabled():
        return synchronize_remote(now)
    state = WorkerState.objects.filter(name=STATE).first()
    details = dict(state.details) if state else {}
    if not (CONF_DIR / BASE).exists():
        details.update(configured=False, checked_at=now.isoformat())
    else:
        conf, zones = desired()
        digest = _digest(conf, zones)
        details.update(configured=True, checked_at=now.isoformat(), error='')
        try:
            if digest != details.get('digest') or not (CONF_DIR / OWN).exists():
                apply(conf, zones)
                details.update(digest=digest, applied_at=now.isoformat(), clients=len(zones))
        except (OSError, subprocess.SubprocessError):
            details['error'] = 'Unbound no aceptó la configuración del SOC; se mantiene la anterior. Revisar `unbound-checkconf`.'
        details['zone_domains'] = {path.stem: text.count(' CNAME .') for path, text in zones.items()}
        details['unbound_ok'], details['loaded_zones'] = unbound_health(zones)
        names = {zone_name(feed): feed.client_id for feed, _, _ in served()}
        try:
            lines, cursor = read_journal(details.get('cursor'))
        except (OSError, subprocess.SubprocessError):
            details['journal_error'] = 'No se pudo leer el diario de Unbound; el recuento se reanudará desde el mismo punto.'
        else:
            counts = count_blocked(lines, names)
            other = counts.pop('_rpz_other')
            record({names[name]: n for name, n in counts.items()}, now)
            details.update(cursor=cursor, journal_error='')
            if other:
                details['format_warning'] = (f'{other} línea(s) de bloqueo del SOC en el diario de Unbound con un formato que no se '
                                             'reconoce: el recuento puede quedarse corto. Revisar el formato de rpz-log.')
                details['format_warning_at'] = now.isoformat()
    with transaction.atomic():
        WorkerState.reserve(STATE)
        WorkerState.objects.filter(name=STATE).update(details=details)
    return details


def status():
    state = WorkerState.objects.filter(name=STATE).first()
    return dict(state.details) if state else {}


def client_status(feed):
    """Estado para la lista del cliente: sedes con VPN, si consultan y lo bloqueado en 7 días."""
    from django.utils.dateparse import parse_datetime
    peers = list(VpnPeer._base_manager.filter(site__client_id=feed.client_id, site__active=True).select_related('site')
                 .order_by('site__name'))
    state = WorkerState.objects.filter(name=f'{STATE}:{feed.client_id}').first()
    history = (state.details.get('history') or {}) if state else {}
    today = timezone.localdate()
    week = sum(v for d, v in history.items() if d >= (today - timedelta(days=6)).isoformat())
    general = status()
    name = zone_name(feed)
    loaded = general.get('loaded_zones')
    connected = [p for p in peers if p.enabled and p.status == 'connected']
    last_block = parse_datetime(state.details.get('last_block_at') or '') if state else None
    # Lista de comprobación del piloto: True correcto, False fallo, None aún sin dato.
    checks = [
        ('DNS del SOC instalado en la VM', bool(general.get('configured')),
         '' if general.get('configured') else 'sudo deploy/configurar_dns_soc.sh --instalar'),
        ('Unbound responde', general.get('unbound_ok') if general.get('configured') else None,
         'Revisar «systemctl status unbound» en la VM.' if general.get('unbound_ok') is False else ''),
        ('Lista de dominios cargada en Unbound', (name in loaded) if isinstance(loaded, list) and general.get('configured') else None,
         f"{general.get('zone_domains', {}).get(name, 0)} dominios" if isinstance(loaded, list) and name in loaded else
         'Se carga en la siguiente pasada del trabajo soc-dns (15 minutos).'),
        ('Sede conectada a la VPN', bool(connected) if peers else False,
         ', '.join(p.site.name for p in connected) if connected else 'Conectar la VPN de sedes desde el firewall.'),
        ('Bloqueo visto desde una sede', True if last_block else None,
         timezone.localtime(last_block).strftime('%d/%m/%Y %H:%M') if last_block else
         'Probar desde un PC de la sede un dominio de la lista (nslookup): debe dar «Non-existent domain».'),
    ]
    return {'peers': peers, 'configured': bool(general.get('configured')), 'error': general.get('error', ''),
            'applied_at': parse_datetime(general.get('applied_at') or ''), 'week': week if state else None,
            'address': ADDRESS, 'checks': checks, 'format_warning': general.get('format_warning', ''),
            'journal_error': general.get('journal_error', '')}


def blocked_between(client_id, first_day, last_day):
    """Consultas bloqueadas por el DNS del SOC para un cliente entre dos días (None si no hay medida)."""
    state = WorkerState.objects.filter(name=f'{STATE}:{client_id}').first()
    if not state or not state.details.get('checked_at'):
        return None
    return sum(v for d, v in (state.details.get('history') or {}).items() if first_day.isoformat() <= d <= last_day.isoformat())
