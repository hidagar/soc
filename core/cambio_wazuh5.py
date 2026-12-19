"""La ventana del cambio a dos máquinas (M23, S.5c), en el portal nuevo.

- **`comprobar`:** lista de «sí o no» antes de abrir el tráfico. Cada punto es correcto, un aviso o un bloqueo; con un
  bloqueo no se empieza. Sin dato es un bloqueo, nunca «correcto» (invariante 4).
- **`empezar`:** con la lista en verde,
  - pone el cursor de lectura de Wazuh 5 en el momento del traslado final, para no perder los eventos que lleguen
    antes de activar los trabajos ni repasar lo anterior (invariantes 5 y 6);
  - activa los temporizadores anotados al importar (`traslado.TIMERS_FILE`), solo los de la lista fija del portal.
- **`parar`:** vuelta atrás en el portal nuevo, que deja de enviar nada. La vuelta de `socibred` se hace allí.

Sin secretos ni datos de clientes en los mensajes: estados, recuentos y fechas.
"""
from datetime import datetime, timedelta

from django.conf import settings
from django.utils import timezone

OK, WARNING, BLOCK = 'correcto', 'aviso', 'bloqueo'
# Acciones del servicio del SOC sin las que no se abre el tráfico. La VPN y el DNS, solo si se usan.
REQUIRED = ('emisores', 'usuarios', 'agentes', 'sso', 'contenido', 'clientes', 'paneles', 'salud')
STATE = 'cambio-wazuh5'
TRANSFER_STATE = 'traslado'
MAX_LOOKBACK = timedelta(days=2)  # un traslado más viejo no fija el cursor: la ventana fue otro día


def _check(name, status, detail):
    return {'punto': name, 'estado': status, 'detalle': detail}


def checks(now=None):
    from . import credenciales_indexador, traslado, wazuh_node
    from .models import Client, WazuhNodeReport, WorkerState
    now = now or timezone.now()
    found = []
    version, remote = getattr(settings, 'SOC_WAZUH_VERSION', 4), wazuh_node.enabled()
    found.append(_check('Configuración', OK if version == 5 and remote else BLOCK,
                        'Wazuh 5 en otra máquina.' if version == 5 and remote else
                        'Hacen falta SOC_WAZUH_VERSION=5 y SOC_WAZUH_REMOTO=1 en portal.env.'))
    moved = WorkerState.objects.filter(pk=TRANSFER_STATE).first()
    found.append(_check('Traslado del portal', OK if moved else WARNING,
                        f'Importado el traslado de {moved.details.get("creado", "sin fecha")}.' if moved else
                        'Esta base no viene de trasladar_portal --importar.'))
    missing = credenciales_indexador.problems()
    found.append(_check('Credenciales del portal', BLOCK if missing else OK,
                        ' '.join(missing)[:400] if missing else 'Lector, proyección, JWT y API.'))
    row = WazuhNodeReport.objects.first()
    if row is None or now - row.received_at > wazuh_node.REPORT_LATE:
        found.append(_check('Informe de la VM de Wazuh', BLOCK, 'Sin informe reciente del servicio del SOC: sin dato.'))
        row = None
    elif row.rejected:
        found.append(_check('Informe de la VM de Wazuh', BLOCK, 'La VM rechazó el estado deseado: ' + row.rejected[:200]))
        row = None
    else:
        found.append(_check('Informe de la VM de Wazuh', OK, 'Recibido hace menos de 5 minutos.'))
    actions = row.actions if row else {}
    for name in REQUIRED:
        item = actions.get(name)
        label = wazuh_node.ACTION_LABELS.get(name, name)
        if item is None:
            found.append(_check(label, BLOCK, 'Sin resultado en el informe: sin dato.'))
        else:
            found.append(_check(label, OK if item.get('ok') else BLOCK, item.get('mensaje', '')[:240]))
    vpn_used = bool(wazuh_node.vpn_spec()['pares'])
    found.append(_vpn(actions.get('vpn'), vpn_used))
    dns_used = bool(wazuh_node.dns_spec()['zonas'])
    item = actions.get('dns')
    if dns_used:
        found.append(_check('DNS del SOC', OK if item and item.get('ok') else WARNING,
                            (item or {}).get('mensaje', 'Sin resultado: instalar el DNS del SOC en la VM de Wazuh.')[:240]))
    item = actions.get('snapshot')
    found.append(_check('Snapshot y copia de la VM', OK if item and item.get('ok') else WARNING,
                        (item or {}).get('mensaje', 'Aún sin snapshot: se hace a diario, también tras el cambio.')[:240]))
    ready = set((actions.get('clientes') or {}).get('listos') or {})
    active = {str(pk) for pk in Client._base_manager.filter(active=True).values_list('pk', flat=True)}
    pending = len(active - ready)
    found.append(_check('Paneles de los clientes', OK if not pending else WARNING,
                        f'{len(active)} clientes verificados.' if not pending else
                        f'{pending} de {len(active)} clientes sin verificar todavía (se verifican tres por minuto).'))
    found.append(_reader())
    found.append(_api())
    try:
        found.append(_check('Trabajos del portal', OK, f'{len(_timers())} temporizadores listos para activar.'))
    except OSError:
        found.append(_check('Trabajos del portal', BLOCK, f'Falta {traslado.TIMERS_FILE}: importar antes con trasladar_portal --importar.'))
    except ValueError as exc:
        found.append(_check('Trabajos del portal', BLOCK, str(exc)))
    return found


def _vpn(item, used):
    from .vpn import PUBLIC_KEY
    if not used:
        return _check('VPN de sedes', OK, 'Sin sedes con VPN.')
    if not item or not item.get('ok'):
        return _check('VPN de sedes', BLOCK, (item or {}).get('mensaje', 'Sin resultado en el informe: sin dato.')[:240])
    try:
        local = PUBLIC_KEY.read_text().strip()
    except OSError:
        local = ''
    if not local or item.get('clave_servidor') != local:
        return _check('VPN de sedes', BLOCK, 'La VM de Wazuh no usa la clave del servidor de la VPN de socibred '
                      '(/etc/wireguard/wg-soc.key): las sedes no conectarían.')
    return _check('VPN de sedes', OK, 'Misma clave del servidor que socibred.')


def _reader():
    from .reporting import _search, indexer_authorization
    try:
        _search({'size': 0, 'track_total_hits': False, 'query': {'match_all': {}}}, indexer_authorization(),
                index='wazuh-events-v5-*')
    except Exception:  # sin la respuesta del indexador en el mensaje
        return _check('Lector del indexador', BLOCK, 'El portal no puede leer el indexador de la VM de Wazuh con su lector.')
    return _check('Lector del indexador', OK, 'Lee los eventos de Wazuh 5.')


def _api():
    from . import wazuh5_agentes, wazuh_api
    try:
        summary = wazuh5_agentes.agent_summary(wazuh_api.client())
    except wazuh_api.ApiError as exc:
        return _check('API del servidor', WARNING, f'{exc} Salud del SOC no verá los agentes.')
    return _check('API del servidor', OK, f'{summary["total"]} agentes ({summary["wazuh4"]} con Wazuh 4).')


def blocked(found):
    return [c for c in found if c['estado'] == BLOCK]


def _timers():
    from . import traslado
    names = [line.strip() for line in traslado.TIMERS_FILE.read_text().splitlines() if line.strip()]
    unknown = [n for n in names if n not in traslado.PORTAL_TIMERS]
    if unknown:
        raise ValueError('La lista de temporizadores tiene nombres que no son del portal.')
    return names


def start(now=None, run=None):
    """Empieza: cursor de Wazuh 5 desde el traslado final y temporizadores activados. Devuelve las líneas de lo hecho.
    Se puede repetir: no mueve un cursor que ya avanzó."""
    from . import traslado
    from .models import WorkerState
    now = now or timezone.now()
    run = run or traslado._systemctl
    found = checks(now)
    if blocked(found):
        raise ValueError(f'Hay {len(blocked(found))} bloqueos en la comprobación: no se empieza.')
    done = []
    moved = WorkerState.objects.filter(pk=TRANSFER_STATE).first()
    since = None
    if moved and moved.details.get('creado'):
        created = datetime.fromisoformat(moved.details['creado'])
        if timedelta(0) <= now - created <= MAX_LOOKBACK:
            since = created
    receipts, _ = WorkerState.objects.get_or_create(name='receipts')
    details = dict(receipts.details or {})
    if not (details.get('wazuh5') or {}).get('since') and since:
        details['wazuh5'] = {'since': since.isoformat()}
        WorkerState.objects.filter(pk=receipts.pk).update(details=details)
        done.append(f'Lectura de Wazuh 5 desde el traslado final ({since.isoformat(timespec="minutes")}).')
    elif details.get('wazuh5'):
        done.append('La lectura de Wazuh 5 ya tenía su cursor: no se mueve.')
    else:
        done.append('Sin traslado reciente: la lectura de Wazuh 5 empieza 10 minutos atrás.')
    timers = _timers()
    if timers:
        result = run('enable', '--now', *timers)
        if getattr(result, 'returncode', 0) != 0:
            raise ValueError('systemctl no activó los temporizadores: revisar journalctl.')
    done.append(f'Activados {len(timers)} temporizadores: ' + ', '.join(timers) + '.')
    WorkerState.objects.update_or_create(pk=STATE, defaults={'last_run_at': now, 'details': {
        'empezado': now.isoformat(), 'desde': since.isoformat() if since else None, 'temporizadores': timers}})
    return done


def stop(now=None, run=None):
    """Vuelta atrás en el portal nuevo: para y desactiva sus temporizadores para que no salga nada."""
    from . import traslado
    from .models import WorkerState
    now = now or timezone.now()
    run = run or traslado._systemctl
    timers = traslado.stop_writers(run)
    run('start', 'soc-portal.service')
    WorkerState.objects.update_or_create(pk=STATE, defaults={'last_run_at': now, 'details': {
        'parado': now.isoformat(), 'temporizadores': timers}})
    return [f'Parados {len(timers)} temporizadores y los trabajos del portal; el portal sigue en marcha sin enviar nada.']
