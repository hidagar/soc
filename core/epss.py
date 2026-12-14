"""Probabilidad de explotación de las vulnerabilidades (EPSS de FIRST), junto a la marca KEV que ya llega de NVD (M11).

- **Qué es:** EPSS estima la probabilidad de que se intente explotar una CVE en los próximos 30 días (0 a 1), con su
  percentil frente al resto de CVE. Lo publica FIRST a diario, público y gratuito (`https://api.first.org/data/v1/epss`).
  No es la gravedad (CVSS) ni prueba que una vulnerabilidad afecte o se haya explotado en un cliente (invariante 4).
- **Qué se consulta:** solo identificadores de CVE: los de los firewalls con exposición y los de las vulnerabilidades
  abiertas de los equipos. Nunca nada de los clientes. Otros identificadores (GHSA, USN…) no tienen EPSS.
- **Trabajo `epss`** (cada hora), en bloques de 100, por HTTPS verificado y sin redirecciones:
  - las CVE que aún no se han consultado, enseguida;
  - una vez al día, una ronda que vuelve a consultarlas todas. Si no cabe en una pasada (unos 100 s) o un bloque
    falla, la ronda sigue en la pasada siguiente: no cuenta como completa ni borra nada hasta terminar (invariante 5).
    Una ronda que lleva 20 h sin terminar vuelve a empezar, para que «actualizada el» no sea más antigua de lo que dice;
  - una CVE que FIRST no conoce se guarda «sin EPSS» con la fecha de la consulta, y se vuelve a preguntar en la ronda;
  - al terminar una ronda se quitan las CVE que ya no se vigilan.
- **Uso:** el valor con su fecha y su fuente; sin dato, «sin EPSS» (nunca 0). Solo cambia el orden dentro de la misma
  gravedad, nunca la gravedad publicada ni KEV. Desde el 10 % se resalta, como orientación.
- **Salud:** sin una ronda completa en tres días, aviso de plataforma en «Salud del SOC».
"""
import json
import re
import time
from datetime import date, timedelta
from urllib import error as url_error
from urllib import request as url_request
from urllib.parse import urlencode

from django.db import transaction
from django.utils import timezone
from django.utils.dateparse import parse_datetime

from .vulnerability_models import EpssScore

API = 'https://api.first.org/data/v1/epss'
BATCH = 100
CHUNK = 1000  # valores por consulta IN (SQLite admite 32 766 parámetros)
REFRESH = timedelta(hours=20)
STALE = timedelta(days=3)
BUDGET_SECONDS = 100  # el trabajo dispone de 180 s
MAX_BYTES = 1024 * 1024
HIGH = 0.10  # desde el 10 % se resalta (orientación habitual), sin cambiar la gravedad
STATE = 'epss'
ISSUE = 'platform:epss'
CVE = re.compile(r'^CVE-\d{4}-\d{4,7}$')
SOURCE = 'EPSS de FIRST'


class EpssError(Exception):
    pass


def wanted():
    """CVE que se muestran hoy: firewalls con exposición (abierta o no) y vulnerabilidades abiertas de los equipos."""
    from .models import DeviceExposure, EndpointVulnerability
    values = set(DeviceExposure._base_manager.values_list('record__cve_id', flat=True).distinct())
    values |= set(EndpointVulnerability._base_manager.filter(resolved_at=None).values_list('cve', flat=True).distinct())
    normalized = {v.strip().upper() for v in values if v}
    return sorted(v for v in normalized if CVE.match(v))


def fetch(cves, timeout=30):
    """{cve: (epss, percentil, fecha)} de un bloque. Las CVE que FIRST no conoce no vienen."""
    from .mail_delivery import _NoRedirect
    if not cves or len(cves) > BATCH or not all(CVE.match(c) for c in cves):
        raise EpssError('Bloque de CVE no válido.')
    req = url_request.Request(API + '?' + urlencode({'cve': ','.join(cves), 'limit': len(cves)}),
                              headers={'Accept': 'application/json', 'User-Agent': 'centro-soc-epss/1'})
    try:
        with url_request.build_opener(_NoRedirect()).open(req, timeout=timeout) as response:
            raw = response.read(MAX_BYTES + 1)
    except url_error.HTTPError as exc:
        raise EpssError(f'FIRST respondió HTTP {exc.code}.') from None
    except (url_error.URLError, TimeoutError, OSError):
        raise EpssError('No se pudo conectar con FIRST.') from None
    if len(raw) > MAX_BYTES:
        raise EpssError('Respuesta de FIRST demasiado grande.')
    try:
        data = json.loads(raw)
    except ValueError:
        raise EpssError('FIRST devolvió datos no válidos.') from None
    if not isinstance(data, dict) or data.get('status') != 'OK' or not isinstance(data.get('data'), list):
        raise EpssError('FIRST devolvió datos inesperados.')
    if isinstance(data.get('total'), int) and data['total'] > len(data['data']):
        raise EpssError('FIRST no devolvió todas las CVE del bloque.')  # incompleta: no cuenta (invariante 5)
    asked, result = set(cves), {}
    for row in data['data']:
        try:
            cve, value, percentile = str(row['cve']).upper(), float(row['epss']), float(row['percentile'])
            scored_on = date.fromisoformat(str(row['date']))
        except (KeyError, TypeError, ValueError):
            raise EpssError('FIRST devolvió una fila no válida.') from None
        if cve not in asked or not (0 <= value <= 1) or not (0 <= percentile <= 1):
            raise EpssError('FIRST devolvió una fila no válida.')
        result[cve] = (value, percentile, scored_on)
    return result


def _state():
    from .models import WorkerState
    row = WorkerState.objects.filter(name=STATE).first()
    return dict(row.details or {}) if row else {}


def _save(details):
    from .models import WorkerState
    with transaction.atomic():
        WorkerState.reserve(STATE)  # reserva temprana del escritor (SQLite)
        WorkerState.objects.filter(name=STATE).update(details=details)


def _store(block, found, now):
    """Guarda un bloque entero: lo que FIRST conoce con su valor y el resto «sin EPSS», todo con la fecha de consulta."""
    with transaction.atomic():
        for cve in block:
            value, percentile, scored_on = found.get(cve, (None, None, None))
            EpssScore.objects.update_or_create(cve_id=cve, defaults={'epss': value, 'percentile': percentile,
                                                                     'scored_on': scored_on, 'fetched_at': now})


def sync(now=None, fetcher=None, budget=BUDGET_SECONDS):
    """Consulta las CVE nuevas y avanza la ronda diaria. Devuelve cuántas se consultaron en esta pasada."""
    from .models import OperationalIssue
    from .operations import set_issue
    now = now or timezone.now()
    fetcher = fetcher or fetch
    details = _state()
    cves = wanted()
    last_full = parse_datetime(details.get('last_full') or '')
    round_started = parse_datetime(details.get('round_started') or '')
    if round_started is None and (last_full is None or now - last_full >= REFRESH):
        round_started = now  # empieza la ronda diaria
    elif round_started and now - round_started >= REFRESH:
        round_started = now  # una ronda atascada (FIRST no responde) vuelve a empezar: «actualizada el» nunca es más antigua
    fetched = dict(EpssScore.objects.values_list('cve_id', 'fetched_at'))  # tabla pequeña: solo CVE vigiladas
    if round_started:
        pending = [c for c in cves if c not in fetched or fetched[c] < round_started]
    else:
        pending = [c for c in cves if c not in fetched]
    started, asked, error, finished = time.monotonic(), 0, '', True
    for start in range(0, len(pending), BATCH):
        if asked and time.monotonic() - started > budget:
            finished = False  # sigue en la pasada siguiente
            break
        block = pending[start:start + BATCH]
        try:
            _store(block, fetcher(block), now)
        except EpssError as exc:
            error, finished = str(exc), False
            break
        asked += len(block)
    details.update(checked_at=now.isoformat(), error=error, watched=len(cves))
    if round_started and finished:
        details['last_full'], details['round_started'] = round_started.isoformat(), None
        stale = sorted(set(fetched) - set(cves))  # lo que ya no se vigila, solo tras una ronda completa
        for start in range(0, len(stale), CHUNK):
            EpssScore.objects.filter(cve_id__in=stale[start:start + CHUNK]).delete()
    elif round_started:
        details['round_started'] = round_started.isoformat()
    _save(details)
    last_full = parse_datetime(details.get('last_full') or '')
    if error and (last_full is None or now - last_full > STALE):
        set_issue(ISSUE, 'No se actualiza la probabilidad de explotación (EPSS)',
                  details='Las vulnerabilidades se ordenan con datos de EPSS de más de tres días. ' + error[:200], now=now)
    elif last_full and now - last_full <= STALE:
        OperationalIssue.objects.filter(key=ISSUE, active=True).update(active=False, resolved_at=now)
    if error:
        raise EpssError(error)
    return asked


def run(now=None):
    """Trabajo `epss`."""
    return sync(now)


def status():
    details = _state()
    return {'checked_at': parse_datetime(details.get('checked_at') or ''), 'last_full': parse_datetime(details.get('last_full') or ''),
            'error': details.get('error', ''), 'watched': details.get('watched', 0)}


# --- Presentación ---------------------------------------------------------------------------------

def label(value):
    """Porcentaje legible: 97 %, 3,4 %, 0,35 %, < 0,1 %."""
    pct = value * 100
    if pct >= 10:
        return f'{pct:.0f} %'
    if pct >= 1:
        return f'{pct:.1f} %'.replace('.', ',')
    if pct >= 0.1:
        return f'{pct:.2f} %'.replace('.', ',')
    return '< 0,1 %'


def describe(score):
    """Lo que necesita una plantilla, o None sin EPSS (se muestra «sin EPSS», nunca 0)."""
    if score is None or score.epss is None:
        return None
    return {'value': score.epss, 'label': label(score.epss), 'percentile': int(min(score.percentile or 0, 0.999) * 100),
            'date': score.scored_on, 'high': score.epss >= HIGH, 'source': SOURCE}


def scores(cves):
    """{cve: describe(...)} de las CVE pedidas que tienen EPSS."""
    wanted_cves = sorted({c.strip().upper() for c in cves if c})
    result = {}
    for start in range(0, len(wanted_cves), CHUNK):
        for score in EpssScore.objects.filter(cve_id__in=wanted_cves[start:start + CHUNK], epss__isnull=False):
            result[score.cve_id] = describe(score)
    return result


def sort_value(item):
    """Para ordenar de mayor a menor dentro de la misma gravedad; sin EPSS cuenta como 0 (y se muestra «sin EPSS»)."""
    return -(item['value'] if item else 0)
