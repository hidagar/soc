"""Configuración segura de los equipos de los clientes: evaluación SCA de Wazuh (benchmarks CIS y similares).

- Entrada: las alertas `sca` de los agentes de PC y servidores (`endpoints.observe`, desde `alerts.json`) y su
  recuperación desde el indexador. El agente de Wazuh evalúa sus políticas por defecto cada 12 horas; no hace
  falta cambiar su configuración. Solo cuentan los equipos asignados y desde su asignación (invariante 2).
- Wazuh envía la alerta de cada comprobación en el primer análisis y cuando su resultado cambia, y un resumen
  (puntuación, superadas y fallidas) cuando cambia el análisis. El SOC guarda el último resultado de cada
  comprobación; un evento más antiguo que llega tarde no pisa uno posterior. Las comprobaciones «no aplica» no
  generan alerta (nivel 0) y no se ven.
- Límite: de un equipo asignado antes de que su primer análisis llegara al SOC solo se conoce lo que haya cambiado
  después (y lo que recupere el indexador, hasta 30 días atrás en la primera pasada).
- Una comprobación fallida es una recomendación de bastionado, no una vulnerabilidad explotada ni un ataque
  (invariante 4). El cliente ve el equipo, la política, la puntuación y el título de lo que no cumple; el texto de
  corrección del benchmark y los identificadores quedan para el SOC (invariante 3).
"""
from datetime import timedelta

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.db import transaction
from django.db.models import Count, Max, Q
from django.http import Http404, HttpResponseForbidden
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_http_methods, require_POST

from .models import Client, EndpointAgent, EndpointPolicy, EndpointPolicyCheck, EndpointPolicyException
from .request_values import posted_id
from .security import audit

RESULTS = {'passed': 'passed', 'failed': 'failed', 'not applicable': 'not_applicable', 'not_applicable': 'not_applicable'}
MAX_COMPLIANCE = 20
REGRESSED_DAYS = 7
LOW_SCORE = 50
RECOVERY_INITIAL_DAYS = 30


def _clean(value, size):
    from .endpoints import _clean as clean
    return clean(value, size)


def _text(value, size=4000):
    """Texto largo del benchmark: conserva los saltos de línea, sin otros caracteres de control."""
    import re
    return re.sub(r'[\x00-\x09\x0b-\x1f\x7f]+', ' ', str(value or '')).strip()[:size]


def _count(value):
    from .endpoints import _number
    return _number(value)


def sca_event(source):
    """El bloque `data.sca` si es una alerta SCA de comprobación o de resumen; si no, None."""
    rule = source.get('rule') if isinstance(source.get('rule'), dict) else {}
    groups = rule.get('groups') if isinstance(rule.get('groups'), list) else []
    data = source.get('data') if isinstance(source.get('data'), dict) else {}
    sca = data.get('sca') if isinstance(data.get('sca'), dict) else None
    if sca is None or 'sca' not in groups or sca.get('type') not in ('check', 'summary'):
        return None
    return sca


def _result(check):
    result = str(check.get('result') or '').strip().lower()
    if not result and 'not applicable' in str(check.get('status') or '').lower():
        result = 'not applicable'
    return RESULTS.get(result)


def _compliance(value):
    if not isinstance(value, dict):
        return {}
    out = {}
    for key, item in list(value.items())[:MAX_COMPLIANCE]:
        text = ', '.join(str(v) for v in item) if isinstance(item, list) else str(item)
        out[_clean(key, 60)] = _clean(text, 200)
    return out


def record(endpoint, sca, stamp, now, cache):
    """Guarda una alerta SCA de un equipo asignado. Llamada desde `endpoints.observe` dentro del lote."""
    policy_id = _clean(sca.get('policy_id'), 120)
    if not policy_id:
        return
    name = _clean(sca.get('policy'), 200)
    key = ('sca', endpoint.pk, policy_id)
    policy = cache.get(key)
    if policy is None:
        policy, _ = EndpointPolicy._base_manager.get_or_create(
            agent=endpoint, policy_id=policy_id,
            defaults={'client_scope_id': endpoint.client_id, 'name': name, 'first_seen_at': stamp, 'updated_at': now})
        cache[key] = policy
    if name and name != policy.name:
        EndpointPolicy._base_manager.filter(pk=policy.pk).update(name=name)
        policy.name = name
    if sca['type'] == 'summary':
        if policy.scanned_at and stamp < policy.scanned_at:
            return
        values = {'score': _count(sca.get('score')), 'passed': _count(sca.get('passed')), 'failed': _count(sca.get('failed')),
                  'invalid': _count(sca.get('invalid')), 'total': _count(sca.get('total_checks')),
                  'scan_id': _clean(sca.get('scan_id'), 40), 'scanned_at': stamp, 'updated_at': now}
        if values['score'] is not None:
            values['score'] = min(values['score'], 100)
        EndpointPolicy._base_manager.filter(pk=policy.pk).update(**values)
        for field, value in values.items():
            setattr(policy, field, value)
        return
    check = sca.get('check') if isinstance(sca.get('check'), dict) else {}
    check_id, result = _clean(check.get('id'), 20), _result(check)
    if not check_id or not result:
        return
    fields = {'title': _clean(check.get('title'), 300) or f'Comprobación {check_id}', 'result': result,
              'description': _text(check.get('description')), 'rationale': _text(check.get('rationale')),
              'remediation': _text(check.get('remediation')), 'compliance': _compliance(check.get('compliance')),
              'observed_at': stamp}
    row = EndpointPolicyCheck._base_manager.filter(agent=endpoint, policy_id=policy_id, check_id=check_id).first()
    if row is None:
        previous = RESULTS.get(str(check.get('previous_result') or '').strip().lower(), '')
        EndpointPolicyCheck._base_manager.create(
            agent=endpoint, client_scope_id=endpoint.client_id, policy_id=policy_id, check_id=check_id,
            previous_result=previous, first_seen_at=stamp, changed_at=stamp if previous and previous != result else None,
            **fields)
        return
    if stamp < row.observed_at:
        return  # llega tarde: no deshace un resultado posterior
    if result != row.result:
        fields.update(previous_result=row.result, changed_at=stamp)
    EndpointPolicyCheck._base_manager.filter(pk=row.pk).update(**fields)


# --- Excepciones aceptadas por el cliente ------------------------------------------------------

def _exception_filter(now=None):
    """Q de las comprobaciones cubiertas por una excepción aceptada y vigente, o None si no hay ninguna."""
    now = now or timezone.now()
    condition = None
    for exc in EndpointPolicyException._base_manager.filter(status='accepted', expires_at__gt=now):
        part = Q(client_scope_id=exc.client_id, policy_id=exc.policy_id, check_id=exc.check_id)
        if exc.agent_id:
            part &= Q(agent_id=exc.agent_id)
        condition = part if condition is None else condition | part
    return condition


def excepted_ids(checks, now=None):
    """pk de las comprobaciones que no cumplen y que el cliente ha aceptado como excepción."""
    condition = _exception_filter(now)
    if condition is None:
        return set()
    return set(checks.filter(condition, result='failed').values_list('pk', flat=True))


# --- Resúmenes ---------------------------------------------------------------------------------

def policy_rows(policies):
    """Por equipo y política: puntuación (la de Wazuh si hay resumen; si no, calculada con lo recibido), sin contar
    las comprobaciones que el cliente ha aceptado como excepción."""
    policies = list(policies.select_related('agent__client', 'agent__site'))
    counts, excepted = {}, {}
    if policies:
        agent_ids = {p.agent_id for p in policies}
        checks = EndpointPolicyCheck._base_manager.filter(agent_id__in=agent_ids)
        for row in (checks.values('agent_id', 'policy_id').annotate(passed=Count('pk', filter=Q(result='passed')),
                                                                     failed=Count('pk', filter=Q(result='failed')),
                                                                     last=Max('observed_at'))):
            counts[(row['agent_id'], row['policy_id'])] = row
        condition = _exception_filter()
        if condition is not None:
            for row in checks.filter(condition, result='failed').values('agent_id', 'policy_id').annotate(n=Count('pk')):
                excepted[(row['agent_id'], row['policy_id'])] = row['n']
    rows = []
    for policy in policies:
        seen = counts.get((policy.agent_id, policy.policy_id), {})
        accepted = excepted.get((policy.agent_id, policy.policy_id), 0)
        passed, failed = seen.get('passed', 0), max(0, seen.get('failed', 0) - accepted)
        computed = round(passed * 100 / (passed + failed)) if passed + failed else None
        from_summary = bool(policy.scanned_at and policy.score is not None)
        score = policy.score if from_summary else computed
        if from_summary and accepted and policy.passed is not None and policy.failed is not None:
            remaining = max(0, policy.failed - accepted)
            score = round(policy.passed * 100 / (policy.passed + remaining)) if policy.passed + remaining else score
        last = max([d for d in (policy.scanned_at, seen.get('last')) if d] or [policy.first_seen_at])
        rows.append({'policy': policy, 'agent': policy.agent, 'score': score, 'from_summary': from_summary, 'passed': passed,
                     'failed': failed, 'excepted': accepted, 'last': last, 'reported_failed': policy.failed,
                     'reported_total': policy.total})
    rows.sort(key=lambda r: (r['score'] is None, r['score'] if r['score'] is not None else 0, r['agent'].name))
    return rows


def _assigned(queryset):
    return queryset.filter(agent__status='assigned')


def client_summary(client):
    """Para el portal y la ficha: equipos evaluados, puntuación media y equipos por debajo de 50."""
    rows = policy_rows(_assigned(EndpointPolicy.objects.filter(client_scope_id=client.pk)))
    scored = [r['score'] for r in rows if r['score'] is not None]
    devices = {r['agent'].pk for r in rows}
    low = {r['agent'].pk for r in rows if r['score'] is not None and r['score'] < LOW_SCORE}
    return {'devices': len(devices), 'average': round(sum(scored) / len(scored)) if scored else None,
            'low_devices': len(low), 'failed': sum(r['failed'] for r in rows)}


def top_failed(checks, limit=30):
    """Comprobaciones que no cumplen, agrupadas por política y título, las de más equipos primero. Las aceptadas como
    excepción por el cliente no aparecen."""
    groups = {}
    skip = excepted_ids(checks)
    for check in checks.filter(result='failed').select_related('agent').order_by('policy_id', 'check_id')[:20000]:
        if check.pk in skip:
            continue
        group = groups.setdefault((check.policy_id, check.title), {
            'policy_id': check.policy_id, 'check_id': check.check_id, 'title': check.title, 'devices': [], 'regressed': 0,
            'remediation': check.remediation, 'rationale': check.rationale, 'compliance': check.compliance, 'agents': {}})
        group['devices'].append(check.agent.name)
        group['agents'][check.agent_id] = check.agent.name
        group['regressed'] += int(check.regressed)
    rows = sorted(groups.values(), key=lambda g: (-len(g['devices']), -g['regressed'], g['title']))
    for row in rows:
        row['devices'] = sorted(set(row['devices']))
        row['agents'] = sorted(row['agents'].items(), key=lambda item: item[1])
    return rows[:limit], len(rows)


REVIEW_MONTHS = (6, 12, 24)


@login_required
@never_cache
@require_http_methods(['GET', 'POST'])
def overview(request):
    """Página del SOC: puntuación por equipo, lo que más se repite sin cumplir, lo que ha empeorado y las excepciones."""
    if not request.user.has_perm('core.manage_operations'):
        return HttpResponseForbidden('Permiso de operaciones requerido.')
    now = timezone.now()
    if request.method == 'POST':
        response = _exception_action(request, now)
        return response if response is not None else redirect(request.get_full_path())
    selected = request.GET.get('client', '')
    policies = _assigned(EndpointPolicy.objects.all())
    checks = _assigned(EndpointPolicyCheck.objects.all())
    if selected.isdigit():
        policies = policies.filter(client_scope_id=int(selected))
        checks = checks.filter(client_scope_id=int(selected))
    rows = policy_rows(policies)
    failed, groups = top_failed(checks)
    regressed = list(checks.filter(result='failed', previous_result='passed',
                                   changed_at__gte=now - timedelta(days=REGRESSED_DAYS))
                     .select_related('agent').order_by('-changed_at')[:100])
    scored = [r['score'] for r in rows if r['score'] is not None]
    assigned = EndpointAgent.objects.filter(status='assigned')
    if selected.isdigit():
        assigned = assigned.filter(client_id=int(selected))
    kpis = {'devices': len({r['agent'].pk for r in rows}), 'assigned': assigned.count(),
            'average': round(sum(scored) / len(scored)) if scored else None,
            'low': len({r['agent'].pk for r in rows if r['score'] is not None and r['score'] < LOW_SCORE}),
            'regressed': len(regressed)}
    clients = {c.pk: c for c in Client.objects.all()}
    for row in rows:
        row['client'] = clients.get(row['policy'].client_scope_id)
    exceptions = EndpointPolicyException.objects.select_related('client', 'agent', 'proposed_by', 'decided_by')
    if selected.isdigit():
        exceptions = exceptions.filter(client_id=int(selected))
    exceptions = list(exceptions[:200])
    pending = {(e.policy_id, e.check_id) for e in exceptions if e.status == 'proposed'}
    for group in failed:
        group['proposed'] = (group['policy_id'], group['check_id']) in pending
    kpis['exceptions'] = sum(1 for e in exceptions if e.active(now))
    return render(request, 'endpoint_hardening.html', {
        'rows': rows, 'failed': failed, 'groups': groups, 'regressed': regressed, 'kpis': kpis,
        'clients': Client.objects.filter(active=True), 'selected_client': selected, 'low_score': LOW_SCORE,
        'regressed_days': REGRESSED_DAYS, 'exceptions': exceptions, 'review_months': REVIEW_MONTHS})


def _exception_action(request, now):
    """Proponer una excepción al cliente, retirar una propuesta o revocar una aceptada. Decide el cliente."""
    action = request.POST.get('action', '')
    if action == 'propose':
        client = Client.objects.filter(pk=posted_id(request, 'client'), active=True).first()
        policy_id, check_id = request.POST.get('policy_id', '')[:120], request.POST.get('check_id', '')[:20]
        reason = request.POST.get('reason', '').strip()[:2000]
        months = int(request.POST.get('months', '12')) if request.POST.get('months', '').isdigit() else 12
        if client is None or not reason or months not in REVIEW_MONTHS:
            messages.error(request, 'Elige el cliente, explica el motivo y el plazo de revisión.')
            return None
        checks = EndpointPolicyCheck.objects.filter(client_scope_id=client.pk, policy_id=policy_id, check_id=check_id,
                                                    result='failed', agent__status='assigned')
        agent = None
        if request.POST.get('agent', '').isdigit():
            agent = EndpointAgent.objects.filter(pk=int(request.POST['agent']), client=client, status='assigned').first()
            checks = checks.filter(agent=agent) if agent else checks.none()
        check = checks.select_related('agent').first()
        if check is None:
            messages.error(request, 'Esa comprobación ya no falla en los equipos de ese cliente.')
            return None
        open_rows = EndpointPolicyException.objects.filter(client=client, policy_id=policy_id, check_id=check_id,
                                                           agent=agent, status__in=('proposed', 'accepted'))
        if any(r.status == 'proposed' or r.active(now) for r in open_rows):
            messages.info(request, 'Ya hay una excepción propuesta o vigente para esa comprobación.')
            return None
        with transaction.atomic():
            row = EndpointPolicyException.objects.create(
                client=client, agent=agent, policy_id=policy_id, check_id=check_id, title=check.title, reason=reason,
                compensating=request.POST.get('compensating', '').strip()[:2000], review_months=months,
                proposed_by=request.user, proposed_at=now)
            audit('hardening.exception_proposed', client, {'exception': row.pk})
        messages.success(request, f'Excepción propuesta a {client.name}. No cuenta hasta que el cliente la acepte en su portal.')
        return None
    if action not in ('withdraw', 'revoke'):
        return HttpResponseForbidden('Acción no válida.')
    pk = request.POST.get('exception', '')
    row = EndpointPolicyException.objects.filter(pk=int(pk) if pk.isdigit() else 0).first()
    if row is None:
        messages.error(request, 'Esa excepción ya no existe o no está en tu ámbito.')
        return None
    allowed = ('proposed',) if action == 'withdraw' else ('accepted',)
    with transaction.atomic():
        changed = EndpointPolicyException.objects.filter(pk=row.pk, status__in=allowed).update(
            status='revoked', revoked_by=request.user, revoked_at=now)
        if changed:
            audit('hardening.exception_' + action, row.client, {'exception': row.pk})
    messages.success(request, 'Propuesta retirada.' if action == 'withdraw' and changed else
                     'Excepción revocada: la comprobación vuelve a contar.' if changed else 'Esa excepción ya había cambiado.')
    return None


# --- Portal del cliente (proyección explícita, invariante 3) -----------------------------------

def customer_context(client):
    """Equipo, sede, política, puntuación, cuántas no cumple y fecha; y los títulos de lo que no cumple, por equipos.
    Sin texto de corrección, identificadores de política o comprobación, ni datos de otros clientes."""
    rows = []
    for row in policy_rows(_assigned(EndpointPolicy.objects.filter(client_scope_id=client.pk))):
        agent = row['agent']
        rows.append({'device': agent.name, 'site': agent.site.name if agent.site else '', 'policy': row['policy'].name,
                     'score': row['score'], 'failed': row['failed'], 'last': row['last'],
                     'tone': 'attention' if row['score'] is not None and row['score'] < LOW_SCORE else 'ok'})
    failed, groups = top_failed(_assigned(EndpointPolicyCheck.objects.filter(client_scope_id=client.pk)), limit=15)
    return {'devices': rows, 'to_fix': [{'title': g['title'], 'devices': g['devices']} for g in failed],
            'to_fix_more': max(0, groups - len(failed)), 'low_score': LOW_SCORE, 'exceptions': customer_exceptions(client)}


EXCEPTION_LABELS = {'proposed': 'Pendiente de vuestra decisión', 'accepted': 'Aceptada', 'rejected': 'Rechazada',
                    'revoked': 'Revocada'}


def customer_exceptions(client, now=None):
    """Excepciones del cliente: qué recomendación, en qué equipos, por qué, medida compensatoria, estado y revisión.
    Sin identificadores de política o comprobación (invariante 3). Las revocadas o rechazadas, solo el último año."""
    now = now or timezone.now()
    rows = []
    for exc in (EndpointPolicyException.objects.filter(client=client).select_related('agent', 'decided_by')
                .filter(Q(status__in=('proposed', 'accepted')) | Q(proposed_at__gte=now - timedelta(days=365)))[:100]):
        rows.append({'pk': exc.pk, 'title': exc.title, 'scope': exc.agent.name if exc.agent else 'Todos los equipos',
                     'reason': exc.reason, 'compensating': exc.compensating, 'review_months': exc.review_months,
                     'status': 'expired' if exc.expired else exc.status,
                     'status_label': 'Caducada: hay que revisarla' if exc.expired else EXCEPTION_LABELS[exc.status],
                     'proposed_at': exc.proposed_at, 'decided_at': exc.decided_at, 'expires_at': exc.expires_at,
                     'decided_by': exc.decided_by.get_full_name() or exc.decided_by.get_username() if exc.decided_by else '',
                     'can_decide': exc.status == 'proposed', 'can_revoke': exc.active(now)})
    return rows


def pending_exceptions(client):
    return EndpointPolicyException.objects.filter(client=client, status='proposed').count()


def _months(months):
    return timedelta(days=round(months * 30.44))


@login_required
@require_POST
def customer_decision(request, pk):
    """El cliente acepta, rechaza o revoca una excepción. Exige MFA reciente (FRESH_MFA_VIEWS) y queda quién y cuándo."""
    from .service_development import customer_client
    client = customer_client(request)
    if not client.customer_endpoints_enabled:
        raise Http404
    row = get_object_or_404(EndpointPolicyException, pk=pk, client=client)
    decision = request.POST.get('decision', '')
    note = request.POST.get('note', '').strip()[:2000]
    now = timezone.now()
    with transaction.atomic():
        if decision in ('accepted', 'rejected'):
            changed = EndpointPolicyException.objects.filter(pk=row.pk, client=client, status='proposed').update(
                status=decision, decided_by=request.user, decided_at=now, decision_note=note,
                expires_at=now + _months(row.review_months) if decision == 'accepted' else None)
        elif decision == 'revoked':
            changed = EndpointPolicyException.objects.filter(pk=row.pk, client=client, status='accepted',
                                                             expires_at__gt=now).update(
                status='revoked', revoked_by=request.user, revoked_at=now)
        else:
            return HttpResponseForbidden('Decisión no válida.')
        if changed:
            audit('customer.hardening_exception', client, {'exception': row.pk, 'decision': decision})
    if not changed:
        messages.info(request, 'Esta excepción ya no está pendiente de esa decisión.')
    elif decision == 'accepted':
        messages.success(request, f'Excepción aceptada. Os pediremos revisarla dentro de {row.review_months} meses.')
    elif decision == 'rejected':
        messages.success(request, 'Excepción rechazada: la recomendación sigue pendiente de aplicar.')
    else:
        messages.success(request, 'Excepción revocada: la recomendación vuelve a contar.')
    return redirect(reverse('customer_endpoints') + '#excepciones')


# --- Recuperación desde el indexador -----------------------------------------------------------

def recovery_filter():
    """Alertas que recupera `endpoints.reconcile` (flujo «sca»)."""
    return {'bool': {'filter': [{'term': {'rule.groups': 'sca'}},
                                {'terms': {'data.sca.type': ['check', 'summary']}}]}}


# --- Wazuh 5: estado actual desde el indexador (M22, entrega 22.5) --------------------------------------------
#
# Wazuh 5 no envía una alerta por comprobación: guarda el resultado vigente de cada una en `wazuh-states-sca-*`
# (`check.id`, `check.name`, `check.result` «Passed» / «Failed» / «Not applicable», `policy.id`, `policy.name`,
# `state.modified_at`). Se lee esa fotografía de los equipos asignados y se guarda con la misma función que las
# alertas de Wazuh 4, así que el historial de cambios y las excepciones siguen igual. El resumen de cada política
# se calcula del mismo estado (puntuación de Wazuh: superadas / (superadas + fallidas)), solo con una lectura
# completa (invariante 5). El estado es la configuración actual del equipo y cuenta para el cliente al que está
# asignado; nunca se fecha antes de la asignación (invariante 2).

STATES_INDEX = 'wazuh-states-sca-*'
STATES_EVERY = timedelta(minutes=30)  # Wazuh evalúa las políticas cada 12 horas: no hace falta leer en cada pasada
STATES_PAGE = 500
STATES_PAGES = 40


def _state_stamp(value):
    from django.utils.dateparse import parse_datetime
    stamp = parse_datetime(str(value or '')) if value else None
    return stamp if stamp and not timezone.is_naive(stamp) else None


def read_states(agent_ids, search):
    """Todas las comprobaciones de esos agentes, o ValueError si la lectura no termina (invariante 5)."""
    from .indexer_results import complete, hits as checked_hits
    rows, after = [], None
    for _ in range(STATES_PAGES):
        body = {'size': STATES_PAGE, 'track_total_hits': False,
                'query': {'bool': {'filter': [{'terms': {'wazuh.agent.id': sorted(agent_ids)}}]}},
                'sort': [{field: {'order': 'asc', 'unmapped_type': 'keyword'}} for field in ('wazuh.agent.id', 'policy.id', 'check.id')],
                '_source': ['wazuh.agent.id', 'policy.id', 'policy.name', 'check.id', 'check.name', 'check.result',
                            'check.description', 'check.rationale', 'check.remediation', 'check.compliance', 'state.modified_at']}
        if after:
            body['search_after'] = after
        page = checked_hits(complete(search(body)))
        rows.extend(page)
        if len(page) < STATES_PAGE:
            return rows
        after = page[-1].get('sort')
        if not isinstance(after, list) or len(after) != 3:
            raise ValueError('Sin identidad estable para seguir leyendo el estado SCA.')
    raise ValueError('Más comprobaciones SCA de las previstas: no se resume nada.')


def sync_states(now=None, search=None):
    """Trabajo de Wazuh 5: guarda el estado SCA de los equipos asignados. Devuelve cuántas comprobaciones leyó."""
    from collections import defaultdict
    from .models import WorkerState
    now = now or timezone.now()
    last = WorkerState.objects.filter(name='endpoint-sca-states').first()
    if last and last.last_success_at and now - last.last_success_at < STATES_EVERY:
        return 0
    agents = {a.agent_id: a for a in EndpointAgent._base_manager.filter(status='assigned', retired_at__isnull=True,
                                                                         assigned_at__isnull=False).select_related('client')}
    if not agents:
        return 0
    if search is None:
        from .reporting import _search, indexer_authorization
        authorization = indexer_authorization()
        search = lambda body: _search(body, authorization, STATES_INDEX)  # noqa: E731
    rows = read_states(agents, search)
    summaries = defaultdict(lambda: {'passed': 0, 'failed': 0, 'invalid': 0, 'stamp': None, 'name': ''})
    counted = 0
    with transaction.atomic():
        WorkerState.reserve('endpoint-sca-states')  # escritor reservado antes de leer (SQLite, invariante 7)
        cache = {}
        known = {(row[0], row[1], row[2]): (row[3], row[4]) for row in EndpointPolicyCheck._base_manager.filter(
            agent__in=agents.values()).values_list('agent_id', 'policy_id', 'check_id', 'observed_at', 'result')}
        for hit in rows:
            source = hit.get('_source') or {}
            wazuh = source.get('wazuh') if isinstance(source.get('wazuh'), dict) else {}
            agent = agents.get(str((wazuh.get('agent') or {}).get('id') or ''))
            policy = source.get('policy') if isinstance(source.get('policy'), dict) else {}
            check = source.get('check') if isinstance(source.get('check'), dict) else {}
            modified = _state_stamp((source.get('state') or {}).get('modified_at') if isinstance(source.get('state'), dict) else None)
            result = RESULTS.get(str(check.get('result') or '').strip().lower())
            if agent is None or not policy.get('id') or not check.get('id') or not result or modified is None or modified > now:
                continue
            stamp = max(modified, agent.assigned_at)
            summary = summaries[(agent.agent_id, str(policy['id']))]
            summary['passed' if result == 'passed' else 'failed' if result == 'failed' else 'invalid'] += 1
            summary['stamp'] = max(summary['stamp'] or stamp, stamp)
            summary['name'] = policy.get('name') or summary['name']
            counted += 1
            seen = known.get((agent.pk, str(policy['id'])[:120], str(check['id'])[:20]))
            if seen and seen[0] >= stamp and seen[1] == result:
                continue  # sin cambios desde la última lectura
            record(agent, {'type': 'check', 'policy_id': policy['id'], 'policy': policy.get('name'),
                           'check': {'id': check['id'], 'title': check.get('name'), 'result': check.get('result'),
                                     'description': check.get('description'), 'rationale': check.get('rationale'),
                                     'remediation': check.get('remediation'), 'compliance': check.get('compliance')}},
                   stamp, now, cache)
        for (agent_id, policy_id), summary in summaries.items():
            decided = summary['passed'] + summary['failed']
            record(agents[agent_id], {'type': 'summary', 'policy_id': policy_id, 'policy': summary['name'],
                                      'score': round(summary['passed'] * 100 / decided) if decided else None,
                                      'passed': summary['passed'], 'failed': summary['failed'], 'invalid': summary['invalid'],
                                      'total_checks': decided + summary['invalid'], 'scan_id': ''},
                   summary['stamp'], now, cache)
        WorkerState.objects.filter(name='endpoint-sca-states').update(last_success_at=now, last_run_at=now, error='')
    return counted
