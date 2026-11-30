"""Plazos de atención (hoja de ruta 5): acuse, diagnóstico y resolución por gravedad, globales o por cliente.

Hitos, guardados en la incidencia la primera vez que ocurren (`record`):
- acuse: alguien asume el caso, se le asigna responsable o pasa a investigación;
- diagnóstico: primer avance documentado (nota, acción, tarea para el cliente o comprobación de la guía);
- resolución: la incidencia se marca resuelta; si se reabre, vuelve a contar.

Multiempresa (fase 3): cada empresa tiene sus plazos, su horario y sus objetivos generales; `config` y
`policies` usan la empresa activa o la indicada, y los trabajos recorren las empresas una a una.

El reloj es continuo (24x7) desde que el caso entra en el SOC (`created_at`) y no se detiene mientras se
espera al cliente. Solo cuentan los casos creados después de activar los plazos.

Escalado (`check`, trabajo «Avisos operativos», cada minuto): al vencer un plazo se anota en el
historial del caso y en la auditoría y se abre un aviso en «Salud del SOC»; con gravedad alta o crítica
es crítico y llega también por correo de operaciones.
"""
import re
from datetime import timedelta

from django.utils import timezone

from .models import Incident, IncidentUpdate, OperationalIssue, SlaPolicy, SlaSettings
from .tenancy import ACTIVE

MILESTONES = (('acknowledge', 'Acuse', 'acknowledged_at'), ('investigate', 'Diagnóstico', 'investigated_at'),
              ('resolve', 'Resolución', 'resolved_at'))
# Minutos (acuse, diagnóstico, resolución) por gravedad mientras no se configuren otros.
DEFAULTS = {'critical': (15, 60, 24 * 60), 'high': (30, 4 * 60, 3 * 24 * 60),
            'medium': (4 * 60, 24 * 60, 7 * 24 * 60), 'low': (24 * 60, 3 * 24 * 60, 30 * 24 * 60)}
DUE_SOON = 0.25  # queda menos de una cuarta parte del plazo
MAX_MINUTES = 90 * 24 * 60
STATE_LABELS = {'met': 'Cumplido', 'late': 'Cumplido fuera de plazo', 'breached': 'Vencido',
                'due_soon': 'Vence pronto', 'pending': 'En plazo', 'paused': 'En pausa: esperando al cliente'}
WAITING_TASK_STATUSES = ('pending', 'rework')  # la actuación está en manos del cliente


def config(tenant=ACTIVE):
    """Plazos de la empresa activa (o de `tenant`). Una empresa sin fila los tiene desactivados."""
    from .tenancy import own_row
    return own_row(SlaSettings, tenant)


def general_policies(tenant=ACTIVE):
    """Objetivos generales (sin cliente) de una empresa; los de la plataforma pueden no tener empresa."""
    from django.db.models import Q
    from .tenancy import active_tenant, is_platform
    tenant = active_tenant.get() if tenant is ACTIVE else tenant
    rows = SlaPolicy.objects.filter(client=None)
    return rows.filter(Q(tenant__is_platform=True) | Q(tenant__isnull=True)) if is_platform(tenant) else rows.filter(tenant=tenant)


def policies(tenant=ACTIVE):
    """{(cliente o None, gravedad): (acuse, diagnóstico, resolución)} con los valores por defecto debajo."""
    table = {(None, severity): values for severity, values in DEFAULTS.items()}
    for row in list(general_policies(tenant)) + list(SlaPolicy.objects.filter(client__isnull=False)):
        table[(row.client_id, row.severity)] = (row.acknowledge_minutes, row.investigate_minutes, row.resolve_minutes)
    return table


def _tenant_of(incident):
    from .tenancy import client_tenant
    return client_tenant(incident.client) if incident.client_id else None


def targets(incident, table):
    return table.get((incident.client_id, incident.severity)) or table[(None, incident.severity)]


def applies(incident, settings_row):
    return bool(settings_row and settings_row.enabled and settings_row.enabled_at
                and incident.created_at and incident.created_at >= settings_row.enabled_at)


def duration(minutes):
    """15 min · 4 h · 3 d · 1 d 6 h: lo mismo que acepta `parse_duration`."""
    if minutes % 1440 == 0:
        return f'{minutes // 1440} d'
    if minutes % 60 == 0:
        return f'{minutes // 60} h' if minutes < 1440 else f'{minutes // 1440} d {minutes % 1440 // 60} h'
    return f'{minutes} min'


def parse_duration(text):
    """«30 min», «4 h», «3 d», «1 d 6 h» o un número de minutos. ValueError si no se entiende."""
    value = (text or '').strip().lower().replace(',', '.')
    if value.isdigit():
        minutes = int(value)
    else:
        parts = re.findall(r'(\d+)\s*(min|m|h|d)\b', value)
        if not parts or re.sub(r'(\d+)\s*(min|m|h|d)\b', '', value).strip():
            raise ValueError(f'No se entiende «{text[:20]}»: usa por ejemplo 30 min, 4 h o 3 d.')
        minutes = sum(int(n) * {'min': 1, 'm': 1, 'h': 60, 'd': 1440}[unit] for n, unit in parts)
    if not 1 <= minutes <= MAX_MINUTES:
        raise ValueError('Cada plazo debe estar entre 1 minuto y 90 días.')
    return minutes


def evaluate(incident, now=None, table=None, settings_row=None):
    """Estado de cada hito: [{key, label, target, deadline, done_at, state, state_label}]; [] si no aplica."""
    now = now or timezone.now()
    if settings_row is None or table is None:
        tenant = _tenant_of(incident)
        settings_row = settings_row if settings_row is not None else config(tenant)
        table = table or policies(tenant)
    if not applies(incident, settings_row):
        return []
    from . import business_hours
    # Las incidencias altas y críticas cuentan siempre las 24 horas.
    calendar = (business_hours.calendar_for(settings_row)
                if settings_row.business_minor_incidents and incident.severity in ('medium', 'low') else None)
    rows = []
    for (key, label, field), minutes in zip(MILESTONES, targets(incident, table)):
        start = incident.created_at
        paused = False
        if key == 'resolve' and settings_row.pause_incidents_waiting:
            # La espera del cliente alarga el plazo de resolución; acuse y diagnóstico son solo del SOC.
            waiting = incident.sla_waiting_since
            if calendar:
                extra = incident.sla_waited_work_minutes + (calendar.between(waiting, now) if waiting else 0)
                deadline = calendar.add(start, minutes + extra)
            else:
                extra = timedelta(seconds=incident.sla_waited_seconds) + (max(timedelta(0), now - waiting) if waiting else timedelta(0))
                deadline = start + timedelta(minutes=minutes) + extra
            paused = waiting is not None
        else:
            deadline = business_hours.deadline(calendar, start, minutes)
        resolved = incident.resolved_at if incident.status == 'resolved' else None
        # Un caso resuelto ha pasado por el acuse y el diagnóstico aunque nadie los registrara antes.
        done = resolved if key == 'resolve' else getattr(incident, field) or resolved
        if done:
            state = 'met' if done <= deadline else 'late'
        elif paused:
            state = 'paused'
        elif now > deadline:
            state = 'breached'
        elif business_hours.remaining_minutes(calendar, now, deadline) <= minutes * DUE_SOON:
            state = 'due_soon'
        else:
            state = 'pending'
        rows.append({'key': key, 'label': label, 'target': minutes, 'target_label': duration(minutes),
                     'deadline': deadline, 'done_at': done, 'state': state, 'state_label': STATE_LABELS[state],
                     'business': calendar is not None})
    return rows


def next_due(rows):
    """El primer hito pendiente (vencido o no), o None."""
    pending = [row for row in rows if row['state'] in ('breached', 'due_soon', 'pending')]
    return min(pending, key=lambda row: row['deadline']) if pending else None


def attention(incidents, now=None):
    """Casos abiertos con algún plazo vencido o a punto de vencer, con su próximo hito."""
    now, table, settings_row = now or timezone.now(), policies(), config()
    if not (settings_row and settings_row.enabled):
        return []
    result = []
    for incident in incidents:
        upcoming = next_due(evaluate(incident, now, table, settings_row))
        if upcoming and upcoming['state'] in ('breached', 'due_soon'):
            incident.sla_next = upcoming
            result.append(incident)
    return result


def record(incident, *milestones, now=None):
    """Primera vez que ocurre un hito. Actualización condicional: dos peticiones a la vez no lo pisan.
    El diagnóstico implica el acuse."""
    now = now or timezone.now()
    fields = {'acknowledge': 'acknowledged_at', 'investigate': 'investigated_at'}
    wanted = set(milestones) | ({'acknowledge'} if 'investigate' in milestones else set())
    for key in ('acknowledge', 'investigate'):
        if key in wanted and getattr(incident, fields[key]) is None:
            if Incident._base_manager.filter(pk=incident.pk, **{fields[key]: None}).update(**{fields[key]: now}):
                setattr(incident, fields[key], now)


def sync_waiting(now=None, settings_row=None, tenant=None):
    """Anota cuándo empieza y termina la espera del cliente en cada incidencia abierta. Devuelve los cambios.

    Una incidencia espera al cliente mientras tenga una actuación publicada en su portal pendiente de
    su respuesta. Lo ejecuta el trabajo de avisos cada minuto, así que la precisión es de un minuto.
    """
    from . import business_hours
    from .models import CustomerTask
    now = now or timezone.now()
    if tenant is None:
        from .tenancy import all_tenants, platform
        if settings_row is None:  # trabajo: cada empresa con sus plazos
            return sum(sync_waiting(now, None, t) for t in all_tenants())
        tenant = settings_row.tenant if settings_row.tenant_id else platform()
    settings_row = settings_row if settings_row is not None else config(tenant)
    if not (settings_row and settings_row.enabled and settings_row.enabled_at and settings_row.pause_incidents_waiting):
        return 0
    calendar = business_hours.calendar_for(settings_row)
    open_cases = Incident._base_manager.exclude(status='resolved').filter(created_at__gte=settings_row.enabled_at,
                                                                         client__tenant=tenant)
    waiting = set(CustomerTask._base_manager.filter(incident__in=open_cases, visible=True, status__in=WAITING_TASK_STATUSES)
                  .values_list('incident_id', flat=True))
    changed = 0
    for incident in open_cases.filter(sla_waiting_since__isnull=True, pk__in=waiting):
        changed += Incident._base_manager.filter(pk=incident.pk, sla_waiting_since__isnull=True).update(sla_waiting_since=now)
    for incident in open_cases.filter(sla_waiting_since__isnull=False).exclude(pk__in=waiting):
        changed += _end_waiting(incident, now, calendar)
    # Al resolverse el caso, la espera en curso termina.
    for incident in Incident._base_manager.filter(status='resolved', sla_waiting_since__isnull=False, client__tenant=tenant):
        changed += _end_waiting(incident, incident.resolved_at or now, calendar)
    return changed


def _end_waiting(incident, end, calendar):
    start = incident.sla_waiting_since
    return Incident._base_manager.filter(pk=incident.pk, sla_waiting_since=start).update(
        sla_waiting_since=None,
        sla_waited_seconds=incident.sla_waited_seconds + max(0, int((end - start).total_seconds())),
        sla_waited_work_minutes=incident.sla_waited_work_minutes + (calendar.between(start, end) if calendar else 0))


def check(now=None):
    """Escalado: registra cada plazo que vence una sola vez y mantiene sus avisos al día."""
    from .tenancy import all_tenants, using
    now = now or timezone.now()
    active = set(OperationalIssue._base_manager.filter(active=True, key__startswith='sla:').values_list('key', flat=True))
    breached = set()
    for tenant in all_tenants():  # cada empresa con sus plazos, su horario y sus objetivos; su auditoría
        with using(tenant):
            _check_tenant(tenant, now, breached)
    stale = active - breached
    if stale:
        OperationalIssue._base_manager.filter(key__in=stale, active=True).update(active=False, resolved_at=now)
    return len(breached)


def _check_tenant(tenant, now, breached):
    from .operations import set_issue
    from .security import audit
    settings_row = config(tenant)
    sync_waiting(now, settings_row, tenant)
    if not (settings_row and settings_row.enabled and settings_row.enabled_at):
        return
    table = policies(tenant)
    for incident in (Incident._base_manager.exclude(status='resolved')
                     .filter(created_at__gte=settings_row.enabled_at, client__tenant=tenant)
                     .select_related('client', 'device')):
        for row in evaluate(incident, now, table, settings_row):
            if row['state'] != 'breached':
                continue
            key = f"sla:{incident.pk}:{row['key']}"
            breached.add(key)
            if row['key'] not in incident.sla_breaches:
                incident.sla_breaches = {**incident.sla_breaches, row['key']: now.isoformat()}
                Incident._base_manager.filter(pk=incident.pk).update(sla_breaches=incident.sla_breaches)
                IncidentUpdate.objects.create(incident=incident, text=f"Plazo de {row['label'].lower()} vencido: el "
                                              f"objetivo era {row['target_label']} desde la entrada del caso.")
                audit('incident.sla_breached', incident, {'status': row['key']})
            set_issue(key, f"Plazo de {row['label'].lower()} vencido · {incident.client.name}: {incident.title[:120]}",
                      device=incident.device, client=incident.client_id, now=now,
                      severity='critical' if incident.severity in ('high', 'critical') else 'warning',
                      details=f"Gravedad {incident.get_severity_display().lower()}: objetivo de {row['target_label']}, "
                              f"venció el {timezone.localtime(row['deadline']):%d/%m/%Y %H:%M}. Revisar en la bandeja de trabajo.")
