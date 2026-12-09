"""Scoped daily operations and race-safe, explicit incident ownership."""
from datetime import timedelta
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.db import transaction
from django.db.models import Case, When, Value, IntegerField, Max
from django.db.models.functions import Coalesce, Greatest
from django.http import HttpResponseForbidden
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.http import require_POST
from .models import Client, Incident, IncidentAction, IncidentUpdate, OperationalIssue
from .security import audit


@login_required
def work_queue(request):
    selected = request.GET.get('client', '')
    incidents = Incident.objects.exclude(status='resolved').select_related('client', 'site', 'device', 'owner').annotate(
        latest_activity=Greatest('updated_at', Coalesce(Max('timeline__created_at'), 'updated_at')),
    )
    actions = IncidentAction.objects.exclude(status__in=('done', 'cancelled')).select_related('incident__client', 'owner')
    issues = OperationalIssue.objects.filter(active=True, device__active=True).exclude(key__startswith='sla:').select_related(
        'device__site__client')
    if selected:
        client = get_object_or_404(Client, pk=selected) if selected.isdigit() else None
        if client is None:
            from django.http import Http404
            raise Http404
        incidents = incidents.filter(client=client)
        actions = actions.filter(incident__client=client)
        issues = issues.filter(client=client)
    now = timezone.now()
    stale_before = now - timedelta(hours=24)
    overdue = actions.filter(due_at__lt=now)
    from . import sla
    sla_enabled = bool(getattr(sla.config(), 'enabled', False))
    # Plazos de atención: casos con un hito vencido o a punto de vencer, el más urgente primero.
    due = sorted(sla.attention(incidents, now), key=lambda i: (i.sla_next['state'] != 'breached', i.sla_next['deadline']))
    counts = {
        'unassigned': incidents.filter(owner__isnull=True).count(),
        'priority': incidents.filter(severity__in=('high', 'critical')).count(),
        'stale': incidents.filter(latest_activity__lt=stale_before).count(),
        'overdue': overdue.count(),
        'sla': len(due),
    }
    queue = request.GET.get('queue', 'unassigned')
    if queue not in ('unassigned', 'priority', 'stale', 'mine', 'all', 'sla') or (queue == 'sla' and not sla_enabled):
        queue = 'unassigned'
    rows = incidents
    if queue == 'unassigned': rows = rows.filter(owner__isnull=True)
    elif queue == 'priority': rows = rows.filter(severity__in=('high', 'critical'))
    elif queue == 'stale': rows = rows.filter(latest_activity__lt=stale_before)
    elif queue == 'mine': rows = rows.filter(owner=request.user)
    rows = rows.annotate(priority_order=Case(
        When(severity='critical', then=Value(0)), When(severity='high', then=Value(1)),
        When(severity='medium', then=Value(2)), default=Value(3), output_field=IntegerField(),
    )).order_by('priority_order', 'observed_at', 'pk')
    queues = [('unassigned', 'Sin responsable'), ('priority', 'Altas y críticas'), ('stale', 'Sin actualizar en 24 h'),
              ('mine', 'Mis casos'), ('all', 'Todos los abiertos')]
    if sla_enabled:
        queues.insert(0, ('sla', 'Plazo vencido o próximo'))
    if queue == 'sla':
        shown, total = due[:100], len(due)
    else:
        shown, total = list(rows[:100]), rows.count()
        table, settings_row = sla.policies(), sla.config()
        for incident in shown:
            incident.sla_next = sla.next_due(sla.evaluate(incident, now, table, settings_row))
    return render(request, 'work_queue.html', {
        'clients': Client.objects.all(), 'selected_client': selected, 'queue': queue,
        'queues': queues, 'queue_label': dict(queues)[queue], 'sla_enabled': sla_enabled,
        'counts': counts, 'incidents': shown, 'incident_total': total,
        'overdue_actions': overdue.order_by('due_at', 'pk')[:50],
        'issues': issues.order_by('opened_at', 'pk')[:50], 'issue_total': issues.count(),
        'customer_requests': _requests(selected),
        'threat_destinations': _threat_destinations(request, selected),
        'endpoint_detections': _endpoint_detections(request, selected),
        'endpoint_access': _endpoint_access(request, selected),
        'file_changes': _file_changes(request, selected),
        'plan_queue': _plans(request, selected),
        'response_queue': _responses(request, selected),
        'surface_queue': _surface(request, selected),
    })


def _endpoint_detections(request, selected):
    """Detecciones del antivirus de los equipos por revisar (solo con permiso de operaciones)."""
    if not request.user.has_perm('core.manage_operations'):
        return []
    from .endpoints import review_queue
    return review_queue(int(selected) if selected.isdigit() else None)[:20]


def _endpoint_access(request, selected):
    """Accesos correctos tras fallos y cuentas bloqueadas en equipos por revisar (solo con permiso de operaciones)."""
    if not request.user.has_perm('core.manage_operations'):
        return []
    from .endpoint_access import review_queue
    return review_queue(int(selected) if selected.isdigit() else None)[:20]


def _file_changes(request, selected):
    """Cambios sensibles en archivos y registro de los equipos por revisar (solo con permiso de operaciones)."""
    if not request.user.has_perm('core.manage_operations'):
        return []
    from .endpoint_integrity import review_queue
    return review_queue(int(selected) if selected.isdigit() else None)[:20]


def _plans(request, selected):
    """Planes de seguridad con la revisión vencida y mejoras del SOC fuera de plazo (solo con permiso de operaciones)."""
    if not request.user.has_perm('core.manage_operations'):
        return None
    from .licensing import module_allowed
    from .tenancy import active_tenant
    if not module_allowed(active_tenant.get(), 'cumplimiento'):
        return None
    from .security_plan import review_queue
    data = review_queue(int(selected) if selected.isdigit() else None)
    return data if data['reviews'] or data['items'] else None


def _responses(request, selected):
    """Plazos NIS2 abiertos, incidencias de entidades NIS2 sin decidir y planes de respuesta por revisar."""
    if not request.user.has_perm('core.manage_operations'):
        return None
    from .licensing import module_allowed
    from .tenancy import active_tenant
    if not module_allowed(active_tenant.get(), 'cumplimiento'):
        return None
    from .response_plan import review_queue
    data = review_queue(int(selected) if selected.isdigit() else None)
    return data if data['deadlines'] or data['undecided'] or data['reviews'] else None


def _surface(request, selected):
    """Hallazgos de la superficie externa (altos y medios) sin revisar."""
    if not request.user.has_perm('core.manage_operations'):
        return []
    from .licensing import module_allowed
    from .tenancy import active_tenant
    if not module_allowed(active_tenant.get(), 'vulnerabilidades'):
        return []
    from .surface import review_queue
    return review_queue(int(selected) if selected.isdigit() else None)


def _threat_destinations(request, selected):
    """Conexiones salientes hacia destinos de las listas de Q-Feeds sin revisar (solo con permiso de operaciones)."""
    if not request.user.has_perm('core.manage_operations'):
        return []
    from .threat_intel import review_queue
    return review_queue(int(selected) if selected.isdigit() else None)[:20]


def _requests(selected):
    """Solicitudes de clientes que esperan al SOC (nuevas o en curso), las urgentes primero."""
    from .models import CustomerRequest
    rows = CustomerRequest.objects.filter(status__in=('new', 'in_progress')).select_related('client', 'owner')
    if selected.isdigit():
        rows = rows.filter(client_id=int(selected))
    from .request_sla import annotate
    return annotate(list(rows.order_by('-urgent', 'updated_at')[:30]))


@login_required
@require_POST
def claim_incident(request, pk):
    if not request.user.is_active or not request.user.has_perm('core.change_incident') or getattr(getattr(request.user, 'soc_access', None), 'role', None) == 'customer':
        return HttpResponseForbidden('Permiso de gestión de incidencias requerido.')
    with transaction.atomic():
        incident = get_object_or_404(Incident, pk=pk)
        changed = Incident.objects.filter(pk=incident.pk, owner__isnull=True, status__in=('open', 'investigating')).update(
            owner=request.user, status='investigating', updated_at=timezone.now(),
        )
        if changed:
            IncidentUpdate.objects.create(incident=incident, author=request.user, text='Caso asumido por ' + request.user.username + '. Estado: En investigación.')
            from .sla import record
            record(incident, 'acknowledge')
            audit('incident.claimed', incident, {'status': 'investigating', 'fields': ['owner']})
            messages.success(request, 'Caso asignado a ti y marcado en investigación.')
        else:
            messages.warning(request, 'El caso ya tiene responsable o está resuelto. Revisa su estado actual.')
    return redirect('incident_detail', pk=pk)
