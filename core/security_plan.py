"""Plan de seguridad de cada cliente y analista asignado (M3).

- **Plan** (`SecurityPlan`): analista asignado (personal de la empresa del cliente con acceso a él), objetivo, cada
  cuánto se revisa y la fecha de la próxima revisión. El SOC decide cuándo mostrarlo en el portal.
- **Mejoras** (`PlanItem`): quién actúa (cliente, SOC o proveedor), responsable concreto, prioridad, fecha prevista y
  estado. Cada una puede enlazar con una medida de las evidencias NIS2/ENS (`compliance.CATALOG`) o con una de las que
  dependen de la entidad (copias, formación…), con sus referencias orientativas. No se borran: se descartan, y cada
  cambio queda en su historial (`PlanItemChange`) con quién y cuándo.
- **Revisiones** (`PlanReview`): conclusiones para el cliente, nota interna y una foto de las mejoras que veía el cliente
  en ese momento; fijan la próxima revisión. No se editan.
- **Cliente** (invariante 3): ve el analista (su nombre), el objetivo, las mejoras marcadas «Mostrar al cliente» y las
  revisiones, sin notas internas ni historial. En el inicio del portal se le recuerdan las mejoras a su cargo vencidas,
  y el informe mensual resume lo hecho en el mes.
- **SOC:** «Clientes e infraestructura › Planes de seguridad» y la bandeja de trabajo muestran revisiones vencidas y
  mejoras del SOC fuera de plazo. Las sugerencias salen de las evidencias de cumplimiento que piden acción.
"""
from datetime import date

from django.db import transaction
from django.db.models import F
from django.utils import timezone

from .compliance import CATALOG
from .plan_models import OPEN, PlanItem, PlanItemChange, PlanReview, SecurityPlan

# Medidas que dependen de la entidad (las «fuera del alcance del SOC» de las evidencias), con sus referencias.
ENTITY = {
    'backups': ('Copias de seguridad y continuidad', ['21.2.c (continuidad y copias de seguridad)'],
                ['mp.info.6 Copias de seguridad', 'op.cont (continuidad del servicio)']),
    'policies': ('Políticas y análisis de riesgos', ['21.2.a (análisis de riesgos y políticas)'],
                 ['org (marco organizativo)', 'op.pl.1 Análisis de riesgos']),
    'training': ('Formación y concienciación', ['21.2.g (formación en ciberseguridad)'],
                 ['mp.per.3 Concienciación', 'mp.per.4 Formación']),
    'crypto_mfa': ('Cifrado y autenticación multifactor', ['21.2.h (criptografía y cifrado)', '21.2.j (autenticación multifactor)'],
                   ['mp.info.3 Cifrado de la información', 'op.acc.6 Mecanismo de autenticación']),
    'supply': ('Cadena de suministro', ['21.2.d (seguridad de la cadena de suministro)'], ['op.ext (servicios externos)']),
    'notification': ('Notificación de incidentes a la autoridad', ['23 (obligaciones de notificación)'],
                     ['op.exp.7 Gestión de incidentes']),
}
MEASURES = {**CATALOG, **ENTITY}
MEASURE_CHOICES = [('', 'Sin medida concreta')] + [(k, v[0]) for k, v in CATALOG.items()] + [(k, v[0]) for k, v in ENTITY.items()]
ANALYST_ROLES = ('operator', 'manager')
ORDER = (F('due_date').asc(nulls_last=True), 'pk')  # las que no tienen fecha, al final


def measure(key):
    """Título y referencias de una medida, o None."""
    if key not in MEASURES:
        return None
    title, nis2, ens = MEASURES[key]
    return {'key': key, 'title': title, 'nis2': nis2, 'ens': ens, 'entity': key in ENTITY}


def analysts(client):
    """Personal que puede ser analista del cliente: de su empresa, operador o administrador, con acceso a él."""
    from django.contrib.auth import get_user_model
    from django.db.models import Q
    return get_user_model().objects.filter(
        is_active=True, soc_access__tenant_id=client.tenant_id, soc_access__role__in=ANALYST_ROLES).filter(
        Q(soc_access__all_clients=True) | Q(soc_access__clients=client)).distinct().order_by('first_name', 'last_name', 'username')


def person(user):
    """Nombre que ve el cliente: el completo si lo tiene, si no el de usuario."""
    if user is None:
        return ''
    return (user.get_full_name() or user.get_username()).strip()


def plan_for(client):
    return SecurityPlan.objects.filter(client=client).select_related('analyst').first()


def overdue(items, today):
    return [i for i in items if i.status in OPEN and i.due_date and i.due_date < today]


def review_due(plan, today):
    return bool(plan and plan.next_review and plan.next_review <= today)


def add_months(day, months):
    month = day.month - 1 + months
    year, month = day.year + month // 12, month % 12 + 1
    for last in (31, 30, 29, 28):
        try:
            return date(year, month, min(day.day, last))
        except ValueError:
            continue


# --- Cambios -----------------------------------------------------------------------------------

TRACKED = ('title', 'detail', 'measure', 'owner', 'owner_name', 'priority', 'due_date', 'status', 'visible')


def _show(item, field):
    value = getattr(item, field)
    if field == 'measure':
        return (MEASURES.get(value) or ('Ninguna',))[0]
    if field in ('owner', 'priority', 'status'):
        return getattr(item, f'get_{field}_display')()
    if field == 'due_date':
        return value.strftime('%d/%m/%Y') if value else 'sin fecha'
    if field == 'visible':
        return 'sí' if value else 'no'
    if field == 'detail':
        return 'cambiado'
    return str(value or '—')


def describe(before, after):
    """Texto del historial con lo que cambia entre dos versiones de una mejora."""
    labels = {f.name: f.verbose_name for f in PlanItem._meta.fields}
    parts = []
    for field in TRACKED:
        if getattr(before, field) != getattr(after, field):
            parts.append(f'{labels[field]}: cambiado' if field == 'detail' else
                         f'{labels[field]}: {_show(before, field)} → {_show(after, field)}')
    return '; '.join(parts)[:600]


def save_item(item, user, before=None, note='', now=None):
    """Guarda una mejora nueva o cambiada y su entrada de historial (si cambió algo o hay nota)."""
    from .security import audit
    now = now or timezone.now()
    if item.status == 'done' and (before is None or before.status != 'done'):
        item.completed_at = now
    elif item.status != 'done':
        item.completed_at = None
    with transaction.atomic():
        if before is None:
            item.created_by = user
            item.save()
            text = f'Creada · {item.get_owner_display()} · {item.get_status_display()}'
            text += f' · prevista el {item.due_date:%d/%m/%Y}' if item.due_date else ''
            PlanItemChange.objects.create(item=item, at=now, author=user, text=text[:600], note=note)
            audit('plan.item.create', item.client, {'status': item.status, 'owner': item.owner})
            return True
        text = describe(before, item)
        if not text and not note:
            return False
        item.save()
        PlanItemChange.objects.create(item=item, at=now, author=user, text=text or 'Nota', note=note)
        audit('plan.item.change', item.client, {'status': item.status, 'fields': [f for f in TRACKED
                                                                                 if getattr(before, f) != getattr(item, f)]})
        return True


def snapshot(client):
    """Lo que el cliente veía del plan al revisarlo: solo mejoras visibles y sin notas internas."""
    rows = list(PlanItem.objects.filter(client=client, visible=True).exclude(status='discarded'))
    return {'counts': {code: sum(1 for i in rows if i.status == code) for code in ('planned', 'in_progress', 'done')},
            'items': [{'title': i.title, 'status': i.get_status_display(), 'owner': i.get_owner_display(),
                       'due': i.due_date.isoformat() if i.due_date else ''} for i in rows]}


def add_review(plan, user, summary, internal_note='', next_review=None, now=None):
    """Registra una revisión y fija la próxima (la indicada o la que toca por la frecuencia del plan)."""
    from .security import audit
    now = now or timezone.now()
    today = timezone.localdate(now)
    following = next_review or add_months(today, plan.review_months)
    with transaction.atomic():
        review = PlanReview.objects.create(client=plan.client, reviewed_at=now, reviewer=user, reviewer_name=person(user),
                                           summary=summary, internal_note=internal_note, snapshot=snapshot(plan.client),
                                           next_review=following)
        SecurityPlan.objects.filter(pk=plan.pk).update(next_review=following, updated_by=user)
        audit('plan.review', plan.client, {'until': following.isoformat()})
    return review


# --- Sugerencias desde las evidencias ------------------------------------------------------------

def suggestions(client):
    """Medidas de las evidencias de cumplimiento (90 días) con algo que hacer y sin una mejora abierta."""
    from .compliance import evaluate
    taken = set(PlanItem.objects.filter(client=client, status__in=OPEN).exclude(measure='').values_list('measure', flat=True))
    return [{'key': i['key'], 'title': i['title'], 'status': i['status_label'], 'action': i['action'] or i['summary']}
            for i in evaluate(client, 90)['items']
            if i['key'] in CATALOG and i['key'] not in taken and (i['action'] or i['status'] == 'attention')]


# --- Portal del cliente ------------------------------------------------------------------------

def portal_enabled(client):
    from .licensing import module_allowed
    from .tenancy import client_tenant
    return (module_allowed(client_tenant(client), 'cumplimiento')
            and SecurityPlan.objects.filter(client=client, published=True).exists())


def customer_items(client):
    return PlanItem.objects.filter(client=client, visible=True).exclude(status='discarded')


def customer_overdue(client, today=None):
    """Mejoras a cargo del cliente, visibles y fuera de plazo (aviso en el inicio del portal)."""
    if not portal_enabled(client):
        return 0
    today = today or timezone.localdate()
    return customer_items(client).filter(owner='client', status__in=OPEN, due_date__lt=today).count()


def customer_context(client, preview=False):
    from .service_development import _portal_base
    plan = plan_for(client)
    today = timezone.localdate()
    rows = []
    for item in customer_items(client).order_by(*ORDER):
        rows.append({'title': item.title, 'detail': item.detail, 'owner': item.get_owner_display(), 'owner_code': item.owner,
                     'owner_name': item.owner_name, 'priority': item.get_priority_display(), 'priority_code': item.priority,
                     'due_date': item.due_date, 'status': item.get_status_display(), 'status_code': item.status,
                     'completed_at': item.completed_at, 'measure': measure(item.measure),
                     'late': item.status in OPEN and bool(item.due_date and item.due_date < today)})
    open_rows = [r for r in rows if r['status_code'] in OPEN]
    done_rows = sorted((r for r in rows if r['status_code'] == 'done'), key=lambda r: r['completed_at'] or timezone.now(), reverse=True)
    reviews = [{'reviewed_at': r.reviewed_at, 'reviewer': r.reviewer_name, 'summary': r.summary, 'next_review': r.next_review}
               for r in PlanReview.objects.filter(client=client)[:12]]
    return {**_portal_base(client, preview, 'plan'), 'plan_summary': plan.summary if plan else '',
            'analyst': person(plan.analyst) if plan else '', 'next_review': plan.next_review if plan else None,
            'review_label': plan.get_review_months_display().lower() if plan else '',
            'open_items': open_rows, 'done_items': done_rows, 'late': sum(r['late'] for r in open_rows),
            'client_open': sum(r['owner_code'] == 'client' for r in open_rows), 'reviews': reviews}


def month_summary(client, start, end):
    """Para el informe mensual: lo hecho en el mes, lo pendiente y las revisiones, solo de lo que ve el cliente."""
    if not portal_enabled(client):
        return None
    items = customer_items(client)
    today = timezone.localdate()  # el estado de las mejoras es el actual, como el resto de tareas del informe
    plan = plan_for(client)
    pending = list(items.filter(status__in=OPEN).order_by(*ORDER))
    return {
        'analyst': person(plan.analyst),
        'done': [i.title for i in items.filter(status='done', completed_at__gte=start, completed_at__lt=end).order_by('completed_at')],
        'pending': len(pending), 'late': [i.title for i in overdue(pending, today)],
        'client_pending': sum(i.owner == 'client' for i in pending),
        'reviews': [{'reviewed_at': r.reviewed_at, 'reviewer': r.reviewer_name}
                    for r in PlanReview.objects.filter(client=client, reviewed_at__gte=start, reviewed_at__lt=end)],
        'next_review': plan.next_review,
    }


# --- SOC ---------------------------------------------------------------------------------------

def review_queue(client_id=None, today=None):
    """Para la bandeja de trabajo: planes con la revisión vencida y mejoras del SOC fuera de plazo."""
    today = today or timezone.localdate()
    plans = SecurityPlan.objects.filter(next_review__lte=today).select_related('client', 'analyst')
    items = PlanItem.objects.filter(owner='soc', status__in=OPEN, due_date__lt=today).select_related('client')
    if client_id:
        plans, items = plans.filter(client_id=client_id), items.filter(client_id=client_id)
    return {'reviews': list(plans.order_by('next_review')[:20]), 'items': list(items.order_by('due_date')[:20])}
