"""Plan de respuesta a incidentes de cada cliente, ejercicios y notificación NIS2 (M4).

- **Plan** (`ResponsePlan`): situación ante NIS2, autoridad a la que notificar y cómo, cuándo se activa, escalado,
  comunicación y recuperación, más los contactos de crisis (`CrisisContact`) y los activos críticos (`CriticalAsset`).
  Es un borrador: «Aprobar versión» congela lo que hay (`ResponsePlanVersion`) con su número y su SHA-256 canónico, y
  fija la próxima revisión. Las versiones no se editan y se imprimen o guardan en PDF como evidencia.
- **Cliente** (invariante 3): con el plan marcado y una versión aprobada, el portal muestra la versión vigente y las
  anteriores, los ejercicios marcados para él y los plazos de notificación de sus incidencias **publicadas**, con el
  título que se le publicó.
- **Ejercicios** (`ResponseExercise`): simulacros y lecciones de incidentes reales. Una lección puede abrir una mejora en
  el plan de seguridad (M3), enlazada al ejercicio.
- **Notificación NIS2** (`IncidentNotification`, art. 23): en cada incidencia, si es significativa y cuándo se envió cada
  parte. Plazos desde que se tuvo conocimiento (por defecto, la detección): alerta temprana en 24 horas, notificación en
  72 horas e informe final un mes después de la notificación. Quien notifica es la entidad; el SOC registra y avisa. La
  bandeja de trabajo muestra los plazos abiertos y las incidencias altas o críticas de entidades NIS2 sin decidir.
"""
from datetime import datetime, timedelta

from django.db import transaction
from django.db.models import Max
from django.utils import timezone

from .response_models import (CriticalAsset, CrisisContact, IncidentNotification, ResponseExercise, ResponsePlan,
                              ResponsePlanVersion)

VERSION = 1
SUBJECT = ('essential', 'important')
TEXTS = (('activation', 'Cuándo se activa el plan'), ('escalation', 'Escalado y decisiones'),
         ('communication', 'Comunicación'), ('recovery', 'Recuperación y vuelta a la normalidad'))
NOTE = ('Plazos del artículo 23 de la Directiva NIS2 para entidades esenciales e importantes: alerta temprana en 24 horas '
        'desde que se tiene conocimiento de un incidente significativo, notificación en 72 horas e informe final en un mes '
        'desde la notificación. La entidad notifica a su CSIRT o autoridad; el SOC le ayuda con los datos técnicos.')


def plan_for(client):
    return ResponsePlan.objects.filter(client=client).first()


def subject(client):
    plan = plan_for(client)
    return bool(plan and plan.nis2_status in SUBJECT)


def add_month(moment):
    from .security_plan import add_months
    local = timezone.localtime(moment)
    day = add_months(local.date(), 1)
    return timezone.make_aware(datetime.combine(day, local.time().replace(tzinfo=None)))


# --- Versiones ----------------------------------------------------------------------------------

def projection(client):
    """Contenido del plan para congelar y mostrar al cliente: sin datos internos del SOC."""
    plan = plan_for(client) or ResponsePlan(client=client)
    return {
        'version': VERSION, 'client': client.name, 'nis2_status': plan.nis2_status,
        'nis2_label': plan.get_nis2_status_display(), 'authority': plan.authority, 'authority_contact': plan.authority_contact,
        'texts': [[label, getattr(plan, key)] for key, label in TEXTS if getattr(plan, key)],
        'contacts': [{'name': c.name, 'role': c.role, 'organization': c.organization, 'phone': c.phone, 'email': c.email,
                      'availability': c.availability, 'decides': c.decides} for c in CrisisContact.objects.filter(client=client)],
        'assets': [{'name': a.name, 'description': a.description, 'impact': a.get_impact_display(), 'impact_code': a.impact,
                    'recovery_target': a.recovery_target, 'owner': a.owner} for a in CriticalAsset.objects.filter(client=client)],
        'review_months': plan.review_months, 'note': NOTE if plan.nis2_status in SUBJECT else '',
    }


def approve(client, user, note='', now=None):
    """Congela el plan como versión nueva y fija la próxima revisión."""
    from .compliance import digest
    from .security import audit
    from .security_plan import add_months
    from .models import WorkerState  # reserva temprana del escritor en SQLite (invariante 7)
    now = now or timezone.now()
    data = projection(client)
    data['approved_at'] = now.isoformat()
    with transaction.atomic():
        WorkerState.reserve(f'response-version:{client.pk}')
        number = (ResponsePlanVersion.objects.filter(client=client).aggregate(n=Max('number'))['n'] or 0) + 1
        data['number'] = number
        version = ResponsePlanVersion.objects.create(client=client, number=number, note=note, data=data, digest=digest(data),
                                                     created_at=now, created_by=user)
        plan, _ = ResponsePlan.objects.get_or_create(client=client)
        ResponsePlan.objects.filter(pk=plan.pk).update(next_review=add_months(timezone.localdate(now), plan.review_months),
                                                       updated_by=user)
        audit('response.version', client, {'count': number})
    return version


def verified(version):
    from .compliance import digest
    return digest(version.data) == version.digest


def current(client):
    return ResponsePlanVersion.objects.filter(client=client).first()


# --- Plazos NIS2 ---------------------------------------------------------------------------------

def stages(notification, now=None):
    """Las tres partes de la notificación con su plazo y su estado (hecha, vencida, en plazo)."""
    now = now or timezone.now()
    notified = notification.notification_at
    rows = [('early', 'Alerta temprana', notification.aware_at + timedelta(hours=24), notification.early_warning_at),
            ('notification', 'Notificación del incidente', notification.aware_at + timedelta(hours=72), notified),
            ('final', 'Informe final', add_month(notified or notification.aware_at + timedelta(hours=72)), notification.final_at)]
    result = []
    for key, label, due, done in rows:
        state = 'done' if done else 'late' if due < now else 'due'
        result.append({'key': key, 'label': label, 'due': due, 'done_at': done, 'state': state,
                       'late_done': bool(done and done > due)})
    return result


def next_stage(notification, now=None):
    if notification.significant != 'yes':
        return None
    return next((s for s in stages(notification, now) if s['state'] != 'done'), None)


def ensure_notification(incident):
    row = IncidentNotification.objects.filter(incident=incident).first()
    return row or IncidentNotification(incident=incident, aware_at=incident.observed_at)


def review_queue(client_id=None, now=None):
    """Bandeja de trabajo: plazos NIS2 abiertos, incidencias de entidades NIS2 sin decidir y planes por revisar."""
    from .models import Incident
    now = now or timezone.now()
    notifications = IncidentNotification.objects.filter(significant='yes').select_related('incident__client')
    undecided = Incident.objects.filter(client__response_plan__nis2_status__in=SUBJECT, severity__in=('high', 'critical'),
                                        observed_at__gte=now - timedelta(days=30)).exclude(nis2__significant__in=('yes', 'no'))
    plans = ResponsePlan.objects.filter(next_review__lte=timezone.localdate(now)).select_related('client')
    if client_id:
        notifications = notifications.filter(incident__client_id=client_id)
        undecided, plans = undecided.filter(client_id=client_id), plans.filter(client_id=client_id)
    deadlines = []
    for row in notifications:
        stage = next_stage(row, now)
        if stage:
            deadlines.append({'notification': row, 'incident': row.incident, 'stage': stage})
    deadlines.sort(key=lambda d: d['stage']['due'])
    pending = list(undecided.select_related('client', 'nis2').order_by('observed_at')[:20])
    for incident in pending:  # sin decidir, el primer plazo es la alerta temprana
        aware = getattr(getattr(incident, 'nis2', None), 'aware_at', None) or incident.observed_at
        incident.nis2_due, incident.nis2_late = aware + timedelta(hours=24), aware + timedelta(hours=24) < now
    return {'deadlines': deadlines[:20], 'undecided': pending,
            'reviews': list(plans.order_by('next_review')[:20])}


# --- Portal del cliente --------------------------------------------------------------------------

def portal_enabled(client):
    from .licensing import module_allowed
    from .tenancy import client_tenant
    return (module_allowed(client_tenant(client), 'cumplimiento')
            and ResponsePlan.objects.filter(client=client, published=True).exists()
            and ResponsePlanVersion.objects.filter(client=client).exists())


def customer_notifications(client, now=None):
    """Plazos de las incidencias significativas que el cliente tiene publicadas, con el título publicado."""
    from .models import CustomerPublication
    titles = {}
    for incident_id, title in CustomerPublication.objects.filter(client=client, visible=True, incident__isnull=False).order_by(
            'updated_at').values_list('incident_id', 'title'):
        titles[incident_id] = title
    rows = []
    for row in IncidentNotification.objects.filter(incident__client=client, significant='yes', incident_id__in=list(titles)):
        rows.append({'title': titles[row.incident_id], 'aware_at': row.aware_at, 'stages': stages(row, now),
                     'next': next_stage(row, now), 'reference': row.reference})
    return sorted(rows, key=lambda r: r['aware_at'], reverse=True)


def customer_pending(client):
    """Para el inicio del portal: notificaciones con alguna parte pendiente."""
    if not portal_enabled(client):
        return 0
    return sum(1 for r in customer_notifications(client) if r['next'])


def customer_context(client, preview=False):
    from .service_development import _portal_base
    version = current(client)
    versions = list(ResponsePlanVersion.objects.filter(client=client).values('pk', 'number', 'created_at', 'note')[:20])
    exercises = ResponseExercise.objects.filter(client=client, visible=True)[:20]
    return {**_portal_base(client, preview, 'response'), 'version': version, 'data': version.data if version else {},
            'ok': verified(version) if version else False, 'versions': versions, 'exercises': exercises,
            'notifications': customer_notifications(client)}
