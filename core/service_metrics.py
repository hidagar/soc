"""Métricas de servicio (M7): tiempos de acuse, diagnóstico y resolución, de respuesta a solicitudes y de aviso urgente.

- **Origen:** solo los momentos ya registrados (sin estimar nada): `Incident.created_at`, `acknowledged_at`,
  `investigated_at`, `resolved_at` y la espera del cliente (`sla_waited_seconds`); `CustomerRequest.created_at`,
  `first_response_at` y `resolved_at`; `UrgentAlert.observed_at` y `sent_at`.
- **Casos del periodo:** los que entraron en el periodo. Cada hito se mide desde la entrada en el SOC, en tiempo natural.
  Un caso resuelto cuenta como acusado y diagnosticado en su resolución si no se registró antes (como en `sla.evaluate`).
  La resolución no cuenta el tiempo que el caso esperó al cliente.
- **Lo que no aplica se dice:** sin casos, la cifra es «sin casos» (no «0 minutos»); los hitos aún no alcanzados se cuentan
  aparte como pendientes y no entran en la mediana; «dentro de plazo» solo aparece si los plazos de atención están activos.
- **Cliente** (invariante 3): en el informe mensual solo cuentan las incidencias que se le publicaron, con el título que vio,
  sus propias solicitudes y sus avisos urgentes enviados. Cada caso aparece en una tabla para que las cifras se puedan
  rehacer. El aviso urgente se mide hasta que el proveedor lo aceptó, no hasta que se entregó (invariante 6).
- **SOC:** «Respuesta › Métricas de servicio» con todas las incidencias de cada cliente, por mes.
"""
from datetime import timedelta
from statistics import mean, median

from django.utils import timezone

from . import sla


def duration(minutes):
    """Texto corto en español: 12 min, 3,5 h, 2,1 días."""
    if minutes is None:
        return '—'
    if minutes < 90:
        return f'{round(minutes)} min'
    if minutes < 48 * 60:
        return f'{minutes / 60:.1f} h'.replace('.', ',')
    return f'{minutes / 1440:.1f} días'.replace('.', ',')


def stats(values):
    """Mediana y media en minutos de los valores, o None si no hay ninguno."""
    values = [v for v in values if v is not None]
    if not values:
        return None
    return {'count': len(values), 'median': median(values), 'mean': mean(values),
            'median_label': duration(median(values)), 'mean_label': duration(mean(values))}


def _minutes(start, end):
    return max(0.0, (end - start).total_seconds() / 60) if start and end else None


def incident_cases(client, start, end, published_only=True, now=None):
    """Una fila por incidencia del periodo con sus tiempos (minutos) y si cumplió cada plazo."""
    from .models import CustomerPublication, Incident
    now = now or timezone.now()
    rows = Incident.objects.filter(client=client, created_at__gte=start, created_at__lt=end).order_by('created_at', 'pk')
    titles = {}
    if published_only:
        for incident_id, title in CustomerPublication.objects.filter(client=client, visible=True, incident__in=rows).order_by(
                'updated_at').values_list('incident_id', 'title'):
            titles[incident_id] = title
        rows = rows.filter(pk__in=list(titles))
    from .tenancy import client_tenant
    tenant = client_tenant(client)
    table, settings_row = sla.policies(tenant), sla.config(tenant)
    cases = []
    for incident in rows:
        resolved = incident.resolved_at if incident.status == 'resolved' else None
        ack = incident.acknowledged_at or resolved
        diagnosis = incident.investigated_at or resolved
        resolution = _minutes(incident.created_at, resolved)
        if resolution is not None:
            resolution = max(0.0, resolution - incident.sla_waited_seconds / 60)
        states = {row['key']: row['state'] for row in sla.evaluate(incident, now, table, settings_row)}
        cases.append({'title': titles.get(incident.pk, incident.title), 'pk': incident.pk, 'severity': incident.get_severity_display(),
                      'created_at': incident.created_at,
                      'times': {'acknowledge': _minutes(incident.created_at, ack), 'investigate': _minutes(incident.created_at, diagnosis),
                                'resolve': resolution},
                      'states': states})
    return cases


def incident_metrics(cases, sla_active):
    milestones = []
    for key, label, _field in sla.MILESTONES:
        reached = [c['times'][key] for c in cases if c['times'][key] is not None]
        states = [c['states'].get(key) for c in cases if c['times'][key] is not None and c['states'].get(key)]
        milestones.append({'key': key, 'label': label, 'stats': stats(reached), 'pending': len(cases) - len(reached),
                           'met': sum(s == 'met' for s in states) if sla_active else None,
                           'measured': len(states) if sla_active else None})
    return milestones


def request_metrics(client, start, end):
    from .models import CustomerRequest
    rows = list(CustomerRequest.objects.filter(client=client, created_at__gte=start, created_at__lt=end))
    first = [_minutes(r.created_at, r.first_response_at) for r in rows]
    resolved = [_minutes(r.created_at, r.resolved_at) for r in rows]
    return {'count': len(rows), 'first': stats(first), 'first_pending': sum(v is None for v in first),
            'resolve': stats(resolved), 'resolve_pending': sum(v is None for v in resolved)}


def alert_metrics(client, start, end):
    from .models import UrgentAlert
    rows = list(UrgentAlert.objects.filter(client=client, observed_at__gte=start, observed_at__lt=end))
    sent = [_minutes(a.observed_at, a.sent_at) for a in rows if a.sent_at]
    return {'count': len(rows), 'sent': stats(sent), 'unsent': len(rows) - len(sent)}


def month(client, start, end, published_only=True, now=None):
    """Todo lo del periodo para un cliente; `any` es False si no hubo nada que medir."""
    cases = incident_cases(client, start, end, published_only, now)
    from .tenancy import client_tenant
    settings_row = sla.config(client_tenant(client))
    sla_active = bool(getattr(settings_row, 'enabled', False))
    data = {'cases': cases, 'milestones': incident_metrics(cases, sla_active), 'sla_active': sla_active,
            'business': bool(sla_active and getattr(settings_row, 'business_minor_incidents', False)),
            'requests': request_metrics(client, start, end), 'alerts': alert_metrics(client, start, end)}
    for case in cases:
        case['labels'] = {key: duration(value) for key, value in case['times'].items()}
    data['any'] = bool(cases or data['requests']['count'] or data['alerts']['count'])
    return data


def months(count=12, today=None):
    """Los últimos `count` meses como (primer día, etiqueta), el actual primero."""
    from .monthly_report import month_label
    today = today or timezone.localdate()
    first = today.replace(day=1)
    result = []
    for _ in range(count):
        result.append((first, month_label(first)))
        first = (first - timedelta(days=1)).replace(day=1)
    return result
