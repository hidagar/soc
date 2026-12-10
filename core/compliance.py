"""Evidencias de cumplimiento (NIS2 y ENS) que aporta el SOC sobre cada cliente.

- Qué es: una lista de medidas de seguridad, cada una con su referencia orientativa a la Directiva NIS2 (art. 21.2 y
  23) y al Esquema Nacional de Seguridad (RD 311/2022, anexo II), y lo que el SOC puede acreditar de ella en un periodo
  con sus propios datos: inventario vigilado, registros recibidos, detecciones, antivirus, vulnerabilidades,
  configuración segura, cambios de archivos, accesos e incidencias comunicadas.
- Qué no es: una certificación ni una auditoría. Las referencias son orientativas; la conformidad la valora el auditor
  con el conjunto de medidas de la entidad. Lo que queda fuera del SOC (copias, formación, políticas, cifrado, cadena de
  suministro, notificación al CSIRT) se lista como responsabilidad del cliente, no como cumplido (invariante 4).
- Proyección: solo cifras agregadas y textos publicables, sin IP, rutas, cuentas, identificadores de agente ni
  incidencias no publicadas (invariante 3). La misma proyección se ve en el SOC, se congela y se publica.
- Congelar: `freeze` guarda la proyección del periodo con su SHA-256 canónico (`ComplianceSnapshot`). El SOC decide
  cuándo publicarla en el portal; retirarla no la borra.
"""
import hashlib
import json
from datetime import timedelta

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.db import transaction
from django.db.models import Count, Q
from django.http import Http404, HttpResponseForbidden
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_http_methods

from .models import Client, ComplianceSnapshot
from .request_values import posted_id
from .security import audit

VERSION = 1
PERIODS = (30, 90, 365)
STATUS = {'covered': 'Evidencia disponible', 'partial': 'Evidencia parcial', 'attention': 'Requiere acción',
          'none': 'Sin datos', 'outside': 'Fuera del alcance del SOC'}
LOGS_FRESH = timedelta(hours=24)
AGENT_FRESH = timedelta(hours=72)
NOTE = ('Referencias orientativas: relacionan cada evidencia con la medida de la Directiva NIS2 (art. 21.2 y 23) y del '
        'Esquema Nacional de Seguridad (RD 311/2022, anexo II) a la que contribuye. No es una certificación: la conformidad '
        'la valora el auditor con el conjunto de medidas de la entidad.')


def _item(key, title, status, summary, facts, nis2=(), ens=(), action=''):
    return {'key': key, 'title': title, 'status': status, 'status_label': STATUS[status], 'summary': summary,
            'facts': [[label, value] for label, value in facts], 'nis2': list(nis2), 'ens': list(ens), 'action': action}


def _plural(count, one, many):
    return f'{count} {one if count == 1 else many}'


# --- Cada medida -------------------------------------------------------------------------------

def _inventory(client, start, end):
    from .models import Device, EndpointAgent
    firewalls = Device.objects.filter(site__client=client, active=True).count()
    agents = EndpointAgent.objects.filter(client=client, status='assigned')
    platforms = dict(agents.values_list('platform').annotate(n=Count('pk')))
    endpoints = sum(platforms.values())
    facts = [('Firewalls vigilados', firewalls), ('Equipos con agente', endpoints)]
    if endpoints:
        facts.append(('Por sistema', ', '.join(f'{label}: {platforms[code]}' for code, label in EndpointAgent.PLATFORMS
                                               if platforms.get(code))))
    status = 'covered' if firewalls and endpoints else 'partial' if firewalls or endpoints else 'none'
    return _item('inventory', 'Inventario de activos vigilados', status,
                 'Relación de firewalls y equipos que el SOC vigila para la entidad, actualizada con sus eventos.', facts,
                 nis2=['21.2.i (gestión de activos)'], ens=['op.exp.1 Inventario de activos'],
                 action='' if endpoints else 'Instalar el agente en los PC y servidores para incluirlos en el inventario.')


def _logging(client, start, end):
    from .models import Device, EndpointAgent
    devices = Device.objects.filter(site__client=client, active=True)
    total = devices.count()
    fresh = devices.filter(health__last_log_at__gte=end - LOGS_FRESH).count()
    agents = EndpointAgent.objects.filter(client=client, status='assigned')
    agent_total = agents.count()
    agent_fresh = agents.filter(last_seen_at__gte=end - AGENT_FRESH).count()
    if not total and not agent_total:
        status = 'none'
    elif fresh == total and agent_fresh == agent_total:
        status = 'covered'
    elif fresh or agent_fresh:
        status = 'partial'
    else:
        status = 'attention'
    return _item('logging', 'Registro y vigilancia de la actividad', status,
                 'Los registros de los firewalls y de los equipos llegan al SOC, que los conserva y los analiza de forma continua.',
                 [('Firewalls con registros en las últimas 24 h', f'{fresh} de {total}'),
                  ('Equipos que han informado en 72 h', f'{agent_fresh} de {agent_total}')],
                 nis2=['21.2.b (gestión de incidentes)', '21.2.f (evaluación de la eficacia)'],
                 ens=['op.exp.8 Registro de la actividad', 'op.mon.3 Vigilancia'],
                 action='' if status in ('covered', 'none') else 'Revisar los firewalls o equipos que no envían registros.')


def _detection(client, start, end):
    from .investigation import evidence_queryset
    days = max(1, (end - start).days)
    rows = evidence_queryset(client, days).filter(observed_at__gte=start, observed_at__lte=end)
    counts = rows.aggregate(total=Count('pk'), blocked=Count('pk', filter=Q(action='blocked')),
                            allowed=Count('pk', filter=Q(action='allowed')))
    from .models import Device
    status = 'covered' if Device.objects.filter(site__client=client, active=True).exists() else 'none'
    return _item('detection', 'Detección de intrusiones en el perímetro', status,
                 'El SOC analiza las detecciones de los firewalls (IDS/IPS) y revisa las que se permitieron. Una detección no '
                 'prueba una intrusión; no tener detecciones no prueba que no haya amenazas.',
                 [('Detecciones en el periodo', counts['total']), ('Bloqueadas', counts['blocked']),
                  ('Permitidas, revisadas por el SOC', counts['allowed'])],
                 nis2=['21.2.b (gestión de incidentes)'], ens=['op.mon.1 Detección de intrusión', 'mp.com.1 Perímetro seguro'])


def _proactive(client, start, end):
    from .models import BlocklistFeed
    feed = BlocklistFeed.objects.filter(client=client).first()
    active = bool(feed and feed.enabled and not feed.stopped)
    facts = [('Lista de bloqueo del SOC', 'Publicada' if active else 'No publicada')]
    if active:
        facts.append(('Entradas en la lista', len(feed.entries or [])))
    return _item('proactive', 'Bloqueo preventivo con inteligencia de amenazas', 'covered' if active else 'partial' if feed else 'none',
                 'El firewall descarga del SOC una lista de direcciones maliciosas (CrowdSec, Q-Feeds y ataques vistos en '
                 'otros clientes) y las bloquea antes de que ataquen.', facts,
                 nis2=['21.2.e (seguridad en el mantenimiento de los sistemas)'], ens=['mp.com.1 Perímetro seguro'],
                 action='' if active else 'Activar la lista de bloqueo del SOC en el firewall.')


def _malware(client, start, end):
    from .endpoints import state
    from .models import EndpointAgent, EndpointDetection
    now = end
    agents = list(EndpointAgent.objects.filter(client=client, status='assigned'))
    windows = [a for a in agents if a.platform != 'linux' and a.platform != 'macos']
    protected = sum(1 for a in windows if state(a, now)[0] == 'protected')
    detections = EndpointDetection.objects.filter(client_scope_id=client.pk, observed_at__gte=start, observed_at__lte=end)
    counts = detections.aggregate(total=Count('pk'), contained=Count('pk', filter=Q(action='contained')),
                                  unresolved=Count('pk', filter=Q(action__in=('allowed', 'failed'), review='pending')))
    if not windows:
        status = 'none'
    elif counts['unresolved'] or protected < len(windows):
        status = 'attention' if counts['unresolved'] else 'partial'
    else:
        status = 'covered'
    return _item('malware', 'Protección frente a código dañino', status,
                 'El SOC vigila el estado de Microsoft Defender en los equipos Windows y revisa cada detección.',
                 [('Equipos Windows protegidos ahora', f'{protected} de {len(windows)}'),
                  ('Detecciones de malware en el periodo', counts['total']), ('Contenidas por el antivirus', counts['contained']),
                  ('Sin contener, pendientes', counts['unresolved'])],
                 nis2=['21.2.g (prácticas básicas de ciberhigiene)'], ens=['op.exp.6 Protección frente a código dañino'],
                 action=('Revisar los equipos con malware sin contener.' if counts['unresolved'] else
                         'Revisar los equipos sin protección o sin informe del antivirus.' if status == 'partial' else ''))


def _vulnerabilities(client, start, end):
    from .models import DeviceExposure, EndpointAgent, EndpointVulnerability
    open_rows = EndpointVulnerability.objects.filter(client=client, resolved_at=None, agent__status='assigned')
    counts = open_rows.aggregate(critical=Count('pk', filter=Q(severity='critical')), high=Count('pk', filter=Q(severity='high')),
                                 devices=Count('agent', filter=Q(severity='critical'), distinct=True))
    fixed = EndpointVulnerability.objects.filter(client=client, resolved_at__gte=start, resolved_at__lte=end).count()
    firewall = DeviceExposure.objects.filter(client=client, resolved_at__isnull=True, dismissed_at__isnull=True,
                                             advisory__isnull=True, device__active=True).values('device').distinct().count()
    has_data = EndpointAgent.objects.filter(client=client, status='assigned').exists() or firewall
    if not has_data:
        status = 'none'
    elif counts['critical'] or firewall:
        status = 'attention'
    elif counts['high']:
        status = 'partial'
    else:
        status = 'covered'
    return _item('vulnerabilities', 'Gestión de vulnerabilidades y actualizaciones', status,
                 'El SOC cruza el software de los equipos y la versión de los firewalls con las vulnerabilidades publicadas y '
                 'comprueba que desaparecen al actualizar.',
                 [('Vulnerabilidades críticas abiertas', counts['critical']), ('Altas abiertas', counts['high']),
                  ('Equipos con críticas', counts['devices']), ('Corregidas en el periodo', fixed),
                  ('Firewalls con vulnerabilidades avisadas', firewall)],
                 nis2=['21.2.e (gestión y divulgación de vulnerabilidades)'],
                 ens=['op.exp.4 Mantenimiento y actualizaciones de seguridad'],
                 action='Aplicar las actualizaciones pendientes, empezando por las críticas.' if status in ('attention', 'partial') else '')


def _hardening(client, start, end):
    from .endpoint_hardening import client_summary
    from .models import EndpointPolicyException
    summary = client_summary(client)
    accepted = sum(1 for e in EndpointPolicyException.objects.filter(client=client, status='accepted') if e.active(end))
    if not summary['devices']:
        status = 'none'
    elif summary['low_devices']:
        status = 'attention'
    elif (summary['average'] or 0) < 80:
        status = 'partial'
    else:
        status = 'covered'
    return _item('hardening', 'Configuración segura de los equipos', status,
                 'Cada equipo se evalúa con la guía de bastionado de su sistema (CIS); el SOC sigue el porcentaje que cumple. '
                 'Las recomendaciones que la entidad decide no aplicar constan como excepciones aceptadas, con su motivo y '
                 'su fecha de revisión, y no cuentan en el porcentaje.',
                 [('Equipos evaluados', summary['devices']),
                  ('Cumplimiento medio', '—' if summary['average'] is None else f"{summary['average']} %"),
                  ('Equipos por debajo del 50 %', summary['low_devices']),
                  ('Excepciones aceptadas por la entidad, con su motivo', accepted)],
                 nis2=['21.2.g (prácticas básicas de ciberhigiene)'],
                 ens=['op.exp.2 Configuración de seguridad', 'op.exp.3 Gestión de la configuración de seguridad'],
                 action='Corregir las recomendaciones que más se repiten («Equipos › Configuración segura»).' if status in ('attention', 'partial') else '')


def _integrity(client, start, end):
    from .models import EndpointAgent, EndpointFileChange
    rows = EndpointFileChange.objects.filter(client_scope_id=client.pk, sensitive=True, observed_at__gte=start, observed_at__lte=end)
    counts = rows.aggregate(total=Count('pk'), pending=Count('pk', filter=Q(review='pending')))
    stale = rows.filter(review='pending', observed_at__lt=end - timedelta(days=7)).count()
    agents = EndpointAgent.objects.filter(client=client, status='assigned')
    total_agents = agents.count()
    reporting = agents.filter(fim_seen_at__isnull=False).count()
    # Sin ningún dato de integridad no se puede acreditar que la vigilancia funcione (invariante 4).
    status = 'none' if not reporting else 'attention' if stale else 'covered'
    return _item('integrity', 'Control de cambios en los sistemas', status,
                 'El agente vigila los archivos y ajustes que deciden qué arranca solo, quién entra y cómo se resuelven los '
                 'nombres; el SOC revisa cada cambio.',
                 [('Equipos que han enviado cambios de archivos', f'{reporting} de {total_agents}'),
                  ('Cambios sensibles en el periodo', counts['total']), ('Revisados por el SOC', counts['total'] - counts['pending']),
                  ('Pendientes de más de 7 días', stale)],
                 nis2=['21.2.e (seguridad en el mantenimiento de los sistemas)'],
                 ens=['op.exp.5 Gestión de cambios', 'op.exp.3 Gestión de la configuración de seguridad'],
                 action=('Comprobar que la integridad de archivos está activa en los equipos.' if total_agents and not reporting
                         else 'Revisar los cambios pendientes.' if stale else ''))


def _access(client, start, end):
    from .models import EndpointAccessAlert, EndpointAgent
    rows = EndpointAccessAlert.objects.filter(client_scope_id=client.pk, kind__in=('repeated', 'lockout', 'success'),
                                              last_at__gte=start, first_at__lte=end)
    counts = rows.aggregate(total=Count('pk'), internet=Count('pk', filter=Q(source_public=True)),
                            success=Count('pk', filter=Q(kind='success')),
                            pending=Count('pk', filter=Q(kind='success', source_public=True, review='pending')))
    with_logs = EndpointAgent.objects.filter(client=client, status='assigned', auth_seen_at__isnull=False).count()
    agents = EndpointAgent.objects.filter(client=client, status='assigned').count()
    status = ('none' if not agents else 'attention' if counts['pending'] else
              'covered' if with_logs == agents else 'partial')
    return _item('access', 'Control de acceso y autenticación', status,
                 'El SOC vigila los intentos de acceso fallidos a los equipos (inicio de sesión, escritorio remoto, SSH) y '
                 'avisa de los accesos correctos tras varios fallos desde Internet.',
                 [('Equipos con registros de acceso', f'{with_logs} de {agents}'),
                  ('Ráfagas de intentos fallidos en el periodo', counts['total']), ('Desde Internet', counts['internet']),
                  ('Acceso correcto tras los fallos', counts['success'])],
                 nis2=['21.2.i (control de acceso)', '21.2.j (autenticación multifactor)'],
                 ens=['op.acc.6 Mecanismo de autenticación (usuarios de la organización)'],
                 action=('Confirmar los accesos tras fallos desde Internet pendientes.' if counts['pending'] else
                         'Revisar los equipos que no envían sus registros de acceso.' if status == 'partial' else ''))


def _incidents(client, start, end):
    """Solo incidencias comunicadas al cliente (invariante 3): las internas no se cuentan aquí."""
    from statistics import median
    from .models import CustomerPublication
    rows = (CustomerPublication.objects.filter(client=client, visible=True, incident__isnull=False,
                                               incident__observed_at__gte=start, incident__observed_at__lte=end)
            .select_related('incident'))
    rows = list(rows)
    resolved = [r for r in rows if r.status == 'resolved']
    acknowledged = [(r.incident.acknowledged_at - r.incident.observed_at).total_seconds() / 3600 for r in rows
                    if r.incident.acknowledged_at and r.incident.acknowledged_at >= r.incident.observed_at]
    facts = [('Incidencias comunicadas en el periodo', len(rows)), ('Resueltas', len(resolved))]
    if acknowledged:
        facts.append(('Mediana hasta que el SOC la atendió', f'{median(acknowledged):.1f} h'))
    return _item('incidents', 'Gestión de incidentes', 'covered',
                 'El SOC registra cada incidencia con su cronología y comunica a la entidad las que le afectan. La notificación '
                 'a la autoridad (alerta temprana en 24 h, notificación en 72 h e informe final en un mes, art. 23 NIS2) '
                 'corresponde a la entidad; el SOC aporta la cronología y la evidencia.', facts,
                 nis2=['21.2.b (gestión de incidentes)', '23 (obligaciones de notificación)'],
                 ens=['op.exp.7 Gestión de incidentes', 'op.exp.9 Registro de la gestión de incidentes'])


def _outside(client, start, end):
    return _item('outside', 'Medidas que dependen de la entidad', 'outside',
                 'El SOC no las ve ni las puede acreditar: hay que aportar su evidencia por separado.',
                 [('Copias de seguridad y continuidad', 'Pruebas de copia y de restauración'),
                  ('Políticas y análisis de riesgos', 'Documentos aprobados por la dirección'),
                  ('Formación y concienciación', 'Registro de formación del personal'),
                  ('Cifrado y autenticación multifactor', 'Configuración de cuentas y dispositivos'),
                  ('Cadena de suministro', 'Requisitos y contratos con proveedores'),
                  ('Notificación de incidentes a la autoridad', 'Procedimiento y registros de notificación')],
                 nis2=['21.2.a', '21.2.c', '21.2.d', '21.2.g (formación)', '21.2.h', '21.2.j', '23'],
                 ens=['org (marco organizativo)', 'op.cont (continuidad)', 'mp.per (personal)', 'mp.info.6 Copias de seguridad'])


MEASURES = (_inventory, _logging, _detection, _proactive, _malware, _vulnerabilities, _hardening, _integrity, _access,
            _incidents, _outside)

# Título y referencias de cada medida, sin calcular nada: el plan de seguridad las enlaza (core/security_plan.py). Una
# prueba comprueba que coinciden con lo que devuelve cada medida.
CATALOG = {
    'inventory': ('Inventario de activos vigilados', ['21.2.i (gestión de activos)'], ['op.exp.1 Inventario de activos']),
    'logging': ('Registro y vigilancia de la actividad', ['21.2.b (gestión de incidentes)', '21.2.f (evaluación de la eficacia)'],
                ['op.exp.8 Registro de la actividad', 'op.mon.3 Vigilancia']),
    'detection': ('Detección de intrusiones en el perímetro', ['21.2.b (gestión de incidentes)'],
                  ['op.mon.1 Detección de intrusión', 'mp.com.1 Perímetro seguro']),
    'proactive': ('Bloqueo preventivo con inteligencia de amenazas', ['21.2.e (seguridad en el mantenimiento de los sistemas)'],
                  ['mp.com.1 Perímetro seguro']),
    'malware': ('Protección frente a código dañino', ['21.2.g (prácticas básicas de ciberhigiene)'],
                ['op.exp.6 Protección frente a código dañino']),
    'vulnerabilities': ('Gestión de vulnerabilidades y actualizaciones', ['21.2.e (gestión y divulgación de vulnerabilidades)'],
                        ['op.exp.4 Mantenimiento y actualizaciones de seguridad']),
    'hardening': ('Configuración segura de los equipos', ['21.2.g (prácticas básicas de ciberhigiene)'],
                  ['op.exp.2 Configuración de seguridad', 'op.exp.3 Gestión de la configuración de seguridad']),
    'integrity': ('Control de cambios en los sistemas', ['21.2.e (seguridad en el mantenimiento de los sistemas)'],
                  ['op.exp.5 Gestión de cambios', 'op.exp.3 Gestión de la configuración de seguridad']),
    'access': ('Control de acceso y autenticación', ['21.2.i (control de acceso)', '21.2.j (autenticación multifactor)'],
               ['op.acc.6 Mecanismo de autenticación (usuarios de la organización)']),
    'incidents': ('Gestión de incidentes', ['21.2.b (gestión de incidentes)', '23 (obligaciones de notificación)'],
                  ['op.exp.7 Gestión de incidentes', 'op.exp.9 Registro de la gestión de incidentes']),
}


def evaluate(client, days=90, now=None):
    """Proyección para el cliente de las evidencias del periodo (los últimos `days` días hasta `now`)."""
    end = now or timezone.now()
    start = end - timedelta(days=days)
    items = [measure(client, start, end) for measure in MEASURES]
    counts = {code: sum(1 for i in items if i['status'] == code) for code in STATUS}
    return {'version': VERSION, 'client': client.name, 'period_start': start.isoformat(), 'period_end': end.isoformat(),
            'days': days, 'generated_at': timezone.now().isoformat(), 'items': items, 'counts': counts, 'note': NOTE}


def canonical(data):
    return json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(',', ':'))


def digest(data):
    return hashlib.sha256(canonical(data).encode()).hexdigest()


def freeze(client, days, user, now=None):
    data = evaluate(client, days, now)
    from django.utils.dateparse import parse_datetime
    with transaction.atomic():
        snapshot = ComplianceSnapshot.objects.create(
            client=client, period_start=parse_datetime(data['period_start']), period_end=parse_datetime(data['period_end']),
            created_by=user, data=data, digest=digest(data))
        audit('compliance.snapshot', client, {'snapshot': snapshot.pk, 'days': days})
    return snapshot


def verified(snapshot):
    """El contenido guardado sigue coincidiendo con su huella."""
    return digest(snapshot.data) == snapshot.digest


def _period(request):
    value = request.GET.get('days', '90')
    return int(value) if value.isdigit() and int(value) in PERIODS else 90


# --- SOC ---------------------------------------------------------------------------------------

@login_required
@never_cache
@require_http_methods(['GET', 'POST'])
def client_view(request, pk):
    if not request.user.has_perm('core.manage_operations'):
        return HttpResponseForbidden('Permiso de operaciones requerido.')
    client = get_object_or_404(Client, pk=pk)
    days = _period(request)
    if request.method == 'POST':
        action = request.POST.get('action', '')
        if action == 'freeze':
            snapshot = freeze(client, days, request.user)
            messages.success(request, 'Evidencia del periodo congelada. El cliente no la ve hasta que la publiques.')
            return redirect('compliance_snapshot', pk=client.pk, snapshot=snapshot.pk)
        snapshot = ComplianceSnapshot.objects.filter(client=client, pk=posted_id(request, 'snapshot')).first()
        if snapshot is None or action not in ('publish', 'withdraw'):
            return HttpResponseForbidden('Acción no válida.')
        with transaction.atomic():
            ComplianceSnapshot.objects.filter(pk=snapshot.pk).update(published_at=timezone.now() if action == 'publish' else None)
            audit('compliance.' + action, client, {'snapshot': snapshot.pk})
        messages.success(request, 'Publicada en el portal del cliente.' if action == 'publish' else 'Retirada del portal del cliente.')
        return redirect(f"{request.path}?days={days}")
    data = evaluate(client, days)
    snapshots = list(ComplianceSnapshot.objects.filter(client=client)[:50])
    for snapshot in snapshots:
        snapshot.ok = verified(snapshot)
    kpis = [(code, label, data['counts'][code]) for code, label in STATUS.items()]
    return render(request, 'compliance.html', {'client': client, 'data': data, 'days': days, 'periods': PERIODS,
                                               'snapshots': snapshots, 'kpis': kpis})


@login_required
@never_cache
def snapshot_view(request, pk, snapshot):
    if not request.user.has_perm('core.manage_operations'):
        return HttpResponseForbidden('Permiso de operaciones requerido.')
    client = get_object_or_404(Client, pk=pk)
    row = get_object_or_404(ComplianceSnapshot, client=client, pk=snapshot)
    return render(request, 'compliance_snapshot.html', {'snapshot': row, 'data': row.data, 'ok': verified(row),
                                                        'client': client, 'soc': True})


# --- Portal del cliente ------------------------------------------------------------------------

def published(client):
    return ComplianceSnapshot.objects.filter(client=client, published_at__isnull=False)


def customer_list_context(client, preview=False):
    from .service_development import _portal_base
    rows = list(published(client)[:50])
    for row in rows:
        row.ok = verified(row)
    return {**_portal_base(client, preview, 'compliance'), 'snapshots': rows}


@login_required
@never_cache
def customer_list(request):
    from .service_development import customer_client
    client = customer_client(request)
    return render(request, 'customer_compliance.html', customer_list_context(client))


@login_required
@never_cache
def customer_snapshot(request, snapshot):
    from .service_development import customer_client
    client = customer_client(request)
    row = published(client).filter(pk=snapshot).first()
    if row is None:
        raise Http404
    from .service_development import _portal_base
    return render(request, 'compliance_snapshot.html', {**_portal_base(client, False, 'compliance'), 'snapshot': row,
                                                        'data': row.data, 'ok': verified(row), 'soc': False})

