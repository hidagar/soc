"""Whitelisted jobs, each executed in a separate time-limited systemd process."""
from datetime import timedelta
import subprocess
import time
from django.utils import timezone
from django.utils.dateparse import parse_datetime
from .models import WorkerState

# Interval seconds and display label. No untrusted argument becomes a unit name.
JOBS={
    'receipts':(60,'Lectura local de Wazuh'),
    'reconciliation':(60,'Recuperación por fuente'),
    'transport':(30,'Entrega de lotes HTTPS'),
    'geography':(120,'Mapa y geografía'),
    'databases':(3600,'Bases GeoIP y ASN'),
    'invitations':(60,'Invitaciones de usuarios'),
    'reports':(300,'Informes'),
    'inventory':(60,'Inventario y conectividad'),
    'exposure':(300,'Exposición de equipos'),
    'archives':(300,'Copias de configuración'),
    'attribution':(300,'Identidad de activos'),
    'zenarmor':(120,'Exportación Zenarmor'),
    'dashboards':(300,'Ámbitos de Wazuh'),
    'health':(60,'Salud de la plataforma'),
    'notifications':(60,'Avisos operativos'),
    'housekeeping':(3600,'Conservación y limpieza'),
    'reputation':(900,'Reputación CrowdSec'),
    'blocklists':(900,'Listas de bloqueo del SOC'),
    'propagation':(300,'Propagación a los firewalls'),
    'crowdsec_lists':(300,'Listas de CrowdSec'),
    'blocklist_efficacy':(3600,'Eficacia de las reglas de bloqueo'),
    'threat_intel':(900,'Inteligencia Q-Feeds'),
    'attachment_scan':(60,'Antivirus de adjuntos'),
    'endpoint_reconciliation':(300,'Recuperación de los eventos de los equipos'),
    'endpoint_vulnerabilities':(3600,'Vulnerabilidades de los equipos'),
    'qfeeds_lookup':(60,'Consultas de contexto Q-Feeds'),
    'soc_reputation':(3600,'Reputación propia del SOC'),
    'security_score':(3600,'Índice de seguridad'),
    'connectivity':(900,'Conexión a Internet'),
    'vulnerabilities':(3600,'Avisos de vulnerabilidad'),
    'epss':(3600,'Probabilidad de explotación (EPSS)'),  # CVE nuevas enseguida; ronda completa una vez al día
    'policy_proposals':(21600,'Políticas propuestas'),
    'update_check':(3600,'Comprobación de versiones'),  # descarga como mucho una vez al día
    'central_report':(3600,'Informe al panel central'),
    'm365':(300,'Microsoft 365'),
    'ioc_sweep':(3600,'Barrido de indicadores'),  # cada hora: lee las MISP y cruza 90 días de evidencias
    'surface':(900,'Superficie externa'),  # solo objetivos autorizados; un cliente por pasada
    'assistant':(60,'Asistente de IA'),  # un borrador por pasada, con el modelo local
}
BUDGET=180

def reconcile_sources(limit=3):
    from .operations import source_map,reconcile_security
    owners,_=source_map();groups={}
    for source,device in owners.items():groups.setdefault(device.pk,[]).append(source)
    legacy=WorkerState.objects.filter(pk='security-reconciliation').first()
    candidates=[]
    for device_id,sources in groups.items():
        name=f'source-reconciliation:{device_id}'
        # Seed each new cursor from the last global completed checkpoint, or
        # the beginning of its still-inflight window. Never reset to 24h.
        seed={}
        if legacy:
            stamp=legacy.details.get('start') or legacy.details.get('completed_until')
            if stamp:seed={'completed_until':stamp}
        state,_=WorkerState.objects.get_or_create(name=name,defaults={'details':seed})
        candidates.append((state,device_id,sources))
    candidates.sort(key=lambda r:(r[0].last_run_at or timezone.now()-timedelta(days=3650),r[1]))
    errors=[];accepted=0
    for state,device_id,sources in candidates[:limit]:
        accepted+=reconcile_security(pages=1,state_name=state.name,selected_sources=sources,issue_suffix=f':device:{device_id}')
        state.refresh_from_db()
        if state.error:errors.append(device_id)
    # Drain the already-open global window too: a retired source may exist only
    # in that checkpoint. Event identities prevent duplicates with new cursors.
    if legacy and legacy.details.get('end'):
        accepted+=reconcile_security(pages=1)
        legacy.refresh_from_db()
        if legacy.error:errors.append('legacy')
    if errors:raise RuntimeError('Una o más fuentes conservan una recuperación pendiente.')
    return accepted

def execute(name):
    from . import operations as op
    if name=='receipts':return op.read_receipts()
    if name=='reconciliation':return reconcile_sources()
    if name=='transport':
        from .secure_logs import unavailable
        if unavailable():return 0  # Wazuh 5: sin motor privado; la bandeja se conserva (M22, 22.4)
        from .log_delivery import deliver_due
        from .wazuh_delivery import run_cycle
        legacy=deliver_due(max_seconds=20)
        return legacy+run_cycle()
    if name=='geography':
        from .threat_map import backfill_map_history,enrich_geography
        backfill_map_history();return enrich_geography()
    if name=='databases':
        from .threat_map import update_geoip_database
        from .asn import update_database
        update_geoip_database();return update_database()
    if name=='invitations':
        from .invitations import send_pending
        return send_pending()
    if name=='reports':
        from .reporting import refresh_current_reports
        return refresh_current_reports()
    if name=='inventory':
        from .device_inventory import refresh_due
        from .models import Device,DeviceHealth
        refresh_due(limit=1);now=timezone.now();probed=0
        for device in Device.objects.filter(active=True,site__active=True,site__client__active=True).order_by('health__checked_at','pk'):
            health=DeviceHealth.objects.filter(device=device).first()
            if probed<3 and device.integration!='paused' and (not health or not health.checked_at or now-health.checked_at>timedelta(minutes=10)):
                op.probe_device(device);probed+=1
            else:op.evaluate_health(device,now)
        return probed
    if name=='exposure':
        from .exposure import refresh_due
        return refresh_due(limit=1)
    if name=='archives':
        from .configuration_archives import refresh_archives
        return refresh_archives(limit=1)
    if name=='attribution':
        from .asset_context import refresh_due
        return refresh_due(limit=1)
    if name=='zenarmor':
        from .zenarmor_export import refresh_due
        return refresh_due(limit=1)
    if name=='dashboards':
        from .wazuh_scoped import synchronize
        return synchronize()
    if name=='health':
        from .operations_suite import reconcile_validations
        from .continuity import run as continuity
        op.platform_health();continuity();reconcile_validations();return check_health()
    if name=='notifications':
        from .delivery_tracking import escalate_unacknowledged
        from .sla import check as check_sla
        from .customer_notices import send_pending as send_customer_notices
        from .monthly_report import check_pending as check_monthly, send_pending as send_monthly
        from .vulnerabilities import send_pending as send_vulnerability_notices
        from .customer_requests import notify_soc as notify_requests, send_pending as send_request_notices
        from .oncall import escalate as escalate_oncall
        escalate_unacknowledged();escalate_oncall();check_sla();send_customer_notices();send_monthly();check_monthly();send_vulnerability_notices()
        notify_requests();send_request_notices()
        from .request_sla import check as check_request_sla
        check_request_sla()
        from .policy_views import notify_soc as notify_policy_decisions, queue_reminders as remind_policies, send_pending as send_policy_notices
        notify_policy_decisions();remind_policies();send_policy_notices()
        return op.notify_issues()
    if name=='housekeeping':
        from .vpn_security import VpnAccessEvent
        from .models import UserInvitation
        from .log_delivery import cleanup
        from .wazuh_delivery import prune_logs
        now=timezone.now()
        VpnAccessEvent.objects.filter(observed_at__lt=now-timedelta(days=90)).delete()
        UserInvitation.objects.filter(status='sending',attempted_at__lt=now-timedelta(minutes=10)).update(status='uncertain',error='El proceso se interrumpió; revisar antes de reenviar.')
        UserInvitation.objects.filter(expires_at__lte=now).exclude(encrypted_token='').update(encrypted_token='')
        prune_logs(now)
        from .reputation import prune
        prune(now)
        from .retention import prune as prune_data
        prune_data(now)  # detecciones, contadores e intentos de acceso caducados, sin depender de las copias
        from .security import check_audit_chain
        check_audit_chain(now)  # pasada completa diaria; la página de auditoría solo mira lo posterior
        from .audit_anchor import check as check_anchors
        check_anchors(now)  # ancla externa diaria y comprobación de las enviadas
        return cleanup(now)
    if name=='reputation':
        from .reputation import refresh
        return refresh()
    if name=='blocklists':
        from .blocklist import refresh_feeds
        from .unifi_blocklist import sync_all
        count=refresh_feeds()
        sync_all()  # UniFi no descarga por URL: el SOC escribe la lista en cada consola vinculada
        return count
    if name=='propagation':
        from .propagation import propagate
        return propagate()
    if name=='blocklist_efficacy':
        from .blocklist_efficacy import refresh as measure_rules
        return measure_rules()
    if name=='crowdsec_lists':
        from .crowdsec_catalog import refresh as refresh_lists
        return refresh_lists()
    if name=='endpoint_vulnerabilities':
        from .endpoint_vulnerabilities import sync as sync_endpoint_vulnerabilities
        return sync_endpoint_vulnerabilities()
    if name=='endpoint_reconciliation':
        from .endpoints import reconcile as reconcile_endpoints
        return reconcile_endpoints() + reconcile_endpoints(stream='access') + reconcile_endpoints(stream='sca') + reconcile_endpoints(stream='fim')
    if name=='attachment_scan':
        from .antivirus import scan_pending
        return scan_pending()
    if name=='qfeeds_lookup':
        from .threat_intel import process_lookups
        return process_lookups()
    if name=='threat_intel':
        from .threat_intel import refresh as refresh_threat_intel
        return refresh_threat_intel()
    if name=='soc_reputation':
        from .soc_reputation import refresh as refresh_soc_reputation
        return refresh_soc_reputation()
    if name=='security_score':
        from .security_score import record as record_scores
        return record_scores()
    if name=='assistant':
        from .assistant import process as process_assistant
        return process_assistant()
    if name=='surface':
        from .surface import run_due as run_surface
        return run_surface()
    if name=='ioc_sweep':
        from .ioc_sweep import run as run_sweep
        return run_sweep()
    if name=='m365':
        from .m365 import collect as collect_m365
        return collect_m365()
    if name=='central_report':
        from .central_client import send as send_central_report
        return send_central_report()
    if name=='update_check':
        from .updates import check as check_updates
        return check_updates()
    if name=='policy_proposals':
        from .policy_proposals import run as run_policy_proposals
        return run_policy_proposals()
    if name=='epss':
        from .epss import run as run_epss
        return run_epss()
    if name=='vulnerabilities':
        from .vulnerabilities import run as run_vulnerabilities
        return run_vulnerabilities()
    if name=='connectivity':
        from .connectivity import collect as collect_connectivity
        return collect_connectivity()
    raise ValueError('Trabajo no permitido.')

def run_job(name):
    if name not in JOBS:raise ValueError('Trabajo no permitido.')
    state,_=WorkerState.objects.get_or_create(name='job:'+name)
    previous=dict(state.details);failures=int(previous.get('consecutive_failures',0))
    if previous.get('running'):failures+=1
    state.last_run_at=timezone.now();state.error=''
    state.details={**previous,'running':True,'label':JOBS[name][1],'consecutive_failures':failures}
    state.save();started=time.monotonic()
    from .interruption import JobInterrupted
    try:
        result=execute(name)
    except (Exception,JobInterrupted) as exc:
        failures+=1
        state.error='El trabajo no terminó. Se conserva su progreso; revisar el servicio protegido.'
        state.details.update(running=False,duration_ms=int((time.monotonic()-started)*1000),consecutive_failures=failures,error_type=type(exc).__name__,
            next_retry_at=(timezone.now()+timedelta(seconds=min(900,15*2**min(failures-1,6)))).isoformat())
        state.save();raise
    state.last_success_at=timezone.now();state.error=''
    state.details.update(running=False,duration_ms=int((time.monotonic()-started)*1000),consecutive_failures=0,next_retry_at=None,error_type='')
    # Only bounded scalar metrics, never vendor replies, messages or credentials.
    if isinstance(result,int):state.details['processed']=result
    state.save();return result

def dispatch(no_notify=False):
    now=timezone.now();count=0;failed=[]
    for name,(interval,_) in JOBS.items():
        if no_notify and name in ('notifications','invitations'):continue
        state=WorkerState.objects.filter(pk='job:'+name).first()
        retry=parse_datetime(state.details.get('next_retry_at') or '') if state else None
        due=retry if retry else (state.last_run_at+timedelta(seconds=interval) if state and state.last_run_at else now)
        if due>now:continue
        try:
            subprocess.run(['systemctl','start','--no-block',f'soc-job@{name}.service'],check=True,capture_output=True,timeout=5)
            count+=1
        except (OSError,subprocess.SubprocessError):failed.append(name)
    if failed:raise RuntimeError('No se pudieron iniciar todos los trabajos.')
    return count

CONTENT_EVERY=timedelta(minutes=30)

def wazuh5_content_health(now):
    """Wazuh 5 (M22, 22.6): sin el contenido propio y sus detectores, UniFi, Hillstone y Zenarmor se pierden o no
    dan findings. Se comprueba cada 30 minutos; un fallo es un aviso, nunca «sin detecciones» (invariante 4)."""
    from django.conf import settings
    from .models import OperationalIssue
    from .operations import set_issue
    key='platform:wazuh5-content'
    if getattr(settings,'SOC_WAZUH_VERSION',4)!=5:
        return
    state=WorkerState.objects.filter(pk='wazuh5-content').first()
    if state and state.last_run_at and now-state.last_run_at<CONTENT_EVERY:
        return
    from . import wazuh_node
    if wazuh_node.enabled():
        # Wazuh en otra VM (M23): lo comprueba y lo aplica el servicio del SOC de esa VM; aquí, su último informe.
        item=wazuh_node.result('contenido',now)
        if item is None:
            bad=['Sin informe reciente del servicio del SOC sobre el contenido propio: sin dato.']
        else:
            bad=item.get('problemas') or ([] if item['ok'] else [item['mensaje']])
        hint=' El servicio del SOC de la VM de Wazuh lo aplica solo: revisar su diario (journalctl -u soc-nodo).'
    else:
        from .wazuh5_loader import problems
        try:
            bad=problems()
        except (OSError,ValueError,RuntimeError,KeyError):
            bad=['No se pudo leer el contenido del indexador con el certificado de administración.']
        hint=' Ejecutar manage.py wazuh5_contenido --aplicar.'
    WorkerState.objects.update_or_create(pk='wazuh5-content',defaults={'last_run_at':now,'details':{'problems':len(bad)}})
    if bad:
        set_issue(key,'Contenido propio de Wazuh 5 incompleto',severity='critical',
            details=(' '.join(bad[:3])+hint)[:900],now=now)
    else:
        OperationalIssue.objects.filter(key=key,active=True).update(active=False,resolved_at=now)

AGENTS_EVERY=timedelta(minutes=30)

def wazuh5_agents_health(now):
    """Wazuh 5 (M22, 22.5; M23, S.2): agentes de los equipos y grupos de los clientes, leídos con el usuario del portal
    en la API del servidor (solo lectura). Cada 30 minutos. Sin poder leerlos es «sin dato», nunca «todo bien»."""
    from django.conf import settings
    from .models import OperationalIssue
    from .operations import set_issue
    from . import wazuh5_agentes,wazuh_api,wazuh_node
    key='platform:wazuh5-agents'
    if getattr(settings,'SOC_WAZUH_VERSION',4)!=5:
        return
    state=WorkerState.objects.filter(pk='wazuh5-agents').first()
    if state and state.last_run_at and now-state.last_run_at<AGENTS_EVERY:
        return
    bad,summary=[],None
    if wazuh_node.enabled():
        item=wazuh_node.result('agentes',now)
        if item is None:
            bad.append('Sin informe reciente del servicio del SOC sobre el usuario de la API y los grupos: sin dato.')
        else:
            bad+=item.get('problemas') or ([] if item['ok'] else [item['mensaje']])
        hint=' El servicio del SOC de la VM de Wazuh lo aplica solo: revisar su diario (journalctl -u soc-nodo).'
    else:
        hint=' Ejecutar manage.py wazuh5_agentes --aplicar.'
    try:
        api=wazuh_api.client()
        summary=wazuh5_agentes.agent_summary(api)
        if not wazuh_node.enabled():
            bad+=wazuh5_agentes.group_problems(api,wazuh_node.agent_groups_spec())
        bad+=wazuh5_agentes.summary_problems(summary)
    except wazuh_api.ApiError as exc:
        bad.append(f'No se pudieron leer los agentes con el usuario del portal: {exc} Sin dato.')
    WorkerState.objects.update_or_create(pk='wazuh5-agents',defaults={'last_run_at':now,
        'details':{'problems':len(bad),'agentes':summary}})
    if bad:
        set_issue(key,'Agentes de los equipos con Wazuh 5 por revisar',
            details=(' '.join(bad[:4])+hint)[:900],now=now)
    else:
        OperationalIssue.objects.filter(key=key,active=True).update(active=False,resolved_at=now)

def check_health(now=None):
    from .models import OperationalIssue
    from .operations import set_issue
    from .log_delivery import queue_summary
    now=now or timezone.now()
    receipts=WorkerState.objects.filter(pk='receipts').first()
    if receipts and (receipts.details.get('invalid_json') or receipts.details.get('oversized_lines')):
        set_issue('platform:receipt-format','Registros locales no interpretables',
            details='Se han contado entradas JSON inválidas o de más de 1 MiB. Revisar el origen; no se conservan sus contenidos en el panel.',now=now)
    elif receipts:OperationalIssue.objects.filter(key='platform:receipt-format',active=True).update(active=False,resolved_at=now)
    for name,(interval,label) in JOBS.items():
        if name=='health':continue
        row=WorkerState.objects.filter(pk='job:'+name).first();key='platform:job:'+name
        bad=(not row or not row.last_success_at or now-row.last_success_at>timedelta(seconds=max(600,interval*3+BUDGET))
            or bool(row.error) or (row.details.get('running') and row.last_run_at and now-row.last_run_at>timedelta(seconds=BUDGET+60)))
        if bad:set_issue(key,'Trabajo pendiente de revisión: '+label,details='Revisar la fecha de éxito, duración y reintentos en Salud del SOC.',now=now)
        else:OperationalIssue.objects.filter(key=key,active=True).update(active=False,resolved_at=now)
    wazuh5_content_health(now)
    wazuh5_agents_health(now)
    from .wazuh_node import health as wazuh_node_health
    wazuh_node_health(now)
    # Device-scoped queue incidents remain visible to the corresponding team.
    from .models import SecureLogChannel
    for channel in SecureLogChannel.objects.select_related('device').all():
        summary=queue_summary(channel);key=f'device:{channel.device_id}:https-queue'
        if summary['review'] or (summary['oldest'] and now-summary['oldest']>timedelta(minutes=10)):
            set_issue(key,'Cola HTTPS pendiente de entrega o revisión',device=channel.device,
                details=f"Pendientes: {summary['pending']}; revisión: {summary['review']}. No se acredita recepción en Wazuh.",now=now)
        else:OperationalIssue.objects.filter(key=key,active=True).update(active=False,resolved_at=now)
        from .secure_logs import unavailable
        key=f'device:{channel.device_id}:https-wazuh5'
        if unavailable() and channel.enabled:
            set_issue(key,'Canal HTTPS sin entrega con Wazuh 5',device=channel.device,
                details='El receptor rechaza los lotes y el reenviador los conserva. Pasar el equipo a Syslog o desactivar el canal.',now=now)
        else:OperationalIssue.objects.filter(key=key,active=True).update(active=False,resolved_at=now)
