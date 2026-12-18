"""Per-customer read-only projection. Raw Wazuh indices are never granted.

SecurityEvidence ownership is frozen at ingestion; older records without a
frozen owner are omitted until an operator reviews them. Each customer gets an
exact index, DLS and an independent saved-object tenant.
"""
import json
import urllib.request
import urllib.error
from datetime import timedelta
from django.utils import timezone
from .branding import get as brand
from .models import Client,SecurityEvidence,WorkerState
from .indexer_admin import admin_request

# Nombres, rol y mapeo, comunes con el servicio del SOC de la VM de Wazuh (M23): core/wazuh_clientes.py.
from .wazuh_clientes import MAPPING, OBJECT_VERSION, VERSION, names, objects_revision, role_definition  # noqa: F401,E402

def binding_ready(client_id):
    row=WorkerState.objects.filter(pk='wazuh-customer-'+str(client_id)).first()
    return bool(row and not row.error and row.details.get('version')==VERSION and row.details.get('ready') is True and row.last_success_at
        and timedelta(0)<=timezone.now()-row.last_success_at<=timedelta(minutes=15))

def document(evidence):
    cid=evidence.client_scope_id
    if not cid:raise ValueError('No frozen owner')
    # No raw log, usernames, MACs, current DHCP names, credentials or internal notes.
    return {'timestamp':evidence.observed_at.isoformat(),'soc':{'client_id':cid,'device_id':evidence.device_id,'uid':evidence.uid,'action':evidence.action},
        'rule':{'level':evidence.level,'description':evidence.signature},'decoder':{'name':evidence.engine},
        'location':str(evidence.device_id),'data':{'srcip':evidence.source_ip,'dstip':evidence.destination_ip,
            'unifi':{'action':evidence.action}},'category':evidence.category}

def projection_request(path,data,content_type='application/json',timeout=30):
    """Escritura en los índices de proyección. Con Wazuh en otra VM (M23, S.2), con el usuario limitado
    `soc_portal_projection` (solo soc-customer-*-events) y la dirección privada del lector; si no, como siempre, con
    el certificado de administración local. Devuelve el cuerpo crudo (acotado)."""
    from . import wazuh_node
    headers={'Content-Type':content_type}
    if wazuh_node.enabled():
        from .credenciales_indexador import authorization,projection_file
        from .reporting import INDEXER_BASE as base,indexer_opener
        headers['Authorization']=authorization(projection_file())
        opener=indexer_opener()
    else:
        from .indexer_admin import URL as base
        from .indexer_tls import context
        from .mail_delivery import _NoRedirect
        ctx=context();ctx.load_cert_chain('/etc/wazuh-indexer/certs/admin.pem','/etc/wazuh-indexer/certs/admin-key.pem')
        opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=ctx),_NoRedirect())
    req=urllib.request.Request(base+path,data=data,headers=headers,method='POST')
    with opener.open(req,timeout=timeout) as r:raw=r.read(2_000_001)
    if len(raw)>2_000_000:raise ValueError('Oversized projection response')
    return raw

def bulk_publish(rows):
    lines=[]
    for e in rows:
        lines.extend((json.dumps({'index':{'_index':names(e.client_scope_id)['index'],'_id':e.uid}}),json.dumps(document(e))))
    raw=projection_request('/_bulk?refresh=wait_for',('\n'.join(lines)+'\n').encode(),'application/x-ndjson')
    response=json.loads(raw)
    if response.get('errors') or len(response.get('items',[]))!=len(rows):raise ValueError('Projection not confirmed')
    if any(item.get('index',{}).get('status') not in (200,201) for item in response['items']):raise ValueError('Projection rejected')
    SecurityEvidence.objects.filter(uid__in=[e.uid for e in rows]).update(wazuh_published_at=timezone.now())

def sync_client(client):
    from . import wazuh_clientes, wazuh_isolation, wazuh_tenant_objects
    state,_=WorkerState.objects.get_or_create(pk='wazuh-customer-'+str(client.pk))
    state.last_run_at=timezone.now()
    try:
        revision=objects_revision(client.name)
        wazuh_clientes.provision(client.pk,brand().name+' · cliente '+str(client.pk),admin_request,
            on_created=lambda:SecurityEvidence.objects.filter(client_scope_id=client.pk).update(wazuh_published_at=None),
            objects=(lambda:wazuh_tenant_objects.sync_objects(client)) if state.details.get('objects_revision')!=revision else None,
            verify=lambda cid:wazuh_isolation.verify_isolation(cid))
        state.details={'version':VERSION,'ready':True,'objects_revision':revision,'isolation_checked_at':timezone.now().isoformat()}
        state.error='';state.last_success_at=timezone.now()
    except Exception:
        state.error='No se ha confirmado aislamiento, índice y objetos del cliente.';state.details={**state.details,'ready':False}
    state.save()
    return not state.error

def record_remote(now):
    """Con Wazuh en otra VM (M23): el servicio del SOC de esa VM prepara y verifica a cada cliente. Aquí solo se
    registra lo que confirma su último informe; sin informe, nada se renueva y `binding_ready` caduca a los 15 min."""
    from datetime import datetime,timezone as utc
    from . import wazuh_node
    item=wazuh_node.result('clientes',now)
    if item is None:return 0
    ready={int(k):v for k,v in (item.get('listos') or {}).items()}
    for cid,stamp in ready.items():
        checked=datetime.fromtimestamp(stamp/1000,utc.utc)
        state,_=WorkerState.objects.get_or_create(pk='wazuh-customer-'+str(cid))
        if state.last_success_at and state.last_success_at>=checked and not state.error:continue
        state.details={**state.details,'version':VERSION,'ready':True,'isolation_checked_at':checked.isoformat()}
        state.error='';state.last_success_at=checked;state.save()
    for cid in item.get('fallos') or []:
        WorkerState.objects.update_or_create(pk='wazuh-customer-'+str(cid),defaults={'error':'No se ha confirmado aislamiento, índice y objetos del cliente.'})
        row=WorkerState.objects.get(pk='wazuh-customer-'+str(cid));row.details={**row.details,'ready':False};row.save(update_fields=['details'])
    for key,stamp in (item.get('indices_nuevos') or {}).items():
        # Índice recién creado en la VM: su proyección se vuelve a publicar (S.2). Una sola vez por creación.
        state,_=WorkerState.objects.get_or_create(pk='wazuh-customer-'+str(int(key)))
        if state.details.get('index_created_ms')!=stamp:
            SecurityEvidence.objects.filter(client_scope_id=int(key)).update(wazuh_published_at=None)
            state.details={**state.details,'index_created_ms':stamp};state.save(update_fields=['details'])
    return len(ready)

def synchronize(limit=3):
    now=timezone.now()
    from . import wazuh_node
    clients=list(Client.objects.filter(active=True).order_by('pk'))
    if wazuh_node.enabled():
        # La VM de Wazuh prepara y verifica a cada cliente; el portal publica con el usuario limitado (S.2).
        record_remote(now)
        return publish([c.pk for c in clients if binding_ready(c.pk)],len(clients),now)
    states={row.name:row for row in WorkerState.objects.filter(name__startswith='wazuh-customer-')}
    clients.sort(key=lambda c:(states.get('wazuh-customer-'+str(c.pk)).last_run_at if states.get('wazuh-customer-'+str(c.pk)) and states['wazuh-customer-'+str(c.pk)].last_run_at else now-timedelta(days=3650),c.pk))
    ready=[]
    checked=0
    for client in clients:
        state=states.get('wazuh-customer-'+str(client.pk))
        if checked<limit and (not state or not state.last_run_at or now-state.last_run_at>=timedelta(minutes=5)):
            sync_client(client);checked+=1
        if binding_ready(client.pk):ready.append(client.pk)
    return publish(ready,len(clients),now)

def publish(ready,total,now):
    """Proyección de las evidencias de los clientes listos y su retención diaria."""
    from .models import RecoverySettings
    cfg=RecoverySettings.objects.filter(pk=1).first()
    cutoff=now-timedelta(days=cfg.evidence_days if cfg else 90)
    rows=list(SecurityEvidence.objects.filter(client_scope_id__in=ready,wazuh_published_at=None,observed_at__gte=cutoff).select_related('device').order_by('observed_at','uid')[:500])
    if rows:bulk_publish(rows)
    # Independent projection follows the configured evidence horizon, even when
    # the incident itself remains retained in the portal for case management.
    retention,_=WorkerState.objects.get_or_create(name='wazuh-projection-retention')
    if not retention.last_success_at or now-retention.last_success_at>=timedelta(days=1):
        for cid in ready:
            body=json.dumps({'query':{'range':{'timestamp':{'lt':cutoff.isoformat()}}}}).encode()
            response=json.loads(projection_request('/'+names(cid)['index']+'/_delete_by_query?conflicts=proceed',body))
            if response.get('timed_out') or response.get('failures'):raise ValueError('Projection retention not confirmed')
        if len(ready)==total:retention.last_success_at=now;retention.save(update_fields=['last_success_at'])
    return len(rows)
