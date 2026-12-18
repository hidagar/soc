"""Lo de cada cliente en el indexador y el panel de Wazuh, sin Django (M23, S.1).

Índice de proyección con su mapeo, tenant, rol con DLS exacto y su asignación, y los objetos del tenant. Lo usan el
trabajo de una sola máquina (`core.wazuh_scoped`) y el servicio del SOC de la VM de Wazuh (`core.servicio_soc`), que
recibe del portal solo el identificador, el nombre y la marca de cada cliente. La verificación de aislamiento está en
`core.wazuh_isolation`. Las llamadas al indexador se pasan como `api` (el certificado de administración).
"""
import importlib.util
import json
import urllib.error
from pathlib import Path
from urllib.parse import quote

VERSION = 1
OBJECT_VERSION = 3


def names(client_id):
    if isinstance(client_id, bool) or not isinstance(client_id, int) or client_id < 1:
        raise ValueError('Invalid scope')
    return {'index': f'soc-customer-{client_id}-events', 'role': f'soc_customer_{client_id}_reader',
            'tenant': f'soc_customer_{client_id}', 'dashboard': f'soc-customer-{client_id}'}


def role_definition(client_id):
    n = names(client_id)
    return {'cluster_permissions': ['cluster_composite_ops_ro'], 'index_permissions': [{'index_patterns': [n['index']],
            'dls': json.dumps({'term': {'soc.client_id': client_id}}), 'allowed_actions': ['read']}],
            'tenant_permissions': [{'tenant_patterns': [n['tenant']], 'allowed_actions': ['kibana_all_read']}]}


MAPPING = {'dynamic': 'strict', 'properties': {'timestamp': {'type': 'date'}, 'soc': {'properties': {'client_id': {'type': 'long'}, 'device_id': {'type': 'long'}, 'uid': {'type': 'keyword'}, 'action': {'type': 'keyword'}}},
    'rule': {'properties': {'level': {'type': 'integer'}, 'description': {'type': 'keyword'}}}, 'decoder': {'properties': {'name': {'type': 'keyword'}}},
    'location': {'type': 'keyword'}, 'category': {'type': 'keyword'}, 'data': {'properties': {'srcip': {'type': 'ip'}, 'dstip': {'type': 'ip'}, 'unifi': {'properties': {'action': {'type': 'keyword'}}}}}}}


def objects_revision(name):
    """Cuándo hay que rehacer los objetos del tenant: versión del diseño y nombre del cliente."""
    import hashlib
    return hashlib.sha256((str(OBJECT_VERSION) + name).encode()).hexdigest()


def provision(client_id, description, api, on_created=None, objects=None, verify=None):
    """Índice, tenant, rol y asignación del cliente; el rol se relee y debe ser exactamente el pedido. Después, los
    objetos del tenant (si se piden) y la verificación de aislamiento. Cualquier fallo es una excepción: no listo.
    Devuelve si el índice se acaba de crear (hay que volver a publicar su proyección)."""
    n = names(client_id)
    prefix = '/_plugins/_security/api/'
    created = False
    try:
        api('/' + n['index'])
    except urllib.error.HTTPError as exc:
        if exc.code != 404:
            raise
        api('/' + n['index'], {'settings': {'index.number_of_shards': 1, 'index.number_of_replicas': 0}, 'mappings': MAPPING}, method='PUT')
        created = True
        if on_created:
            on_created()
    wanted = role_definition(client_id)
    api(prefix + 'tenants/' + n['tenant'], {'description': description}, method='PUT')
    api(prefix + 'roles/' + n['role'], wanted, method='PUT')
    api(prefix + 'rolesmapping/' + n['role'], {'backend_roles': [n['role']], 'users': [], 'hosts': []}, method='PUT')
    actual = api(prefix + 'roles/' + n['role']).get(n['role'], {})
    observed = {k: actual.get(k) for k in wanted}
    observed['index_permissions'] = [{k: p.get(k) for k in ('index_patterns', 'dls', 'allowed_actions')} for p in actual.get('index_permissions', [])]
    if observed != wanted:
        raise ValueError('Role verification failed')
    if objects:
        objects()
    if verify:
        verify(client_id)
    return created


def load(name):
    """Módulo de `deploy/` (paneles de Wazuh) por su ruta, sin instalarlo como paquete."""
    path = Path(__file__).resolve().parent.parent / 'deploy' / (name + '.py')
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def sync_objects(client_id, name, brand_name, logo_url, origin):
    """Patrón, visualizaciones y panel del tenant del cliente, desde el diseño corporativo. Sin Django: lo usan el trabajo
    de una sola máquina (con la marca de la empresa del cliente) y el servicio del SOC de la VM de Wazuh."""
    sync=load('sync_wazuh_dashboards');design=load('soc_dashboard_design')
    n=names(client_id);auth=sync.credentials()
    def api(kind,oid,body=None):
        path='/api/saved_objects/'+kind+'/'+quote(oid,safe='')
        return sync.request(path+('?overwrite=true' if body is not None else ''),auth,'POST' if body is not None else 'GET',body,tenant=n['tenant'])
    fields=[]
    labels={'timestamp':'Fecha','soc.client_id':'Empresa (ID)','soc.device_id':'Firewall (ID)','soc.action':'Acción registrada','rule.level':'Prioridad Wazuh','rule.description':'Detección','decoder.name':'Motor','location':'Firewall (ID)','data.srcip':'IP de origen','data.dstip':'Destino observado','data.unifi.action':'Acción registrada'}
    for name,kind in [('timestamp','date'),('soc.client_id','number'),('soc.device_id','number'),('soc.action','string'),('rule.level','number'),('rule.description','string'),('decoder.name','string'),('location','string'),('data.srcip','ip'),('data.dstip','ip'),('data.unifi.action','string')]:
        fields.append({'name':name,'type':kind,'searchable':True,'aggregatable':True,'readFromDocValues':True,'customLabel':labels[name]})
    format_map={'soc.action':{'id':'static_lookup','params':{'lookupEntries':[{'key':'allowed','value':'Permitida'},{'key':'blocked','value':'Bloqueada'},{'key':'unknown','value':'Sin confirmar'}],'unknownKeyValue':'Sin confirmar'}}}
    body={'attributes':{'title':n['index'],'timeFieldName':'timestamp','fields':json.dumps(fields),'fieldFormatMap':json.dumps(format_map)},'references':[]}
    if api('index-pattern',n['index'],body)[0] not in (200,201):raise ValueError('Tenant index pattern not confirmed')
    objects=design.build(sync,'customer-'+str(client_id),name,set())
    for kind,oid,body in objects:
        for reference in body.get('references',[]):
            if reference['type']=='index-pattern':reference['id']=n['index']
        source=body['attributes'].get('kibanaSavedObjectMeta',{}).get('searchSourceJSON')
        if source:
            value=json.loads(source)
            value['query']['query']=value['query']['query'].replace('location: "__soc_sin_origen__"','soc.client_id: '+str(client_id))
            value['query']['query']=value['query']['query'].replace('data.unifi.action','soc.action')
            body['attributes']['kibanaSavedObjectMeta']['searchSourceJSON']=json.dumps(value)
        if kind=='visualization':
            state=json.loads(body['attributes']['visState'])
            if oid.endswith('-blocked'):
                state['title']='Bloqueos registrados';body['attributes']['title']=state['title']
            if state['type']=='markdown':
                state['params']['markdown']=('!['+brand_name+']('+logo_url+')\n\n### Seguridad gestionada · '+name+'\n\nConsulta las detecciones de tu empresa. Un cero no acredita ausencia de amenazas. [Informes y seguimiento]('+origin+'/cliente/).')
                if oid.endswith('-help'):
                    state['params']['markdown']='### Cómo interpretar el dashboard\nLos eventos proceden de evidencias normalizadas del SOC y tienen atribución de empresa conservada. El nivel indica prioridad; no confirma compromiso. Un bloqueo de aplicaciones no acredita malware. Se muestran direcciones observadas, sin deducir el equipo interno detrás de NAT.\n\nLa vista usa la retención de evidencias configurada en el SOC (por defecto, 90 días). No contiene todos los logs informativos ni notas internas. [Consultar informes y seguimiento]('+origin+'/cliente/).'
            body['attributes']['visState']=json.dumps(state)
            body['attributes']['uiStateJSON']=json.dumps({'vis':{'colors':{'Informativos · 0–7':'#0B612D','Prioritarios · 8–11':'#00A82D','Críticos · 12–16':'#B33642'}}})
        if kind=='search':body['attributes']['columns']=['timestamp','rule.level','rule.description','soc.device_id','data.dstip','soc.action']
        if kind=='dashboard':body['attributes']['description']='Detecciones atribuidas a esta empresa; índice y tenant aislados. No incluye todos los logs informativos.'
        if api(kind,oid,body)[0] not in (200,201):raise ValueError('Tenant object not confirmed')
    code,obj=api('dashboard',n['dashboard'])
    if code!=200 or not obj.get('references'):raise ValueError('Tenant dashboard missing')
