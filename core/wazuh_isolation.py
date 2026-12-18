"""Real negative checks using the proxy identity, no fake security documents."""
import json,urllib.request,urllib.error
from .wazuh_clientes import names
from .indexer_tls import context

# Instancia SSO del panel (deploy/wazuh5/sso). Configurable solo para el trabajo root y el laboratorio; la verificación
# TLS no cambia.
import os
SSO_URL=os.environ.get('SOC_WAZUH_SSO_URL','https://127.0.0.1:5602/wazuh')

def identity_headers(cid,version=None):
    """Identidad del usuario de comprobación del cliente. Wazuh 5 (M23, S.6): JWT firmado con la clave de esta
    máquina (`SOC_WAZUH_JWT_KEY`; en la VM de Wazuh, la de verificación). Wazuh 4: las cabeceras del proxy de siempre."""
    n=names(cid)
    if version is None:
        from django.conf import settings
        version=getattr(settings,'SOC_WAZUH_VERSION',4)
    if version==5:
        from .jwt_soc import sign,signer_from_environment
        key,issuer=signer_from_environment()
        return {'authorization':'Bearer '+sign(key,issuer,f'soc-c{cid}-isolation-check',[n['role'],'soc_portal_scoped'])}
    return {'x-soc-wazuh-user':f'soc-c{cid}-isolation-check','x-soc-wazuh-roles':n['role']+',soc_portal_scoped','x-forwarded-for':'127.0.0.1'}

def proxy_get(path,cid,*,dashboard=False,tenant=None,method='GET',version=None):
    n=names(cid)
    headers={**identity_headers(cid,version),'securitytenant':tenant or n['tenant'],'osd-xsrf':'true'}
    from .indexer_admin import URL as INDEXER
    base=SSO_URL if dashboard else INDEXER
    ctx=context('/etc/wazuh-dashboard/certs/root-ca.pem' if dashboard else '/etc/wazuh-indexer/certs/root-ca.pem')
    try:
        with urllib.request.urlopen(urllib.request.Request(base+path,headers=headers,method=method),context=ctx,timeout=20) as response:
            raw=response.read(1_000_001)
            if len(raw)>1_000_000:raise ValueError('Oversized response')
            return response.status,json.loads(raw)
    except urllib.error.HTTPError as exc:return exc.code,{}

def raw_indices(version=None):
    """Índices de Wazuh que el cliente nunca puede leer: los de la versión instalada (en Wazuh 5 no hay
    wazuh-alerts-*, así que comprobarlo no probaría nada; M22, 22.6). El servicio del SOC de la VM de Wazuh, sin
    Django, pasa la versión (siempre 5)."""
    if version is None:
        from django.conf import settings
        version=getattr(settings,'SOC_WAZUH_VERSION',4)
    if version==5:
        return ('wazuh-events-v5-*','wazuh-findings-v5-*','wazuh-states-*')
    return ('wazuh-alerts-*',)

# Wazuh 5 asigna a todos los usuarios (`*`) este rol reservado: solo deja leer las sesiones propias del asistente de
# IA (DLS por usuario) y escribirlas. No abre datos de ningún cliente, pero cambia los roles efectivos. Se tolera solo
# si su definición en el indexador es exactamente esta (comprobado en el laboratorio de Wazuh 5.0.0, M22).
RESERVED_SAFE={'wazuh_ai_assistant':{'cluster_permissions':['plugin:wazuh/ai_assistant/session/write'],'tenant_permissions':[],
    'index_permissions':[{'index_patterns':['wazuh-ai-assistant-sessions*','.ds-wazuh-ai-assistant-sessions-*'],
                          'dls':'{"term": {"user": "${user.name}"}}','fls':[],'masked_fields':[],'allowed_actions':['read']}]}}

def tolerated_roles(names,api=None):
    """De los roles pedidos, los reservados cuya definición actual coincide con la conocida y limitada."""
    if api is None:
        from .indexer_admin import admin_request as api
    out=set()
    for name in set(names)&set(RESERVED_SAFE):
        actual=api('/_plugins/_security/api/roles/'+name).get(name,{})
        observed={key:actual.get(key) for key in RESERVED_SAFE[name]}
        if observed==RESERVED_SAFE[name]:out.add(name)
    return out

def verify_isolation(cid,version=None):
    n=names(cid)
    status,info=proxy_get('/_plugins/_security/authinfo',cid,version=version)
    roles,required=set(info.get('roles',[])),{n['role'],'soc_portal_scoped'}
    if status!=200 or not required<=roles or roles-required-tolerated_roles(roles-required):raise ValueError('Unexpected effective roles')
    for raw in raw_indices(version):
        status,_=proxy_get('/'+raw+'/_count',cid,version=version)
        if status!=403:raise ValueError('Raw indices are not denied')
    # Use the same aggregate endpoint exposed to Discover; cannot enumerate peers.
    status,_=proxy_get('/soc-customer-*/_count',cid,version=version)
    if status!=403:raise ValueError('Wildcard index query is not denied')
    status,data=proxy_get('/'+n['index']+'/_search?size=0',cid,version=version)
    if status!=200 or data.get('timed_out') or data.get('_shards',{}).get('failed'):raise ValueError('Own index unavailable')
    status,data=proxy_get('/api/saved_objects/_find?type=dashboard&per_page=100',cid,dashboard=True,version=version)
    objects=data.get('saved_objects',[])
    if status!=200 or not objects or any(obj.get('id')!=n['dashboard'] for obj in objects):raise ValueError('Tenant object scope not isolated')
    status,_=proxy_get('/api/saved_objects/dashboard/soc-general',cid,dashboard=True,tenant='global',version=version)
    if status not in (403,404):raise ValueError('Global tenant not denied')
    # This ID cannot be a real evidence UID (those are 64 hexadecimal characters).
    status,_=proxy_get('/'+n['index']+'/_doc/soc-readonly-permission-check',cid,method='DELETE',version=version)
    if status!=403:raise ValueError('Projection writes are not denied')
    return True
