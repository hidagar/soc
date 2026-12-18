"""ib-red Wazuh native visualizations; no permissions or index writes."""
import json
from pathlib import Path
import html

# Campos de cada versión de Wazuh. En Wazuh 4 todo está en las alertas; en Wazuh 5 los eventos (recibidos, bloqueos,
# fuentes) y las detecciones con su nivel (findings, con nivel en palabras) están en índices distintos, así que cada
# visualización apunta a su patrón (M22, 22.6). Los patrones de Wazuh 5 los trae su panel.
SCHEMAS={
    4:{'events':'wazuh-alerts-*','findings':'wazuh-alerts-*','time':'timestamp','location':'location',
       'high':'rule.level >= 8','critical':'rule.level >= 12','blocked':'data.unifi.action: "blocked"',
       'levels':[('Informativos · 0–7','rule.level < 8'),('Prioritarios · 8–11','rule.level >= 8 and rule.level < 12'),('Críticos · 12–16','rule.level >= 12')],
       'rule':'rule.description','target':'data.dstip','source':'data.srcip','engine':'decoder.name',
       'geo':'GeoLocation.location','country':'GeoLocation.country_name',
       'columns':['timestamp','rule.level','rule.description','location','data.dstip','data.unifi.action']},
    5:{'events':'wazuh-events-v5*','findings':'wazuh-findings-v5*','time':'@timestamp','location':'wazuh.protocol.location',
       'high':'wazuh.rule.level: (medium or high or critical)','critical':'wazuh.rule.level: (high or critical)','blocked':'event.type: denied',
       'levels':[('Informativos · informational y low','wazuh.rule.level: (informational or low)'),('Prioritarios · medium','wazuh.rule.level: medium'),('Críticos · high y critical','wazuh.rule.level: (high or critical)')],
       'rule':'wazuh.rule.title','target':'destination.ip','source':'source.ip','engine':'wazuh.integration.name',
       'geo':'source.geo.location','country':'source.geo.country_name',
       'columns':['@timestamp','wazuh.rule.level','wazuh.rule.title','wazuh.protocol.location','destination.ip','event.action']},
}

def location(ip,version=4):
    """Valor del campo de origen: la IP en Wazuh 4; el archivo de rsyslog de esa IP en Wazuh 5."""
    return ip if version==4 else '/var/log/remote/'+ip+'.log'

def scope_query(sources,version=4):
    field=SCHEMAS[version]['location']
    return '('+' or '.join(field+': '+json.dumps(location(ip,version)) for ip in sorted(sources))+')' if sources else field+': "__soc_sin_origen__"'

def agg(kind,schema,params=None,id='1'):
    return {'id':id,'enabled':True,'type':kind,'schema':schema,'params':params or {}}

HELP={4:'### Interpretación y seguimiento\n**Eventos recibidos** incluye actividad informativa. **Detecciones** aplica nivel ≥ 8; no equivale a ataques confirmados. **Bloqueos** cuenta únicamente acciones explícitas `blocked` de UniFi; otros fabricantes requieren campos validados. Las tablas de IP y el mapa muestran solo datos disponibles. La geolocalización es aproximada.\n\nPara incidencias, dispositivos, cobertura y recomendaciones: [abrir Centro SOC](https://soc.ibred.es/gestion/). Estas vistas son internas: el filtro por cliente no sustituye los permisos de acceso.',
      5:'### Interpretación y seguimiento\n**Eventos recibidos** incluye actividad informativa. **Detecciones** son findings de nivel medio o superior de las reglas de Wazuh; no equivalen a ataques confirmados. **Bloqueos** cuenta los eventos con acción denegada que interpretan las integraciones (Suricata y las propias de UniFi, Hillstone y Zenarmor). Las tablas de IP y el mapa muestran solo datos disponibles. La geolocalización es aproximada.\n\nPara incidencias, dispositivos, cobertura y recomendaciones: [abrir Centro SOC](https://soc.ibred.es/gestion/). Estas vistas son internas: el filtro por cliente no sustituye los permisos de acceso.'}

def reference(pattern):
    return [{'name':'kibanaSavedObjectMeta.searchSourceJSON.index','type':'index-pattern','id':pattern}]

def visualization(s,title,query,kind,aggs,params,pattern=None):
    return {'attributes':{'title':title,'description':'ib-red empresas · datos recibidos durante el intervalo seleccionado.',
        'visState':json.dumps({'title':title,'type':kind,'params':params,'aggs':aggs},ensure_ascii=False),
        'uiStateJSON':json.dumps({'vis':{'colors':{'Detecciones':'#0B612D','Críticas':'#b33642','Bloqueadas':'#00A82D'}}}),
        'version':1,'kibanaSavedObjectMeta':{'searchSourceJSON':s.search_source(query)}},'references':reference(pattern) if pattern else s.index_reference()}

def filters(items):
    return {'filters':[{'input':{'query':q,'language':'kuery'},'label':label} for label,q in items]}

def build(s,slug,title,sources,clients=None,has_geo=False,version=4):
    S=SCHEMAS[version];q=scope_query(sources,version);objects=[];panels=[];refs=[]
    events,found=(None,None) if version==4 else (S['events'],S['findings'])  # Wazuh 4: el patrón de siempre
    def add(key,label,kind,aggs,params,x,y,w,h,query=None,pattern=None):
        oid=f'soc-design-{slug}-{key}'
        objects.append(('visualization',oid,visualization(s,label,query or q,kind,aggs,params,pattern or found)))
        idx=str(len(panels)+1);ref='panel_'+idx
        panels.append({'panelIndex':idx,'gridData':{'x':x,'y':y,'w':w,'h':h,'i':idx},'embeddableConfig':{},'panelRefName':ref,'version':'7.10.0'})
        refs.append({'name':ref,'type':'visualization','id':oid})
    name=html.escape(title)
    add('brand','ib-red empresas · Centro SOC','markdown',[],{'markdown':f'![ib-red empresas](https://soc.ibred.es/static/brand/ibred-empresas-dashboard.png)\n\n## {name} · Seguridad gestionada\nResumen de eventos recibidos. Ajusta el periodo en la esquina superior derecha. **Un cero no demuestra ausencia de ataques ni recepción continua.**','fontSize':12,'openLinksInNewTab':True},0,0,48,10)
    metric_params={'addTooltip':True,'addLegend':False,'type':'metric','metric':{'percentageMode':False,'useRanges':False,'colorSchema':'Green to Red','metricColorMode':'None','colorsRange':[{'from':0,'to':10000}],'labels':{'show':False},'invertColors':False,'style':{'bgFill':'#ECF4E8','bgColor':False,'labelColor':False,'subText':'','fontSize':34}}}
    high,critical=' and '+S['high'],' and '+S['critical']
    tiles=[('events','Eventos recibidos','',events),('priority','Detecciones · nivel ≥ 8' if version==4 else 'Detecciones · nivel medio o superior',high,found),
           ('critical','Críticas · nivel ≥ 12' if version==4 else 'Críticas · nivel alto o crítico',critical,found),
           ('blocked','Bloqueos registrados · UniFi' if version==4 else 'Bloqueos registrados',' and '+S['blocked'],events)]
    for i,(key,label,extra,pattern) in enumerate(tiles):
        add(key,label,'metric',[agg('count','metric')],metric_params,i*12,10,12,9,query=q+extra,pattern=pattern)
    levels=S['levels']
    add('trend','Evolución de eventos','histogram',[agg('count','metric'),agg('date_histogram','segment',{'field':S['time'],'interval':'auto','min_doc_count':1,'extended_bounds':{}},'2'),agg('filters','group',filters(levels),'3')],{'addTooltip':True,'addLegend':True,'legendPosition':'bottom','type':'histogram','grid':{'categoryLines':False,'style':{'color':'#D7EAD9'}},'categoryAxes':[{'id':'CategoryAxis-1','type':'category','position':'bottom','show':True,'style':{},'scale':{'type':'linear'},'labels':{'show':True,'truncate':100},'title':{}}],'valueAxes':[{'id':'ValueAxis-1','name':'LeftAxis-1','type':'value','position':'left','show':True,'style':{},'scale':{'type':'linear','mode':'normal'},'labels':{'show':True,'rotate':0,'filter':False,'truncate':100},'title':{'text':'Eventos'}}],'seriesParams':[{'show':True,'type':'histogram','mode':'stacked','data':{'label':'Eventos','id':'1'},'valueAxis':'ValueAxis-1'}]},0,19,32,17,pattern=found)
    add('severity','Distribución por prioridad','pie',[agg('count','metric'),agg('filters','segment',filters(levels),'2')],{'addTooltip':True,'addLegend':True,'legendPosition':'bottom','isDonut':True,'labels':{'show':False}},32,19,16,17,pattern=found)
    def table(key,label,field,x,y,w,query=None,pattern=found):
        add(key,label,'table',[agg('count','metric'),agg('terms','bucket',{'field':field,'size':8,'order':'desc','orderBy':'1'},'2')],{'perPage':8,'showPartialRows':False,'showMetricsAtAllLevels':False,'sort':{'columnIndex':1,'direction':'desc'},'showTotal':False},x,y,w,17,query,pattern)
    suffix=' · nivel ≥ 8' if version==4 else ' · nivel medio o superior'
    table('rules','Detecciones más frecuentes'+suffix,S['rule'],0,36,24,q+high)
    table('targets','Destinos identificados'+suffix,S['target'],24,36,24,q+high)
    if has_geo:
        add('map','Orígenes geolocalizados · datos disponibles','tile_map',[agg('count','metric'),agg('geohash_grid','segment',{'field':S['geo'],'precision':2,'useGeocentroid':True,'isFilteredByCollar':True},'2')],{'mapType':'Scaled Circle Markers','isDesaturated':True,'addTooltip':True,'heatClusterSize':1.5,'legendPosition':'bottomright','mapZoom':2,'mapCenter':[15,0],'wms':{'enabled':False}},0,53,32,19,q+high,pattern=found)
        table('countries','Países de origen · geolocalización disponible',S['country'],32,53,16,q+high)
    else:
        table('sources','Orígenes identificados'+suffix,S['source'],0,53,24,q+high)
        table('engines','Fuentes de detección',S['engine'],24,53,24,pattern=events)
    y=72
    if clients:
        add('clients','Detecciones por cliente'+suffix,'pie',[agg('count','metric'),agg('filters','segment',filters([(c['name'],scope_query(c['sources'],version)) for c in clients]),'2')],{'addTooltip':True,'addLegend':True,'legendPosition':'right','isDonut':True,'labels':{'show':False}},0,y,24,16,q+high,pattern=found)
        add('origins','Orígenes con eventos · intervalo seleccionado','metric',[agg('cardinality','metric',{'field':S['location']})],metric_params,24,y,24,16,pattern=events)
        y+=16
    search_id=f'soc-alerts-{slug}'
    search=s.search_object('ib-red · '+title+' · Eventos',q)
    search['attributes']['description']='Eventos del cliente; ordenar y filtrar por prioridad, equipo y acción.'
    search['attributes']['columns']=S['columns']
    if version==5:
        search['attributes']['sort']=[['@timestamp','desc']]
        search['references']=reference(found)
    objects.append(('search',search_id,search))
    idx=str(len(panels)+1);ref='panel_'+idx
    panels.append({'panelIndex':idx,'gridData':{'x':0,'y':y,'w':48,'h':23,'i':idx},'embeddableConfig':{},'panelRefName':ref,'version':'7.10.0'})
    refs.append({'name':ref,'type':'search','id':search_id})
    add('help','Cómo interpretar esta vista','markdown',[],{'markdown':HELP[version],'fontSize':12,'openLinksInNewTab':True},0,y+23,48,11)
    dashboard={'attributes':{'title':'ib-red empresas · '+title,'description':f'Seguridad gestionada · {len(sources)} origen(es) configurado(s). Filtros por IP verificada; vista interna SOC.','hits':0,'panelsJSON':json.dumps(panels),'optionsJSON':json.dumps({'useMargins':True,'hidePanelTitles':False}),'version':1,'timeRestore':True,'timeFrom':'now-7d','timeTo':'now','refreshInterval':{'pause':True,'value':60000},'kibanaSavedObjectMeta':{'searchSourceJSON':s.search_source(q,with_index=False)}},'references':refs}
    objects.append(('dashboard','soc-'+slug,dashboard))
    return objects

def sync(s,clients=None,version=None,keep_originals=True):
    """Paneles internos del SOC. Con dos máquinas (M23), el servicio del SOC de la VM de Wazuh pasa los clientes y
    las fuentes del estado deseado y la versión, sin leer la base del portal, y no guarda los originales."""
    clients=s.clients_and_sources() if clients is None else clients;auth=s.credentials()
    version=s.wazuh_version() if version is None else version;S=SCHEMAS[version]
    for pattern in sorted({S['events'],S['findings']}):
        status,index=s.request('/api/saved_objects/index-pattern/'+pattern,auth)
        if status!=200:raise RuntimeError('Missing Wazuh index pattern')
    # La geolocalización, en el patrón de las detecciones (en Wazuh 4 es el mismo).
    fields=json.loads(index['attributes'].get('fields','[]'))
    geo=any(f['name']==S['geo'] and f['type']=='geo_point' and f.get('aggregatable') for f in fields)
    objects=[]
    for c in clients:objects.extend(build(s,'client-'+c['code'],c['name'],c['sources'],has_geo=geo,version=version))
    all_sources=set().union(*(c['sources'] for c in clients)) if clients else set()
    objects.extend(build(s,'general','SOC general',all_sources,clients,geo,version))
    # Preserve originals once for recovery before updating the existing portal links.
    backup=Path('/home/deploy/soc-dashboard-design-originals.json')
    if keep_originals and not backup.exists():
        originals=[]
        for kind,oid,_ in objects:
            status,body=s.request(f'/api/saved_objects/{kind}/{oid}',auth)
            if status==200:originals.append({'type':kind,'id':oid,'attributes':body['attributes'],'references':body.get('references',[])})
        import os
        fd=os.open(backup,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,'w') as f:json.dump(originals,f)
    for kind,oid,body in objects:
        print(kind,oid,s.upsert(auth,kind,oid,body,list(body['attributes'])))
    print('Dashboards:',len(clients)+1,'Geo support:',geo,'Objects:',len(objects))
    return len(clients)+1,len(objects)
