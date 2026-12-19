"""Lectura de eventos de Wazuh 5 con la interpretación de siempre (M22, entrega 22.1).

Wazuh 5 guarda los eventos en `wazuh-events-v5-<categoría>` con campos del esquema común (ECS): `source.ip`,
`event.action`, `rule.name`, `wazuh.integration.name`, `wazuh.protocol.location`… Toda la interpretación del Centro
SOC (`operations.normalize`, `event_contract`, `ingest_events`) está escrita y probada sobre el documento de Wazuh 4
(`rule`, `decoder`, `data`, `location`). Este módulo traduce un evento de Wazuh 5 a esa forma, de modo que la
interpretación sigue siendo una sola (invariante 4) y las dos versiones conviven mientras dure la migración.

Qué no hace:
- No inventa datos: lo que el evento de Wazuh 5 no trae queda vacío y la acción, `unknown`.
- No decide la propiedad del evento. Solo saca la IP del emisor de la ruta del archivo que escribe rsyslog
  (`/var/log/remote/<IP>.log`, que rsyslog nombra con la IP de red del emisor, no con el nombre que dice el mensaje);
  `ingest_events` sigue atribuyéndolo con `source_map` (invariante 2). Una ruta sin IP no se atribuye a nadie.
- No lee el indexador: eso lo hace el lector de cada versión.

Cubre las integraciones estándar de Wazuh 5 que usamos (Suricata, filtro de pfSense/OPNsense y autenticación de
Linux) y las propias del Centro SOC para UniFi, Hillstone y Zenarmor (`core/wazuh5_content.py`, entrega 22.2), que
dejan lo del fabricante en campos ECS y aquí se devuelve a la forma de los decodificadores de Wazuh 4. Comprobado con
salidas reales del motor de Wazuh 5.0.0 (`core/fixtures/wazuh5/`).
"""
import ipaddress
import re

# Prefijos de índice de cada versión. En 5.x cada categoría es un data stream propio.
INDICES = {4: 'wazuh-alerts-*', 5: 'wazuh-events-v5-*'}
FINDINGS = 'wazuh-findings-v5-*'

# Nivel de una regla tipo Sigma (finding) a un nivel numérico de Wazuh 4, en el centro de cada tramo de la guía de
# migración de Wazuh (1-3 informational, 4-6 low, 7-9 medium, 10-13 high, 14-16 critical).
LEVELS = {'informational': 3, 'low': 5, 'medium': 8, 'high': 12, 'critical': 15}
# Sin finding, una alerta de un IDS conserva el nivel que le daba Wazuh 4 a la alerta de Suricata (regla 86601).
ALERT_LEVEL = 3

RELAY_DIRECTORY = '/var/log/remote/'
REMOTE_FILE = re.compile(r'^/var/log/remote/(?P<ip>[0-9A-Fa-f:.]+)\.log$')


def is_v5(source):
    """Un documento de Wazuh 5 lleva el bloque `wazuh` con la integración o el protocolo, y no `decoder`."""
    block = source.get('wazuh') if isinstance(source, dict) else None
    return isinstance(block, dict) and ('integration' in block or 'protocol' in block) and 'decoder' not in source


def _get(source, path, default=None):
    value = source
    for part in path.split('.'):
        if not isinstance(value, dict):
            return default
        value = value.get(part)
    return default if value is None else value


def sender(source):
    """IP del emisor según el archivo de rsyslog, o '' si la ruta no es la de un emisor por IP."""
    match = REMOTE_FILE.match(str(_get(source, 'wazuh.protocol.location', '')))
    if not match:
        return ''
    try:
        return str(ipaddress.ip_address(match.group('ip')))
    except ValueError:
        return ''


def _types(source):
    value = _get(source, 'event.type', [])
    return [str(v).lower() for v in (value if isinstance(value, list) else [value])]


def _suricata(source, legacy):
    types = _types(source)
    action = 'blocked' if 'denied' in types else 'allowed' if 'allowed' in types else ''
    alert = {'signature': _get(source, 'rule.name', ''), 'category': _get(source, 'rule.category', ''),
             'signature_id': _get(source, 'rule.id', ''), 'action': action, 'severity': _get(source, 'event.severity', '')}
    legacy['decoder'] = {'name': 'json'}
    legacy['data'].update({'event_type': 'alert' if _get(source, 'event.kind') == 'alert' else _get(source, 'event.code', ''),
                           'src_ip': _get(source, 'source.ip', ''), 'dest_ip': _get(source, 'destination.ip', ''),
                           'dest_port': _get(source, 'destination.port', ''), 'alert': alert})
    legacy['rule'].update({'groups': ['ids', 'suricata'], 'description': alert['signature']})
    if _get(source, 'event.kind') == 'alert':
        legacy['rule']['level'] = ALERT_LEVEL


def _pfsense(source, legacy):
    # Wazuh 4 no interpretaba el registro del filtro como detección: se conservan origen, destino y puerto, y la
    # acción queda como la de Wazuh 4 (sin interpretar).
    legacy['decoder'] = {'name': 'pf'}
    legacy['data'].update({'srcip': _get(source, 'source.ip', ''), 'dstip': _get(source, 'destination.ip', ''),
                           'dstport': _get(source, 'destination.port', ''), 'action': _get(source, 'event.action', '')})


def _system_auth(source, legacy):
    legacy['decoder'] = {'name': str(_get(source, 'process.name', '') or 'system-auth')}
    groups = []
    if 'authentication' in [str(c).lower() for c in (_get(source, 'event.category', []) or [])]:
        outcome = str(_get(source, 'event.outcome', '')).lower()
        groups.append({'failure': 'authentication_failed', 'success': 'authentication_success'}.get(outcome, 'authentication'))
    legacy['data'].update({'srcip': _get(source, 'source.ip', ''), 'srcport': _get(source, 'source.port', ''),
                           'dstuser': _get(source, 'user.name', '')})
    legacy['rule'].update({'groups': groups, 'description': _get(source, 'event.reason', '')})


def _put(target, key, value):
    """Solo los valores presentes: un campo ausente sigue ausente, como en el decodificador de Wazuh 4."""
    if value not in (None, '', [], {}):
        target[key] = value if isinstance(value, (list, dict)) else str(value)


def _addresses(source, legacy):
    for key, path in (('srcip', 'source.ip'), ('dstip', 'destination.ip'), ('dstport', 'destination.port')):
        _put(legacy['data'], key, _get(source, path))


def _decided(source):
    """'blocked'/'allowed' según `event.type`, que el decodificador propio solo pone con una acción del vocabulario."""
    types = _types(source)
    return 'blocked' if 'denied' in types else 'allowed' if 'allowed' in types else ''


def _unifi(source, legacy):
    # Decodificador soc-unifi-cef de Wazuh 4: data.unifi.* con el nombre del evento, categoría, acción y firma IPS.
    legacy['decoder'] = {'name': 'soc-unifi-cef'}
    unifi = {}
    for key, path in (('event_id', 'event.code'), ('event_name', 'event.reason'), ('severity', 'event.severity'),
                      ('category', 'rule.category'), ('subcategory', 'event.provider'), ('action', 'event.action'),
                      ('ips_signature', 'rule.name'), ('ips_signature_id', 'rule.id'), ('risk', 'log.level')):
        _put(unifi, key, _get(source, path))
    legacy['data']['unifi'] = unifi
    _addresses(source, legacy)
    legacy['rule']['groups'] = ['soc', 'unifi']


def _hillstone(source, legacy):
    # Decodificador soc-hillstone de Wazuh 4: categoría, código y mensaje; IP, puerto y acción solo de Threat@FLOW.
    legacy['decoder'] = {'name': 'soc-hillstone'}
    hillstone = {}
    for key, path in (('category', 'rule.category'), ('code', 'event.code'), ('message', 'message')):
        _put(hillstone, key, _get(source, path))
    legacy['data']['hillstone'] = hillstone
    _addresses(source, legacy)
    _put(legacy['data'], 'action', _get(source, 'event.action'))
    legacy['rule']['groups'] = ['hillstone', 'syslog']


def _zenarmor(source, legacy):
    # Decodificador zenarmor de Wazuh 4: el JSON de Zenarmor con sus nombres de campo.
    legacy['decoder'] = {'name': 'zenarmor'}
    data = legacy['data']
    for key, path in (('ip_src_saddr', 'source.ip'), ('ip_dst_saddr', 'destination.ip'), ('ip_dst_port', 'destination.port'),
                      ('threat_name', 'rule.name'), ('security_category', 'rule.category')):
        _put(data, key, _get(source, path))
    tags = _get(source, 'tags', [])
    data['security_tags'] = [str(t) for t in (tags if isinstance(tags, list) else [tags])]
    _put(data, 'is_blocked', {'blocked': '1', 'allowed': '0'}.get(_decided(source)))
    legacy['rule']['groups'] = ['zenarmor']


INTEGRATIONS = {'suricata': _suricata, 'pfsense': _pfsense, 'system-auth': _system_auth,
                'soc-unifi': _unifi, 'soc-hillstone': _hillstone, 'soc-zenarmor': _zenarmor}


def declared_code(agent):
    """Código del cliente que declara un agente de Wazuh 5 por su grupo `soc-CODIGO` (`wazuh.agent.groups`). Con
    varios grupos de clientes no declara ninguno: la propiedad no se adivina (invariante 2)."""
    from .wazuh5_agentes import GROUP, GROUP_PREFIX
    groups = agent.get('groups') if isinstance(agent, dict) else None
    codes = {g[len(GROUP_PREFIX):] for g in groups or [] if isinstance(g, str) and GROUP.fullmatch(g)}
    return codes.pop() if len(codes) == 1 else ''


def to_legacy(source, finding=None):
    """Documento de Wazuh 5 → forma de una alerta de Wazuh 4 para `operations.normalize` e `ingest_events`.

    `finding` es, si existe, la regla tipo Sigma que coincidió con el evento (`{'id', 'title', 'level', 'tags'}`):
    aporta el nivel y la descripción, como hacía la regla de Wazuh 4. Un documento de `wazuh-findings-v5-*` ya la
    lleva en `wazuh.rule` (es el evento completo más su regla) y se usa esa.
    """
    finding = finding or (_get(source, 'wazuh.rule') if isinstance(_get(source, 'wazuh.rule'), dict) else None)
    integration = str(_get(source, 'wazuh.integration.name', ''))
    agent = _get(source, 'wazuh.agent', {}) or {}
    relay = str(_get(source, 'wazuh.protocol.location', '')).startswith(RELAY_DIRECTORY)
    if relay:
        # Línea de un firewall que el agente del servidor lee del archivo de rsyslog: el agente es el colector, no
        # un equipo del cliente. Como en Wazuh 4 (el gestor, «000»), no identifica ningún equipo (invariante 2).
        agent = {'id': '000', 'name': 'syslog'}
    legacy = {
        'id': _get(source, 'wazuh.event.id', ''),
        'timestamp': _get(source, '@timestamp', ''),
        # Firewall: la IP del emisor (archivo de rsyslog). Equipo con agente: la ruta del registro, como en Wazuh 4.
        'location': sender(source) if relay else str(_get(source, 'wazuh.protocol.location', '')),
        'full_log': _get(source, 'event.original', ''),
        'agent': {k: agent[k] for k in ('id', 'name') if k in agent},
        'decoder': {'name': str(_get(source, 'process.name', '') or integration)},
        'data': {},
        'rule': {'level': 0, 'groups': [], 'description': ''},
        'wazuh_version': 5,
        'integration': integration,
    }
    code = '' if relay else declared_code(agent)
    if code:
        # Wazuh 5 no tiene etiquetas de agente: el grupo del cliente hace de `soc.cliente` (solo propone, invariante 2).
        legacy['agent']['labels'] = {'soc.cliente': code}
    handler = INTEGRATIONS.get(integration)
    if handler:
        handler(source, legacy)
    if finding:
        legacy['rule']['level'] = LEVELS.get(str(finding.get('level', '')).lower(), legacy['rule']['level'])
        legacy['rule']['finding'] = {'id': finding.get('id', ''), 'title': finding.get('title', ''), 'tags': list(finding.get('tags') or [])}
        legacy['rule']['description'] = legacy['rule']['description'] or finding.get('title', '')
    return legacy


def readable(source):
    """Documento listo para la interpretación de siempre, venga de Wazuh 4 o de Wazuh 5."""
    return to_legacy(source) if is_v5(source) else source


# --- Consultas al indexador de Wazuh 5 --------------------------------------------------------------------------

def remote_file(ip):
    """Ruta que rsyslog escribe para un emisor (el valor de `wazuh.protocol.location`)."""
    return f'/var/log/remote/{ipaddress.ip_address(ip)}.log'


def security_filter():
    """Lo que en Wazuh 4 es una detección de seguridad (`event_contract.security_filter`): alertas de Suricata,
    categoría Security de UniFi, Threat de Hillstone y Zenarmor con etiquetas de seguridad. El registro del filtro no
    es una detección, como en Wazuh 4. Mismas comparaciones sin distinguir mayúsculas que en Wazuh 4."""
    from .event_contract import _all, _any, _values

    def family(name, *clauses):
        return _all({'term': {'wazuh.integration.name': name}}, *clauses)
    return _any(family('suricata', {'term': {'event.kind': 'alert'}}),
                family('soc-unifi', _values('rule.category', ('security',))),
                family('soc-hillstone', _values('rule.category', ('threat',))),
                family('soc-zenarmor', {'regexp': {'tags': '.*[a-zA-Z].*'}}))


def availability_filter():
    """Caídas de Internet que notifica UniFi (el «Internet Down» de `data.unifi.event_name` en Wazuh 4)."""
    return {'bool': {'filter': [{'term': {'wazuh.integration.name': 'soc-unifi'}}, {'term': {'event.reason': 'Internet Down'}}]}}


def reconcile_query(sources, start, end, size, after=None):
    """Página de `reconcile_security` en Wazuh 5: mismos emisores, ventana fija y orden estable para reanudar."""
    body = {'size': size, 'track_total_hits': False,
            'query': {'bool': {'filter': [{'terms': {'wazuh.protocol.location': [remote_file(s) for s in sources]}}, security_filter(),
                                          {'range': {'@timestamp': {'gte': start, 'lt': end}}}]}},
            'sort': [{'@timestamp': 'asc'}, {'wazuh.event.id': {'order': 'asc', 'unmapped_type': 'keyword'}}, {'_index': 'asc'}]}
    if after:
        body['search_after'] = after
    return body


# --- Traducción estricta de consultas ------------------------------------------------------------------------------
#
# Solo se traducen los campos de Wazuh 4 con equivalente comprobado en Wazuh 5. Cualquier otro campo (`data.*`,
# `decoder.*`, `rule.*`…) es un error: consultar en Wazuh 5 un campo que no existe devolvería cero resultados, y un
# informe con ceros por esa causa diría «sin detecciones» sin haberlo comprobado (invariantes 4 y 5).

class UnsupportedField(ValueError):
    pass


FIELDS = {'timestamp': '@timestamp', 'id': 'wazuh.event.id'}
LEAVES = ('term', 'terms', 'range', 'prefix', 'exists')


def _location(value):
    try:
        return remote_file(value)
    except ValueError:
        raise UnsupportedField(f'Emisor sin IP válida en la consulta: {value!r}') from None


def _leaf(kind, body):
    if kind == 'exists':
        field = body.get('field')
        if field not in FIELDS:
            raise UnsupportedField(f'Campo sin equivalente en Wazuh 5: {field}')
        return {'exists': {'field': FIELDS[field]}}
    (field, value), = body.items()
    if field == 'location' and kind in ('term', 'terms'):
        return {kind: {'wazuh.protocol.location': [_location(v) for v in value] if kind == 'terms' else _location(value)}}
    if field in FIELDS:
        return {kind: {FIELDS[field]: value}}
    raise UnsupportedField(f'Campo sin equivalente en Wazuh 5: {field}')


def translate(query):
    """Consulta de Wazuh 4 → la misma consulta sobre los campos de Wazuh 5, o UnsupportedField."""
    if isinstance(query, list):
        return [translate(q) for q in query]
    if not isinstance(query, dict) or len(query) != 1:
        raise UnsupportedField(f'Consulta no reconocida: {query!r}')
    (kind, body), = query.items()
    if kind in ('match_none', 'match_all'):
        return {kind: dict(body)}
    if kind in LEAVES:
        return _leaf(kind, body)
    if kind == 'bool':
        out = {}
        for key, value in body.items():
            if key in ('filter', 'must', 'should', 'must_not'):
                out[key] = translate(value)
            elif key == 'minimum_should_match':
                out[key] = value
            else:
                raise UnsupportedField(f'Opción de consulta no reconocida: {key}')
        return {'bool': out}
    raise UnsupportedField(f'Tipo de consulta no reconocido: {kind}')


def action_filter(action):
    """Acción de una detección de seguridad en Wazuh 5: `event.type` denied o allowed. Suricata lo trae del
    contenido estándar; UniFi, Hillstone y Zenarmor, de los decodificadores propios con el vocabulario de Wazuh 4
    (`event_contract.ACTION_VALUES`). Sin `event.type`, la acción es desconocida y no cuenta en ninguno de los dos."""
    if action not in ('blocked', 'allowed'):
        raise ValueError('Acción no admitida.')
    return {'term': {'event.type': 'denied' if action == 'blocked' else 'allowed'}}


def level_filter(minimum):
    """Findings con un nivel equivalente a `rule.level >= minimum` de Wazuh 4 (según LEVELS)."""
    return {'terms': {'wazuh.rule.level': sorted(name for name, value in LEVELS.items() if value >= minimum)}}


# Motores que Wazuh 5 interpreta con el mismo significado que Wazuh 4: el contenido estándar (Suricata, sistema) y el
# propio de 22.2 (UniFi, Hillstone, Zenarmor). ClamAV aún no.
SUPPORTED_ENGINES = {'suricata', 'system', 'unifi', 'hillstone', 'zenarmor'}
RECENT = 30  # días de actividad observada que cuentan para saber qué familias envía un cliente


def missing_families(client, now=None):
    """Motores que los equipos de un cliente han enviado de verdad en los últimos días y Wazuh 5 aún no interpreta
    (p. ej. ClamAV). UniFi, Hillstone y Zenarmor se interpretan con el contenido propio (22.2)."""
    from datetime import timedelta
    from django.utils import timezone
    from .models import Device, FeedBucket
    now = now or timezone.now()
    devices = Device.objects.filter(site__client=client, active=True, site__active=True)
    seen = FeedBucket.objects.filter(device__in=devices, hour__gte=now - timedelta(days=RECENT)).values_list('kind', flat=True).distinct()
    return sorted({kind for kind in seen if kind not in SUPPORTED_ENGINES})


def urgent_query(sources, start, end, size, after=None):
    """Candidatos a aviso urgente en Wazuh 5: detecciones de seguridad (eventos) y findings de nivel alto o crítico.
    Un mismo evento puede llegar dos veces (evento y finding): el aviso se deduplica por `wazuh.event.id`."""
    body = {'size': size, 'track_total_hits': False,
            'query': {'bool': {'filter': [{'terms': {'wazuh.protocol.location': [remote_file(s) for s in sources]}},
                                          {'range': {'@timestamp': {'gte': start, 'lt': end}}}],
                               'should': [security_filter(), level_filter(12)], 'minimum_should_match': 1}},
            'sort': [{'@timestamp': 'asc'}, {'wazuh.event.id': {'order': 'asc', 'unmapped_type': 'keyword'}}, {'_index': 'asc'}]}
    if after:
        body['search_after'] = after
    return body


URGENT_INDICES = f'{INDICES[5]},{FINDINGS}'


def outages_query(sources, start, end, size, names, after=None):
    """Página del trabajo de conexión a Internet en Wazuh 5: los avisos de caída de UniFi de esos emisores."""
    body = {'size': size, 'track_total_hits': False,
            'query': {'bool': {'filter': [{'terms': {'wazuh.protocol.location': [remote_file(s) for s in sources]}},
                                          {'range': {'@timestamp': {'gte': start, 'lt': end}}},
                                          {'term': {'wazuh.integration.name': 'soc-unifi'}}, {'terms': {'event.reason': list(names)}}]}},
            'sort': [{'@timestamp': 'asc'}, {'wazuh.event.id': {'order': 'asc', 'unmapped_type': 'keyword'}}, {'_index': 'asc'}]}
    if after:
        body['search_after'] = after
    return body


# --- Equipos con agente (M22, 22.5) ------------------------------------------------------------------------------

# Accesos de los equipos que Wazuh 5 ya interpreta con el mismo significado (SSH, sudo y PAM de Linux, integración
# estándar `system-auth`; comprobado en el laboratorio). Los de Windows (4625, 4740, 4624) están pendientes de
# muestras: hasta entonces su falta se ve en el equipo («sin registros de acceso»), no como cero intentos.
ENDPOINT_ACCESS_INTEGRATIONS = ('system-auth',)


def endpoint_access_filters():
    """Filtro de la recuperación de accesos de los equipos (`endpoints.reconcile`, flujo «access»)."""
    return [{'terms': {'wazuh.integration.name': list(ENDPOINT_ACCESS_INTEGRATIONS)}},
            {'term': {'event.category': 'authentication'}}]
