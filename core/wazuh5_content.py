"""Contenido propio de Wazuh 5 del Centro SOC: decodificadores de UniFi, Hillstone y Zenarmor (M22, entrega 22.2).

Wazuh 5 no trae integración para estas familias y descarta los eventos sin clasificar: sin este contenido sus
registros se perderían. Este módulo es la fuente: genera `deploy/wazuh5/contenido/*.json`, que se cargan en el
espacio propio («custom») del Content Manager del indexador. Una prueba comprueba que los JSON están al día.

    python -m core.wazuh5_content            regenera los JSON
    python -m core.wazuh5_content --check    falla si no coinciden

Reglas del contenido:
- Solo campos del esquema común (ECS): Wazuh 5 rechaza el resto. Lo propio del fabricante va a campos ECS
  (`rule.category`, `rule.name`, `event.code`, `event.reason`, `log.level`, `tags`) y `core/wazuh5.py` lo traduce a
  la forma que ya interpreta `operations.normalize` (invariante 4: una sola interpretación).
- La acción (`event.type` denied/allowed) sale del mismo vocabulario que en Wazuh 4 (`event_contract.ACTION_VALUES`).
  Lo que no está en el vocabulario se queda sin `event.type`: acción desconocida, nunca «permitida».
- La raíz solo acepta líneas de estas familias. Si aceptara cualquiera, el espacio propio indexaría una segunda copia
  de cada evento que ya interpreta el contenido estándar (comprobado en el laboratorio del 17/12/2026).
- Sintaxis del motor: argumentos de las funciones entre comillas simples y barras invertidas dobladas.
"""
import json
import re
import sys
from pathlib import Path

from .event_contract import ACTION_VALUES

AUTHOR = 'Centro SOC'
DIRECTORY = Path(__file__).resolve().parent.parent / 'deploy' / 'wazuh5' / 'contenido'
HEADER = r'^(?:<\d+>)?(?:\d+ )?(?:[A-Z][a-z]{2} +\d+ \d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T\S+) (\S+) '
UNIFI = r'CEF:0\|Ubiquiti\|UniFi Network\|'
HILLSTONE = r'HillstoneNetworks#[A-Za-z-]+@[^:]+:'
# Threat@FLOW verificado, el mismo patrón que el decodificador de Wazuh 4 (soc_hillstone_decoder.xml): solo con el
# registro completo se sacan IP, puerto y acción; con otro formato la acción queda desconocida, como en Wazuh 4.
FLOW = (r'(?i)HillstoneNetworks#Threat@FLOW:\s*from\s+([0-9.]+):(\d+)\(([^)]*)\)\s+to\s+([0-9.]+):(\d+)\(([^)]*)\),\s*'
        r'threat name:\s*([^,]+),\s*threat type:\s*([^,]+),\s*threat subtype:\s*([^,]*),\s*App/Protocol:\s*([^,]*),\s*'
        r'action:\s*([^,]+),\s*defender:\s*([^,]+),\s*severity:\s*([A-Za-z]+),')
ZENARMOR = r'zenarmor(?:\[\d+\])?:\s+daemon=zenarmor,'


# Selecciones de las reglas. En Wazuh 5 los valores se comparan distinguiendo mayúsculas: se listan las grafías vistas.
# Las reglas de cada familia son excluyentes entre sí, como en Wazuh 4 (una alerta por evento): un evento da como mucho
# un finding y el informe no lo cuenta dos veces. Los niveles siguen la tabla de `wazuh5.LEVELS`; un nivel 10 de
# Wazuh 4 pasa a `medium` y no a `high`, para no volver urgente lo que en Wazuh 4 no lo era (urgente es nivel 12 o más).
UNIFI_RULES = {'selection': {'wazuh.integration.name': 'soc-unifi'}, 'security': {'rule.category': 'Security'},
               'critical': {'event.severity': [8, 9, 10]}, 'audit': {'rule.category': 'Audit'},
               'admin': {'rule.category': 'System', 'event.provider': 'Admin'}}
HILLSTONE_RULES = {'selection': {'wazuh.integration.name': 'soc-hillstone'}, 'threat': {'rule.category': ['Threat', 'THREAT', 'threat']},
                   'network': {'rule.category': 'Network'}}
ZENARMOR_RULES = {'decided': {'wazuh.integration.name': 'soc-zenarmor', 'event.type': ['denied', 'allowed']},
                  'blocked': {'wazuh.integration.name': 'soc-zenarmor', 'event.type': 'denied'},
                  'allowed': {'wazuh.integration.name': 'soc-zenarmor', 'event.type': 'allowed'},
                  'security': {'tags': '*'}}


def _esc(pattern):
    return pattern.replace('\\', '\\\\')


def _only(pattern, group):
    """El patrón con un solo grupo de captura (el número `group`; 0, ninguno): el motor extrae el primer grupo."""
    out, n, i = [], 0, 0
    while i < len(pattern):
        c = pattern[i]
        if c == '\\':
            out.append(pattern[i:i + 2]); i += 2; continue
        if c == '(' and not pattern.startswith('(?', i):
            n += 1
            out.append('(' if n == group else '(?:'); i += 1; continue
        out.append(c); i += 1
    return ''.join(out)


def _extract(field, pattern):
    return f"regex_extract(${field}, '{_esc(pattern)}')"


def _match(field, pattern):
    return f'regex_match(${field}, "{_esc(pattern)}")'


def _integration(title, description, decoders, rules=()):
    return {'integration': {'metadata': {'title': title, 'author': AUTHOR, 'description': description},
                            'category': 'network-activity', 'enabled': True},
            'decoders': decoders, 'rules': [dict(rule, logsource={'product': title}) for rule in rules]}


def _rule(title, description, level, detection):
    """Regla tipo Sigma que crea un finding. `logsource.product` es el título de la integración (lo exige Wazuh)."""
    return {'metadata': {'title': title, 'author': AUTHOR, 'description': description},
            'status': 'stable', 'enabled': True, 'level': level, 'detection': detection}


def _decoder(name, title, description, check, normalize, parents=('decoder/soc-root/0',)):
    decoder = {'name': name, 'enabled': True, 'metadata': {'title': title, 'author': AUTHOR, 'description': description}}
    if parents:
        decoder['parents'] = list(parents)
    decoder['check'] = check
    decoder['normalize'] = normalize
    return decoder


def _kv(key, target, spaces=False):
    pattern = rf'(?:^| ){key}=(.*?)(?: [A-Za-z][A-Za-z0-9]*=|$)' if spaces else rf'(?:^| ){key}=(\S+)'
    return {target: _extract('_ext', pattern)}


def _action_types(engine, field):
    """`event.type` denied/allowed a partir de la acción del fabricante, con el vocabulario de Wazuh 4."""
    stages = [{'check': [{field: 'exists()'}], 'map': [{'_action_l': f'lowercase(${field})'}]}]
    for wanted, kind in (('blocked', 'denied'), ('allowed', 'allowed')):
        words = '|'.join(re.escape(v) for v in ACTION_VALUES[engine][wanted])
        stages.append({'check': _match('_action_l', rf'^(?:{words})$'), 'map': [{'event.type': f'array_append({kind})'}]})
    return stages


def build():
    """{nombre de archivo: contenido} de las cuatro integraciones propias."""
    base = _integration('soc-base', 'Raíz del espacio propio del Centro SOC: recibe las líneas de UniFi, Hillstone y Zenarmor.', [
        _decoder('decoder/soc-root/0', 'Raíz del Centro SOC',
                 'Raíz de los decodificadores propios. Solo acepta líneas de nuestras familias (UniFi, Hillstone, Zenarmor): cualquier otra '
                 'la interpreta el contenido estándar de Wazuh y no se duplica aquí. Toma el nombre del equipo de la cabecera Syslog.',
                 _match('event.original', '|'.join((UNIFI, HILLSTONE, ZENARMOR))),
                 [{'map': [{'_soc_host': _extract('event.original', HEADER)}]},
                  {'check': [{'_soc_host': 'exists()'}], 'map': [{'host.hostname': '$_soc_host'}]}], parents=None),
    ])
    unifi = _integration('soc-unifi', 'UniFi Network por Syslog en formato CEF (Activity Logging), como lo interpreta el Centro SOC.', [
        _decoder('decoder/soc-unifi/0', 'UniFi Network CEF',
                 'Cabecera CEF de UniFi: identificador y nombre del evento, categoría, acción, IP y puertos, firma IPS y riesgo.',
                 _match('event.original', UNIFI),
                 [{'map': [{'event.kind': 'event'}, {'observer.vendor': 'Ubiquiti'}, {'observer.product': 'UniFi Network'},
                           {'_cef': _extract('event.original', UNIFI + '(.*)$')}]},
                  {'map': [{'event.code': _extract('_cef', r'^[^|]*\|([^|]*)\|')}, {'event.reason': _extract('_cef', r'^[^|]*\|[^|]*\|([^|]*)\|')},
                           {'_sev': _extract('_cef', r'^(?:[^|]*\|){3}([0-9]+)\|')}, {'_ext': _extract('_cef', r'^(?:[^|]*\|){4}(.*)$')}]},
                  {'map': [_kv('UNIFIcategory', 'rule.category'), _kv('act', 'event.action'), _kv('src', 'source.ip'), _kv('dst', 'destination.ip'),
                           _kv('spt', '_spt'), _kv('dpt', '_dpt'), _kv('proto', '_proto'), _kv('UNIFIipsSignature', 'rule.name', spaces=True),
                           _kv('UNIFIipsSignatureId', 'rule.id'), _kv('UNIFIrisk', 'log.level'), _kv('UNIFIsubCategory', 'event.provider')]},
                  {'check': [{'_sev': 'exists()'}], 'map': [{'event.severity': 'parse_long($_sev)'}]},
                  {'check': [{'_spt': 'exists()'}], 'map': [{'source.port': 'parse_long($_spt)'}]},
                  {'check': [{'_dpt': 'exists()'}], 'map': [{'destination.port': 'parse_long($_dpt)'}]},
                  {'check': [{'_proto': 'exists()'}], 'map': [{'network.transport': 'lowercase($_proto)'}]},
                  *_action_types('unifi', 'event.action')]),
    ], [
        _rule('UniFi: detección de seguridad o evento crítico',
              'Equivale a las reglas 111102, 111103 y 111104 de Wazuh 4 (nivel 8 y 10): categoría Security o severidad CEF de 8 a 10.',
              'medium', {**UNIFI_RULES, 'condition': 'selection and (security or critical)'}),
        _rule('UniFi: auditoría o actividad de administración',
              'Equivale a las reglas 111101 y 111105 de Wazuh 4 (nivel 3), salvo que el evento sea de seguridad o crítico.',
              'informational', {**UNIFI_RULES, 'condition': 'selection and (audit or admin) and not security and not critical'}),
    ])
    hillstone = _integration('soc-hillstone', 'Hillstone StoneOS por Syslog (HillstoneNetworks#Categoría@Código), como lo interpreta el Centro SOC.', [
        _decoder('decoder/soc-hillstone/0', 'Hillstone StoneOS',
                 'Categoría, código y mensaje del registro de StoneOS, y lo básico de Threat@FLOW (IP, puerto, acción). El significado '
                 'completo lo calcula el Centro SOC con el mensaje (hillstone_events.flow).',
                 _match('event.original', HILLSTONE),
                 [{'map': [{'event.kind': 'event'}, {'observer.vendor': 'Hillstone'}, {'observer.product': 'StoneOS'},
                           {'rule.category': _extract('event.original', r'HillstoneNetworks#([A-Za-z-]+)@')},
                           {'event.code': _extract('event.original', r'HillstoneNetworks#[A-Za-z-]+@([^:]+):')},
                           {'message': _extract('event.original', r'HillstoneNetworks#[A-Za-z-]+@[^:]+:\s*(.*)$')}]},
                  {'check': _match('event.original', _only(FLOW, 0)),
                   'map': [{'source.ip': _extract('event.original', _only(FLOW, 1))}, {'destination.ip': _extract('event.original', _only(FLOW, 4))},
                           {'_dpt': _extract('event.original', _only(FLOW, 5))}, {'event.action': _extract('event.original', _only(FLOW, 11))}]},
                  {'check': [{'_dpt': 'exists()'}], 'map': [{'destination.port': 'parse_long($_dpt)'}]},
                  *_action_types('hillstone', 'event.action')]),
    ], [
        _rule('Hillstone: amenaza detectada', 'Equivale a la regla 110602 de Wazuh 4 (nivel 8): categoría Threat.',
              'medium', {**HILLSTONE_RULES, 'condition': 'selection and threat'}),
        _rule('Hillstone: evento registrado', 'Equivale a la regla 110600 de Wazuh 4 (nivel 3): cualquier categoría salvo Network (110601, '
              'nivel 0) y Threat (la regla anterior).', 'informational', {**HILLSTONE_RULES, 'condition': 'selection and not threat and not network'}),
    ])
    zenarmor = _integration('soc-zenarmor', 'Zenarmor (Sensei) por Syslog con su JSON, como lo interpreta el Centro SOC.', [
        _decoder('decoder/soc-zenarmor/0', 'Zenarmor',
                 'JSON de Zenarmor: origen, destino, puerto, etiquetas de seguridad, amenaza y si se bloqueó. Admite la cabecera clásica y la de fecha ISO.',
                 _match('event.original', ZENARMOR),
                 [{'map': [{'event.kind': 'event'}, {'observer.vendor': 'Zenarmor'}, {'observer.product': 'Zenarmor'},
                           {'_json': _extract('event.original', r'data=\s*(\{.*\})\s*$')}]},
                  {'map': [{'_z': 'parse_json($_json)'}]},
                  {'map': [{'source.ip': '$_z.ip_src_saddr'}, {'destination.ip': '$_z.ip_dst_saddr'}, {'_dport': '$_z.ip_dst_port'},
                           {'tags': '$_z.security_tags'}, {'rule.name': '$_z.threat_name'}, {'rule.category': '$_z.security_category'},
                           {'_blocked': '$_z.is_blocked'}]},
                  {'check': [{'_dport': 'exists()'}], 'map': [{'_dport_s': 'to_string($_dport)'}]},
                  {'check': [{'_dport_s': 'exists()'}], 'map': [{'destination.port': 'parse_long($_dport_s)'}]},
                  {'check': [{'_blocked': 'exists()'}], 'map': [{'_blocked_s': 'to_string($_blocked)'}]},
                  *[{'check': _match('_blocked_s', rf"^(?i:{'|'.join(ACTION_VALUES['zenarmor'][wanted])})$"),
                     'map': [{'event.action': wanted}, {'event.type': f'array_append({kind})'}]}
                    for wanted, kind in (('blocked', 'denied'), ('allowed', 'allowed'))]]),
    ], [
        _rule('Zenarmor: categoría de seguridad', 'Equivale a las reglas 110102 y 110105 de Wazuh 4 (nivel 8 y 10): etiquetas de seguridad, '
              'bloqueada o no.', 'medium', {**ZENARMOR_RULES, 'condition': 'decided and security'}),
        _rule('Zenarmor: conexión bloqueada', 'Equivale a la regla 110101 de Wazuh 4 (nivel 5): bloqueada sin etiquetas de seguridad.',
              'low', {**ZENARMOR_RULES, 'condition': 'blocked and not security'}),
        _rule('Zenarmor: conexión registrada', 'Equivale a la regla 110103 de Wazuh 4 (nivel 3): permitida sin etiquetas de seguridad.',
              'informational', {**ZENARMOR_RULES, 'condition': 'allowed and not security'}),
    ])
    return {'soc-base.json': base, 'soc-unifi.json': unifi, 'soc-hillstone.json': hillstone, 'soc-zenarmor.json': zenarmor}


def render(content):
    return json.dumps(content, indent=1, ensure_ascii=False) + '\n'


def digest():
    """Huella del contenido de esta versión del código. El portal la envía en el estado deseado y el servicio del SOC
    de la VM de Wazuh (M23) solo aplica si la suya coincide: las dos máquinas tienen que llevar la misma versión."""
    import hashlib
    return hashlib.sha256(json.dumps(build(), sort_keys=True, ensure_ascii=False).encode('utf-8')).hexdigest()


def stale():
    """Archivos de `deploy/wazuh5/contenido` que no coinciden con `build()`."""
    return [name for name, content in build().items()
            if not (DIRECTORY / name).exists() or (DIRECTORY / name).read_text(encoding='utf-8') != render(content)]


if __name__ == '__main__':
    if '--check' in sys.argv:
        bad = stale()
        print('Contenido de Wazuh 5 al día.' if not bad else 'Contenido de Wazuh 5 desactualizado: ' + ', '.join(bad))
        sys.exit(1 if bad else 0)
    DIRECTORY.mkdir(parents=True, exist_ok=True)
    for name, content in build().items():
        (DIRECTORY / name).write_text(render(content), encoding='utf-8')
    print('Contenido de Wazuh 5 generado en', DIRECTORY)
