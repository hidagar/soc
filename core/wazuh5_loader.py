"""Carga y comprobación del contenido propio en Wazuh 5 (M22, entrega 22.6).

El contenido (`core/wazuh5_content.py` → `deploy/wazuh5/contenido/*.json`: decodificadores y reglas de UniFi,
Hillstone y Zenarmor) vive en el Content Manager del indexador. Sin él, Wazuh 5 descarta esos eventos. Este módulo:

- **comprueba** que el espacio propio («custom»), el que procesa los eventos, tiene exactamente ese contenido, su
  raíz en la política y un detector activo por integración con todas sus reglas. Lo usa Salud del SOC: un fallo es
  un aviso visible, nunca un «sin detecciones» (invariante 4);
- **aplica** lo que falte: escribe en el borrador, fija la raíz, promueve borrador → prueba → propio y crea o
  actualiza los detectores. Solo escribe lo que difiere, así que repetirlo no cambia nada.

Usa el certificado de administración del indexador (`indexer_admin`), solo desde el trabajo root o el comando
`manage.py wazuh5_contenido`; nunca desde una vista (invariante 8). Comprobado en el laboratorio de Wazuh 5.0.0:
- una regla del espacio propio no se evalúa hasta que un detector incluye su integración, y promover no lo crea;
- el gestor recoge el espacio propio cada 6 minutos: lo aplicado tarda hasta entonces en procesar eventos.
"""
import time

from . import wazuh5_content

CM = '/_plugins/_content_manager'
SAP = '/_plugins/_security_analytics/detectors'
CATALOG = 'wazuh-threatintel-{}*'
PREFIX = 'soc-'


def _request(path, payload=None, method=None):
    from .indexer_admin import admin_request
    return admin_request(path, payload, method=method)


def _documents(kind, space):
    """Documentos del catálogo de un espacio (integraciones, decodificadores, reglas o políticas)."""
    result = _request(f'/{CATALOG.format(kind)}/_search', {'size': 500, 'query': {'term': {'space.name': space}}})
    hits = result.get('hits', {}).get('hits', [])
    return [h['_source']['document'] for h in hits if isinstance(h.get('_source', {}).get('document'), dict)]


def _refresh():
    _request(f'/{CATALOG.format("")}/_refresh', {})


def matches(want, have):
    """`have` contiene todo lo de `want` con los mismos valores (el servidor añade fechas e identificadores)."""
    if isinstance(want, dict):
        return isinstance(have, dict) and all(k in have and matches(v, have[k]) for k, v in want.items())
    if isinstance(want, list):
        return isinstance(have, list) and len(want) == len(have) and all(matches(a, b) for a, b in zip(want, have))
    return want == have


def _ours(space):
    """{título: {'integration', 'decoders' {nombre: doc}, 'rules' {título: doc}}} de nuestras integraciones."""
    integrations = {d['metadata']['title']: d for d in _documents('integrations', space)
                    if str(d.get('metadata', {}).get('title', '')).startswith(PREFIX)}
    decoders = {d['id']: d for d in _documents('decoders', space)}
    rules = {d['id']: d for d in _documents('rules', space)}
    out = {}
    for title, integration in integrations.items():
        out[title] = {'integration': integration,
                      'decoders': {decoders[i]['name']: decoders[i] for i in integration.get('decoders', []) if i in decoders},
                      'rules': {rules[i]['metadata']['title']: rules[i] for i in integration.get('rules', []) if i in rules}}
    return out


def _detectors():
    result = _request(f'{SAP}/_search', {'size': 100, 'query': {'match_all': {}}})
    out = {}
    for hit in result.get('hits', {}).get('hits', []):
        source = hit.get('_source', {})
        detector = source.get('detector', source)
        if str(detector.get('name', '')).startswith(PREFIX):
            out[detector['name']] = (hit['_id'], detector)
    return out


def _root_id(space_content):
    base = space_content.get('soc-base', {})
    root = base.get('decoders', {}).get('decoder/soc-root/0')
    return root.get('id') if root else None


def problems(content=None):
    """Lo que no está como debe en el espacio que procesa los eventos. Lista vacía: todo correcto."""
    content = content or wazuh5_content.build()
    found, bad = _ours('custom'), []
    for data in content.values():
        title = data['integration']['metadata']['title']
        have = found.get(title)
        if have is None:
            bad.append(f'Falta la integración {title}.')
            continue
        if not matches(data['integration'], have['integration']):
            bad.append(f'La integración {title} es distinta de la del repositorio.')
        for decoder in data['decoders']:
            if not matches(decoder, have['decoders'].get(decoder['name'])):
                bad.append(f'El decodificador {decoder["name"]} falta o es distinto.')
        for rule in data['rules']:
            if not matches(rule, have['rules'].get(rule['metadata']['title'])):
                bad.append(f'La regla «{rule["metadata"]["title"]}» falta o es distinta.')
    policies = _documents('policies', 'custom')
    root = _root_id(found)
    if not root or not policies or policies[0].get('root_decoder') != root:
        bad.append('La política del espacio propio no usa nuestra raíz.')
    detectors = _detectors()
    for data in content.values():
        title = data['integration']['metadata']['title']
        if not data['rules']:
            continue
        rule_ids = {doc['id'] for doc in found.get(title, {}).get('rules', {}).values()}
        _, detector = detectors.get(title, (None, None))
        covered = {r.get('id') for i in (detector or {}).get('inputs', []) for r in i.get('detector_input', {}).get('custom_rules', [])}
        if detector is None or not detector.get('enabled'):
            bad.append(f'Falta el detector activo de {title}: sus reglas no crean findings.')
        elif not rule_ids or not rule_ids <= covered:
            bad.append(f'El detector de {title} no incluye todas sus reglas.')
    return bad


def _ok(response, what):
    if response.get('status') not in (200, 201):
        raise RuntimeError(f'{what}: el Content Manager no lo aceptó ({response.get("message", "sin detalle")}).')
    return response


def apply(content=None, wait=3):
    """Lleva el contenido del repositorio al espacio propio y crea los detectores. Devuelve lo que cambió."""
    content = content or wazuh5_content.build()
    changed = []
    _refresh()
    draft = _ours('draft')
    for data in content.values():
        title = data['integration']['metadata']['title']
        have = draft.get(title)
        if have is None:
            integration_id = _ok(_request(f'{CM}/integrations', {'resource': data['integration']}), title)['message']
            have = {'integration': {'id': integration_id}, 'decoders': {}, 'rules': {}}
            changed.append(f'integración {title}')
            _refresh()
            time.sleep(wait)
        elif not matches(data['integration'], have['integration']):
            _ok(_request(f'{CM}/integrations/{have["integration"]["id"]}', {'resource': {**have['integration'], **data['integration']}},
                         method='PUT'), title)
            changed.append(f'integración {title}')
        for decoder in data['decoders']:
            old = have['decoders'].get(decoder['name'])
            if old is None:
                _ok(_request(f'{CM}/decoders', {'integration': have['integration']['id'], 'resource': decoder}), decoder['name'])
            elif not matches(decoder, old):
                _ok(_request(f'{CM}/decoders/{old["id"]}', {'resource': decoder}, method='PUT'), decoder['name'])
            else:
                continue
            changed.append(f'decodificador {decoder["name"]}')
        for rule in data['rules']:
            old = have['rules'].get(rule['metadata']['title'])
            if old is None:
                _ok(_request(f'{CM}/rules', {'integration': have['integration']['id'], 'resource': rule}), rule['metadata']['title'])
            elif not matches(rule, old):
                _ok(_request(f'{CM}/rules/{old["id"]}', {'resource': rule}, method='PUT'), rule['metadata']['title'])
            else:
                continue
            changed.append(f'regla {rule["metadata"]["title"]}')
    _refresh()
    time.sleep(wait)
    root = _root_id(_ours('draft'))
    policy = _documents('policies', 'draft')[0]
    if policy.get('root_decoder') != root:
        _ok(_request(f'{CM}/policy/draft', {'resource': {**policy, 'root_decoder': root}}, method='PUT'), 'política')
        changed.append('raíz de la política')
    for space in ('draft', 'test'):
        preview = _request(f'{CM}/promote?space={space}')
        if any(preview.get('changes', {}).values()):
            _ok(_request(f'{CM}/promote', {**preview, 'space': space}), f'promoción de {space}')
            changed.append(f'promoción de {space}')
            time.sleep(wait)
    _refresh()
    changed.extend(_apply_detectors(content))
    return changed


def _apply_detectors(content):
    found, detectors, changed = _ours('custom'), _detectors(), []
    for data in content.values():
        title = data['integration']['metadata']['title']
        if not data['rules'] or title not in found:
            continue
        integration = found[title]['integration']
        rule_ids = sorted(doc['id'] for doc in found[title]['rules'].values())
        body = {'type': 'detector', 'name': title, 'detector_type': title, 'enabled': True,
                'schedule': {'period': {'interval': 1, 'unit': 'MINUTES'}}, 'triggers': [],
                'inputs': [{'detector_input': {'description': f'Detector del Centro SOC para {title}',
                                               'indices': [f'wazuh-events-v5-{integration["category"]}'],
                                               'custom_rules': [{'id': i} for i in rule_ids], 'pre_packaged_rules': []}}]}
        current_id, current = detectors.get(title, (None, None))
        covered = sorted(r.get('id') for i in (current or {}).get('inputs', []) for r in i.get('detector_input', {}).get('custom_rules', []))
        if current is not None and current.get('enabled') and covered == rule_ids:
            continue
        if current_id:
            _request(f'{SAP}/{current_id}', body, method='PUT')
        else:
            _request(SAP, body)
        changed.append(f'detector {title}')
    return changed
