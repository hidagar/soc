"""Usuarios del portal en el indexador de Wazuh, sin Django (M23, S.2).

Con el portal y Wazuh en dos máquinas, el portal no tiene el certificado de administración: lee con el lector y
publica la proyección de los clientes con un usuario limitado. Los crea el servicio del SOC de la VM de Wazuh con el
hash bcrypt que manda el portal en el estado firmado: la contraseña no sale nunca del portal. Nombres y roles son
fijos (lista cerrada): el estado solo trae los hashes.

- **Lector** (`soc_portal_reader`): solo lectura de los índices de alertas, eventos, findings y estados que lee el
  portal; el mismo rol que `deploy/wazuh/crear_lector_indexador.sh` (una prueba lo comprueba).
- **Proyección** (`soc_portal_projection`): escribe, borra y busca solo en `soc-customer-*-events`; no crea índices
  (los crea la VM con su mapeo), no lee los de Wazuh ni la API de seguridad. Permisos mínimos comprobados en el
  laboratorio de Wazuh 5.0 (18/12/2026): con menos, el `_delete_by_query` de la retención responde 403.
"""
import re

SECURITY = '/_plugins/_security/api/'
HASH = re.compile(r'\$2[aby]\$1[0-4]\$[./A-Za-z0-9]{53}')
READER = 'soc_portal_reader'
PROJECTION = 'soc_portal_projection'
ROLES = {
    READER: {'cluster_permissions': [], 'index_permissions': [{
        'index_patterns': ['wazuh-alerts-*', 'wazuh-states-vulnerabilities-*', 'wazuh-events-v5-*', 'wazuh-findings-v5-*',
                           'wazuh-states-sca-*'],
        'allowed_actions': ['read']}]},
    PROJECTION: {'cluster_permissions': ['indices:data/write/bulk', 'indices:data/read/scroll', 'indices:data/read/scroll/clear'],
                 'index_permissions': [{'index_patterns': ['soc-customer-*-events'], 'allowed_actions': [
                     'indices:data/write/index', 'indices:data/write/bulk[s]', 'indices:data/write/delete',
                     'indices:data/write/delete/byquery', 'indices:data/read/search']}]},
}
DESCRIPTIONS = {READER: 'Lectura del portal SOC', PROJECTION: 'Proyección por cliente del portal SOC'}
KEYS = {'lector': READER, 'proyeccion': PROJECTION}


def _same(want, have):
    """El rol leído coincide con el pedido en lo que pedimos (el indexador añade campos vacíos)."""
    have = have or {}
    if sorted(want['cluster_permissions']) != sorted(have.get('cluster_permissions') or []):
        return False
    got = [{'index_patterns': sorted(p.get('index_patterns') or []), 'allowed_actions': sorted(p.get('allowed_actions') or [])}
           for p in have.get('index_permissions') or []]
    wanted = [{'index_patterns': sorted(p['index_patterns']), 'allowed_actions': sorted(p['allowed_actions'])}
              for p in want['index_permissions']]
    return got == wanted and not any(p.get('dls') or p.get('fls') or p.get('masked_fields') for p in have.get('index_permissions') or [])


def apply(hashes, api):
    """Crea o actualiza los usuarios con su hash, su rol fijo y su asignación, y relee los roles. Devuelve lo que cambió
    (sin hashes). `hashes`: {'lector': hash, 'proyeccion': hash}."""
    changed = []
    for key, name in KEYS.items():
        if key not in hashes:
            continue
        api(SECURITY + 'internalusers/' + name, {'hash': hashes[key], 'backend_roles': [], 'description': DESCRIPTIONS[name]}, method='PUT')
        role = ROLES[name]
        if not _same(role, _get(api, 'roles/' + name).get(name)):
            api(SECURITY + 'roles/' + name, role, method='PUT')
            changed.append('rol ' + name)
        mapping = _get(api, 'rolesmapping/' + name).get(name, {})
        wanted = _mapping(name, mapping)
        if {k: list(mapping.get(k) or []) for k in wanted} != wanted:
            api(SECURITY + 'rolesmapping/' + name, wanted, method='PUT')
            changed.append('asignación de ' + name)
        if not _same(role, api(SECURITY + 'roles/' + name).get(name)):
            raise ValueError('Role verification failed')
    return changed


def _mapping(name, current):
    """Asignación pedida. La del lector conserva lo que ya tenga (el SSO le añade su rol de fondo, `wazuh5_sso`); la
    de la proyección es exacta: solo su usuario, para que ninguna sesión del SSO pueda escribir con ella."""
    if name == READER:
        mapping = {k: list(current.get(k) or []) for k in ('backend_roles', 'users', 'hosts')}
        if name not in mapping['users']:
            mapping['users'].append(name)
        return mapping
    return {'backend_roles': [], 'users': [name], 'hosts': []}


def _get(api, path):
    """Lo que hay en la API de seguridad, o {} si no existe (404)."""
    import urllib.error
    try:
        return api(SECURITY + path)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return {}
        raise
