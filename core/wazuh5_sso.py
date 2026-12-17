"""Seguridad del indexador para el SSO del panel de Wazuh (M22, entrega 22.6).

El SSO funciona así: Nginx pregunta al portal (`wazuh_sso.check`), que devuelve usuario, roles y espacio; Nginx los
pasa a la instancia SSO del panel (127.0.0.1:5602) y esta al indexador. Para eso el indexador necesita:
- el dominio de autenticación por proxy con nuestras cabeceras (`x-soc-wazuh-user`, `x-soc-wazuh-roles`), en el que
  solo se confía si la petición llega de un proxy interno (XFF, por defecto solo 127.0.0.1);
- la multitenencia, para el espacio propio de cada cliente;
- el rol `soc_portal_scoped` (marca de usuario limitado, sin datos: los datos los da el rol del cliente) y la
  asignación del rol global del SOC (`soc_portal_reader`) por rol de origen.

En Wazuh 4 esto se configuró a mano en producción. En Wazuh 5 viene desactivado (dominio con otras cabeceras, XFF
apagado, multitenencia apagada; comprobado en el laboratorio de Wazuh 5.0.0). Este módulo lo deja exactamente así y
comprueba que sigue así. Solo como root con el certificado de administración, nunca desde una vista (invariante 8).
"""
import copy
import os

USER_HEADER = 'x-soc-wazuh-user'
ROLES_HEADER = 'x-soc-wazuh-roles'
# Expresión regular de los proxies de confianza (XFF del plugin de seguridad). Solo la propia máquina: la instancia
# SSO del panel y los trabajos root. Cambiarla es una decisión de seguridad; el laboratorio la amplía a su red.
INTERNAL_PROXIES = os.environ.get('SOC_WAZUH_SSO_PROXIES', r'127\.0\.0\.1')
SECURITY = '/_plugins/_security/api/'

SCOPED_ROLE = {'cluster_permissions': ['cluster_composite_ops_ro'], 'index_permissions': [], 'tenant_permissions': []}
MAPPINGS = {
    # Usuario limitado (cliente): la marca; sus datos y su espacio vienen del rol de su cliente (wazuh_scoped).
    'soc_portal_scoped': {'backend_roles': ['soc_portal_scoped'], 'users': [], 'hosts': []},
}
GLOBAL_ROLE = 'soc_portal_reader'  # el rol del lector del indexador (crear_lector_indexador.sh)


def _api(path, payload=None, method=None):
    from .indexer_admin import admin_request
    return admin_request(path, payload, method=method)


def desired_config(current):
    """La configuración de seguridad actual con nuestro dominio por proxy, XFF y multitenencia."""
    config = copy.deepcopy(current)
    dynamic = config['dynamic']
    proxy = dynamic['authc']['proxy_auth_domain']
    proxy.update({'http_enabled': True, 'order': 0})
    proxy['http_authenticator'] = {'challenge': False, 'type': 'proxy',
                                   'config': {'user_header': USER_HEADER, 'roles_header': ROLES_HEADER}}
    proxy['authentication_backend'] = {'type': 'noop', 'config': {}}
    dynamic.setdefault('http', {})['xff'] = {'enabled': True, 'internalProxies': INTERNAL_PROXIES, 'remoteIpHeader': 'x-forwarded-for'}
    dynamic.setdefault('kibana', {})['multitenancy_enabled'] = True
    return config


def _same(want, have):
    if isinstance(want, dict):
        return isinstance(have, dict) and all(k in have and _same(v, have[k]) for k, v in want.items())
    return want == have


def _global_mapping(current):
    """La asignación del rol global con el rol de origen del SSO, sin quitar lo que ya tenga (el usuario lector)."""
    mapping = {k: list(current.get(k) or []) for k in ('backend_roles', 'users', 'hosts')}
    if GLOBAL_ROLE not in mapping['backend_roles']:
        mapping['backend_roles'].append(GLOBAL_ROLE)
    return mapping


def config_problems(config):
    """Diferencias de la configuración de seguridad con lo que necesita el SSO."""
    want, have, bad = desired_config(config)['dynamic'], config['dynamic'], []
    if not _same(want['authc']['proxy_auth_domain'], have['authc'].get('proxy_auth_domain')):
        bad.append('El dominio de autenticación por proxy no usa las cabeceras del SSO o está desactivado.')
    if not _same(want['http']['xff'], have.get('http', {}).get('xff')):
        bad.append('XFF no está activado solo para los proxies internos.')
    if not have.get('kibana', {}).get('multitenancy_enabled'):
        bad.append('La multitenencia está desactivada: los clientes no tendrían su espacio propio.')
    return bad


def problems():
    """Lo que falta o difiere. Lista vacía: el indexador está listo para el SSO."""
    bad = config_problems(_api(SECURITY + 'securityconfig')['config'])
    roles = _api(SECURITY + 'roles')
    if not _same(SCOPED_ROLE, roles.get('soc_portal_scoped')):
        bad.append('Falta el rol soc_portal_scoped o es distinto.')
    if GLOBAL_ROLE not in roles:
        bad.append(f'Falta el rol {GLOBAL_ROLE} (crear_lector_indexador.sh).')
    mappings = _api(SECURITY + 'rolesmapping')
    for name, mapping in MAPPINGS.items():
        if not _same(mapping, {k: mappings.get(name, {}).get(k) for k in mapping}):
            bad.append(f'La asignación de {name} es distinta.')
    if GLOBAL_ROLE not in (mappings.get(GLOBAL_ROLE, {}).get('backend_roles') or []):
        bad.append(f'El rol {GLOBAL_ROLE} no se asigna al usuario global del SSO.')
    return bad


# La configuración de seguridad no se puede cambiar por la API REST (Wazuh 5 lo prohíbe incluso con el certificado de
# administración: 403). Se escribe en un archivo y se carga con securityadmin.sh, que verifica el nombre del indexador
# en su certificado (sin -nhnv; invariante 9).
SECURITYADMIN = os.environ.get('SOC_WAZUH_SECURITYADMIN', '/usr/share/wazuh-indexer/plugins/wazuh-indexer-security/tools/securityadmin.sh')
CERTS = os.environ.get('SOC_INDEXER_CERTS', '/etc/wazuh-indexer/certs')


def config_document(config):
    """Archivo de configuración para securityadmin (JSON, que es YAML válido) con nuestros cambios."""
    import json
    return json.dumps({'_meta': {'type': 'config', 'config_version': 2}, 'config': desired_config(config)}, indent=1)


def load_config(host):
    """Carga la configuración del SSO con securityadmin.sh. Solo si difiere."""
    import subprocess
    import tempfile
    config = _api(SECURITY + 'securityconfig')['config']
    if not config_problems(config):
        return False
    with tempfile.NamedTemporaryFile('w', suffix='.yml', prefix='soc-sso-', delete=True) as handle:
        handle.write(config_document(config))
        handle.flush()
        result = subprocess.run(['/bin/bash', SECURITYADMIN, '-f', handle.name, '-t', 'config', '-icl', '-h', host,
                                 '-cacert', f'{CERTS}/root-ca.pem', '-cert', f'{CERTS}/admin.pem', '-key', f'{CERTS}/admin-key.pem'],
                                capture_output=True, text=True, timeout=180,
                                env={**os.environ, 'JAVA_HOME': os.environ.get('JAVA_HOME', '/usr/share/wazuh-indexer/jdk')})
    if result.returncode != 0 or 'Done with success' not in result.stdout:
        raise RuntimeError('securityadmin no cargó la configuración de seguridad.')
    return True


def apply():
    """Roles y asignaciones del SSO por la API (la configuración, con `load_config`). Devuelve lo que cambió."""
    changed = []
    roles = _api(SECURITY + 'roles')
    if not _same(SCOPED_ROLE, roles.get('soc_portal_scoped')):
        _api(SECURITY + 'roles/soc_portal_scoped', SCOPED_ROLE, method='PUT')
        changed.append('rol soc_portal_scoped')
    mappings = _api(SECURITY + 'rolesmapping')
    for name, mapping in MAPPINGS.items():
        if not _same(mapping, {k: mappings.get(name, {}).get(k) for k in mapping}):
            _api(SECURITY + 'rolesmapping/' + name, mapping, method='PUT')
            changed.append(f'asignación de {name}')
    if GLOBAL_ROLE in roles:
        current = mappings.get(GLOBAL_ROLE, {})
        if GLOBAL_ROLE not in (current.get('backend_roles') or []):
            _api(SECURITY + 'rolesmapping/' + GLOBAL_ROLE, _global_mapping(current), method='PUT')
            changed.append(f'asignación de {GLOBAL_ROLE}')
    return changed
