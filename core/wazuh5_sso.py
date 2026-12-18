"""Seguridad del indexador para el SSO del panel de Wazuh 5 (M22, 22.6; JWT desde M23, S.6).

El SSO funciona así: Nginx pregunta al portal (`wazuh_sso.check`), que devuelve un JWT corto firmado (ES256, ver
`core/jwt_soc.py`) con el usuario y sus roles, y el espacio; Nginx pasa el token a la instancia SSO del panel y esta al
indexador, que lo valida con la clave pública. Para eso el indexador necesita:
- un dominio JWT por emisor (`soc_jwt_portal` y, con la VM de Wazuh, `soc_jwt_verificacion` para la verificación de
  aislamiento), con su clave pública y el emisor obligatorio;
- la autenticación por proxy desactivada: confiaba en cabeceras, y un proceso que llegara a la instancia SSO podía
  presentarse como administrador (hallazgo de M22, 22.6; comprobado en el laboratorio);
- la multitenencia, para el espacio propio de cada cliente;
- el rol `soc_portal_scoped` (marca de usuario limitado, sin datos: los datos los da el rol del cliente) y el rol del
  SOC con acceso global, `soc_portal_global`: lectura de los índices de Wazuh y del espacio global del panel (`.kibana`),
  nunca de los espacios de los clientes. Antes se usaba el rol del lector, que no da acceso a ningún espacio del panel.

En Wazuh 4 esto se configuró a mano en producción y no cambia. Este módulo deja Wazuh 5 exactamente así y comprueba que
sigue así. Solo como root con el certificado de administración, nunca desde una vista (invariante 8).
"""
import copy
import os

SECURITY = '/_plugins/_security/api/'
DOMAINS = {'centro-soc-portal': 'soc_jwt_portal', 'centro-soc-verificacion': 'soc_jwt_verificacion'}
CLOCK_SKEW = 30

SCOPED_ROLE = {'cluster_permissions': ['cluster_composite_ops_ro'], 'index_permissions': [], 'tenant_permissions': []}
GLOBAL_SSO_ROLE = 'soc_portal_global'
GLOBAL_ROLE_DEFINITION = {
    'cluster_permissions': ['cluster_composite_ops_ro'],
    'index_permissions': [
        {'index_patterns': ['wazuh-alerts-*', 'wazuh-events-v5-*', 'wazuh-findings-v5-*', 'wazuh-states-*'], 'allowed_actions': ['read']},
        # El espacio global es el índice .kibana (alias de .kibana_N). Los de los clientes (.kibana_<huella>_<cliente>_N) no.
        {'index_patterns': ['/\\.kibana(_[0-9]+)?/'], 'allowed_actions': ['read']},
    ],
    'tenant_permissions': [{'tenant_patterns': ['global_tenant'], 'allowed_actions': ['kibana_all_read']}],
}
ROLES = {'soc_portal_scoped': SCOPED_ROLE, GLOBAL_SSO_ROLE: GLOBAL_ROLE_DEFINITION}
MAPPINGS = {
    # Usuario limitado (cliente): la marca; sus datos y su espacio vienen del rol de su cliente (wazuh_scoped).
    'soc_portal_scoped': {'backend_roles': ['soc_portal_scoped'], 'users': [], 'hosts': []},
    GLOBAL_SSO_ROLE: {'backend_roles': [GLOBAL_SSO_ROLE], 'users': [], 'hosts': []},
}


def _api(path, payload=None, method=None):
    from .indexer_admin import admin_request
    return admin_request(path, payload, method=method)


def jwt_domain(issuer, public_pem, order):
    return {'description': f'Centro SOC: JWT de {issuer}', 'http_enabled': True, 'order': order,
            'http_authenticator': {'type': 'jwt', 'challenge': False, 'config': {
                'signing_key': public_pem, 'jwt_header': 'Authorization', 'subject_key': 'sub', 'roles_key': 'roles',
                'required_issuer': issuer, 'jwt_clock_skew_tolerance_seconds': CLOCK_SKEW}},
            'authentication_backend': {'type': 'noop', 'config': {}}}


def desired_config(current, jwt_keys):
    """La configuración de seguridad actual con nuestros dominios JWT ({emisor: clave pública}), sin autenticación por
    proxy y con multitenencia. El resto (usuarios internos, certificados) no cambia."""
    from .jwt_soc import valid_public_pem
    if not jwt_keys or set(jwt_keys) - set(DOMAINS) or not all(valid_public_pem(v) for v in jwt_keys.values()):
        raise ValueError('Claves del JWT no válidas.')
    config = copy.deepcopy(current)
    dynamic = config['dynamic']
    authc = dynamic['authc']
    if 'proxy_auth_domain' in authc:
        authc['proxy_auth_domain']['http_enabled'] = False
    for name in [n for n in authc if n.startswith('soc_jwt_') and n not in {DOMAINS[i] for i in jwt_keys}]:
        del authc[name]  # una clave retirada deja de valer
    for order, issuer in enumerate(sorted(jwt_keys)):
        authc[DOMAINS[issuer]] = jwt_domain(issuer, jwt_keys[issuer], order)
    dynamic.setdefault('kibana', {})['multitenancy_enabled'] = True
    return config


def _same(want, have):
    if isinstance(want, dict):
        return isinstance(have, dict) and all(k in have and _same(v, have[k]) for k, v in want.items())
    return want == have


def _role_same(want, have):
    """El rol leído es exactamente el pedido (el indexador añade campos vacíos y puede reordenar)."""
    have = have or {}

    def perms(items, patterns):
        return sorted((tuple(sorted(p.get(patterns) or [])), tuple(sorted(p.get('allowed_actions') or []))) for p in items or [])
    return (sorted(want['cluster_permissions']) == sorted(have.get('cluster_permissions') or [])
            and perms(want['index_permissions'], 'index_patterns') == perms(have.get('index_permissions'), 'index_patterns')
            and perms(want['tenant_permissions'], 'tenant_patterns') == perms(have.get('tenant_permissions'), 'tenant_patterns')
            and not any(p.get('dls') or p.get('fls') or p.get('masked_fields') for p in have.get('index_permissions') or []))


def config_problems(config, jwt_keys):
    """Diferencias de la configuración de seguridad con lo que necesita el SSO."""
    want, have, bad = desired_config(config, jwt_keys)['dynamic']['authc'], config['dynamic'], []
    authc = have['authc']
    if authc.get('proxy_auth_domain', {}).get('http_enabled'):
        bad.append('La autenticación por proxy sigue activa: unas cabeceras bastarían para entrar.')
    for issuer in jwt_keys:
        if not _same(want[DOMAINS[issuer]], authc.get(DOMAINS[issuer])):
            bad.append(f'Falta o difiere el dominio JWT de {issuer}.')
    if any(n.startswith('soc_jwt_') and n not in want for n in authc):
        bad.append('Hay un dominio JWT del SOC con una clave retirada.')
    if not have.get('kibana', {}).get('multitenancy_enabled'):
        bad.append('La multitenencia está desactivada: los clientes no tendrían su espacio propio.')
    return bad


def problems(jwt_keys):
    """Lo que falta o difiere. Lista vacía: el indexador está listo para el SSO."""
    bad = config_problems(_api(SECURITY + 'securityconfig')['config'], jwt_keys)
    roles = _api(SECURITY + 'roles')
    for name, role in ROLES.items():
        if not _role_same(role, roles.get(name)):
            bad.append(f'Falta el rol {name} o es distinto.')
    mappings = _api(SECURITY + 'rolesmapping')
    for name, mapping in MAPPINGS.items():
        if not _same(mapping, {k: mappings.get(name, {}).get(k) for k in mapping}):
            bad.append(f'La asignación de {name} es distinta.')
    return bad


# La configuración de seguridad no se puede cambiar por la API REST (Wazuh 5 lo prohíbe incluso con el certificado de
# administración: 403). Se escribe en un archivo y se carga con securityadmin.sh, que verifica el nombre del indexador
# en su certificado (sin -nhnv; invariante 9).
SECURITYADMIN = os.environ.get('SOC_WAZUH_SECURITYADMIN', '/usr/share/wazuh-indexer/plugins/wazuh-indexer-security/tools/securityadmin.sh')
CERTS = os.environ.get('SOC_INDEXER_CERTS', '/etc/wazuh-indexer/certs')


def config_document(config, jwt_keys):
    """Archivo de configuración para securityadmin (JSON, que es YAML válido) con nuestros cambios."""
    import json
    return json.dumps({'_meta': {'type': 'config', 'config_version': 2}, 'config': desired_config(config, jwt_keys)}, indent=1)


def load_config(host, jwt_keys):
    """Carga la configuración del SSO con securityadmin.sh. Solo si difiere."""
    import subprocess
    import tempfile
    config = _api(SECURITY + 'securityconfig')['config']
    if not config_problems(config, jwt_keys):
        return False
    with tempfile.NamedTemporaryFile('w', suffix='.yml', prefix='soc-sso-', delete=True) as handle:
        handle.write(config_document(config, jwt_keys))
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
    for name, role in ROLES.items():
        if not _role_same(role, roles.get(name)):
            _api(SECURITY + 'roles/' + name, role, method='PUT')
            changed.append('rol ' + name)
    mappings = _api(SECURITY + 'rolesmapping')
    for name, mapping in MAPPINGS.items():
        if not _same(mapping, {k: mappings.get(name, {}).get(k) for k in mapping}):
            _api(SECURITY + 'rolesmapping/' + name, mapping, method='PUT')
            changed.append(f'asignación de {name}')
    return changed
