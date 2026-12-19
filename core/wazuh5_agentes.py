"""Agentes y grupos de los clientes con Wazuh 5, por la API del servidor (M22, 22.5 tercera parte; M23, S.2 segunda
parte). Sin Django: lo usan el portal, `manage.py wazuh5_agentes` y el servicio del SOC de la VM de Wazuh.

- **Usuario del portal** (`soc-portal`, rol `soc_portal_agentes`): solo lee agentes y grupos. No cambia grupos, no
  asigna agentes, no lee sus claves ni crea tokens de alta. Lo crea un proceso root con la cuenta de administración
  de la API; el portal manda su contraseña (la de `SOC_WAZUH_API_FILE`), como las claves de la VPN.
- **Grupo de cada cliente activo** (`soc-CODIGO`): con la configuración compartida del SOC, la misma que pone
  `deploy/wazuh/configurar_defender.sh --grupo` en Wazuh 4: canal de Defender y vigilancia en tiempo real de los
  puntos de arranque y de acceso. Nunca se borra un grupo ni se mueve un agente.
- **Sin etiqueta:** Wazuh 5.0 eliminó las etiquetas de agente (el agente avisa y las ignora; visto en el
  laboratorio). El cliente que declara un agente sale del grupo `soc-CODIGO`, que viaja en cada evento
  (`wazuh.agent.groups`, ver `wazuh5.declared_code`). Como la etiqueta, solo propone: quien instala el agente elige
  su grupo (`WAZUH_AGENT_GROUP`).
"""
import re
import secrets
import urllib.parse
from pathlib import Path

from .wazuh_api import ApiError, Client

USER = 'soc-portal'
ROLE = 'soc_portal_agentes'
# El comodín parcial (`group:id:soc-*`) se acepta al crear la política pero no concede nada (laboratorio, 19/12):
# solo valen el identificador exacto o `*`. Por eso el portal lee y no escribe.
POLICIES = (('soc_agentes_leer', ('agent:read',), ('agent:id:*',)),
            ('soc_grupos_leer', ('group:read',), ('group:id:*',)))
GROUP_PREFIX = 'soc-'
CODE = re.compile(r'[a-z0-9][a-z0-9_-]{0,39}')  # como en configurar_defender.sh y `endpoints.CODE`
GROUP = re.compile(GROUP_PREFIX + CODE.pattern)
PASSWORD = re.compile(r'[A-Za-z0-9_!-]{24,64}')
TEMPLATES = Path(__file__).resolve().parents[1] / 'deploy' / 'wazuh'
TEMPLATE_FILES = ('agente_defender.conf.example', 'agente_integridad.conf.example')
AGENT_FIELDS = 'id,name,version,status,group,os.platform,lastKeepAlive'
VERSION = re.compile(r'v?(\d+)\.(\d+)')


def new_password():
    """Contraseña de la API para el usuario del portal: con mayúscula, minúscula, número y símbolo, como exige Wazuh."""
    return secrets.token_urlsafe(27) + 'Aa1!'


def valid_password(value):
    return isinstance(value, str) and bool(PASSWORD.fullmatch(value)) and all(
        re.search(pattern, value) for pattern in ('[A-Z]', '[a-z]', '[0-9]', '[^A-Za-z0-9]'))


def group_name(code):
    """Grupo del cliente con ese código, o `None` si el código no vale como nombre de grupo."""
    code = str(code or '').lower()
    return GROUP_PREFIX + code if CODE.fullmatch(code) else None


def group_config():
    """`agent.conf` del grupo de un cliente con Wazuh 5: las plantillas de Wazuh 4 sin la etiqueta."""
    parts = ['<!-- Configuración compartida del grupo de un cliente del SOC. La mantiene el portal (wazuh5_agentes):\n'
             '     un cambio hecho aquí a mano se sustituye en la siguiente comprobación. -->']
    for name in TEMPLATE_FILES:
        parts.append((TEMPLATES / name).read_text(encoding='utf-8').strip())
    return '\n'.join(parts) + '\n'


def _normal(text):
    """Para comparar: Wazuh guarda el archivo reindentado (visto en el laboratorio), así que no cuenta la sangría."""
    return '\n'.join(line.strip() for line in str(text or '').splitlines() if line.strip())


def _policy_key(policy):
    return (sorted(policy.get('actions') or []), sorted(policy.get('resources') or []), policy.get('effect'))


def _wanted_policy(actions, resources):
    return {'actions': list(actions), 'resources': list(resources), 'effect': 'allow'}


def _find_policies(admin):
    """{nombre de la política deseada: id} de las que existen con ese contenido. Wazuh no deja crear una política
    igual a otra con otro nombre, así que vale la que ya esté (p. ej. `agents_read_groups`)."""
    existing = admin.items('/security/policies')
    found = {}
    for name, actions, resources in POLICIES:
        wanted = _policy_key(_wanted_policy(actions, resources))
        match = [p for p in existing if isinstance(p.get('policy'), dict) and _policy_key(p['policy']) == wanted]
        if match:
            found[name] = match[0]['id']
    return found


def _named(items, key, name):
    match = [item for item in items if item.get(key) == name]
    return match[0] if match else None


def _role_ids(item):
    return sorted(int(r) for r in (item or {}).get('roles') or [] if str(r).isdigit())


def user_problems(admin, password=None):
    """Lo que falta o sobra del usuario del portal. Con `password`, comprueba también que entra con ella."""
    bad = []
    policies = _find_policies(admin)
    for name, _, _ in POLICIES:
        if name not in policies:
            bad.append(f'Falta la política {name} de la API de Wazuh.')
    role = _named(admin.items('/security/roles'), 'name', ROLE)
    if role is None:
        bad.append(f'Falta el rol {ROLE} de la API de Wazuh.')
    elif sorted(role.get('policies') or []) != sorted(policies.values()):
        bad.append(f'El rol {ROLE} de la API de Wazuh no tiene exactamente sus políticas.')
    user = _named(admin.items('/security/users'), 'username', USER)
    if user is None:
        bad.append(f'Falta el usuario {USER} de la API de Wazuh.')
    else:
        if role is not None and _role_ids(user) != [role['id']]:
            bad.append(f'El usuario {USER} de la API de Wazuh no tiene solo el rol {ROLE}.')
        if user.get('allow_run_as'):
            bad.append(f'El usuario {USER} de la API de Wazuh no debe poder actuar como otro.')
        if password is not None:
            try:
                Client(admin.url, admin.ca, USER, password).login()
            except ApiError as exc:
                bad.append(f'El usuario {USER} no entra en la API de Wazuh con su contraseña.' if exc.status == 401
                           else str(exc))
    return bad


def apply_user(admin, password):
    """Crea o corrige el usuario del portal, su rol y sus políticas. Devuelve lo que cambió (sin la contraseña)."""
    if not valid_password(password):
        raise ApiError('La contraseña del usuario del portal en la API de Wazuh no es válida.')
    changes = []
    policies = _find_policies(admin)
    for name, actions, resources in POLICIES:
        if name not in policies:
            admin.request('POST', '/security/policies', {'name': name, 'policy': _wanted_policy(actions, resources)})
            changes.append(f'política {name}')
    policies = _find_policies(admin)
    if len(policies) != len(POLICIES):
        raise ApiError('No se pudieron crear las políticas del usuario del portal en la API de Wazuh.')
    role = _named(admin.items('/security/roles'), 'name', ROLE)
    if role is None:
        admin.request('POST', '/security/roles', {'name': ROLE})
        role = _named(admin.items('/security/roles'), 'name', ROLE)
        changes.append(f'rol {ROLE}')
    if role is None:
        raise ApiError(f'No se pudo crear el rol {ROLE} en la API de Wazuh.')
    current, wanted = set(role.get('policies') or []), set(policies.values())
    if wanted - current:
        ids = ','.join(str(i) for i in sorted(wanted - current))
        admin.request('POST', f'/security/roles/{role["id"]}/policies?policy_ids={ids}')
        changes.append(f'políticas del rol {ROLE}')
    if current - wanted:
        ids = ','.join(str(i) for i in sorted(current - wanted))
        admin.request('DELETE', f'/security/roles/{role["id"]}/policies?policy_ids={ids}')
        changes.append(f'políticas de más en el rol {ROLE}')
    user = _named(admin.items('/security/users'), 'username', USER)
    if user is None:
        admin.request('POST', '/security/users', {'username': USER, 'password': password})
        user = _named(admin.items('/security/users'), 'username', USER)
        changes.append(f'usuario {USER}')
    elif password_differs(admin, password):
        admin.request('PUT', f'/security/users/{user["id"]}', {'password': password})
        changes.append(f'contraseña de {USER}')
    if user is None:
        raise ApiError(f'No se pudo crear el usuario {USER} en la API de Wazuh.')
    if user.get('allow_run_as'):
        admin.request('PUT', f'/security/users/{user["id"]}/run_as?allow_run_as=false')
        changes.append(f'{USER} sin actuar como otro')
    roles = _role_ids(user)
    if role['id'] not in roles:
        admin.request('POST', f'/security/users/{user["id"]}/roles?role_ids={role["id"]}')
        changes.append(f'rol de {USER}')
    extra = [r for r in roles if r != role['id']]
    if extra:
        admin.request('DELETE', f'/security/users/{user["id"]}/roles?role_ids={",".join(map(str, extra))}')
        changes.append(f'roles de más de {USER}')
    return changes


def password_differs(admin, password):
    try:
        Client(admin.url, admin.ca, USER, password).login()
    except ApiError as exc:
        if exc.status == 401:
            return True
        raise
    return False


def wanted_groups(codes):
    """Nombres de grupo de los códigos dados, sin repetidos; los códigos que no valen se ignoran."""
    return sorted({name for name in (group_name(code) for code in codes) if name})


def _group_file(api, name):
    return api.request('GET', f'/groups/{urllib.parse.quote(name)}/files/agent.conf?raw=true', raw=True)


def group_problems(api, codes):
    """Grupos de clientes que faltan o no tienen la configuración del SOC. Basta con leer: vale el usuario del portal."""
    existing = {g.get('name') for g in api.items('/groups')}
    config = _normal(group_config())
    bad = []
    for name in wanted_groups(codes):
        if name not in existing:
            bad.append(f'Falta el grupo de agentes {name}.')
        elif _normal(_group_file(api, name)) != config:
            bad.append(f'El grupo de agentes {name} no tiene la configuración del SOC.')
    return bad


def apply_groups(admin, codes):
    """Crea los grupos que faltan y les pone la configuración del SOC. La API la valida: si la rechaza, no cambia."""
    existing = {g.get('name') for g in admin.items('/groups')}
    config = group_config()
    changes = []
    for name in wanted_groups(codes):
        if name not in existing:
            admin.request('POST', '/groups', {'group_id': name})
            changes.append(f'grupo {name}')
        elif _normal(_group_file(admin, name)) == _normal(config):
            continue
        admin.request('PUT', f'/groups/{urllib.parse.quote(name)}/configuration', xml=config)
        changes.append(f'configuración de {name}')
    return changes


def major(version):
    match = VERSION.search(str(version or ''))
    return int(match.group(1)) if match else None


def agent_summary(api):
    """Recuento de los agentes de los equipos por estado y versión, sin datos de los equipos más allá del
    identificador y la versión de los que hay que actualizar."""
    agents = [a for a in api.items('/agents', {'select': AGENT_FIELDS}) if str(a.get('id')) != '000']
    states = {}
    legacy, unknown, several, no_group = [], 0, 0, 0
    for agent in agents:
        status = str(agent.get('status') or 'desconocido')
        status = status if re.fullmatch(r'[a-z_]{1,30}', status) else 'desconocido'
        states[status] = states.get(status, 0) + 1
        version = major(agent.get('version'))
        if version is None:
            unknown += 1
        elif version < 5:
            legacy.append(str(agent.get('id'))[:10])
        groups = [g for g in agent.get('group') or [] if isinstance(g, str) and GROUP.fullmatch(g)]
        several += len(groups) > 1
        no_group += not groups
    return {'total': len(agents), 'estados': states, 'wazuh4': len(legacy), 'wazuh4_ids': sorted(legacy)[:20],
            'version_desconocida': unknown, 'varios_grupos': several, 'sin_grupo': no_group}


def summary_problems(summary):
    bad = []
    if summary['wazuh4']:
        bad.append(f'{summary["wazuh4"]} agentes siguen con Wazuh 4 y llegan con capacidades limitadas: actualizarlos a 5.0 '
                   f'(identificadores {", ".join(summary["wazuh4_ids"])}).')
    if summary['varios_grupos']:
        bad.append(f'{summary["varios_grupos"]} agentes están en varios grupos de clientes: no proponen cliente.')
    return bad
