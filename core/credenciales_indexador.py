"""Credenciales del portal en el indexador de Wazuh (M23, S.2).

Dos archivos privados del portal (root:socportal, 0640), cada uno con usuario, contraseña y su hash bcrypt:
- `SOC_INDEXER_READER_FILE` (`/etc/soc-portal/indexer-reader.json`): el lector, el mismo archivo de siempre;
- `SOC_INDEXER_PROJECTION_FILE` (`/etc/soc-portal/indexer-projection.json`): la proyección de los clientes.

Los crea `manage.py nodo_credenciales --aplicar` (root), junto con la clave del JWT del SSO del panel (S.6) y el
usuario del portal en la API del servidor de Wazuh (`SOC_WAZUH_API_FILE`, S.2 segunda parte; su contraseña sí viaja
en el estado, como las claves de la VPN, porque la API no acepta un hash). Con el portal y Wazuh en dos máquinas, solo el hash viaja en
el estado firmado y el servicio del SOC de la VM de Wazuh crea los usuarios con él (`core/usuarios_indexador.py`):
la contraseña no sale del portal. Con una sola máquina, el lector lo sigue creando `crear_lector_indexador.sh`.
"""
import base64
import json
import os
import secrets
from pathlib import Path

from .usuarios_indexador import HASH, PROJECTION, READER


def reader_file():
    return Path(os.environ.get('SOC_INDEXER_READER_FILE', '/etc/soc-portal/indexer-reader.json'))


def projection_file():
    return Path(os.environ.get('SOC_INDEXER_PROJECTION_FILE', '/etc/soc-portal/indexer-projection.json'))


FILES = {'lector': (reader_file, READER), 'proyeccion': (projection_file, PROJECTION)}


def read(path):
    try:
        data = json.loads(path.read_text())
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) and isinstance(data.get('username'), str) and isinstance(data.get('password'), str) else None


def hashes():
    """{'lector': hash, 'proyeccion': hash} de los archivos válidos: lo que viaja en el estado deseado."""
    result = {}
    for key, (path, name) in FILES.items():
        data = read(path())
        if data and data['username'] == name and isinstance(data.get('hash'), str) and HASH.fullmatch(data['hash']):
            result[key] = data['hash']
    return result


def problems():
    """Lo que falta para que la VM de Wazuh cree los usuarios del portal. Mensajes sin secretos."""
    bad = []
    for key, (path, name) in FILES.items():
        data = read(path())
        if data is None:
            bad.append(f'Falta o no se puede leer {path()}.')
        elif data['username'] != name:
            bad.append(f'{path()} es del usuario {data["username"]}, no de {name}: con dos máquinas el portal usa {name}.')
        elif not HASH.fullmatch(str(data.get('hash', ''))):
            bad.append(f'{path()} no tiene el hash de su contraseña.')
    if jwt_public() is None:
        bad.append(f'Falta o no es válida la clave del JWT del SSO ({jwt_key_path()}).')
    if api_password() is None:
        bad.append(f'Falta o no es válido el usuario del portal en la API de Wazuh ({api_file()}).')
    return [b + ' Ejecutar manage.py nodo_credenciales --aplicar en el portal.' for b in bad]


def _write(path, data):
    import grp
    group = grp.getgrnam('socportal').gr_gid
    temp = path.with_name('.' + path.name + '.tmp')
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o640)
    with os.fdopen(fd, 'w') as handle:
        handle.write(json.dumps(data) + '\n')
    os.chown(temp, 0, group)
    os.chmod(temp, 0o640)
    os.replace(temp, path)


def ensure():
    """Crea los archivos que falten y añade el hash a los que no lo tengan, sin cambiar ninguna contraseña. Un archivo
    de otro usuario no se toca: se informa. Devuelve [(archivo, qué se hizo)]."""
    import bcrypt
    done = []
    for path_of, name in FILES.values():
        path = path_of()
        data = read(path)
        if data is None and path.exists():
            done.append((path, 'no se puede leer: no se toca'))
            continue
        if data is not None and data['username'] != name:
            done.append((path, f'es del usuario {data["username"]}: no se toca'))
            continue
        if data is None:
            data = {'username': name, 'password': secrets.token_urlsafe(30)}
            action = 'creado'
        elif HASH.fullmatch(str(data.get('hash', ''))) and bcrypt.checkpw(data['password'].encode(), data['hash'].encode()):
            done.append((path, 'sin cambios'))
            continue
        else:
            action = 'hash añadido'
        data['hash'] = bcrypt.hashpw(data['password'].encode(), bcrypt.gensalt(12)).decode()
        _write(path, data)
        done.append((path, action))
    from .jwt_soc import ensure_key
    done.append((jwt_key_path(), 'creada' if ensure_key(jwt_key_path(), group='socportal') else 'sin cambios'))
    done.append((api_file(), ensure_api_file()))
    return done


def api_file():
    from .wazuh_api import configuration
    return Path(configuration()['file'])


def api_password():
    """Contraseña del usuario del portal en la API de Wazuh, o None si su archivo falta o no es el suyo."""
    from .wazuh5_agentes import USER, valid_password
    data = read(api_file())
    return data['password'] if data and data['username'] == USER and valid_password(data['password']) else None


def ensure_api_file():
    """Crea el archivo del usuario del portal en la API de Wazuh si falta; nunca cambia una contraseña."""
    from .wazuh5_agentes import USER, new_password
    path = api_file()
    data = read(path)
    if data is None and path.exists():
        return 'no se puede leer: no se toca'
    if data is not None:
        return 'sin cambios' if data['username'] == USER else f'es del usuario {data["username"]}: no se toca'
    _write(path, {'username': USER, 'password': new_password()})
    return 'creado'


def jwt_key_path():
    from django.conf import settings
    return Path(getattr(settings, 'SOC_WAZUH_JWT_KEY', '/etc/soc-portal/wazuh-jwt.key'))


def jwt_public():
    """Clave pública del JWT del SSO del portal (M23, S.6), o None si falta: viaja en el estado para la VM de Wazuh."""
    from .jwt_soc import load_private, public_pem
    try:
        return public_pem(load_private(jwt_key_path()))
    except (OSError, ValueError):
        return None


def authorization(path):
    data = read(path)
    if data is None:
        raise OSError('Sin credencial del indexador.')
    return 'Basic ' + base64.b64encode((data['username'] + ':' + data['password']).encode()).decode()
