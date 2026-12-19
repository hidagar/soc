"""API del servidor de Wazuh 5 (puerto 55000), sin Django (M23, S.2 segunda parte; M22, 22.5 tercera parte).

La usan dos cuentas, cada una con su archivo privado de credenciales (JSON con `username` y `password`):
- **El portal** (`SOC_WAZUH_API_FILE`, usuario `soc-portal`): solo lee agentes y grupos. Lo crea `wazuh5_agentes`.
- **Administración** (`SOC_WAZUH_API_ADMIN_FILE`): solo en procesos root, el servicio del SOC de la VM de Wazuh o
  `manage.py wazuh5_agentes`, para crear ese usuario y los grupos de los clientes. Nunca en el proceso web.

TLS verificado contra la CA del gestor (`SOC_WAZUH_API_CA`, invariante 9) y sin proxies: solo la red privada. Los
errores no llevan la respuesta de Wazuh (AGENTS.md): solo el código HTTP y un texto propio.
"""
import base64
import json
import os
import ssl
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_URL = 'https://127.0.0.1:55000'
DEFAULT_CA = '/etc/soc-portal/wazuh-api-ca.pem'
DEFAULT_FILE = '/etc/soc-portal/wazuh-api.json'
DEFAULT_ADMIN_FILE = '/etc/soc-portal/wazuh-api-admin.json'
TIMEOUT = 20
PAGE = 500
MAX_ITEMS = 20000


class ApiError(RuntimeError):
    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status


def read_credentials(path):
    """`(usuario, contraseña)` de un archivo privado. Un archivo ausente o mal formado es `ApiError`, sin su contenido."""
    try:
        with open(path, encoding='utf-8') as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        raise ApiError('No se pudo leer el archivo de credenciales de la API de Wazuh.') from None
    username, password = data.get('username') if isinstance(data, dict) else None, data.get('password') if isinstance(data, dict) else None
    if not isinstance(username, str) or not isinstance(password, str) or not username or not password:
        raise ApiError('El archivo de credenciales de la API de Wazuh está incompleto.')
    return username, password


class Client:
    def __init__(self, url, ca, username, password, timeout=TIMEOUT):
        parts = urllib.parse.urlsplit(url or '')
        if parts.scheme != 'https' or not parts.hostname or parts.path not in ('', '/') or parts.query or parts.username:
            raise ApiError('La dirección de la API de Wazuh debe ser https://nombre:puerto.')
        self.url = url.rstrip('/')
        self.ca = ca
        self.username = username
        self.password = password
        self.timeout = timeout
        self.token = None

    def _opener(self):
        try:
            context = ssl.create_default_context(cafile=self.ca)
        except (OSError, ssl.SSLError):
            raise ApiError('No se pudo leer la CA de la API de Wazuh.') from None
        return urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context))

    def _send(self, method, path, body, content_type, authorization, raw=False):
        request = urllib.request.Request(self.url + path, data=body, method=method)
        request.add_header('Authorization', authorization)
        if body is not None:
            request.add_header('Content-Type', content_type)
        try:
            with self._opener().open(request, timeout=self.timeout) as response:
                payload = response.read(8 * 1024 * 1024)
        except urllib.error.HTTPError as exc:
            exc.close()
            raise ApiError(f'La API de Wazuh respondió {exc.code}.', exc.code) from None
        except (OSError, ssl.SSLError):
            raise ApiError('No se pudo conectar con la API de Wazuh.') from None
        if raw:
            return payload.decode('utf-8', 'replace')
        try:
            data = json.loads(payload or b'{}')
        except ValueError:
            raise ApiError('La API de Wazuh no devolvió JSON.') from None
        if not isinstance(data, dict):
            raise ApiError('La API de Wazuh devolvió una respuesta inesperada.')
        return data

    def login(self):
        basic = base64.b64encode(f'{self.username}:{self.password}'.encode()).decode()
        data = self._send('POST', '/security/user/authenticate', None, None, 'Basic ' + basic)
        token = (data.get('data') or {}).get('token') if isinstance(data.get('data'), dict) else None
        if not isinstance(token, str) or not token:
            raise ApiError('La API de Wazuh no devolvió un token.')
        self.token = token
        return token

    def request(self, method, path, payload=None, xml=None, raw=False):
        """Llamada autenticada. `payload` va como JSON; `xml`, como configuración de un grupo. Un token caducado se
        renueva una vez."""
        body, content_type = None, None
        if payload is not None:
            body, content_type = json.dumps(payload).encode(), 'application/json'
        elif xml is not None:
            body, content_type = xml.encode('utf-8'), 'application/xml'
        for attempt in (0, 1):
            if self.token is None:
                self.login()
            try:
                data = self._send(method, path, body, content_type, 'Bearer ' + self.token, raw=raw)
            except ApiError as exc:
                if exc.status == 401 and attempt == 0:
                    self.token = None
                    continue
                raise
            if not raw and data.get('error', 0) != 0:  # Wazuh responde 200 con `error` cuando algún elemento falla
                raise ApiError('La API de Wazuh no completó la operación.')
            return data

    def items(self, path, params=None):
        """Todos los `affected_items` de un listado, por páginas. Un listado incompleto es `ApiError` (invariante 5)."""
        found, offset = [], 0
        while True:
            query = dict(params or {}, limit=PAGE, offset=offset)
            data = self.request('GET', path + '?' + urllib.parse.urlencode(query))
            block = data.get('data') if isinstance(data.get('data'), dict) else {}
            page = block.get('affected_items')
            total = block.get('total_affected_items')
            if not isinstance(page, list) or not isinstance(total, int):
                raise ApiError('La API de Wazuh devolvió un listado sin el formato esperado.')
            found.extend(page)
            offset += len(page)
            if offset >= total or not page:
                break
            if offset >= MAX_ITEMS:
                raise ApiError('El listado de la API de Wazuh es demasiado grande.')
        if len(found) < total:
            raise ApiError('El listado de la API de Wazuh quedó incompleto.')
        return found


def configuration():
    """Dirección, CA y archivos de credenciales del entorno (`portal.env` o `nodo.env`)."""
    return {'url': os.environ.get('SOC_WAZUH_API_URL', DEFAULT_URL), 'ca': os.environ.get('SOC_WAZUH_API_CA', DEFAULT_CA),
            'file': os.environ.get('SOC_WAZUH_API_FILE', DEFAULT_FILE),
            'admin_file': os.environ.get('SOC_WAZUH_API_ADMIN_FILE', DEFAULT_ADMIN_FILE)}


def client(credentials_file=None):
    """Cliente con la configuración del entorno. Sin `credentials_file`, el del portal (`SOC_WAZUH_API_FILE`)."""
    conf = configuration()
    username, password = read_credentials(credentials_file or conf['file'])
    return Client(conf['url'], conf['ca'], username, password)


def admin_client():
    return client(configuration()['admin_file'])
