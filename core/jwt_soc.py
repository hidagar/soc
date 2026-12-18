"""JWT del SSO del panel de Wazuh (M23, S.6), sin Django ni dependencias nuevas (`cryptography`, ya instalada).

Con Wazuh 5 la autenticación por proxy se desactiva: confiaba en cabeceras y un proceso que llegara a la instancia SSO
podía presentarse como administrador (hallazgo de M22, 22.6). En su lugar, quien entra lleva un JWT corto firmado con
ES256 (curva P-256) que el indexador valida con la clave pública:
- **Portal** (`centro-soc-portal`): `core.wazuh_sso.check` firma el usuario, los roles y la caducidad (5 minutos) con
  `/etc/soc-portal/wazuh-jwt.key`; Nginx lo pasa como `Authorization` a la instancia SSO.
- **Verificación** (`centro-soc-verificacion`): la VM de Wazuh comprueba el aislamiento de cada cliente con su propia
  clave (`/etc/soc-nodo/jwt-verificacion.key`), nunca con la del portal. Con una sola máquina, la del portal.

La clave privada no sale de su máquina; la pública del portal viaja en el estado firmado.
"""
import base64
import json
import os
import re
import time
from pathlib import Path

PORTAL_ISSUER = 'centro-soc-portal'
VERIFY_ISSUER = 'centro-soc-verificacion'
ISSUERS = (PORTAL_ISSUER, VERIFY_ISSUER)
TTL = 300
SUBJECT = re.compile(r'soc-[a-z0-9-]{1,60}')
ROLE = re.compile(r'[a-z][a-z0-9_]{1,80}')


def _b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode('ascii')


def load_private(path):
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.serialization import load_pem_private_key
    key = load_pem_private_key(Path(path).read_bytes(), password=None)
    if not isinstance(key, ec.EllipticCurvePrivateKey) or key.curve.name != 'secp256r1':
        raise ValueError('La clave del SSO no es ECDSA P-256.')
    return key


def public_pem(key):
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    return key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode('ascii')


def valid_public_pem(value):
    """Clave pública ECDSA P-256 en PEM (la que viaja en el estado y va a la configuración de seguridad)."""
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.serialization import load_pem_public_key
    if not isinstance(value, str) or len(value) > 1000 or not value.startswith('-----BEGIN PUBLIC KEY-----'):
        return False
    try:
        key = load_pem_public_key(value.encode('ascii'))
    except (ValueError, UnicodeError):
        return False
    return isinstance(key, ec.EllipticCurvePublicKey) and key.curve.name == 'secp256r1'


def sign(key, issuer, subject, roles, ttl=TTL, now=None):
    """Token ES256 con emisor, usuario, roles y caducidad. Firma en el formato JWS (r||s, 64 bytes), no DER."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, utils
    if issuer not in ISSUERS or not SUBJECT.fullmatch(subject) or not roles or not all(ROLE.fullmatch(r) for r in roles):
        raise ValueError('Datos del token no válidos.')
    now = int(time.time()) if now is None else int(now)
    header = _b64(json.dumps({'alg': 'ES256', 'typ': 'JWT'}, separators=(',', ':')).encode())
    body = _b64(json.dumps({'iss': issuer, 'sub': subject, 'roles': list(roles), 'iat': now, 'nbf': now - 5, 'exp': now + ttl},
                           separators=(',', ':')).encode())
    r, s = utils.decode_dss_signature(key.sign(f'{header}.{body}'.encode(), ec.ECDSA(hashes.SHA256())))
    return f'{header}.{body}.' + _b64(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))


def ensure_key(path, group=None):
    """Crea la clave P-256 si no existe (0640 con `group`, o 0600). Nunca sustituye una existente. Devuelve si la creó."""
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
    path = Path(path)
    if path.exists():
        return False
    data = ec.generate_private_key(ec.SECP256R1()).private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'wb') as handle:
        handle.write(data)
    if group is not None:
        import grp
        os.chown(path, 0, grp.getgrnam(group).gr_gid)
        os.chmod(path, 0o640)
    return True


def signer_from_environment():
    """(clave, emisor) para la verificación de aislamiento: `SOC_WAZUH_JWT_KEY` y `SOC_WAZUH_JWT_ISSUER`."""
    path = os.environ.get('SOC_WAZUH_JWT_KEY', '/etc/soc-portal/wazuh-jwt.key')
    issuer = os.environ.get('SOC_WAZUH_JWT_ISSUER', PORTAL_ISSUER)
    if issuer not in ISSUERS:
        raise ValueError('Emisor del JWT no válido.')
    return load_private(path), issuer
