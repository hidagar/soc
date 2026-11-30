"""Versiones firmadas y aviso de actualización.

- La versión instalada está en el archivo `VERSION` (AAAA.MM.N) que acompaña al código.
- Quien vende publica cada versión con `manage.py version_publicar`: un paquete `soc-VERSION.tar.gz` con el código de
  un commit y su manifiesto firmado con Ed25519 (las claves públicas de `core/license_keys.py`, en un contexto distinto
  del de las licencias, para que una firma no sirva por la otra). El manifiesto lleva versión, commit, SHA-256 y tamaño
  del paquete, fecha, notas y si es de seguridad. `ultima.manifest` es el de la versión más reciente, con su dirección.
- Con `SOC_PORTAL_UPDATE_URL` (la de `ultima.manifest`), el trabajo «Comprobación de versiones» la descarga una vez al
  día por HTTPS verificado, sin redirecciones y con tamaño acotado, comprueba la firma y avisa a la plataforma si hay
  una versión posterior. Nunca descarga ni instala el paquete: eso es `sudo deploy/update.sh --paquete` en el
  servidor, que vuelve a comprobar firma y huella con las claves del código ya instalado.
"""
import base64
import hashlib
import json
import re
from datetime import date
from pathlib import Path

from django.conf import settings
from django.utils import timezone

HEADER, FOOTER = '-----BEGIN SOC RELEASE-----', '-----END SOC RELEASE-----'
CONTEXT = b'soc-release-v1|'
VERSION_RE = re.compile(r'^\d{4}\.\d{1,2}\.\d{1,3}$')
STATE = 'update-check'
MAX_MANIFEST = 64 * 1024


class ReleaseError(ValueError):
    pass


def installed_version(base_dir=None):
    try:
        value = (Path(base_dir or settings.BASE_DIR) / 'VERSION').read_text(encoding='ascii').strip()
    except (OSError, UnicodeError):
        return ''
    return value if VERSION_RE.match(value) else ''


def parse_version(value):
    if not VERSION_RE.match(value or ''):
        raise ReleaseError(f'Versión no válida: {value!r} (AAAA.MM.N).')
    return tuple(int(part) for part in value.split('.'))


def _b64(data):
    return base64.urlsafe_b64encode(data).decode('ascii').rstrip('=')


def _unb64(text):
    return base64.urlsafe_b64decode(text + '=' * (-len(text) % 4))


def sign_manifest(payload, private_key):
    body = json.dumps(payload, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode('utf-8')
    return f'{HEADER}\n{_b64(body)}.{_b64(private_key.sign(CONTEXT + body))}\n{FOOTER}\n'


def verify_manifest(text):
    """Contenido de un manifiesto firmado por una clave del fabricante. Lanza ReleaseError con el motivo."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from .licensing import public_keys
    raw = (text or '').strip()
    if raw.startswith(HEADER) and raw.endswith(FOOTER):
        raw = raw[len(HEADER):-len(FOOTER)]
    raw = ''.join(raw.split())
    if len(raw) > MAX_MANIFEST or raw.count('.') != 1:
        raise ReleaseError('No es un manifiesto de versión.')
    try:
        body, signature = (_unb64(part) for part in raw.split('.'))
    except (ValueError, TypeError):
        raise ReleaseError('No es un manifiesto de versión.') from None
    keys = public_keys()
    if not keys:
        raise ReleaseError('Esta instalación no tiene la clave pública del fabricante (core/license_keys.py).')
    for key in keys:
        try:
            Ed25519PublicKey.from_public_bytes(base64.b64decode(key)).verify(signature, CONTEXT + body)
            break
        except (InvalidSignature, ValueError, TypeError):
            continue
    else:
        raise ReleaseError('La firma del manifiesto no es válida.')
    try:
        payload = json.loads(body)
        parse_version(payload['version'])
        assert re.fullmatch(r'[0-9a-f]{40}', payload['commit'])
        assert re.fullmatch(r'[0-9a-f]{64}', payload['sha256'])
        assert isinstance(payload['size'], int) and payload['size'] > 0
        date.fromisoformat(payload['published'])
        assert isinstance(payload.get('notes', ''), str) and isinstance(payload.get('security', False), bool)
        assert not payload.get('url') or str(payload['url']).startswith('https://')
    except (KeyError, ValueError, TypeError, AssertionError, ReleaseError):
        raise ReleaseError('El manifiesto está firmado pero su contenido no es válido.') from None
    return payload


def verify_package(manifest_text, package_path):
    """Comprueba firma, huella y tamaño de un paquete. Devuelve el manifiesto."""
    payload = verify_manifest(manifest_text)
    path = Path(package_path)
    digest = hashlib.sha256()
    size = 0
    with path.open('rb') as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b''):
            digest.update(chunk)
            size += len(chunk)
    if size != payload['size'] or digest.hexdigest() != payload['sha256']:
        raise ReleaseError('El paquete no coincide con su manifiesto (huella o tamaño): no lo instales.')
    return payload


def check(now=None, fetch=None, force=False):
    """Trabajo diario: descarga y comprueba `ultima.manifest`. Guarda el resultado; no instala nada."""
    from .models import WorkerState
    now = now or timezone.now()
    url = str(getattr(settings, 'SOC_UPDATE_URL', '') or '').strip()
    state, _ = WorkerState.objects.get_or_create(name=STATE)
    details = dict(state.details or {})
    if not url:
        return 0
    last = details.get('checked_at')
    from django.utils.dateparse import parse_datetime
    previous = parse_datetime(last) if last else None
    if previous and (now - previous).total_seconds() < 20 * 3600 and fetch is None and not force:
        return 0
    details['checked_at'] = now.isoformat()
    try:
        if not url.startswith('https://'):
            raise ReleaseError('SOC_PORTAL_UPDATE_URL debe ser HTTPS.')
        payload = verify_manifest((fetch or _fetch)(url))
    except ReleaseError as exc:
        details.update(error=str(exc)[:240])
    except Exception:
        details.update(error='No se pudo descargar el manifiesto de la última versión.')
    else:
        details.update(error='', latest={k: payload.get(k) for k in ('version', 'commit', 'published', 'notes', 'security', 'url')})
    WorkerState.objects.filter(name=STATE).update(details=details, last_run_at=now)
    return 1


def _fetch(url):
    from urllib import request
    from .mail_delivery import _NoRedirect
    req = request.Request(url, headers={'User-Agent': 'SOC-Update-Check/1', 'Accept': 'text/plain'})
    with request.build_opener(_NoRedirect()).open(req, timeout=15) as response:  # TLS verificado, sin redirecciones
        data = response.read(MAX_MANIFEST + 1)
    if len(data) > MAX_MANIFEST:
        raise ReleaseError('El manifiesto es demasiado grande.')
    return data.decode('utf-8')


def status():
    """Para la página y el aviso: versión instalada, última comprobada y si hay una posterior."""
    from .models import WorkerState
    row = WorkerState.objects.filter(name=STATE).first()
    details = (row.details if row else {}) or {}
    installed = installed_version()
    latest = details.get('latest') or {}
    newer = False
    try:
        newer = bool(latest and installed and parse_version(latest['version']) > parse_version(installed))
    except (ReleaseError, KeyError):
        newer = False
    return {'installed': installed, 'latest': latest, 'newer': newer, 'security': newer and bool(latest.get('security')),
            'checked_at': details.get('checked_at'), 'error': details.get('error', ''),
            'configured': bool(str(getattr(settings, 'SOC_UPDATE_URL', '') or '').strip())}


def notice():
    info = status()
    if info['security']:
        return f'Hay una versión de seguridad nueva ({info["latest"]["version"]}): instálala cuanto antes.'
    if info['newer']:
        return f'Hay una versión nueva del producto ({info["latest"]["version"]}).'
    return ''
