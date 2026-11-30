"""Informe diario de esta instalación al panel central de quien vende (opcional).

Con `SOC_PORTAL_CENTRAL_URL` (https://…/central/informe/) y `SOC_PORTAL_CENTRAL_TOKEN`, el trabajo «Informe al panel
central» envía una vez al día: identificador de la instalación, versión, estado e identificador de la licencia y
cuántos clientes, empresas y usuarios del SOC activos hay. Nada más: ni nombres ni datos de clientes.

Si la respuesta trae una licencia nueva, se comprueba (firma del fabricante y que sea de esta instalación) y solo
entonces se guarda, como si se hubiera subido en «Administración › Licencia». Una respuesta que no verifica se ignora.
HTTPS verificado, sin redirecciones y con tamaño acotado. Sin URL o token, no hace nada.
"""
import json

from django.conf import settings
from django.utils import timezone

STATE = 'central-report'
MAX_ANSWER = 64 * 1024


def configured():
    return bool(str(getattr(settings, 'SOC_CENTRAL_URL', '') or '').strip()
                and str(getattr(settings, 'SOC_CENTRAL_TOKEN', '') or '').strip())


def payload():
    from django.contrib.auth import get_user_model
    from . import licensing
    from .models import Client, Tenant
    from .updates import installed_version
    info = licensing.status()
    return {'installation_id': info.installation_id, 'version': installed_version(), 'license_state': info.state,
            'license_id': str((info.payload or {}).get('id', '')),
            'counts': {'clients': Client._base_manager.filter(active=True).count(),
                       'tenants': Tenant.objects.filter(is_platform=False, active=True).count(),
                       'staff': get_user_model().objects.filter(is_active=True, soc_access__isnull=False)
                       .exclude(soc_access__role='customer').count()}}


def _post(url, token, body):
    from urllib import request
    from .mail_delivery import _NoRedirect
    req = request.Request(url, data=body, method='POST', headers={
        'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json', 'User-Agent': 'SOC-Central-Report/1'})
    from urllib.error import HTTPError
    try:
        with request.build_opener(_NoRedirect()).open(req, timeout=20) as response:
            data = response.read(MAX_ANSWER + 1)
    except HTTPError as exc:  # el panel explica el rechazo (token, formato) en un JSON pequeño
        data = exc.read(4096)
        try:
            return {'error': str(json.loads(data).get('error') or f'HTTP {exc.code}')}
        except (ValueError, AttributeError):
            return {'error': f'HTTP {exc.code}'}
    if len(data) > MAX_ANSWER:
        raise ValueError('respuesta demasiado grande')
    return json.loads(data or b'{}')


def send(now=None, post=None, force=False):
    """Trabajo diario. Devuelve 1 si ha informado."""
    from django.utils.dateparse import parse_datetime
    from . import licensing
    from .models import LicenseState, WorkerState
    from .security import audit
    if not configured():
        return 0
    now = now or timezone.now()
    state, _ = WorkerState.objects.get_or_create(name=STATE)
    details = dict(state.details or {})
    last = parse_datetime(details.get('sent_at') or '') if details.get('sent_at') else None
    if last and (now - last).total_seconds() < 20 * 3600 and not force and post is None:
        return 0
    url = str(settings.SOC_CENTRAL_URL).strip()
    details['sent_at'] = now.isoformat()
    try:
        if not url.startswith('https://'):
            raise ValueError('SOC_PORTAL_CENTRAL_URL debe ser HTTPS.')
        body = json.dumps(payload()).encode()
        answer = (post or _post)(url, str(settings.SOC_CENTRAL_TOKEN).strip(), body)
        if not isinstance(answer, dict) or answer.get('error') or not answer.get('ok'):
            raise ValueError(f'El panel central rechazó el informe: {str((answer or {}).get("error", "respuesta no válida"))[:120]}')
        details.update(error='', ok_at=now.isoformat())
        text = answer.get('license')
        if text:
            row = LicenseState.objects.get_or_create(pk=1)[0]
            try:
                licensing.verify(text, row.installation_id)
            except licensing.LicenseError as exc:
                details['error'] = f'El panel central envió una licencia que no vale: {exc}'
            else:
                row.license_text, row.uploaded_at, row.uploaded_by = text, now, None
                row.save()
                licensing.invalidate()
                audit('license.updated', row, {'status': 'central'})
                details['license_received_at'] = now.isoformat()
    except Exception as exc:  # sin red, token rechazado o respuesta no válida: se reintenta mañana
        details['error'] = str(exc)[:200] if isinstance(exc, ValueError) else 'No se pudo enviar el informe al panel central.'
    WorkerState.objects.filter(name=STATE).update(details=details, last_run_at=now)
    return 1


def status():
    from .models import WorkerState
    row = WorkerState.objects.filter(name=STATE).first()
    return {'configured': configured(), **((row.details if row else {}) or {})}
