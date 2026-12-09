"""Asistente de IA para analistas con un modelo abierto en el propio servidor (M6, modo local con Ollama).

- **Qué hace:** sobre una incidencia, redacta un resumen del caso, unos siguientes pasos propuestos o un borrador para el
  cliente. Son borradores: una persona los revisa, los edita y los acepta o descarta. Ninguna acción automática.
  - Aceptar un resumen o unos pasos los añade al seguimiento de la incidencia, firmados por quien los aceptó.
  - Aceptar un borrador para el cliente crea una publicación **sin publicar** y abre el editor de siempre: publicarla
    sigue siendo un paso explícito (invariante 3).
- **Los datos solo van a una máquina vuestra:** por defecto, una dirección de bucle local o de red privada (Ollama en
  este servidor, en otra máquina de la red o al otro lado de la VPN), sin proxy y sin redirecciones. Si la máquina con
  GPU está publicada en Internet, el modo «servidor propio externo» exige HTTPS con el certificado verificado y una
  clave (`Authorization: Bearer`, guardada cifrada) en el proxy que la protege: Ollama no tiene autenticación propia.
  Nunca un proveedor de terceros.
- **Contexto acotado:** solo la incidencia pedida (un cliente), nunca datos de otros clientes ni de la instalación; se
  tachan patrones de secretos (claves, contraseñas, tokens, certificados privados) y se corta a un tamaño máximo. Para el
  borrador del cliente, solo lo publicable: sin seguimiento interno, notas ni IP.
- **Instrucciones al modelo:** español, solo datos del contexto, decir lo que falta y no afirmar compromiso sin evidencia
  (invariante 4).
- **En segundo plano** (trabajo `assistant`, cada minuto): en CPU un modelo de 7-8 B puede tardar minutos, así que la
  petición web solo deja el borrador en cola. Un borrador por incidencia y tipo a la vez.
- **Medición:** «Medir» (o `manage.py asistente_probar`) cronometra una respuesta corta y guarda los tokens por segundo
  del servidor real, para decidir si el modo local es aceptable sin GPU.
"""
import hashlib
import ipaddress
import json
import re
import socket
import time
from datetime import timedelta
from urllib import error as url_error
from urllib import request as url_request
from urllib.parse import urlsplit

from django.db import transaction
from django.utils import timezone

from .assistant_models import AssistantDraft, AssistantSettings

MAX_RESPONSE = 1024 * 1024
MAX_TIMEOUT = 150  # el trabajo dispone de 180 s
SECRET_PATTERNS = [
    (re.compile(r'-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----', re.S), '[tachado]'),
    (re.compile(r'(?i)\b(password|passwd|contraseña|clave|token|secret|secreto|api[_-]?key)(\s*[:=]\s*)\S+'), r'\1\2[tachado]'),
    (re.compile(r'(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{8,}'), 'Bearer [tachado]'),
    (re.compile(r'\b(?:whsec|sk|xox[abp]|ghp|glpat)[-_][A-Za-z0-9_-]{8,}'), '[tachado]'),
]
SYSTEM = ('Eres un asistente de los analistas de un centro de operaciones de seguridad (SOC). Escribes en español de '
          'España, claro y breve. Usa solo los datos del contexto; si falta algo importante, dilo. No afirmes que hubo '
          'compromiso, infección o intrusión si el contexto no lo demuestra: una detección o un tráfico permitido no lo '
          'prueban por sí solos. No inventes direcciones, nombres, horas ni acciones realizadas. No escribas contraseñas '
          'ni claves. Lo que escribes es un borrador que revisará una persona antes de usarlo.')
TASKS = {
    'summary': 'Resume el caso en 5 a 8 líneas: qué se detectó, qué se sabe, qué no se sabe todavía y en qué estado está.',
    'next_steps': ('Propón de 3 a 6 siguientes pasos concretos de investigación o contención, en orden y numerados, cada '
                   'uno con su porqué en una frase. Son propuestas: marca los que necesitan la aprobación del cliente.'),
    'customer': ('Redacta un mensaje para el cliente, sin jerga técnica innecesaria y sin datos internos del SOC: qué '
                 'hemos visto, qué significa (sin exagerar ni restar importancia), qué hemos hecho y qué le pedimos que '
                 'haga. Como mucho 12 líneas. Sin saludo ni firma.'),
}


class AssistantError(Exception):
    pass


def config():
    return AssistantSettings.objects.order_by('pk').first()


def enabled():
    row = config()
    return bool(row and row.enabled)


# --- Conexión local ------------------------------------------------------------------------------

def validate_url(value, remote=False):
    """Local o privada (HTTP o HTTPS); o, como servidor propio externo, solo HTTPS (con clave, ver `_post`)."""
    value = (value or '').strip().rstrip('/')
    parts = urlsplit(value)
    if parts.scheme not in ('http', 'https') or not parts.hostname or parts.username or parts.password or parts.query:
        raise AssistantError('La dirección debe ser http://equipo:puerto, sin usuario ni parámetros.')
    if remote:
        if parts.scheme != 'https':
            raise AssistantError('Un servidor externo solo por HTTPS: los datos de las incidencias viajan por Internet.')
        return value
    try:
        infos = socket.getaddrinfo(parts.hostname, parts.port or (443 if parts.scheme == 'https' else 80), type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError, OSError):
        raise AssistantError('No se encuentra el equipo del modelo (DNS).') from None
    for info in infos:
        address = ipaddress.ip_address(info[4][0].split('%')[0])
        if not (address.is_loopback or address.is_private) or address.is_unspecified:
            raise AssistantError('Una dirección pública se rechaza: el modelo debe estar en la red interna o en la VPN, o marcarse como servidor propio externo (HTTPS con clave).')
    return value


class _NoRedirect(url_request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def token(row):
    from .chat_alerts import decrypt_target
    if not row.encrypted_token:
        return ''
    try:
        return decrypt_target(row.encrypted_token)
    except Exception:
        raise AssistantError('No se puede leer la clave del servidor del modelo; vuelve a pegarla.') from None


def _post(base, path, payload, timeout, row=None):
    remote = bool(row and row.remote)
    url = validate_url(base, remote) + path
    headers = {'Content-Type': 'application/json'}
    secret = token(row) if row else ''
    if remote and not secret:
        raise AssistantError('Un servidor externo necesita una clave: Ollama no tiene autenticación propia.')
    if secret:
        headers['Authorization'] = f'Bearer {secret}'
    handlers = [url_request.ProxyHandler({}), _NoRedirect()]  # nunca por un proxy, nunca a otra dirección
    if url.startswith('https://'):
        import ssl
        handlers.append(url_request.HTTPSHandler(context=ssl.create_default_context()))  # certificado siempre verificado
    opener = url_request.build_opener(*handlers)
    req = url_request.Request(url, data=json.dumps(payload).encode(), headers=headers)
    try:
        with opener.open(req, timeout=timeout) as response:
            data = response.read(MAX_RESPONSE + 1)
    except url_error.HTTPError as exc:
        if exc.code in (401, 403):
            raise AssistantError('El servidor del modelo rechazó la clave.') from None
        if exc.code == 404:
            raise AssistantError('Ollama no tiene ese modelo: descárgalo con «ollama pull».') from None
        raise AssistantError(f'El modelo respondió HTTP {exc.code}.') from None
    except (url_error.URLError, TimeoutError, OSError):
        raise AssistantError('No se pudo hablar con el modelo (¿Ollama parado o tarda demasiado?).') from None
    if len(data) > MAX_RESPONSE:
        raise AssistantError('Respuesta demasiado grande.')
    try:
        return json.loads(data)
    except ValueError:
        raise AssistantError('El modelo no devolvió JSON.') from None


def chat(row, messages):
    """(texto, segundos, tokens por segundo o None)."""
    started = time.monotonic()
    data = _post(row.url, '/api/chat', {'model': row.model, 'messages': messages, 'stream': False,
                                         'options': {'temperature': 0.2, 'num_ctx': 8192}}, min(row.timeout, MAX_TIMEOUT), row)
    text = ((data.get('message') or {}).get('content') or '').strip() if isinstance(data, dict) else ''
    if not text:
        raise AssistantError('El modelo no devolvió texto.')
    seconds = time.monotonic() - started
    count, duration = data.get('eval_count'), data.get('eval_duration')
    rate = count / (duration / 1e9) if isinstance(count, int) and isinstance(duration, int) and duration > 0 else None
    return text, seconds, rate


# --- Contexto -----------------------------------------------------------------------------------

def redact(text):
    text = str(text or '')
    for pattern, replacement in SECRET_PATTERNS:
        text = pattern.sub(replacement, text)
    return text


def context(incident, kind, limit=12000):
    """Datos de esta incidencia (un solo cliente). Para el cliente, solo lo publicable."""
    from django.db.models import Count
    from .models import CustomerPublication, IncidentAction, IncidentUpdate
    when = timezone.localtime(incident.observed_at)
    lines = [f'Incidencia n.º {incident.pk} · Cliente: {incident.client.name}', f'Título: {incident.title}',
             f'Gravedad: {incident.get_severity_display()} · Estado: {incident.get_status_display()} · Detectada: {when:%d/%m/%Y %H:%M}']
    if incident.site_id:
        lines.append(f'Sede: {incident.site.name}')
    if incident.device_id:
        lines.append(f'Equipo: {incident.device.name}')
    evidence = incident.evidence.all()
    totals = dict(evidence.values_list('action').annotate(n=Count('pk')))
    if totals:
        lines.append('Evidencias: ' + ', '.join(f'{n} {action or "sin acción"}' for action, n in sorted(totals.items())))
        top = evidence.values_list('signature').annotate(n=Count('pk')).order_by('-n')[:8]
        lines.append('Detecciones más repetidas: ' + '; '.join(f'{sig} ({n})' for sig, n in top))
    if kind == 'customer':
        for pub in CustomerPublication.objects.filter(incident=incident, visible=True).order_by('created_at')[:5]:
            lines.append(f'Ya comunicado al cliente: {pub.title}. {pub.summary}')
        if incident.recommendation:
            lines.append(f'Recomendación: {incident.recommendation}')
    else:
        lines += [f'Descripción: {incident.description}']
        if incident.recommendation:
            lines.append(f'Recomendación: {incident.recommendation}')
        if incident.actions:
            lines.append(f'Acciones y seguimiento: {incident.actions}')
        for row in evidence.order_by('-observed_at')[:12]:
            lines.append(f'- {timezone.localtime(row.observed_at):%d/%m %H:%M} · {row.signature} · {row.action or "sin acción"} · '
                         f'{row.source_ip or "?"} → {row.destination_ip or "?"}:{row.destination_port or ""}')
        for update in IncidentUpdate.objects.filter(incident=incident).order_by('-created_at')[:15][::-1]:
            lines.append(f'Seguimiento {timezone.localtime(update.created_at):%d/%m %H:%M}: {update.text}')
        for action in IncidentAction.objects.filter(incident=incident)[:15]:
            lines.append(f'Acción: {action.title} · {action.get_status_display()} · {action.get_responsible_party_display()}')
    text = redact('\n'.join(lines))
    return text[:limit]


# --- Cola ---------------------------------------------------------------------------------------

def request_draft(incident, kind, user):
    """Deja un borrador en cola; None si ya hay uno de ese tipo en marcha."""
    from .security import audit
    if kind not in TASKS:
        raise AssistantError('Tipo de borrador no válido.')
    if AssistantDraft.objects.filter(incident=incident, kind=kind, status__in=('pending', 'running')).exists():
        return None
    draft = AssistantDraft.objects.create(incident=incident, kind=kind, requested_by=user)
    audit('assistant.request', incident, {'status': kind, 'incident_id': incident.pk})
    return draft


def process(now=None):
    """Trabajo `assistant`: atiende la medición pedida o el borrador más antiguo de la cola (uno por pasada)."""
    row = config()
    now = now or timezone.now()
    if not row or not row.enabled:
        return 'Asistente desactivado.'
    stale = now - timedelta(seconds=MAX_TIMEOUT + 120)
    AssistantDraft.objects.filter(status='running', requested_at__lt=stale).update(
        status='failed', error='Se interrumpió mientras redactaba.', finished_at=now)
    if row.test_requested_at and AssistantSettings.objects.filter(pk=row.pk, test_requested_at__isnull=False).update(test_requested_at=None):
        try:
            seconds, rate = measure(row)
            return f'Medición: {seconds:.1f} s' + (f', {rate:.1f} tokens/s' if rate else '')
        except AssistantError as exc:
            return f'Medición fallida: {exc}'
    draft = AssistantDraft.objects.filter(status='pending').order_by('requested_at', 'pk').select_related('incident__client').first()
    if draft is None:
        return 'Nada en cola.'
    if not AssistantDraft.objects.filter(pk=draft.pk, status='pending').update(status='running'):
        return 'Lo atiende otra pasada.'
    text = context(draft.incident, draft.kind, row.context_chars)
    messages = [{'role': 'system', 'content': SYSTEM},
                {'role': 'user', 'content': f'{TASKS[draft.kind]}\n\nContexto:\n{text}'}]
    values = {'model': row.model, 'context_sha256': hashlib.sha256(text.encode()).hexdigest(), 'context_chars': len(text)}
    try:
        answer, seconds, _rate = chat(row, messages)
        values.update(status='ready', text=redact(answer)[:20000], seconds=round(seconds, 1), finished_at=timezone.now())
    except AssistantError as exc:
        values.update(status='failed', error=str(exc)[:250], finished_at=timezone.now())
    AssistantDraft.objects.filter(pk=draft.pk).update(**values)
    return f'Borrador {draft.pk}: {values["status"]}'


def measure(row):
    """Una respuesta corta cronometrada: tiempo total y tokens por segundo del servidor real."""
    try:
        _text, seconds, rate = chat(row, [{'role': 'user', 'content': 'Explica en tres frases qué es un SOC.'}])
        AssistantSettings.objects.filter(pk=row.pk).update(tested_at=timezone.now(), test_seconds=round(seconds, 1),
                                                           test_tokens_per_second=round(rate, 1) if rate else None, test_error='')
        return seconds, rate
    except AssistantError as exc:
        AssistantSettings.objects.filter(pk=row.pk).update(tested_at=timezone.now(), test_error=str(exc)[:250])
        raise


# --- Decisión humana ----------------------------------------------------------------------------

def accept(draft, user, text):
    """Acepta el borrador (con las ediciones). Devuelve la URL a la que ir después."""
    from django.urls import reverse
    from .models import CustomerPublication, IncidentUpdate
    from .security import audit
    text = (text or draft.text).strip()[:20000]
    with transaction.atomic():
        if not AssistantDraft.objects.filter(pk=draft.pk, status='ready').update(
                status='accepted', final_text=text, decided_by=user, decided_at=timezone.now()):
            raise AssistantError('Este borrador ya no está pendiente de revisión.')
        audit('assistant.accept', draft.incident, {'status': draft.kind, 'incident_id': draft.incident_id})
        if draft.kind == 'customer':
            publication = CustomerPublication.objects.create(
                client=draft.incident.client, incident=draft.incident, title=draft.incident.title[:220], summary=text,
                status='investigating' if draft.incident.status != 'resolved' else 'resolved', visible=False)
            return reverse('customer_publish', args=[draft.incident.client_id]) + f'?edit={publication.pk}'
        label = dict(AssistantDraft.KINDS)[draft.kind]
        IncidentUpdate.objects.create(incident=draft.incident, author=user,
                                      text=f'{label} (borrador del asistente de IA revisado por {user.get_username()}):\n{text}')
    return reverse('incident_detail', args=[draft.incident_id]) + '#seguimiento'


def discard(draft, user):
    AssistantDraft.objects.filter(pk=draft.pk, status__in=('ready', 'failed')).update(
        status='discarded', decided_by=user, decided_at=timezone.now())


def incident_context(incident):
    """Para la ficha de la incidencia: el último borrador de cada tipo."""
    latest = {}
    for draft in AssistantDraft.objects.filter(incident=incident).exclude(status='discarded').order_by('-requested_at', '-pk'):
        latest.setdefault(draft.kind, draft)
    return {'assistant_drafts': [latest[k] for k, _ in AssistantDraft.KINDS if k in latest],
            'assistant_kinds': AssistantDraft.KINDS}
