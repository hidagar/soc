"""Avisos urgentes por WhatsApp (API oficial de Meta, WhatsApp Business Cloud API).

- El número emisor y su token son de la empresa que da el servicio (`WhatsAppSettings`, «Ajustes de WhatsApp»); cada
  cliente indica hasta 5 números que han aceptado recibir avisos (`ChatChannel` «whatsapp», cifrados).
- Meta solo deja escribir primero con una plantilla aprobada: cada aviso sale con la plantilla configurada y seis
  variables (servicio, cliente, qué ha pasado, equipo, cuándo y qué hacer). Las variables no admiten saltos de línea
  ni más de cuatro espacios seguidos.
- Meta responde con el identificador del mensaje: es «aceptado», no «entregado» (eso llegaría por el webhook de
  estados de Meta, no integrado). Invariante 6: no se da por entregado.
- Un aviso a varios números se reparte en un envío por número. Los que ya lo aceptaron quedan anotados (huella, no el
  número) y un reintento no les vuelve a escribir. Si una conexión se corta, el aviso queda «por comprobar».
- Nunca se muestran ni se registran el token ni las respuestas de Meta: solo un texto propio según el código de error.
"""
import hashlib
import json
import re
from urllib import error as url_error, request as url_request
from urllib.parse import quote

from django.contrib.auth.decorators import login_required
from django.utils import timezone
from django.views.decorators.cache import never_cache

GRAPH = 'https://graph.facebook.com'
PHONE_ID = re.compile(r'^\d{6,20}$')
VERSION = re.compile(r'^v\d{1,2}\.\d$')
TEMPLATE = re.compile(r'^[a-z0-9_]{1,100}$')
LANGUAGE = re.compile(r'^[a-z]{2}(_[A-Z]{2})?$')
E164 = re.compile(r'^\+[1-9]\d{7,14}$')
MAX_RECIPIENTS = 5
PARAM_MAX = 200
TOKEN_ERRORS = {190}
TEMPLATE_ERRORS = {132000, 132001, 132005, 132007, 132012, 132015, 132016}
RATE_ERRORS = {4, 80007, 130429, 131048, 131056}
UNDELIVERABLE = {131026, 131030, 131049, 131050}


class _NoRedirect(url_request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _errors():
    from .chat_alerts import ChatConfigurationError, ChatDeliveryError
    return ChatConfigurationError, ChatDeliveryError


# --- Ajustes y destinatarios ------------------------------------------------------------------

def settings():
    """Número de WhatsApp de la empresa activa (en los envíos, la del cliente). Sin el suyo, una empresa que no es
    la plataforma no envía por WhatsApp: nunca con el número de la plataforma."""
    from .models import WhatsAppSettings
    from .tenancy import own_row
    return own_row(WhatsAppSettings)


def ready():
    cfg = settings()
    return bool(cfg and cfg.ready)


def normalize_number(value):
    """Número en formato internacional (+34600111222). Un móvil o fijo español de 9 cifras recibe el +34."""
    text = re.sub(r'[\s().-]', '', str(value or ''))
    if text.startswith('00'):
        text = '+' + text[2:]
    if re.fullmatch(r'[6789]\d{8}', text):
        text = '+34' + text
    if not E164.match(text):
        ChatConfigurationError, _ = _errors()
        raise ChatConfigurationError(f'«{str(value).strip()[:30]}» no es un número válido: escríbelo con el prefijo del país '
                                     '(+34 600 111 222).')
    return text


def parse_recipients(text):
    numbers = []
    for part in re.split(r'[,;\n]+', str(text or '')):
        if part.strip():
            number = normalize_number(part)
            if number not in numbers:
                numbers.append(number)
    ChatConfigurationError, _ = _errors()
    if not numbers:
        raise ChatConfigurationError('Escribe al menos un número de WhatsApp.')
    if len(numbers) > MAX_RECIPIENTS:
        raise ChatConfigurationError(f'Como mucho {MAX_RECIPIENTS} números por cliente.')
    return numbers


def mask(number):
    """+34 6•• ••• 222: para reconocerlo sin mostrarlo entero."""
    return f'{number[:3]} {number[3]}•• ••• {number[-3:]}' if len(number) > 8 else '•••'


def fingerprint(number):
    return hashlib.sha256(number.encode()).hexdigest()[:16]


def recipients(channel):
    from .chat_alerts import decrypt_target
    ChatConfigurationError, _ = _errors()
    try:
        value = json.loads(decrypt_target(channel.encrypted_target))
    except ChatConfigurationError:
        raise ChatConfigurationError('No se pueden leer los números guardados; vuelve a escribirlos.') from None
    except ValueError:
        raise ChatConfigurationError('No se pueden leer los números guardados; vuelve a escribirlos.') from None
    return [n for n in value if isinstance(n, str) and E164.match(n)][:MAX_RECIPIENTS]


def token(cfg):
    from .chat_alerts import decrypt_target
    ChatConfigurationError, _ = _errors()
    if not cfg or not cfg.ready:
        raise ChatConfigurationError('Falta configurar el número de WhatsApp del servicio («Administración › WhatsApp»).')
    try:
        return decrypt_target(cfg.encrypted_token)
    except ChatConfigurationError:
        raise ChatConfigurationError('No se puede leer el token de WhatsApp guardado; vuelve a pegarlo en «Ajustes de '
                                     'WhatsApp».') from None


# --- Contenido --------------------------------------------------------------------------------

def _param(text):
    """Una variable de plantilla: sin saltos de línea ni tabuladores, espacios simples, URL desactivadas y acotada."""
    from .chat_alerts import _defang
    value = re.sub(r'\s+', ' ', _defang(text)).strip() or '—'
    return value if len(value) <= PARAM_MAX else value[:PARAM_MAX - 1] + '…'


def alert_params(cfg, alert):
    from .regional import hour_phrase
    from .urgent_alerts import content
    info = content(alert)
    when = timezone.localtime(alert.observed_at)
    client = alert.client.name + (f' · {alert.site_name}' if alert.site_name else '')
    return [_param(v) for v in (cfg.service_name, client, info['headline'], alert.asset_name or 'Equipo sin identificar',
                                f'{when:%d/%m/%Y} a las {when:%H:%M} ({hour_phrase()})',
                                info['actions'][0] if info['actions'] else 'Revisar el correo.')]


def test_params(cfg, client):
    from .regional import hour_phrase
    when = timezone.localtime()
    return [_param(v) for v in (cfg.service_name, client.name, 'Mensaje de prueba: los avisos urgentes llegarán a este número',
                                'prueba', f'{when:%d/%m/%Y} a las {when:%H:%M} ({hour_phrase()})', 'No hace falta hacer nada.')]


def message(cfg, number, params):
    return {'messaging_product': 'whatsapp', 'to': number.lstrip('+'), 'type': 'template',
            'template': {'name': cfg.template_name, 'language': {'code': cfg.language},
                         'components': [{'type': 'body', 'parameters': [{'type': 'text', 'text': p} for p in params]}]}}


# --- Llamadas a Meta --------------------------------------------------------------------------

def _open(req, timeout=15):
    return url_request.build_opener(_NoRedirect()).open(req, timeout=timeout)


def _graph(cfg, secret, path, payload=None):
    if not VERSION.match(cfg.api_version or '') or not PHONE_ID.match(cfg.phone_number_id or ''):
        ChatConfigurationError, _ = _errors()
        raise ChatConfigurationError('Revisa el identificador del número y la versión de la API en «Ajustes de WhatsApp».')
    url = f'{GRAPH}/{cfg.api_version}/{quote(cfg.phone_number_id)}{path}'
    data = json.dumps(payload, ensure_ascii=False).encode('utf-8') if payload is not None else None
    req = url_request.Request(url, data=data, method='POST' if payload is not None else 'GET',
                              headers={'Authorization': f'Bearer {secret}', 'Content-Type': 'application/json',
                                       'User-Agent': 'centro-soc/1'})
    with _open(req) as response:
        return json.loads(response.read(65536) or b'{}')


def _error_code(exc):
    """Código de error de Meta, sin guardar ni mostrar el mensaje en crudo."""
    try:
        data = json.loads(exc.read(8192) or b'{}')
    except (ValueError, OSError):
        return None
    code = (data.get('error') or {}).get('code') if isinstance(data, dict) else None
    return code if isinstance(code, int) else None


def _raise_for(exc, number):
    ChatConfigurationError, ChatDeliveryError = _errors()
    code = _error_code(exc)
    if exc.code == 401 or code in TOKEN_ERRORS:
        raise ChatConfigurationError('El token de WhatsApp no es válido o ha caducado: genera uno nuevo en Meta y guárdalo '
                                     'en «Ajustes de WhatsApp».') from None
    if code in TEMPLATE_ERRORS:
        raise ChatConfigurationError('La plantilla de WhatsApp no existe, no está aprobada en ese idioma o sus variables no '
                                     'coinciden (deben ser 6). Revísala en WhatsApp Manager.') from None
    if exc.code == 429 or code in RATE_ERRORS:
        raise ChatDeliveryError('WhatsApp pidió esperar antes de enviar más mensajes.', retry_after=60) from None
    if exc.code >= 500:
        raise ChatDeliveryError(f'WhatsApp respondió HTTP {exc.code}; puede haberse enviado.', uncertain=True) from None
    if code in UNDELIVERABLE:
        raise ChatDeliveryError(f'WhatsApp no puede escribir a {mask(number)}: no usa WhatsApp, no ha aceptado mensajes '
                                'o no está en los números de prueba de la aplicación de Meta.') from None
    raise ChatDeliveryError(f'WhatsApp rechazó el mensaje (código {code or exc.code}).') from None


def _send_one(cfg, secret, number, params):
    _, ChatDeliveryError = _errors()
    try:
        data = _graph(cfg, secret, '/messages', message(cfg, number, params))
    except url_error.HTTPError as exc:
        _raise_for(exc, number)
    except (url_error.URLError, TimeoutError, OSError, ValueError):
        raise ChatDeliveryError('No se pudo completar la conexión con WhatsApp; puede haberse enviado.', uncertain=True) from None
    messages = data.get('messages') if isinstance(data, dict) else None
    ident = messages[0].get('id') if isinstance(messages, list) and messages and isinstance(messages[0], dict) else None
    if not ident:
        raise ChatDeliveryError('WhatsApp no devolvió el mensaje aceptado.', uncertain=True)
    return str(ident)


def send(channel, params, notice=None):
    """Envía a cada número que aún no lo aceptó. Anota en `notice.delivered_to` los aceptados antes de cualquier error.
    Devuelve el identificador del primer mensaje aceptado."""
    cfg = settings()
    secret = token(cfg)
    done = list(notice.delivered_to) if notice is not None else []
    first = ''
    for number in recipients(channel):
        mark = fingerprint(number)
        if mark in done:
            continue
        ident = _send_one(cfg, secret, number, params)
        done.append(mark)
        if notice is not None:
            notice.delivered_to = list(done)
        first = first or ident
    return first[:64]


def send_alert(channel, alert, notice=None):
    return send(channel, alert_params(settings() or _missing(), alert), notice)


def send_test(channel):
    return send(channel, test_params(settings() or _missing(), channel.client))


def _missing():
    ChatConfigurationError, _ = _errors()
    raise ChatConfigurationError('Falta configurar el número de WhatsApp del servicio («Administración › WhatsApp»).')


def check(cfg):
    """Comprueba el número y el token sin enviar nada: Meta devuelve el número visible y el nombre verificado."""
    ChatConfigurationError, ChatDeliveryError = _errors()
    try:
        data = _graph(cfg, token(cfg), '?fields=display_phone_number,verified_name')
    except url_error.HTTPError as exc:
        _raise_for(exc, '')
    except (url_error.URLError, TimeoutError, OSError, ValueError):
        raise ChatDeliveryError('No se pudo conectar con Meta.') from None
    if not isinstance(data, dict) or not data.get('display_phone_number'):
        raise ChatDeliveryError('Meta no devolvió los datos del número: revisa el identificador.')
    return str(data.get('display_phone_number'))[:40], str(data.get('verified_name') or '')[:120]


# --- Página «Ajustes de WhatsApp» (acceso global, permiso de conexiones y MFA reciente) -------------

def _settings_form():
    from django import forms

    class WhatsAppSettingsForm(forms.Form):
        phone_number_id = forms.CharField(label='Identificador del número (Phone number ID)', max_length=20,
                                          widget=forms.TextInput(attrs={'class': 'input', 'inputmode': 'numeric'}))
        token = forms.CharField(label='Token de acceso (usuario del sistema)', required=False, max_length=1000,
                                widget=forms.PasswordInput(attrs={'class': 'input', 'autocomplete': 'off'}))
        template_name = forms.CharField(label='Nombre de la plantilla aprobada', max_length=100,
                                        widget=forms.TextInput(attrs={'class': 'input'}))
        language = forms.CharField(label='Idioma de la plantilla', max_length=8, widget=forms.TextInput(attrs={'class': 'input'}))
        api_version = forms.CharField(label='Versión de la API Graph', max_length=8, widget=forms.TextInput(attrs={'class': 'input'}))
        service_name = forms.CharField(label='Nombre del servicio en los mensajes', max_length=80,
                                       widget=forms.TextInput(attrs={'class': 'input'}))

        def clean(self):
            data = super().clean()
            checks = (('phone_number_id', PHONE_ID, 'Solo cifras: está en WhatsApp Manager › Números de teléfono.'),
                      ('template_name', TEMPLATE, 'Minúsculas, números y guiones bajos, como en WhatsApp Manager.'),
                      ('language', LANGUAGE, 'Código de idioma de la plantilla: es o es_ES.'),
                      ('api_version', VERSION, 'Formato v23.0.'))
            for field, pattern, error in checks:
                if field in data and not pattern.match(data[field].strip()):
                    self.add_error(field, error)
            if data.get('token') and (len(data['token']) < 20 or any(c.isspace() for c in data['token'])):
                self.add_error('token', 'Pega el token completo, sin espacios.')
            return data
    return WhatsAppSettingsForm


@login_required
@never_cache
def settings_view(request):
    from django.contrib import messages
    from django.http import HttpResponseForbidden
    from django.shortcuts import redirect, render
    from .tenancy import new_row, own_row, tenant_wide
    from .chat_alerts import ChatConfigurationError, ChatDeliveryError, encrypt_target
    from .models import WhatsAppSettings
    from .security import audit
    if not tenant_wide(request.user) or not request.user.has_perm('core.manage_connections'):
        return HttpResponseForbidden('Requiere acceso a todos los clientes de la empresa y permiso de conexiones.')
    cfg = own_row(WhatsAppSettings) or new_row(WhatsAppSettings)
    Form = _settings_form()
    form = Form(initial={'phone_number_id': cfg.phone_number_id, 'template_name': cfg.template_name, 'language': cfg.language,
                         'api_version': cfg.api_version, 'service_name': cfg.service_name})
    if request.method == 'POST':
        action = request.POST.get('action', '')
        if action == 'save':
            form = Form(request.POST)
            if form.is_valid():
                data = form.cleaned_data
                changed = [f for f in ('phone_number_id', 'template_name', 'language', 'api_version', 'service_name')
                           if getattr(cfg, f) != data[f].strip()]
                for field in changed:
                    setattr(cfg, field, data[field].strip())
                if data['token']:
                    try:
                        cfg.encrypted_token = encrypt_target(data['token'])
                    except ChatConfigurationError as exc:
                        messages.error(request, str(exc))
                        return redirect('whatsapp_settings')
                    changed.append('token')
                if not cfg.encrypted_token:
                    messages.error(request, 'Pega el token de acceso.')
                    return redirect('whatsapp_settings')
                if {'phone_number_id', 'token', 'api_version'} & set(changed):
                    cfg.last_check_ok, cfg.display_number, cfg.verified_name = None, '', ''
                cfg.save()
                audit('whatsapp.settings', None, {'fields': changed})
                messages.success(request, 'Ajustes de WhatsApp guardados. Pulsa «Comprobar con Meta».')
                return redirect('whatsapp_settings')
        elif action == 'check' and cfg.pk and cfg.ready:
            from django.utils import timezone as tz
            cfg.last_check_at = tz.now()
            try:
                cfg.display_number, cfg.verified_name = check(cfg)
            except (ChatConfigurationError, ChatDeliveryError) as exc:
                cfg.last_check_ok, cfg.last_check_error = False, str(exc)[:250]
                messages.error(request, f'La comprobación no ha salido: {exc}')
            else:
                cfg.last_check_ok, cfg.last_check_error = True, ''
                messages.success(request, f'Número comprobado: {cfg.display_number} ({cfg.verified_name or "sin nombre verificado"}).')
            cfg.save()
            audit('whatsapp.settings', None, {'status': 'check_ok' if cfg.last_check_ok else 'check_failed'})
            return redirect('whatsapp_settings')
        else:
            return HttpResponseForbidden('Acción no válida.')
    return render(request, 'whatsapp_settings.html', {'cfg': cfg, 'form': form, 'has_token': bool(cfg.encrypted_token)})
