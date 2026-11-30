"""Panel central de instalaciones: «Administración › Instalaciones» en la instalación de quien vende.

Solo existe con `SOC_PORTAL_VENDOR=1` y para quien opera la plataforma (`manage_security`, MFA reciente al cambiar).
- Registro de cada instalación vendida: titular, contacto, identificador e historial de licencias.
- Emitir una licencia: con `SOC_PORTAL_VENDOR_KEY_FILE` (clave privada en el servidor, 0600), el panel la firma; sin
  ella, muestra la orden `licencia_firmar` para firmarla fuera y registra el texto pegado tras comprobarlo. Guardar la
  clave en el servidor es más cómodo y más arriesgado: quien lo controle podría firmar licencias.
- Informe diario (opcional, `/central/informe/`): cada instalación con su token envía versión, estado e identificador
  de su licencia y cuántos clientes, empresas y usuarios activos tiene; nunca nombres ni datos de sus clientes. La
  respuesta lleva la licencia más reciente emitida para ella, que la instalación comprueba antes de guardar
  (core/central_client.py). El primer informe liga el token al identificador de la instalación.
"""
import hashlib
import json
import re
import secrets
import uuid
from datetime import date, timedelta
from pathlib import Path

from django import forms
from django.conf import settings
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.http import Http404, HttpResponseForbidden, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.cache import never_cache
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_http_methods, require_POST

from . import licensing
from .security import audit

TOKEN_ONCE = 'soc_central_token_once'
MAX_REPORT = 8 * 1024


def enabled():
    return bool(getattr(settings, 'SOC_VENDOR', False))


def _allowed(request):
    from .tenancy import platform_access
    return enabled() and platform_access(request.user) and request.user.has_perm('core.manage_security')


def token_hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


def vendor_key():
    """Clave privada del servidor, o None si no hay. Lanza ValueError si está configurada pero no sirve."""
    path = str(getattr(settings, 'SOC_VENDOR_KEY_FILE', '') or '').strip()
    if not path:
        return None
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    try:
        key = serialization.load_pem_private_key(Path(path).read_bytes(), password=None)
    except (OSError, ValueError, TypeError):
        raise ValueError('No se puede leer la clave privada (SOC_PORTAL_VENDOR_KEY_FILE).') from None
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError('La clave privada del servidor no es Ed25519.')
    return key


class InstallationForm(forms.ModelForm):
    class Meta:
        from .models import Installation
        model = Installation
        fields = ['name', 'licensee', 'contact_email', 'installation_id', 'notes']
        widgets = {'notes': forms.Textarea(attrs={'rows': 2})}

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        for field in self.fields.values():
            field.widget.attrs.setdefault('class', 'input')
        self.fields['installation_id'].help_text = 'El de «Administración › Licencia» de esa instalación. Opcional: lo fija su primer informe.'


class LicenseForm(forms.Form):
    expires = forms.DateField(label='Válida hasta', widget=forms.DateInput(format='%Y-%m-%d', attrs={'type': 'date', 'class': 'input'}))
    modules = forms.MultipleChoiceField(label='Módulos', choices=list(licensing.MODULES.items()), required=False,
                                        widget=forms.CheckboxSelectMultiple)
    max_clients = forms.IntegerField(label='Clientes activos (0: sin límite)', min_value=0, initial=0,
                                     widget=forms.NumberInput(attrs={'class': 'input'}))
    max_tenants = forms.IntegerField(label='Empresas activas (0: sin límite)', min_value=0, initial=0,
                                     widget=forms.NumberInput(attrs={'class': 'input'}))
    grace_days = forms.IntegerField(label='Días de gracia', min_value=0, max_value=365, initial=30,
                                    widget=forms.NumberInput(attrs={'class': 'input'}))
    bind = forms.BooleanField(label='Solo para esta instalación (su identificador)', required=False, initial=True)


def _store(installation, text, payload, user):
    from .models import IssuedLicense
    return IssuedLicense.objects.create(
        installation=installation, license_id=str(payload.get('id') or uuid.uuid4()), license_text=text.strip() + '\n',
        expires=date.fromisoformat(payload['expires']), modules=payload.get('modules') or [],
        max_clients=payload.get('max_clients', 0), max_tenants=payload.get('max_tenants', 0), issued_by=user)


def _command(installation, data):
    parts = ['python manage.py licencia_firmar --clave ~/licencias/clave-privada.pem',
             f'--titular "{installation.licensee}"', f'--hasta {data["expires"].isoformat()}',
             f'--modulos {",".join(sorted(data["modules"])) or ",".join(licensing.MODULES)}',
             f'--clientes {data["max_clients"]}', f'--empresas {data["max_tenants"]}', f'--gracia {data["grace_days"]}']
    if data['bind'] and installation.installation_id:
        parts.append(f'--instalacion {installation.installation_id}')
    return ' '.join(parts)


@login_required
@never_cache
@require_http_methods(['GET', 'POST'])
def installations(request):
    from .models import Installation
    if not enabled():
        raise Http404
    if not _allowed(request):
        return HttpResponseForbidden('Solo quien opera la plataforma.')
    form = InstallationForm(request.POST or None)
    if request.method == 'POST' and form.is_valid():
        item = form.save()
        audit('central.installation_created', item, {'fields': ['name', 'licensee']})
        messages.success(request, f'Instalación {item.name} registrada. Emite su licencia y, si quiere el informe diario, su token.')
        return redirect('central_detail', pk=item.pk)
    rows = list(Installation.objects.prefetch_related('licenses'))
    today = date.today()
    for row in rows:
        row.current = row.licenses.all()[0] if row.licenses.all() else None
        row.days_left = (row.current.expires - today).days if row.current else None
        row.state_label = licensing.STATE_LABELS.get(row.last_license_state, row.last_license_state).lower()
        row.silent = bool(row.token_hash and (not row.last_report_at or timezone.now() - row.last_report_at > timedelta(days=3)))
    return render(request, 'central_list.html', {'rows': rows, 'form': form})


@login_required
@never_cache
@require_http_methods(['GET', 'POST'])
def installation_detail(request, pk):
    from .models import Installation
    if not enabled():
        raise Http404
    if not _allowed(request):
        return HttpResponseForbidden('Solo quien opera la plataforma.')
    item = get_object_or_404(Installation, pk=pk)
    license_form = LicenseForm(initial={'expires': date.today() + timedelta(days=365), 'modules': list(licensing.MODULES)})
    command = ''
    try:
        key = vendor_key()
        key_error = ''
    except ValueError as exc:
        key, key_error = None, str(exc)
    if request.method == 'POST':
        action = request.POST.get('action', '')
        if action == 'token':
            token = secrets.token_urlsafe(32)
            item.token_hash, item.token_created_at = token_hash(token), timezone.now()
            item.save(update_fields=['token_hash', 'token_created_at'])
            request.session[TOKEN_ONCE] = token
            audit('central.token', item, {'status': 'created'})
            return redirect('central_detail', pk=item.pk)
        if action in ('sign', 'command'):
            license_form = LicenseForm(request.POST)
            if license_form.is_valid():
                data = license_form.cleaned_data
                if data['bind'] and not item.installation_id:
                    license_form.add_error('bind', 'Aún no se conoce su identificador: quítalo o espera a su primer informe.')
                elif action == 'command' or key is None:
                    command = _command(item, data)
                else:
                    payload = {'licensee': item.licensee, 'issued': date.today().isoformat(),
                               'expires': data['expires'].isoformat(), 'modules': sorted(data['modules'] or licensing.MODULES),
                               'max_clients': data['max_clients'], 'max_tenants': data['max_tenants'],
                               'grace_days': data['grace_days'], 'id': str(uuid.uuid4())}
                    if data['bind']:
                        payload['installation'] = str(item.installation_id)
                    issued = _store(item, licensing.sign(payload, key), payload, request.user)
                    audit('central.license_signed', item, {'status': 'signed', 'count': len(payload['modules'])})
                    messages.success(request, f'Licencia firmada hasta el {issued.expires:%d/%m/%Y}. La instalación la recibe '
                                              'en su próximo informe; también puedes descargarla y enviársela.')
                    return redirect('central_detail', pk=item.pk)
        elif action == 'register':
            text = request.POST.get('license', '').strip()
            try:
                payload = licensing.verify(text, item.installation_id)
            except licensing.LicenseError as exc:
                messages.error(request, f'No se ha registrado: {exc}')
            else:
                from .models import IssuedLicense
                if IssuedLicense.objects.filter(license_id=str(payload.get('id', ''))).exists():
                    messages.error(request, 'Esa licencia ya está registrada.')
                else:
                    _store(item, text, payload, request.user)
                    audit('central.license_registered', item, {'status': 'registered'})
                    messages.success(request, 'Licencia registrada.')
            return redirect('central_detail', pk=item.pk)
        elif action in ('activate', 'deactivate'):
            item.active = action == 'activate'
            item.save(update_fields=['active'])
            audit('central.installation_' + action, item, {'status': action})
            return redirect('central_detail', pk=item.pk)
        else:
            return HttpResponseForbidden('Acción no válida.')
    item.state_label = licensing.STATE_LABELS.get(item.last_license_state, item.last_license_state).lower()
    return render(request, 'central_detail.html', {
        'item': item, 'licenses': item.licenses.all()[:20], 'license_form': license_form, 'command': command,
        'can_sign': key is not None, 'key_error': key_error,
        'token': request.session.pop(TOKEN_ONCE, None) if request.method == 'GET' else None})


@login_required
@never_cache
def license_download(request, pk, license_pk):
    from django.http import HttpResponse
    from .models import IssuedLicense
    if not enabled():
        raise Http404
    if not _allowed(request):
        return HttpResponseForbidden('Solo quien opera la plataforma.')
    issued = get_object_or_404(IssuedLicense, pk=license_pk, installation_id=pk)
    response = HttpResponse(issued.license_text, content_type='text/plain; charset=utf-8')
    response['Content-Disposition'] = f'attachment; filename="licencia-{issued.expires:%Y%m%d}-{issued.license_id[:8]}.txt"'
    return response


@csrf_exempt
@require_POST
def report(request):
    """Informe diario de una instalación. Sin token válido, 401; con datos fuera de formato, 400."""
    from .models import Installation
    from .security import failed_attempt, throttled
    if not enabled():
        raise Http404
    if throttled(request, 'central-report', limit=20):
        return JsonResponse({'error': 'demasiados intentos'}, status=429)
    header = request.headers.get('Authorization', '')
    token = header[7:].strip() if header.startswith('Bearer ') else ''
    item = Installation.objects.filter(token_hash=token_hash(token), active=True).first() if 20 <= len(token) <= 200 else None
    if item is None:
        failed_attempt(request, 'central-report')
        return JsonResponse({'error': 'token no válido'}, status=401)
    if len(request.body) > MAX_REPORT:
        return JsonResponse({'error': 'informe demasiado grande'}, status=413)
    try:
        data = json.loads(request.body)
        installation_id = uuid.UUID(str(data['installation_id']))
        version = str(data.get('version', ''))[:20]
        state = str(data.get('license_state', ''))[:20]
        license_id = str(data.get('license_id', ''))[:40]
        counts = {k: int(data.get('counts', {}).get(k, 0)) for k in ('clients', 'tenants', 'staff')}
        assert re.fullmatch(r'[0-9.]{0,20}', version) and re.fullmatch(r'[a-z]{0,20}', state)
        assert all(0 <= v < 10 ** 7 for v in counts.values())
    except (ValueError, KeyError, TypeError, AttributeError, AssertionError):
        return JsonResponse({'error': 'informe no válido'}, status=400)
    if item.installation_id and item.installation_id != installation_id:
        return JsonResponse({'error': 'el token es de otra instalación'}, status=409)
    if Installation.objects.exclude(pk=item.pk).filter(installation_id=installation_id).exists():
        return JsonResponse({'error': 'identificador ya registrado en otra instalación'}, status=409)
    item.installation_id = installation_id
    item.last_report_at, item.last_version, item.last_license_state = timezone.now(), version, state
    item.last_license_id, item.last_counts = license_id, counts
    item.save(update_fields=['installation_id', 'last_report_at', 'last_version', 'last_license_state', 'last_license_id',
                             'last_counts'])
    latest = item.licenses.first()
    answer = {'ok': True}
    if latest is not None and latest.license_id != license_id:
        answer['license'] = latest.license_text
    return JsonResponse(answer)
