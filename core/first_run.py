"""Asistente de primer arranque: primer administrador y marca de una instalación nueva.

Una instalación nueva no tiene ningún usuario. El instalador (deploy/install.sh) genera un código de un solo uso, lo
deja en /etc/soc-portal/setup-token (solo root) y guarda su huella SHA-256 en el entorno del portal
(`SOC_PORTAL_SETUP_TOKEN_HASH`). Con ese código, «/primer-arranque/» crea:
- el primer administrador (superusuario y gestor de todos los clientes de la empresa plataforma), que configura su MFA
  al entrar por primera vez;
- el nombre de la empresa plataforma y su marca (nombre, nombre corto, servicio y correo de soporte).

La página solo existe mientras no haya ningún usuario y el entorno tenga la huella: después devuelve 404, aunque
alguien conserve el código. Sin el código no se puede crear la cuenta, así que publicar el portal antes de terminar el
asistente no permite que otro se adueñe de la instalación. Los intentos fallidos se limitan como el login.
"""
import hashlib
import hmac
import re

from django import forms
from django.conf import settings
from django.contrib import messages
from django.contrib.auth import get_user_model, password_validation
from django.contrib.auth.decorators import login_required
from django.db import transaction
from django.http import Http404
from django.shortcuts import redirect, render
from django.views.decorators.cache import never_cache
from django.views.decorators.debug import sensitive_post_parameters
from django.views.decorators.http import require_http_methods

_done = {'value': False}
COLOR = re.compile(r'^#[0-9A-Fa-f]{6}$')


def token_hash():
    value = str(getattr(settings, 'SOC_SETUP_TOKEN_HASH', '') or '').strip().lower()
    return value if re.fullmatch(r'[0-9a-f]{64}', value) else ''


def pending():
    """True mientras la instalación no tenga ningún usuario y el instalador haya dejado el código."""
    if _done['value'] or not token_hash():
        return False
    if get_user_model().objects.exists():
        _done['value'] = True
        return False
    return True


def valid_token(raw):
    expected = token_hash()
    given = hashlib.sha256((raw or '').strip().encode()).hexdigest()
    return bool(expected) and hmac.compare_digest(given, expected)


class SetupForm(forms.Form):
    token = forms.CharField(label='Código de primer arranque', max_length=200,
                            help_text='En el servidor: sudo cat /etc/soc-portal/setup-token',
                            widget=forms.PasswordInput(attrs={'autocomplete': 'off'}))
    company = forms.CharField(label='Nombre de la empresa', max_length=80)
    short_name = forms.CharField(label='Nombre corto', max_length=40, help_text='Aparece en frases como «el SOC de …».')
    product_name = forms.CharField(label='Nombre del servicio', max_length=60, initial='Centro SOC')
    support_email = forms.EmailField(label='Correo de soporte para los clientes')
    primary_color = forms.CharField(label='Color principal', max_length=7, initial='#1F4E79',
                                    widget=forms.TextInput(attrs={'type': 'color'}))
    time_zone = forms.ChoiceField(label='Zona horaria', required=False)
    username = forms.CharField(label='Usuario del administrador', max_length=150)
    email = forms.EmailField(label='Correo del administrador', help_text='Se entra al portal con este correo.')
    password1 = forms.CharField(label='Contraseña', widget=forms.PasswordInput(attrs={'autocomplete': 'new-password'}))
    password2 = forms.CharField(label='Repite la contraseña', widget=forms.PasswordInput(attrs={'autocomplete': 'new-password'}))

    def __init__(self, *args, **kwargs):
        from . import regional
        super().__init__(*args, **kwargs)
        self.fields['time_zone'].choices = regional.zone_choices(regional.default_zone())
        self.fields['time_zone'].initial = regional.default_zone()
        for field in self.fields.values():
            field.widget.attrs.setdefault('class', 'input')

    def clean_username(self):
        value = self.cleaned_data['username'].strip()
        if not re.fullmatch(r'[\w.@+-]{3,150}', value):
            raise forms.ValidationError('Entre 3 y 150 letras, números o . @ + - _')
        return value

    def clean_primary_color(self):
        value = self.cleaned_data['primary_color'].strip()
        if not COLOR.match(value):
            raise forms.ValidationError('Color en formato #RRGGBB.')
        return value.upper()

    def clean(self):
        data = super().clean()
        for field in ('company', 'short_name', 'product_name'):
            if any(c in (data.get(field) or '') for c in '<>{}'):
                self.add_error(field, 'Sin los caracteres < > { }.')
        if data.get('password1') and data.get('password1') != data.get('password2'):
            self.add_error('password2', 'Las contraseñas no coinciden.')
        elif data.get('password1'):
            user = get_user_model()(username=data.get('username', ''), email=data.get('email', ''))
            try:
                password_validation.validate_password(data['password1'], user)
            except forms.ValidationError as exc:
                self.add_error('password1', exc)
        return data


def _slug(name):
    from django.utils.text import slugify
    return (slugify(name) or 'plataforma')[:40]


@never_cache
@sensitive_post_parameters('token', 'password1', 'password2')
@require_http_methods(['GET', 'POST'])
def setup(request):
    from .security import audit, failed_attempt, throttled
    if not pending():
        raise Http404
    form = SetupForm(request.POST or None)
    if request.method == 'POST':
        if throttled(request, 'first-run', limit=8):
            form.add_error(None, 'Demasiados intentos. Espera 15 minutos.')
        elif form.is_valid():
            if not valid_token(form.cleaned_data['token']):
                failed_attempt(request, 'first-run')
                form.add_error('token', 'El código no es correcto.')
            else:
                user = _create(form.cleaned_data)
                if user is None:
                    raise Http404  # otra petición terminó el asistente a la vez
                audit('setup.completed', user, {'fields': ['company', 'brand', 'admin']}, user=user)
                messages.success(request, 'Instalación preparada. Entra con tu correo y configura el MFA: se pide al '
                                          'entrar por primera vez. Después, sigue «Administración › Primeros pasos».')
                return redirect('login')
    return render(request, 'first_run.html', {'form': form})


def _create(data):
    from . import branding
    from .models import CompanySettings, StaffAccess, Tenant, WorkerState
    User = get_user_model()
    with transaction.atomic():
        WorkerState.reserve('first-run')  # escritor reservado antes de comprobar (SQLite)
        if User.objects.exists():
            return None
        user = User.objects.create_superuser(data['username'], email=data['email'], password=data['password1'])
        platform = Tenant.objects.filter(is_platform=True).first()
        if platform is not None:
            platform.name = data['company']
            if not Tenant.objects.exclude(pk=platform.pk).filter(slug=_slug(data['company'])).exists():
                platform.slug = _slug(data['company'])
            from .regional import default_zone, valid_zone
            zone = data.get('time_zone') or ''
            platform.time_zone = zone if valid_zone(zone) and zone != default_zone() else ''
            platform.save(update_fields=['name', 'slug', 'time_zone'])
        StaffAccess.objects.create(user=user, role='manager', all_clients=True, tenant=platform)
        from django.contrib.auth.models import Group
        group = Group.objects.filter(name='SOC Administrador').first()
        if group is not None:
            user.groups.add(group)
        row = (CompanySettings.objects.filter(tenant=platform).first() or CompanySettings(tenant=platform))
        row.name, row.short_name, row.product_name = data['company'], data['short_name'], data['product_name']
        row.support_email, row.primary_color, row.updated_by = data['support_email'], data['primary_color'], user
        row.save()
    branding.invalidate()
    _done['value'] = True
    return user


# --- «Administración › Primeros pasos» (plataforma) --------------------------------------------------------------

def _items(request):
    """Lista de comprobación de la instalación: (clave, título, hecho, explicación, enlace). Solo lee estado."""
    import os
    from pathlib import Path
    from django.urls import reverse
    from urllib.parse import urlsplit
    from django.http.request import validate_host
    from . import integration_settings, tenancy
    from .audit_anchor import recipient
    from .models import BackupRun, Client, CompanySettings, Device, MfaProfile, RecoverySettings
    origin = str(getattr(settings, 'SOC_PUBLIC_ORIGIN', '') or '')
    host = urlsplit(origin).hostname or ''
    mail = tenancy.mail_config(None)
    recovery = RecoverySettings.objects.filter(pk=1).first()
    reader = Path(os.environ.get('SOC_INDEXER_READER_FILE', '/etc/soc-portal/indexer-reader.json'))
    from .antivirus import socket_path
    return [
        ('mfa', 'MFA de tu cuenta', MfaProfile.objects.filter(user=request.user, enabled=True).exists(),
         'Cada cuenta del SOC entra con contraseña y código de la aplicación de autenticación.', reverse('mfa_setup')),
        ('marca', 'Marca de la empresa', CompanySettings.objects.filter(tenant=tenancy.platform()).exists()
         or CompanySettings.objects.filter(tenant__isnull=True).exists(),
         'Nombre, logos, color y soporte en el panel, los informes y los correos.', reverse('company_settings')),
        ('origen', 'Dirección pública del portal', bool(host) and validate_host(host, settings.ALLOWED_HOSTS),
         f'SOC_PUBLIC_ORIGIN es {origin or "(vacío)"}: debe ser el nombre con el que se entra y estar en '
         'SOC_PORTAL_ALLOWED_HOSTS. Se cambia en /etc/soc-portal/portal.env.', ''),
        ('correo', 'Correo del SOC (SendGrid) probado', bool(mail and mail.enabled and mail.last_test_ok),
         'Informes, avisos e invitaciones. Remitente verificado y prueba aceptada.', reverse('mail_settings')),
        ('informes', 'URL pública de informes comprobada', bool(mail and mail.public_reports_url and mail.public_reports_verified),
         'Los clientes abren sus informes por enlace firmado.', reverse('mail_settings')),
        ('wazuh', 'Lectura del indexador de Wazuh', reader.exists(),
         'Usuario de solo lectura del portal (deploy/wazuh/crear_lector_indexador.sh).', ''),
        ('copias', 'Copias de seguridad verificadas', bool(recovery and recovery.enabled)
         and BackupRun.objects.filter(status__in=('verified', 'local_verified')).exists(),
         'Destino externo configurado y una copia comprobada.', reverse('recovery')),
        ('ancla', 'Ancla diaria de la auditoría', bool(recipient()),
         'Un buzón fuera del SOC recibe cada día la huella de la auditoría.', reverse('company_settings') + '#integraciones'),
        ('monitor', 'Monitor exterior', bool(integration_settings.value('SOC_PORTAL_HEARTBEAT_URL', tenant=None)),
         'Un servicio externo avisa si el SOC deja de responder.', reverse('company_settings') + '#integraciones'),
        ('antivirus', 'Antivirus de adjuntos (ClamAV)', Path(socket_path()).exists(),
         'Analiza lo que suben los clientes (deploy/configurar_antivirus.sh).', ''),
        ('cliente', 'Primer cliente con su firewall', Client.objects.exists() and Device.objects.exists(),
         'Alta del cliente, su sede y su firewall con la guía de conexión.', reverse('client_new')),
    ]


@login_required
@never_cache
def checklist(request):
    from django.http import HttpResponseForbidden
    from .tenancy import platform_access
    if not platform_access(request.user):
        return HttpResponseForbidden('Solo quien opera la plataforma.')
    items = [{'key': k, 'title': t, 'done': d, 'text': x, 'url': u} for k, t, d, x, u in _items(request)]
    return render(request, 'setup_checklist.html', {'items': items, 'done': sum(1 for i in items if i['done'])})
