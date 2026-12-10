"""Página «Administración › Empresas» (quien opera la plataforma): alta, activación, dominio propio, correo de
operaciones y resumen de cada empresa. La marca, las claves y los canales los configura cada empresa en sus ajustes."""
from django import forms
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.db.models import Count, Q
from django.http import HttpResponseForbidden
from django.shortcuts import redirect, render
from django.views.decorators.cache import never_cache

from .models import Tenant
from .request_values import posted_id
from .security import audit
from .tenancy import platform_access


class TenantForm(forms.ModelForm):
    class Meta:
        model = Tenant
        fields = ['name', 'slug']
        widgets = {'name': forms.TextInput(attrs={'class': 'input'}), 'slug': forms.TextInput(attrs={'class': 'input'})}
        help_texts = {'slug': 'Minúsculas, números y guiones; no se puede cambiar después.'}


class TenantSettingsForm(forms.ModelForm):
    class Meta:
        model = Tenant
        fields = ['public_origin', 'operational_email', 'max_clients', 'max_staff']
        widgets = {'public_origin': forms.URLInput(attrs={'class': 'input', 'placeholder': 'https://soc.empresa.es'}),
                   'operational_email': forms.EmailInput(attrs={'class': 'input'}),
                   'max_clients': forms.NumberInput(attrs={'class': 'input', 'min': 0}),
                   'max_staff': forms.NumberInput(attrs={'class': 'input', 'min': 0})}

    module_list = forms.MultipleChoiceField(label='Módulos', required=False, widget=forms.CheckboxSelectMultiple)

    def __init__(self, *args, **kwargs):
        from .licensing import MODULES, status
        super().__init__(*args, **kwargs)
        for name in ('max_clients', 'max_staff'):
            self.fields[name].required = False  # la plataforma no tiene cuotas; vacío es sin límite
        licensed = status().modules
        self.fields['module_list'].choices = [(k, MODULES[k]) for k in licensed]
        chosen = self.instance.modules
        self.fields['module_list'].initial = list(licensed) if chosen is None else [m for m in chosen if m in licensed]

    def clean_max_clients(self):
        return 0 if self.instance.is_platform else (self.cleaned_data.get('max_clients') or 0)

    def clean_max_staff(self):
        return 0 if self.instance.is_platform else (self.cleaned_data.get('max_staff') or 0)

    def clean_public_origin(self):
        from urllib.parse import urlsplit
        from django.conf import settings
        from .report_sharing import validate_public_url
        value = (self.cleaned_data.get('public_origin') or '').strip()
        if not value:
            return ''
        try:
            value = validate_public_url(value)
        except ValueError as exc:
            raise forms.ValidationError(str(exc)) from None
        host = urlsplit(value).hostname
        installation = urlsplit(getattr(settings, 'SOC_PUBLIC_ORIGIN', '') or '').hostname
        if host == installation:
            raise forms.ValidationError('Es el dominio de la instalación: déjalo vacío para usarlo.')
        others = Tenant.objects.exclude(pk=self.instance.pk).exclude(public_origin='').values_list('public_origin', flat=True)
        if any((urlsplit(other).hostname or '').lower() == host for other in others):
            raise forms.ValidationError('Otra empresa ya usa ese dominio.')
        return value


def host_allowed(origin):
    """Si el dominio está en ALLOWED_HOSTS (si no, Django rechaza las peticiones que lleguen a él)."""
    from urllib.parse import urlsplit
    from django.conf import settings
    from django.http.request import validate_host
    host = urlsplit(origin).hostname or ''
    return bool(host) and validate_host(host, settings.ALLOWED_HOSTS)


@login_required
@never_cache
def tenants(request):
    if not platform_access(request.user) or not request.user.has_perm('core.manage_security'):
        return HttpResponseForbidden('Solo quien opera la plataforma gestiona las empresas.')
    form = TenantForm()
    if request.method == 'POST':
        action = request.POST.get('action', '')
        if action == 'create':
            form = TenantForm(request.POST)
            from .licensing import limit_error
            blocked = limit_error('tenants')
            if blocked:
                form.add_error(None, blocked)
            if not blocked and form.is_valid():
                tenant = form.save()
                audit('tenant.created', tenant, {'fields': ['name', 'slug']})
                messages.success(request, f'Empresa {tenant.name} creada. Crea ahora su primer administrador en «Usuarios y '
                                          'permisos» eligiendo esta empresa: él dará de alta sus clientes y su equipo.')
                return redirect('tenants')
        elif action == 'settings':
            tenant = Tenant.objects.filter(pk=posted_id(request, 'tenant')).first()
            if tenant is None:
                return HttpResponseForbidden('Empresa no válida.')
            edit = TenantSettingsForm(request.POST, instance=tenant, prefix=f't{tenant.pk}')
            if edit.is_valid():
                changed = [f for f in edit.changed_data if f != 'module_list']
                if not tenant.is_platform and request.POST.get(f't{tenant.pk}-modules_sent') == '1':
                    from .licensing import status
                    chosen = sorted(edit.cleaned_data['module_list'])
                    value = None if set(chosen) >= set(status().modules) else chosen  # todos: los que traiga la licencia
                    if value != tenant.modules:
                        tenant.modules = value
                        changed.append('modules')
                edit.save()
                from . import branding
                branding.invalidate()
                audit('tenant.settings', tenant, {'fields': changed})
                note = ''
                if tenant.public_origin and not host_allowed(tenant.public_origin):
                    note = (' Falta añadir su dominio a SOC_PORTAL_ALLOWED_HOSTS y al proxy (con su certificado) para que '
                            'responda; hasta entonces no lo uses en enlaces.')
                messages.success(request, f'{tenant.name}: guardado.{note}')
            else:
                for field, errors in edit.errors.items():
                    for error in errors:
                        messages.error(request, f'{tenant.name}: {error}')
            return redirect('tenants')
        elif action in ('activate', 'deactivate'):
            tenant = Tenant.objects.filter(pk=posted_id(request, 'tenant')).first()
            if tenant is None or tenant.is_platform:
                return HttpResponseForbidden('La empresa plataforma no se puede desactivar.')
            if action == 'activate' and not tenant.active:
                from .licensing import limit_error
                blocked = limit_error('tenants')
                if blocked:
                    messages.error(request, blocked)
                    return redirect('tenants')
            tenant.active = action == 'activate'
            tenant.save(update_fields=['active'])
            audit('tenant.' + action, tenant, {'status': action})
            messages.success(request, f'{tenant.name}: {"activada" if tenant.active else "desactivada; sus usuarios ya no pueden entrar"}.')
            return redirect('tenants')
        else:
            return HttpResponseForbidden('Acción no válida.')
    rows = Tenant.objects.annotate(
        client_count=Count('clients', distinct=True),
        active_clients=Count('clients', filter=Q(clients__active=True), distinct=True),
        staff_count=Count('staff', filter=~Q(staff__role='customer') & Q(staff__user__is_active=True), distinct=True),
        portal_count=Count('staff', filter=Q(staff__role='customer'), distinct=True))
    rows = list(rows)
    for row in rows:
        row.settings_form = TenantSettingsForm(instance=row, prefix=f't{row.pk}')
        row.host_ok = not row.public_origin or host_allowed(row.public_origin)
    return render(request, 'tenants.html', {'rows': rows, 'form': form})
