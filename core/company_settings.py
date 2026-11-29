"""Página «Administración › Ajustes de la empresa»: marca y claves de los servicios externos.

Requiere acceso global, permiso de conexiones y MFA reciente (FRESH_MFA_VIEWS). Cada cambio queda en la auditoría con
los nombres de los campos, nunca con los valores de las claves. Las claves no se vuelven a mostrar: se ve si están en
el panel o en el entorno, cuándo y quién las cambió.
"""
from django import forms
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.http import HttpResponseForbidden
from django.shortcuts import redirect, render
from django.views.decorators.cache import never_cache

from . import branding, integration_settings
from .models import CompanySettings
from .security import audit


class BrandForm(forms.ModelForm):
    logo_dark_file = forms.FileField(label='Logo sobre fondo oscuro (menú y cabecera del portal)', required=False)
    logo_light_file = forms.FileField(label='Logo sobre fondo claro (informes, PDF y correos)', required=False)
    remove_dark = forms.BooleanField(label='Volver al logo de ib-red (fondo oscuro)', required=False)
    remove_light = forms.BooleanField(label='Volver al logo de ib-red (fondo claro)', required=False)

    class Meta:
        model = CompanySettings
        fields = ['name', 'short_name', 'product_name', 'support_email', 'support_phone', 'website', 'legal_footer',
                  'primary_color']
        widgets = {'primary_color': forms.TextInput(attrs={'type': 'color'})}

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        for field in self.fields.values():
            if not isinstance(field.widget, (forms.CheckboxInput, forms.ClearableFileInput, forms.FileInput)) and \
                    field.widget.attrs.get('type') != 'color':
                field.widget.attrs.setdefault('class', 'input')

    def clean_primary_color(self):
        value = self.cleaned_data['primary_color'].strip()
        if not branding.COLOR.match(value):
            raise forms.ValidationError('Color en formato #RRGGBB.')
        return value.upper()

    def _logo(self, name):
        upload = self.cleaned_data.get(name)
        if not upload:
            return None
        try:
            return branding.clean_logo(upload)
        except ValueError as exc:
            self.add_error(name, str(exc))
            return None

    def clean(self):
        data = super().clean()
        data['logo_dark_png'] = self._logo('logo_dark_file')
        data['logo_light_png'] = self._logo('logo_light_file')
        for field in ('name', 'short_name', 'product_name'):
            if any(c in (data.get(field) or '') for c in '<>{}'):
                self.add_error(field, 'Sin los caracteres < > { }.')
        return data


@login_required
@never_cache
def view(request):
    from .tenancy import platform_access
    if not platform_access(request.user) or not request.user.has_perm('core.manage_connections'):
        return HttpResponseForbidden('Requiere acceso global y permiso de conexiones.')
    row = CompanySettings.objects.filter(pk=1).first() or CompanySettings(pk=1)
    form = BrandForm(instance=row)
    if request.method == 'POST':
        action = request.POST.get('action', '')
        if action == 'brand':
            form = BrandForm(request.POST, request.FILES, instance=row)
            if form.is_valid():
                changed = list(form.changed_data)
                saved = form.save(commit=False)
                for kind in ('dark', 'light'):
                    if form.cleaned_data.get(f'logo_{kind}_png'):
                        setattr(saved, f'logo_{kind}', form.cleaned_data[f'logo_{kind}_png'])
                    elif form.cleaned_data.get(f'remove_{kind}'):
                        setattr(saved, f'logo_{kind}', None)
                saved.updated_by = request.user
                saved.save()
                branding.invalidate()
                audit('company.brand', None, {'fields': [f for f in changed if not f.startswith('remove_')]})
                messages.success(request, 'Marca guardada. Se aplica en el panel, el portal, los informes y los correos '
                                          '(en el resto de procesos, en menos de un minuto).')
                return redirect('company_settings')
        elif action in ('integration_save', 'integration_clear'):
            name = request.POST.get('name', '')
            if name not in integration_settings.SETTINGS:
                return HttpResponseForbidden('Ajuste no válido.')
            if action == 'integration_clear':
                if integration_settings.clear(name):
                    audit('company.integration', None, {'fields': [name], 'status': 'cleared'})
                messages.success(request, 'Quitado del panel: se usa el valor del entorno, si lo hay.')
                return redirect('company_settings')
            raw = request.POST.get('value', '')
            if not raw.strip():
                messages.error(request, 'Escribe el valor. Para volver al del entorno, usa «Quitar del panel».')
                return redirect('company_settings')
            try:
                integration_settings.save(name, raw, request.user)
            except ValueError as exc:
                messages.error(request, str(exc))
                return redirect('company_settings')
            except Exception:
                messages.error(request, 'No se puede cifrar: falta la clave de cifrado del correo (SOC_PORTAL_MAIL_KEY).')
                return redirect('company_settings')
            audit('company.integration', None, {'fields': [name], 'status': 'saved'})
            messages.success(request, f'{integration_settings.SETTINGS[name][0]}: guardado en el panel.')
            return redirect('company_settings')
        else:
            return HttpResponseForbidden('Acción no válida.')
    return render(request, 'company_settings.html', {'form': form, 'row': row, 'brand_now': branding.get(),
                                                     'groups': integration_settings.rows()})
