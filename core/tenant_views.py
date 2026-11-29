"""Página «Administración › Empresas» (quien opera la plataforma): alta, activación y resumen de cada empresa."""
from django import forms
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.db.models import Count, Q
from django.http import HttpResponseForbidden
from django.shortcuts import redirect, render
from django.views.decorators.cache import never_cache

from .models import Tenant
from .security import audit
from .tenancy import platform_access


class TenantForm(forms.ModelForm):
    class Meta:
        model = Tenant
        fields = ['name', 'slug']
        widgets = {'name': forms.TextInput(attrs={'class': 'input'}), 'slug': forms.TextInput(attrs={'class': 'input'})}
        help_texts = {'slug': 'Minúsculas, números y guiones; no se puede cambiar después.'}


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
            if form.is_valid():
                tenant = form.save()
                audit('tenant.created', tenant, {'fields': ['name', 'slug']})
                messages.success(request, f'Empresa {tenant.name} creada. Crea ahora su primer administrador en «Usuarios y '
                                          'permisos» eligiendo esta empresa: él dará de alta sus clientes y su equipo.')
                return redirect('tenants')
        elif action in ('activate', 'deactivate'):
            tenant = Tenant.objects.filter(pk=request.POST.get('tenant') or 0).first()
            if tenant is None or tenant.is_platform:
                return HttpResponseForbidden('La empresa plataforma no se puede desactivar.')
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
        staff_count=Count('staff', filter=~Q(staff__role='customer'), distinct=True),
        portal_count=Count('staff', filter=Q(staff__role='customer'), distinct=True))
    return render(request, 'tenants.html', {'rows': rows, 'form': form})
