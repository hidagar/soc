"""Páginas de VirusTotal: consulta bajo demanda y ajustes de la empresa (core/virustotal.py)."""
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.http import HttpResponseForbidden
from django.shortcuts import redirect, render
from django.utils import timezone
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_http_methods

from . import virustotal
from .security import audit
from .virustotal_models import VirusTotalLookup, VirusTotalSettings


@login_required
@never_cache
@require_http_methods(['GET', 'POST'])
def lookup_view(request):
    from .tenancy import active_tenant
    if not request.user.has_perm('core.manage_operations'):
        return HttpResponseForbidden('Permiso de operaciones requerido.')
    tenant = active_tenant.get()
    settings_row = virustotal.config(tenant)
    result, cached, query = None, False, request.GET.get('q', '')[:500]
    if request.method == 'POST':
        query = request.POST.get('q', '')[:500]
        try:
            result, cached = virustotal.lookup(tenant, query, request.user, refresh=bool(request.POST.get('refresh')))
        except virustotal.VirusTotalError as exc:
            messages.error(request, str(exc))
    rows = list(VirusTotalLookup.objects.filter(tenant=tenant).select_related('looked_up_by')[:30])  # solo su empresa
    for row in rows + ([result] if result else []):
        row.tone, row.verdict = virustotal.verdict(row)
    return render(request, 'virustotal.html', {
        'ready': virustotal.ready(settings_row), 'settings': settings_row, 'result': result, 'cached': cached, 'query': query,
        'rows': rows, 'used': virustotal.used_today(tenant) if settings_row else 0, 'note': virustotal.NOTE})


@login_required
@never_cache
@require_http_methods(['GET', 'POST'])
def settings_view(request):
    from .chat_alerts import encrypt_target
    from .tenancy import active_tenant, tenant_wide
    if not (tenant_wide(request.user) and request.user.has_perm('core.manage_connections')):
        return HttpResponseForbidden('Requiere acceso a todos los clientes de la empresa y permiso de conexiones.')
    tenant = active_tenant.get()
    row = virustotal.config(tenant) or VirusTotalSettings(tenant=tenant)
    if request.method == 'POST':
        def number(name, low, high, default):
            value = request.POST.get(name, '')
            return min(max(int(value), low), high) if value.isdigit() else default
        new_key = request.POST.get('key', '').strip()
        if new_key:
            if len(new_key) < 32 or not new_key.isalnum():
                messages.error(request, 'La clave de VirusTotal son 64 caracteres hexadecimales.')
                return redirect('virustotal_settings')
            row.encrypted_key = encrypt_target(new_key)
        elif request.POST.get('clear_key'):
            row.encrypted_key = ''
        commercial = bool(request.POST.get('commercial'))
        if commercial and not row.commercial_confirmed_at:
            row.commercial_confirmed_at, row.commercial_confirmed_by = timezone.now(), request.user
        elif not commercial:
            row.commercial_confirmed_at, row.commercial_confirmed_by = None, None
        row.enabled = bool(request.POST.get('enabled'))
        if row.enabled and not (row.encrypted_key and row.commercial_confirmed_at):
            row.enabled = False
            messages.error(request, 'Para activarlo hace falta la clave y confirmar que es de una licencia comercial.')
        row.daily_limit = number('daily_limit', 10, 20000, 200)
        row.cache_days = number('cache_days', 1, 30, 7)
        row.updated_by = request.user
        row.save()
        audit('virustotal.settings', None, {'active': row.enabled, 'fields': ['key'] if new_key else []})
        messages.success(request, 'Guardado.')
        return redirect('virustotal_settings')
    return render(request, 'virustotal_settings.html', {'row': row, 'used': virustotal.used_today(tenant) if row.pk else 0})
