"""Página «Administración › Licencia» (quien opera la plataforma): estado, identificador y subida de la licencia."""
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.http import HttpResponseForbidden
from django.shortcuts import redirect, render
from django.utils import timezone
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_http_methods

from . import licensing
from .central_client import status as central_status
from .security import audit


@login_required
@never_cache
@require_http_methods(['GET', 'POST'])
def license_view(request):
    from .models import Client, LicenseState, Tenant
    from .tenancy import platform_access
    if not platform_access(request.user) or not request.user.has_perm('core.manage_security'):
        return HttpResponseForbidden('Solo quien opera la plataforma.')
    row = LicenseState.objects.get_or_create(pk=1)[0]
    if request.method == 'POST':
        text = request.POST.get('license', '').strip()
        try:
            payload = licensing.verify(text, row.installation_id)
        except licensing.LicenseError as exc:
            messages.error(request, f'No se ha guardado: {exc}')
            audit('license.rejected', row, {'status': 'rejected'})
            return redirect('license')
        row.license_text, row.uploaded_at, row.uploaded_by = text, timezone.now(), request.user
        row.save()
        licensing.invalidate()
        audit('license.updated', row, {'status': 'saved', 'count': len(payload.get('modules') or [])})
        messages.success(request, f'Licencia de {payload.get("licensee", "")} guardada, válida hasta el '
                                  f'{payload["expires"][8:10]}/{payload["expires"][5:7]}/{payload["expires"][:4]}.')
        return redirect('license')
    info = licensing.status()
    usage = {'clients': Client._base_manager.filter(active=True).count(),
             'tenants': Tenant.objects.filter(is_platform=False, active=True).count()}
    modules = [{'key': k, 'label': v, 'on': k in info.modules} for k, v in licensing.MODULES.items()]
    return render(request, 'license.html', {'info': info, 'label': licensing.STATE_LABELS[info.state], 'usage': usage,
                                            'modules': modules, 'row': row,
                                            'has_keys': bool(licensing.public_keys()), 'central': central_status()})
