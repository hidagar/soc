"""Página «Administración › Actualizaciones» (quien opera la plataforma): versión instalada y la última publicada.

Solo informa y comprueba: instalar una versión es `sudo deploy/update.sh --paquete` en el servidor (nunca desde la web).
"""
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.http import HttpResponseForbidden
from django.shortcuts import redirect, render
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_http_methods

from . import updates
from .release import deployed_release


@login_required
@never_cache
@require_http_methods(['GET', 'POST'])
def updates_view(request):
    from .tenancy import platform_access
    if not platform_access(request.user):
        return HttpResponseForbidden('Solo quien opera la plataforma.')
    if request.method == 'POST':
        if not updates.status()['configured']:
            messages.error(request, 'Esta instalación no tiene configurada la dirección de versiones (SOC_PORTAL_UPDATE_URL).')
        else:
            updates.check(force=True)
            info = updates.status()
            if info['error']:
                messages.error(request, f'No se ha podido comprobar: {info["error"]}')
            else:
                messages.success(request, 'Comprobado.' + (f' Hay una versión nueva: {info["latest"]["version"]}.'
                                                           if info['newer'] else ' Tienes la última versión.'))
        return redirect('updates')
    info = updates.status()
    latest = info['latest']
    package = f'soc-{latest["version"]}' if latest else ''
    return render(request, 'updates.html', {'info': info, 'release': deployed_release(), 'package': package})
