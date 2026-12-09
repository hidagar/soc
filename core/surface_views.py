"""Páginas de la superficie de ataque externa: la del cliente en el SOC, la lista y el portal (core/surface.py)."""
from datetime import date

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.http import Http404, HttpResponseForbidden
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from . import surface
from .models import Client
from .security import audit
from .surface_models import SurfaceAuthorization, SurfaceFinding, SurfaceRun, SurfaceSettings, SurfaceTarget


def _allowed(request):
    return request.user.has_perm('core.manage_operations')


@login_required
@never_cache
@require_http_methods(['GET', 'POST'])
def surface_view(request, pk):
    if not _allowed(request):
        return HttpResponseForbidden('Permiso de operaciones requerido.')
    client = get_object_or_404(Client, pk=pk)
    settings_row = SurfaceSettings.objects.filter(client=client).first()
    if request.method == 'POST':
        action = request.POST.get('action', '')
        if action == 'settings':
            frequency = int(request.POST.get('frequency_days', '7')) if request.POST.get('frequency_days', '') in ('7', '30') else 7
            row, _ = SurfaceSettings.objects.update_or_create(client=client, defaults={
                'active': bool(request.POST.get('active')), 'frequency_days': frequency, 'updated_by': request.user})
            audit('surface.settings', client, {'active': row.active})
            messages.success(request, 'Guardado.')
        elif action == 'add':
            added, errors = surface.add_targets(client, request.POST.get('targets', ''), request.POST.get('label', '').strip(), request.user)
            if added:
                audit('surface.targets', client, {'count': len(added)})
                messages.success(request, f'{len(added)} añadido{"s" if len(added) != 1 else ""}. No se revisan hasta que el cliente los autorice.')
            for error in errors[:10]:
                messages.error(request, error)
        elif action == 'remove':
            SurfaceTarget.objects.filter(client=client, pk=int(request.POST.get('target', '0') or 0)).delete()
            audit('surface.targets', client, {'count': -1})
            messages.success(request, 'Quitado: deja de revisarse.')
        elif action == 'written':
            name = request.POST.get('name', '').strip()
            reference = request.POST.get('reference', '').strip()
            try:
                until = date.fromisoformat(request.POST.get('valid_until', '')) if request.POST.get('valid_until') else None
            except ValueError:
                until = None
            if not name or not reference:
                messages.error(request, 'Indica quién autoriza y el documento o correo donde consta.')
            elif until and until <= timezone.localdate():
                messages.error(request, 'La autorización tiene que estar vigente.')
            else:
                try:
                    row = surface.authorize(client, name, request.POST.get('role', '').strip(), 'written', reference=reference,
                                            valid_until=until, recorded_by=request.user)
                    messages.success(request, f'Autorización registrada hasta el {row.valid_until:%d/%m/%Y}.')
                except surface.SurfaceError as exc:
                    messages.error(request, str(exc))
        elif action == 'revoke':
            row = get_object_or_404(SurfaceAuthorization, client=client, pk=int(request.POST.get('authorization', '0') or 0))
            surface.revoke(row, request.user)
            messages.success(request, 'Autorización retirada: esos objetivos dejan de revisarse.')
        elif action == 'run':
            if not surface.authorized(client):
                messages.error(request, 'No hay nada autorizado que revisar.')
            else:
                SurfaceSettings.objects.update_or_create(client=client, defaults={'requested_at': timezone.now()})
                audit('surface.run', client)
                messages.success(request, 'Revisión pedida: empieza en los próximos 15 minutos.')
        elif action == 'reviewed':
            SurfaceFinding.objects.filter(client=client, pk=int(request.POST.get('finding', '0') or 0)).update(
                review='reviewed', reviewed_by=request.user, reviewed_at=timezone.now())
        else:
            return HttpResponseForbidden('Acción no válida.')
        return redirect('surface', pk=client.pk)
    return render(request, 'surface.html', {
        'client': client, 'settings': settings_row, 'targets': surface.target_rows(client), **surface.summary(client),
        'authorizations': list(SurfaceAuthorization.objects.filter(client=client)[:20]),
        'runs': list(SurfaceRun.objects.filter(client=client)[:10]), 'today': timezone.localdate(),
        'limits': {'ips': surface.MAX_IPS, 'domains': surface.MAX_DOMAINS, 'months': surface.AUTH_MONTHS},
        'ports': [(port, label) for port, (label, _severity, _advice) in surface.PORTS.items()],
    })


@login_required
@never_cache
@require_GET
def surface_list(request):
    if not _allowed(request):
        return HttpResponseForbidden('Permiso de operaciones requerido.')
    severity = request.GET.get('gravedad', '')
    rows = SurfaceFinding.objects.filter(resolved_at__isnull=True).exclude(severity='info').select_related('client')
    if severity in ('high', 'medium', 'low'):
        rows = rows.filter(severity=severity)
    clients = []
    for settings_row in SurfaceSettings.objects.select_related('client').filter(client__active=True):
        settings_row.authorized = len(surface.authorized(settings_row.client))
        settings_row.targets = SurfaceTarget.objects.filter(client=settings_row.client).count()
        clients.append(settings_row)
    return render(request, 'surface_list.html', {'findings': rows.order_by('severity', 'client__name', 'target')[:300],
                                                 'severity': severity, 'clients': clients})


# --- Portal del cliente ------------------------------------------------------------------------

@login_required
@never_cache
@require_GET
def customer_view(request):
    from .service_development import customer_client
    client = customer_client(request)
    if not surface.portal_enabled(client):
        raise Http404
    return render(request, 'customer_surface.html', surface.customer_context(client))


@login_required
@require_POST
def customer_authorize(request):
    """Autorizar la revisión desde fuera. Exige MFA reciente (middleware) y deja quién, cuándo y qué lista."""
    from .service_development import customer_client
    client = customer_client(request)
    if not surface.portal_enabled(client):
        raise Http404
    name = request.POST.get('name', '').strip()
    if not name or not request.POST.get('confirm'):
        messages.error(request, 'Indicad vuestro nombre y marcad la casilla de autorización.')
        return redirect('customer_surface')
    row = surface.authorize(client, name, request.POST.get('role', '').strip(), 'portal', user=request.user)
    messages.success(request, f'Gracias. Autorizada la revisión hasta el {row.valid_until:%d/%m/%Y}; podéis retirarla cuando queráis.')
    return redirect('customer_surface')


@login_required
@require_POST
def customer_revoke(request, pk):
    """Retirar una autorización: detener es seguro, así que no espera a un MFA reciente."""
    from .service_development import customer_client
    client = customer_client(request)
    row = get_object_or_404(SurfaceAuthorization, client=client, pk=pk, revoked_at__isnull=True)
    surface.revoke(row, request.user)
    messages.success(request, 'Autorización retirada: el SOC deja de revisar esas direcciones.')
    return redirect('customer_surface')


@login_required
@never_cache
@require_GET
def customer_preview(request, pk):
    from .customer_preview import _render, preview_client
    client = preview_client(request, pk, 'superficie')
    if not surface.portal_enabled(client):
        raise Http404
    return _render(request, 'customer_surface.html', surface.customer_context(client, preview=True))
