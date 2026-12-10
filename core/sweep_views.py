"""Páginas del barrido de indicadores: hallazgos e indicadores a mano, y la MISP de cada empresa."""
from django import forms
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.http import HttpResponseForbidden
from django.shortcuts import redirect, render
from django.utils import timezone
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_http_methods

from . import ioc_sweep, misp
from .models import Client, Incident, IncidentUpdate, MispSource, SweepHit, SweepIndicator
from .request_values import posted_id
from .security import audit

SOURCE_LABELS = {'qfeeds': 'Q-Feeds', 'misp': 'MISP', 'manual': 'Añadido a mano'}


@login_required
@never_cache
@require_http_methods(['GET', 'POST'])
def sweep_view(request):
    from .tenancy import active_tenant, platform, tenant_wide
    if not request.user.has_perm('core.manage_operations'):
        return HttpResponseForbidden('Permiso de operaciones requerido.')
    tenant = active_tenant.get() or platform()
    now = timezone.now()
    if request.method == 'POST':
        action = request.POST.get('action', '')
        if action == 'add':
            if not tenant_wide(request.user):
                return HttpResponseForbidden('Añadir indicadores requiere acceso a todos los clientes de la empresa.')
            try:
                new, known, ignored = ioc_sweep.add_manual(tenant, request.POST.get('indicators', ''),
                                                           request.POST.get('label', '').strip(), request.user, now)
            except ioc_sweep.SweepError as exc:
                messages.error(request, str(exc))
                return redirect('sweep')
            found = ioc_sweep.sweep(now, tenants=[tenant]) if new else 0
            audit('sweep.indicators_added', None, {'count': new})
            messages.success(request, f'{new} indicador{"es" if new != 1 else ""} nuevo{"s" if new != 1 else ""}'
                                      + (f', {known} ya estaba{"n" if known != 1 else ""}' if known else '')
                                      + (f', {ignored} ignorado{"s" if ignored != 1 else ""} (no son IP ni redes públicas)' if ignored else '')
                                      + f'. Barrido de 90 días: {found} hallazgo{"s" if found != 1 else ""} nuevo{"s" if found != 1 else ""}.')
            return redirect('sweep')
        if action == 'remove' and tenant_wide(request.user):
            SweepIndicator.objects.filter(tenant=tenant, source='manual', pk=posted_id(request, 'indicator')).delete()
            audit('sweep.indicator_removed', None, {'count': 1})
            return redirect('sweep')
        hit = SweepHit.objects.filter(pk=posted_id(request, 'hit')).first()
        if hit is None:
            messages.error(request, 'Ese hallazgo ya no existe o no está en tu ámbito.')
            return redirect('sweep')
        client = Client.objects.filter(pk=hit.client_scope_id).first()
        if action == 'reviewed':
            SweepHit.objects.filter(pk=hit.pk).update(review='reviewed', reviewed_by=request.user, reviewed_at=now)
            audit('sweep.hit_reviewed', client, {'status': 'reviewed'})
            return redirect('sweep')
        if action == 'incident' and request.user.has_perm('core.add_incident') and client is not None:
            if hit.incident_id:
                return redirect('incident_detail', pk=hit.incident_id)
            incident = Incident.objects.create(
                client=client, severity='high' if hit.role != 'source' or hit.allowed else 'medium',
                title=f'Indicador conocido en el pasado: {hit.ip} ({hit.get_role_display().lower()})'[:200],
                description=(f'El barrido retrospectivo encontró {hit.ip} ({SOURCE_LABELS.get(hit.source, hit.source)}: '
                             f'{hit.label or hit.indicator}) en {hit.events} evento{"s" if hit.events != 1 else ""} entre el '
                             f'{timezone.localtime(hit.first_seen):%d/%m/%Y} y el {timezone.localtime(hit.last_seen):%d/%m/%Y}'
                             f'{f", {hit.allowed} permitidos" if hit.allowed else ""}. Revisar qué equipo lo hizo y si hubo '
                             'algo más; coincidir con un indicador no confirma compromiso.'))
            IncidentUpdate.objects.create(incident=incident, text=f'Abierta desde el barrido de indicadores (hallazgo n.º {hit.pk}).')
            SweepHit.objects.filter(pk=hit.pk).update(review='incident', incident=incident, reviewed_by=request.user, reviewed_at=now)
            audit('sweep.hit_incident', incident, {'status': 'incident'})
            return redirect('incident_detail', pk=incident.pk)
        return HttpResponseForbidden('Acción no válida.')
    state = request.GET.get('estado', 'pending')
    rows = SweepHit.objects.select_related('incident')
    if state in ('pending', 'reviewed', 'incident'):
        rows = rows.filter(review=state)
    clients = {c.pk: c for c in Client.objects.all()}
    rows = list(rows[:300])
    for row in rows:
        row.client = clients.get(row.client_scope_id)
        row.source_label = SOURCE_LABELS.get(row.source, row.source)
    rows.sort(key=lambda r: (r.role == 'source' and not r.allowed, -r.last_seen.timestamp()))
    manual = SweepIndicator.objects.filter(tenant=tenant, source='manual').order_by('-added_at')[:100]
    counts = {s: SweepIndicator.objects.filter(tenant=tenant, source=s).count() for s in ('manual', 'misp')}
    return render(request, 'sweep.html', {
        'rows': rows, 'state': state, 'pending': SweepHit.objects.filter(review='pending').count(), 'manual': manual,
        'counts': counts, 'misp': MispSource.objects.filter(tenant=tenant).first(), 'can_add': tenant_wide(request.user),
        'can_open_incident': request.user.has_perm('core.add_incident'), 'window_days': ioc_sweep.WINDOW.days})


class MispForm(forms.Form):
    url = forms.CharField(label='Dirección de MISP', max_length=255,
                          widget=forms.TextInput(attrs={'class': 'input', 'placeholder': 'https://misp.ejemplo.es'}))
    key = forms.CharField(label='Clave de API (usuario de solo lectura)', required=False, max_length=200,
                          widget=forms.PasswordInput(attrs={'class': 'input', 'autocomplete': 'off'}))
    ca_certificate = forms.CharField(label='Certificado de la CA (opcional, PEM)', required=False, max_length=20000,
                                     widget=forms.Textarea(attrs={'class': 'input', 'rows': 3, 'spellcheck': 'false'}))
    tags = forms.CharField(label='Solo eventos con estas etiquetas (opcional, separadas por comas)', required=False, max_length=300,
                           widget=forms.TextInput(attrs={'class': 'input', 'placeholder': 'tlp:green, sector:sanidad'}))
    days = forms.IntegerField(label='Días de indicadores', min_value=1, max_value=365, initial=30,
                              widget=forms.NumberInput(attrs={'class': 'input'}))
    active = forms.BooleanField(label='Leer esta MISP', required=False, initial=True)


@login_required
@never_cache
@require_http_methods(['GET', 'POST'])
def misp_settings(request):
    from .chat_alerts import ChatConfigurationError, encrypt_target
    from .tenancy import active_tenant, platform, tenant_wide
    if not tenant_wide(request.user) or not request.user.has_perm('core.manage_connections'):
        return HttpResponseForbidden('Requiere acceso a todos los clientes de la empresa y permiso de conexiones.')
    tenant = active_tenant.get() or platform()
    source = MispSource.objects.filter(tenant=tenant).first()
    form = MispForm(request.POST or None, initial={'url': source.url if source else '', 'tags': source.tags if source else '',
                                                   'days': source.days if source else 30,
                                                   'ca_certificate': source.ca_certificate if source else '',
                                                   'active': source.active if source else True})
    if request.method == 'POST':
        if request.POST.get('action') == 'sync' and source and source.encrypted_key:
            count = misp.sync(source)
            source.refresh_from_db()
            if source.last_error:
                messages.error(request, f'No se ha podido leer: {source.last_error}')
            else:
                messages.success(request, f'MISP leída: {count} indicadores de IP ({source.ignored} de otros tipos, ignorados).')
            audit('misp.sync', None, {'status': 'error' if source.last_error else 'ok', 'count': count})
            return redirect('misp_settings')
        if form.is_valid():
            data = form.cleaned_data
            try:
                url = misp.validate_url(data['url'], tenant.is_platform)
            except misp.MispError as exc:
                form.add_error('url', str(exc))
            else:
                ca = data['ca_certificate'].strip()
                if ca and '-----BEGIN CERTIFICATE-----' not in ca:
                    form.add_error('ca_certificate', 'Pega el certificado en formato PEM.')
                else:
                    source = source or MispSource(tenant=tenant)
                    changed = [f for f, v in (('url', url), ('tags', data['tags'].strip()), ('days', data['days']),
                                              ('ca_certificate', ca), ('active', data['active'])) if getattr(source, f) != v]
                    source.url, source.tags, source.days, source.ca_certificate = url, data['tags'].strip(), data['days'], ca
                    source.active, source.updated_by = data['active'], request.user
                    if data['key']:
                        try:
                            source.encrypted_key = encrypt_target(data['key'].strip())
                        except ChatConfigurationError as exc:
                            messages.error(request, str(exc))
                            return redirect('misp_settings')
                        changed.append('key')
                    if not source.encrypted_key:
                        form.add_error('key', 'Pega la clave de API.')
                    else:
                        source.save()
                        audit('misp.settings', None, {'fields': changed})
                        messages.success(request, 'MISP guardada. Pulsa «Leer ahora» para comprobarla; después se lee cada hora.')
                        return redirect('misp_settings')
    return render(request, 'misp_settings.html', {'form': form, 'source': source, 'platform': tenant.is_platform,
                                                  'count': SweepIndicator.objects.filter(tenant=tenant, source='misp').count()})
