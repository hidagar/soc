"""Páginas de Microsoft 365: aplicación de la empresa, alta de cada cliente, vuelta del consentimiento y detecciones."""
import re
import uuid

from django import forms
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.db import transaction
from django.http import HttpResponseForbidden
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_GET, require_http_methods

from . import m365
from .models import Client, Incident, IncidentUpdate, M365App, M365Connection, M365Detection
from .request_values import posted_id
from .security import audit

GUID = re.compile(r'^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')


def redirect_uri():
    from .invitations import origin
    return origin() + reverse('m365_consent')


class AppForm(forms.Form):
    client_id = forms.CharField(label='Identificador de la aplicación (client ID)', max_length=36,
                                widget=forms.TextInput(attrs={'class': 'input', 'autocomplete': 'off'}))
    secret = forms.CharField(label='Secreto de cliente', required=False, max_length=200,
                             widget=forms.PasswordInput(attrs={'class': 'input', 'autocomplete': 'off'}))
    secret_expires = forms.DateField(label='Caducidad del secreto', required=False,
                                     widget=forms.DateInput(format='%Y-%m-%d', attrs={'type': 'date', 'class': 'input'}))

    def clean_client_id(self):
        value = self.cleaned_data['client_id'].strip()
        if not GUID.match(value):
            raise forms.ValidationError('Es un GUID, como en «Registros de aplicaciones › Información general».')
        return value.lower()


@login_required
@never_cache
@require_http_methods(['GET', 'POST'])
def settings_view(request):
    """Aplicación de Entra ID de la empresa activa."""
    from .chat_alerts import ChatConfigurationError, encrypt_target
    from .tenancy import active_tenant, platform, tenant_wide
    if not tenant_wide(request.user) or not request.user.has_perm('core.manage_connections'):
        return HttpResponseForbidden('Requiere acceso a todos los clientes de la empresa y permiso de conexiones.')
    tenant = active_tenant.get() or platform()
    app = M365App.objects.filter(tenant=tenant).first()
    form = AppForm(request.POST or None, initial={'client_id': app.client_id if app else '',
                                                  'secret_expires': app.secret_expires if app else None})
    if request.method == 'POST' and form.is_valid():
        data = form.cleaned_data
        app = app or M365App(tenant=tenant)
        changed = [f for f in ('client_id', 'secret_expires') if getattr(app, f) != data[f]]
        app.client_id, app.secret_expires, app.updated_by = data['client_id'], data['secret_expires'], request.user
        if data['secret']:
            try:
                app.encrypted_secret = encrypt_target(data['secret'].strip())
            except ChatConfigurationError as exc:
                messages.error(request, str(exc))
                return redirect('m365_settings')
            changed.append('secret')
        if not app.encrypted_secret:
            messages.error(request, 'Pega el secreto de cliente de la aplicación.')
            return redirect('m365_settings')
        app.save()
        audit('m365.app', None, {'fields': changed})
        messages.success(request, 'Aplicación de Microsoft 365 guardada. Ya se pueden dar de alta los clientes.')
        return redirect('m365_settings')
    expiring = bool(app and app.secret_expires and (app.secret_expires - timezone.localdate()).days <= 30)
    return render(request, 'm365_settings.html', {'form': form, 'app': app, 'redirect_uri': redirect_uri(), 'expiring': expiring,
                                                  'clients': M365Connection.objects.select_related('client').order_by('client__name')})


@login_required
@never_cache
@require_http_methods(['GET', 'POST'])
def client_view(request, pk):
    client = get_object_or_404(Client, pk=pk)
    connection = M365Connection.objects.filter(client=client).first()
    consent_link = ''
    if request.method == 'POST':
        if not request.user.has_perm('core.manage_connections'):
            return HttpResponseForbidden('Requiere permiso de conexiones.')
        action = request.POST.get('action', '')
        connection = connection or M365Connection(client=client)
        if action == 'consent':
            if connection.pk is None:
                connection.save()
            try:
                consent_link = m365.consent_url(connection, redirect_uri())
            except m365.M365Error as exc:
                messages.error(request, str(exc))
                return redirect('client_m365', pk=client.pk)
            audit('m365.consent_link', client, {'status': 'created'})
        elif action == 'manual':
            value = request.POST.get('ms_tenant_id', '').strip()
            if not GUID.match(value):
                messages.error(request, 'El identificador del inquilino es un GUID (Entra ID › Información general).')
                return redirect('client_m365', pk=client.pk)
            error = _assign(connection, value)
            if error:
                messages.error(request, error)
            else:
                audit('m365.assigned', client, {'status': 'manual'})
                messages.success(request, 'Inquilino asignado. La recogida empieza en los próximos minutos con lo que ocurra desde ahora.')
            return redirect('client_m365', pk=client.pk)
        elif action in ('pause', 'resume') and connection.pk:
            connection.status = 'paused' if action == 'pause' else 'active'
            connection.save(update_fields=['status'])
            audit('m365.' + action, client, {'status': action})
            return redirect('client_m365', pk=client.pk)
        elif action == 'retire' and connection.pk:
            connection.ms_tenant_id, connection.status, connection.cursors, connection.state = None, 'pending', {}, {}
            connection.assigned_at = connection.subscribed_at = None
            connection.save()
            audit('m365.retired', client, {'status': 'retired'})
            messages.success(request, 'Inquilino retirado. Las detecciones anteriores se conservan.')
            return redirect('client_m365', pk=client.pk)
        else:
            return HttpResponseForbidden('Acción no válida.')
    detections = M365Detection.objects.filter(client_scope_id=client.pk)[:50]
    return render(request, 'm365_client.html', {'client': client, 'connection': connection, 'consent_link': consent_link,
                                               'app': m365.app_for(client), 'detections': detections,
                                               'can_change': request.user.has_perm('core.manage_connections')})


def _assign(connection, value):
    """Liga el inquilino al cliente desde ahora. Un inquilino solo puede ser de un cliente (invariante 2)."""
    tenant_id = uuid.UUID(value)
    with transaction.atomic():
        other = M365Connection._base_manager.filter(ms_tenant_id=tenant_id).exclude(pk=connection.pk).first()
        if other is not None:
            return 'Ese inquilino ya está asignado a otro cliente: retíralo allí antes.'
        connection.ms_tenant_id, connection.status = tenant_id, 'active'
        connection.assigned_at, connection.consent_nonce = timezone.now(), ''
        connection.cursors, connection.state, connection.subscribed_at, connection.last_error = {}, {}, None, ''
        connection.save()
    return ''


@require_GET
@never_cache
def consent_callback(request):
    """Vuelta de Microsoft tras el consentimiento de un administrador del cliente. Pública: la firma del estado
    (siete días, un solo uso) es lo que la liga a un cliente."""
    from django.core import signing
    from .tenancy import for_client
    try:
        data = signing.loads(request.GET.get('state', ''), salt='soc-m365-consent', max_age=7 * 86400)
        connection = M365Connection._base_manager.select_related('client').get(pk=int(data['c']))
        valid = bool(connection.consent_nonce) and data.get('n') == connection.consent_nonce
    except (signing.BadSignature, M365Connection.DoesNotExist, KeyError, TypeError, ValueError):
        connection, valid = None, False
    context = {'ok': False, 'message': 'El enlace de consentimiento no es válido, ya se usó o ha caducado. Pide uno nuevo al SOC.'}
    if valid:
        tenant = request.GET.get('tenant', '').strip()
        if request.GET.get('error') or request.GET.get('admin_consent', '').lower() != 'true':
            context['message'] = 'No se ha aprobado la aplicación en Microsoft. Si fue un error, pide un enlace nuevo al SOC.'
        elif not GUID.match(tenant):
            context['message'] = 'Microsoft no devolvió el identificador del inquilino.'
        else:
            error = _assign(connection, tenant)
            if error:
                context['message'] = 'Ese inquilino de Microsoft ya está ligado a otro cliente. Avisa al SOC.'
            else:
                audit('m365.assigned', connection.client, {'status': 'consent'}, user=None)
                context = {'ok': True, 'message': 'Aprobado. El SOC empieza a vigilar vuestro Microsoft 365 desde ahora; '
                                                  'ya podéis cerrar esta ventana.'}
    if connection is not None:
        with for_client(connection.client):
            return render(request, 'm365_consent.html', context, status=200 if context['ok'] else 400)
    return render(request, 'm365_consent.html', context, status=400)


@login_required
@never_cache
@require_http_methods(['GET', 'POST'])
def detections_view(request):
    if not request.user.has_perm('core.manage_operations'):
        return HttpResponseForbidden('Permiso de operaciones requerido.')
    now = timezone.now()
    if request.method == 'POST':
        row = M365Detection.objects.filter(pk=posted_id(request, 'detection')).select_related('connection__client').first()
        if row is None:
            messages.error(request, 'Esa detección ya no existe o no está en tu ámbito.')
            return redirect('m365_detections')
        if request.POST.get('action') == 'reviewed':
            M365Detection.objects.filter(pk=row.pk).update(review='reviewed', reviewed_by=request.user, reviewed_at=now)
            audit('m365.detection_reviewed', row.connection.client, {'status': 'reviewed'})
            return redirect('m365_detections')
        if request.POST.get('action') == 'incident' and request.user.has_perm('core.add_incident'):
            if row.incident_id:
                return redirect('incident_detail', pk=row.incident_id)
            client = Client.objects.filter(pk=row.client_scope_id).first()
            if client is None:
                return HttpResponseForbidden('Cliente no disponible.')
            incident = Incident.objects.create(
                client=client, severity='high' if row.severity == 'high' else 'medium',
                title=f'Microsoft 365: {row.get_kind_display().lower()} · {row.user or "sin usuario"}'[:200],
                description=(f'Detección de Microsoft 365 del {timezone.localtime(row.observed_at):%d/%m/%Y %H:%M}: '
                             f'{row.get_kind_display()}. Usuario: {row.user or "—"}. IP: {row.ip or "—"}'
                             f'{" (" + row.country + ")" if row.country else ""}. Revisar con el cliente antes de concluir '
                             'que la cuenta está comprometida.'))
            IncidentUpdate.objects.create(incident=incident, text=f'Abierta desde la detección de Microsoft 365 n.º {row.pk}.')
            M365Detection.objects.filter(pk=row.pk).update(review='incident', incident=incident, reviewed_by=request.user, reviewed_at=now)
            audit('m365.detection_incident', incident, {'status': 'incident'})
            return redirect('incident_detail', pk=incident.pk)
        return HttpResponseForbidden('Acción no válida.')
    state = request.GET.get('estado', 'pending')
    rows = M365Detection.objects.select_related('connection__client', 'incident')
    if state in ('pending', 'reviewed', 'incident'):
        rows = rows.filter(review=state)
    clients = {c.pk: c for c in Client.objects.all()}
    rows = list(rows[:200])
    for row in rows:
        row.client = clients.get(row.client_scope_id)
    return render(request, 'm365_detections.html', {
        'rows': rows, 'state': state, 'pending': M365Detection.objects.filter(review='pending').count(),
        'connections': M365Connection.objects.select_related('client').order_by('client__name'),
        'can_open_incident': request.user.has_perm('core.add_incident')})


@login_required
@never_cache
@require_GET
def customer_view(request):
    from django.http import Http404
    from .service_development import customer_client
    client = customer_client(request)
    if not m365.portal_enabled(client):
        raise Http404
    return render(request, 'customer_m365.html', m365.customer_context(client))


@login_required
@never_cache
@require_GET
def customer_preview(request, pk):
    from django.http import Http404
    from .customer_preview import _render, preview_client
    client = preview_client(request, pk, 'microsoft365')
    if not m365.portal_enabled(client):
        raise Http404
    return _render(request, 'customer_m365.html', m365.customer_context(client, preview=True))
