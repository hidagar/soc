"""Páginas del asistente de IA: ajustes de la instalación y borradores sobre una incidencia (core/assistant.py)."""
import re

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.db.models import Count
from django.http import HttpResponseForbidden
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_http_methods, require_POST

from . import assistant
from .assistant_models import AssistantDraft, AssistantSettings
from .models import Incident
from .request_values import posted_id
from .security import audit

MODEL_NAME = re.compile(r'^[A-Za-z0-9._:/-]{1,100}$')


@login_required
@never_cache
@require_http_methods(['GET', 'POST'])
def settings_view(request):
    """Solo la plataforma (el modelo corre en el servidor de toda la instalación; el middleware lo exige)."""
    if not request.user.has_perm('core.manage_security'):
        return HttpResponseForbidden('Permiso de seguridad del SOC requerido.')
    row = assistant.config() or AssistantSettings()
    if request.method == 'POST':
        action = request.POST.get('action', '')
        if action == 'save':
            url, model = request.POST.get('url', '').strip(), request.POST.get('model', '').strip()
            remote = bool(request.POST.get('remote'))
            new_token = request.POST.get('token', '').strip()
            try:
                url = assistant.validate_url(url, remote)
                if remote and not (new_token or row.encrypted_token):
                    raise assistant.AssistantError('Un servidor externo necesita una clave: Ollama no tiene autenticación propia.')
            except assistant.AssistantError as exc:
                messages.error(request, str(exc))
                return redirect('assistant_settings')
            if not MODEL_NAME.match(model):
                messages.error(request, 'Nombre de modelo no válido (por ejemplo, qwen2.5:7b).')
                return redirect('assistant_settings')
            def number(name, low, high, default):
                value = request.POST.get(name, '')
                return min(max(int(value), low), high) if value.isdigit() else default
            row.enabled, row.url, row.model, row.remote = bool(request.POST.get('enabled')), url, model, remote
            if new_token:
                from .chat_alerts import encrypt_target
                row.encrypted_token = encrypt_target(new_token[:500])
            elif request.POST.get('clear_token'):
                row.encrypted_token = ''
            row.timeout = number('timeout', 30, assistant.MAX_TIMEOUT, 150)
            row.context_chars = number('context_chars', 2000, 30000, 12000)
            row.updated_by = request.user
            row.save()
            audit('assistant.settings', None, {'active': row.enabled, 'status': 'remote' if row.remote else 'local'})
            messages.success(request, 'Guardado.')
        elif action == 'measure':
            if not row.pk or not row.enabled:
                messages.error(request, 'Activa y guarda el asistente antes de medir.')
            else:
                AssistantSettings.objects.filter(pk=row.pk).update(test_requested_at=timezone.now())
                messages.success(request, 'Medición en cola: el resultado aparece aquí en uno o dos minutos.')
        else:
            return HttpResponseForbidden('Acción no válida.')
        return redirect('assistant_settings')
    counts = dict(AssistantDraft.objects.values_list('status').annotate(n=Count('pk')))
    recent = AssistantDraft.objects.select_related('incident__client', 'requested_by', 'decided_by')[:30]
    return render(request, 'assistant_settings.html', {'row': row, 'counts': counts, 'recent': recent,
                                                       'max_timeout': assistant.MAX_TIMEOUT})


@login_required
@require_POST
def incident_view(request, pk):
    if not request.user.has_perm('core.change_incident'):
        return HttpResponseForbidden('Permiso de gestión de incidencias requerido.')
    if not assistant.enabled():
        return HttpResponseForbidden('El asistente está desactivado.')
    incident = get_object_or_404(Incident, pk=pk)
    action = request.POST.get('action', '')
    back = redirect('incident_detail', pk=incident.pk)
    if action == 'request':
        try:
            draft = assistant.request_draft(incident, request.POST.get('kind', ''), request.user)
        except assistant.AssistantError as exc:
            return HttpResponseForbidden(str(exc))
        messages.success(request, 'Borrador en cola: recarga la página en un momento.' if draft else 'Ya hay uno en marcha.')
        return back
    draft = get_object_or_404(AssistantDraft, incident=incident, pk=posted_id(request, 'draft'))
    if action == 'accept':
        try:
            target = assistant.accept(draft, request.user, request.POST.get('text', ''))
        except assistant.AssistantError as exc:
            messages.error(request, str(exc))
            return back
        messages.success(request, 'Publicación preparada sin publicar: revísala y publícala si procede.' if draft.kind == 'customer'
                         else 'Añadido al seguimiento.')
        return redirect(target)
    if action == 'discard':
        assistant.discard(draft, request.user)
        messages.success(request, 'Borrador descartado.')
        return back
    return HttpResponseForbidden('Acción no válida.')
