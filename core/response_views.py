"""Páginas del plan de respuesta a incidentes, sus versiones, los ejercicios y la notificación NIS2 (core/response_plan.py)."""
from datetime import timedelta

from django import forms
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.http import Http404, HttpResponseForbidden
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from . import response_plan
from .models import Client, Incident
from .response_models import CriticalAsset, CrisisContact, IncidentNotification, ResponseExercise, ResponsePlan, ResponsePlanVersion
from .request_values import posted_id
from .security import audit

DATE = forms.DateInput(attrs={'type': 'date', 'class': 'input'}, format='%Y-%m-%d')
MOMENT = forms.DateTimeInput(attrs={'type': 'datetime-local', 'class': 'input'}, format='%Y-%m-%dT%H:%M')


def _styled(form):
    for field in form.fields.values():
        if not isinstance(field.widget, forms.CheckboxInput):
            field.widget.attrs.setdefault('class', 'input')
    return form


class PlanForm(forms.ModelForm):
    class Meta:
        model = ResponsePlan
        fields = ['nis2_status', 'authority', 'authority_contact', 'activation', 'escalation', 'communication', 'recovery',
                  'review_months', 'published']
        widgets = {name: forms.Textarea(attrs={'rows': 3}) for name in ('activation', 'escalation', 'communication', 'recovery')}

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        _styled(self)


class ContactForm(forms.ModelForm):
    class Meta:
        model = CrisisContact
        fields = ['name', 'role', 'organization', 'phone', 'email', 'availability', 'decides', 'position']

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        _styled(self)


class AssetForm(forms.ModelForm):
    class Meta:
        model = CriticalAsset
        fields = ['name', 'description', 'impact', 'recovery_target', 'owner', 'position']

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        _styled(self)


class ExerciseForm(forms.ModelForm):
    class Meta:
        model = ResponseExercise
        fields = ['held_on', 'kind', 'scenario', 'participants', 'result', 'internal_note', 'visible']
        widgets = {'held_on': DATE, 'result': forms.Textarea(attrs={'rows': 4}), 'internal_note': forms.Textarea(attrs={'rows': 2})}

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        _styled(self)

    def clean_held_on(self):
        value = self.cleaned_data['held_on']
        if value > timezone.localdate():
            raise forms.ValidationError('Registra el ejercicio cuando se haya hecho.')
        return value


class NotificationForm(forms.ModelForm):
    class Meta:
        model = IncidentNotification
        fields = ['significant', 'reason', 'aware_at', 'early_warning_at', 'notification_at', 'final_at', 'reference']
        widgets = {'reason': forms.Textarea(attrs={'rows': 2}), 'aware_at': MOMENT, 'early_warning_at': MOMENT,
                   'notification_at': MOMENT, 'final_at': MOMENT}

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        _styled(self)
        self.fields['aware_at'].help_text = 'Por defecto, la detección: desde aquí cuentan los plazos.'

    def clean(self):
        data = super().clean()
        sent = [name for name in ('early_warning_at', 'notification_at', 'final_at') if data.get(name)]
        now = timezone.now() + timedelta(minutes=5)
        aware = data.get('aware_at')
        if aware and aware > now:
            self.add_error('aware_at', 'No puede ser futura.')
        if sent and data.get('significant') != 'yes':
            self.add_error('significant', 'Solo se anotan envíos de un incidente significativo.')
        for name in sent:
            if data[name] > now:
                self.add_error(name, 'Anótalo cuando se haya enviado.')
            elif aware and data[name] < aware:
                self.add_error(name, 'Es anterior al conocimiento del incidente.')
        if data.get('final_at') and not data.get('notification_at'):
            self.add_error('final_at', 'El informe final va después de la notificación.')
        return data


def _allowed(request):
    return request.user.has_perm('core.manage_operations')


@login_required
@never_cache
@require_http_methods(['GET', 'POST'])
def response_view(request, pk):
    if not _allowed(request):
        return HttpResponseForbidden('Permiso de operaciones requerido.')
    client = get_object_or_404(Client, pk=pk)
    plan = response_plan.plan_for(client)
    forms_ = {'plan': PlanForm(instance=plan, prefix='plan'), 'contact': ContactForm(prefix='contact'),
              'asset': AssetForm(prefix='asset'), 'exercise': ExerciseForm(prefix='exercise')}
    edit_forms = {}
    if request.method == 'POST':
        action = request.POST.get('action', '')
        if action == 'plan':
            form = forms_['plan'] = PlanForm(request.POST, instance=plan or ResponsePlan(client=client), prefix='plan')
            if form.is_valid():
                row = form.save(commit=False)
                row.updated_by = request.user
                row.save()
                audit('response.plan', client, {'status': row.nis2_status, 'active': row.published})
                messages.success(request, 'Plan guardado como borrador. El cliente ve la última versión aprobada.')
                return redirect('response_plan', pk=client.pk)
        elif action in ('contact', 'asset'):
            model, form_class = (CrisisContact, ContactForm) if action == 'contact' else (CriticalAsset, AssetForm)
            row_id = request.POST.get('row', '')
            instance = get_object_or_404(model, client=client, pk=int(row_id)) if row_id.isdigit() else model(client=client)
            if request.POST.get('delete'):
                instance.delete()
                audit(f'response.{action}.delete', client)
                messages.success(request, 'Quitado del borrador. Las versiones aprobadas lo conservan.')
                return redirect(f"{request.path}#{action}s")
            form = form_class(request.POST, instance=instance, prefix=action if not instance.pk else f'{action}{instance.pk}')
            if form.is_valid():
                form.save()
                audit(f'response.{action}', client)
                messages.success(request, 'Guardado en el borrador.')
                return redirect(f"{request.path}#{action}s")
            if instance.pk:
                edit_forms[(action, instance.pk)] = form
            else:
                forms_[action] = form
        elif action == 'approve':
            if plan is None:
                return HttpResponseForbidden('Guarda primero el plan.')
            version = response_plan.approve(client, request.user, request.POST.get('note', '')[:300])
            messages.success(request, f'Versión {version.number} aprobada.' + ('' if plan.published else
                             ' El cliente no la ve hasta que marques «Mostrar la versión vigente en el portal».'))
            return redirect('response_plan', pk=client.pk)
        elif action == 'exercise':
            form = forms_['exercise'] = ExerciseForm(request.POST, prefix='exercise')
            if form.is_valid():
                row = form.save(commit=False)
                row.client, row.created_by = client, request.user
                row.save()
                audit('response.exercise', client, {'status': row.kind})
                messages.success(request, 'Ejercicio registrado.')
                return redirect(f"{request.path}#ejercicios")
        elif action == 'improvement':
            exercise = get_object_or_404(ResponseExercise, client=client, pk=posted_id(request, 'exercise'))
            title = request.POST.get('title', '').strip()[:200]
            if not title:
                messages.error(request, 'Escribe la mejora.')
                return redirect(f"{request.path}#ejercicios")
            from .plan_models import PlanItem
            from .security_plan import save_item
            item = PlanItem(client=client, title=title, owner=request.POST.get('owner') if request.POST.get('owner') in ('client', 'soc', 'provider') else 'client',
                            internal_note=f'Del ejercicio del {exercise.held_on:%d/%m/%Y}: {exercise.scenario}'[:2000])
            save_item(item, request.user)
            exercise.improvements.add(item)
            messages.success(request, 'Mejora añadida al plan de seguridad.')
            return redirect(f"{request.path}#ejercicios")
        else:
            return HttpResponseForbidden('Acción no válida.')
    contacts = list(CrisisContact.objects.filter(client=client))
    for row in contacts:
        row.form = edit_forms.get(('contact', row.pk)) or ContactForm(instance=row, prefix=f'contact{row.pk}')
    assets = list(CriticalAsset.objects.filter(client=client))
    for row in assets:
        row.form = edit_forms.get(('asset', row.pk)) or AssetForm(instance=row, prefix=f'asset{row.pk}')
    versions = list(ResponsePlanVersion.objects.filter(client=client)[:30])
    for version in versions:
        version.ok = response_plan.verified(version)
    notifications = list(IncidentNotification.objects.filter(incident__client=client).exclude(significant='no')
                         .select_related('incident').order_by('-aware_at')[:20])
    for row in notifications:
        row.next = response_plan.next_stage(row)
    exercises = list(ResponseExercise.objects.filter(client=client).prefetch_related('improvements')[:30])
    today = timezone.localdate()
    return render(request, 'response_plan.html', {
        'client': client, 'plan': plan, 'forms': forms_, 'contacts': contacts, 'assets': assets, 'versions': versions,
        'current': versions[0] if versions else None, 'exercises': exercises, 'notifications': notifications,
        'review_due': bool(plan and plan.next_review and plan.next_review <= today),
        'last_exercise': exercises[0].held_on if exercises else None,
        'exercise_due': not exercises or (today - exercises[0].held_on).days > 365,
        'draft_changed': bool(versions) and _changed(client, versions[0]),
        'open_edit': next(iter(edit_forms), None),
    })


def _changed(client, version):
    data = response_plan.projection(client)
    stored = {k: v for k, v in version.data.items() if k not in ('approved_at', 'number')}
    return data != stored


@login_required
@never_cache
@require_GET
def version_view(request, pk, number):
    if not _allowed(request):
        return HttpResponseForbidden('Permiso de operaciones requerido.')
    client = get_object_or_404(Client, pk=pk)
    version = get_object_or_404(ResponsePlanVersion, client=client, number=number)
    return render(request, 'response_version.html', {'client': client, 'version': version, 'data': version.data,
                                                     'ok': response_plan.verified(version), 'soc': True})


@login_required
@require_POST
def incident_nis2(request, pk):
    if not request.user.has_perm('core.change_incident'):
        return HttpResponseForbidden('Permiso de gestión de incidencias requerido.')
    incident = get_object_or_404(Incident, pk=pk)
    row = response_plan.ensure_notification(incident)
    before = row.significant if row.pk else None
    form = NotificationForm(request.POST, instance=row, prefix='nis2')
    if form.is_valid():
        row = form.save(commit=False)
        if row.significant != before:
            row.decided_by, row.decided_at = request.user, timezone.now()
        row.save()
        audit('incident.nis2', incident, {'status': row.significant, 'incident_id': incident.pk})
        messages.success(request, 'Notificación NIS2 actualizada.')
    else:
        problems = [f'{form.fields[name].label}: {error}' if name in form.fields else error
                    for name, errors in form.errors.items() for error in errors]
        messages.error(request, 'No se guardó la notificación NIS2. ' + ' '.join(problems))
    return redirect(f"{reversed_detail(incident)}#nis2")


def reversed_detail(incident):
    from django.urls import reverse
    return reverse('incident_detail', args=[incident.pk])


def incident_context(incident):
    """Para la ficha de la incidencia: estado de la notificación NIS2 y su formulario."""
    row = response_plan.ensure_notification(incident)
    return {'nis2': row, 'nis2_form': NotificationForm(instance=row, prefix='nis2'),
            'nis2_stages': response_plan.stages(row) if row.significant == 'yes' else [],
            'nis2_subject': response_plan.subject(incident.client), 'nis2_note': response_plan.NOTE}


# --- Portal del cliente ------------------------------------------------------------------------

@login_required
@never_cache
@require_GET
def customer_view(request):
    from .service_development import customer_client
    client = customer_client(request)
    if not response_plan.portal_enabled(client):
        raise Http404
    return render(request, 'customer_response.html', response_plan.customer_context(client))


@login_required
@never_cache
@require_GET
def customer_version(request, number):
    from .service_development import _portal_base, customer_client
    client = customer_client(request)
    if not response_plan.portal_enabled(client):
        raise Http404
    version = get_object_or_404(ResponsePlanVersion, client=client, number=number)
    return render(request, 'response_version.html', {**_portal_base(client, False, 'response'), 'version': version,
                                                     'data': version.data, 'ok': response_plan.verified(version), 'soc': False})


@login_required
@never_cache
@require_GET
def customer_preview(request, pk):
    from .customer_preview import _render, preview_client
    client = preview_client(request, pk, 'respuesta')
    if not response_plan.portal_enabled(client):
        raise Http404
    return _render(request, 'customer_response.html', response_plan.customer_context(client, preview=True))
