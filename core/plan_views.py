"""Páginas del plan de seguridad: el plan de un cliente, la lista de planes y la vista del cliente (core/security_plan.py)."""
import copy

from django import forms
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.db.models import Count, Min, Q
from django.http import Http404, HttpResponseForbidden
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_GET, require_http_methods

from . import security_plan
from .models import Client
from .plan_models import OPEN, PlanItem, PlanReview, SecurityPlan
from .request_values import posted_id
from .security import audit

DATE = forms.DateInput(attrs={'type': 'date', 'class': 'input'}, format='%Y-%m-%d')


class PlanForm(forms.ModelForm):
    class Meta:
        model = SecurityPlan
        fields = ['analyst', 'summary', 'review_months', 'next_review', 'published']
        widgets = {'summary': forms.Textarea(attrs={'rows': 3, 'class': 'input'}), 'next_review': DATE}

    def __init__(self, *args, client=None, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields['analyst'].queryset = security_plan.analysts(client)
        self.fields['analyst'].label_from_instance = security_plan.person
        self.fields['analyst'].empty_label = 'Sin asignar'
        self.fields['next_review'].help_text = 'Vacía: dentro del periodo elegido, contando desde hoy.'
        for name in ('analyst', 'review_months'):
            self.fields[name].widget.attrs['class'] = 'input'


class ItemForm(forms.ModelForm):
    note = forms.CharField(label='Nota del cambio (interna)', required=False, max_length=2000,
                           widget=forms.Textarea(attrs={'rows': 2, 'class': 'input'}))

    class Meta:
        model = PlanItem
        fields = ['title', 'detail', 'measure', 'owner', 'owner_name', 'priority', 'due_date', 'status', 'visible', 'internal_note']
        widgets = {'detail': forms.Textarea(attrs={'rows': 3, 'class': 'input'}),
                   'internal_note': forms.Textarea(attrs={'rows': 2, 'class': 'input'}), 'due_date': DATE,
                   'measure': forms.Select(choices=security_plan.MEASURE_CHOICES)}

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields['measure'].widget.choices = security_plan.MEASURE_CHOICES
        for name, field in self.fields.items():
            if name != 'visible':
                field.widget.attrs.setdefault('class', 'input')

    def clean_measure(self):
        value = self.cleaned_data.get('measure', '')
        if value and value not in security_plan.MEASURES:
            raise forms.ValidationError('Medida no válida.')
        return value


class ReviewForm(forms.Form):
    summary = forms.CharField(label='Conclusiones para el cliente', max_length=3000,
                              widget=forms.Textarea(attrs={'rows': 4, 'class': 'input'}))
    internal_note = forms.CharField(label='Nota interna', required=False, max_length=3000,
                                    widget=forms.Textarea(attrs={'rows': 2, 'class': 'input'}))
    next_review = forms.DateField(label='Próxima revisión', required=False, widget=DATE,
                                  help_text='Vacía: la que toca por la frecuencia del plan.')

    def clean_next_review(self):
        value = self.cleaned_data.get('next_review')
        if value and value <= timezone.localdate():
            raise forms.ValidationError('Tiene que ser posterior a hoy.')
        return value


def _allowed(request):
    return request.user.has_perm('core.manage_operations')


@login_required
@never_cache
@require_http_methods(['GET', 'POST'])
def plan_view(request, pk):
    if not _allowed(request):
        return HttpResponseForbidden('Permiso de operaciones requerido.')
    client = get_object_or_404(Client, pk=pk)
    plan = security_plan.plan_for(client)
    plan_form = PlanForm(instance=plan, client=client, prefix='plan')
    item_form = ItemForm(prefix='new', initial={'measure': request.GET.get('measure', ''), 'title': request.GET.get('title', '')[:200]})
    review_form = ReviewForm(prefix='review')
    edit_forms = {}
    if request.method == 'POST':
        action = request.POST.get('action', '')
        if action == 'settings':
            plan_form = PlanForm(request.POST, instance=plan or SecurityPlan(client=client), client=client, prefix='plan')
            if plan_form.is_valid():
                row = plan_form.save(commit=False)
                if not row.next_review:
                    row.next_review = security_plan.add_months(timezone.localdate(), row.review_months)
                row.updated_by = request.user
                row.save()
                audit('plan.settings', client, {'active': row.published, 'owner': row.analyst_id})
                messages.success(request, 'Plan guardado.' + ('' if row.published else ' El cliente no lo ve hasta que marques «Mostrar el plan en el portal».'))
                return redirect('security_plan', pk=client.pk)
        elif action == 'add':
            item_form = ItemForm(request.POST, prefix='new')
            if item_form.is_valid():
                item = item_form.save(commit=False)
                item.client = client
                security_plan.save_item(item, request.user, note=item_form.cleaned_data['note'])
                messages.success(request, 'Mejora añadida al plan.')
                return redirect('security_plan', pk=client.pk)
        elif action == 'item':
            item = get_object_or_404(PlanItem, client=client, pk=posted_id(request, 'item'))
            before = copy.copy(item)
            form = ItemForm(request.POST, instance=item, prefix=f'item{item.pk}')
            if form.is_valid():
                changed = security_plan.save_item(form.save(commit=False), request.user, before=before, note=form.cleaned_data['note'])
                messages.success(request, 'Mejora actualizada.' if changed else 'Sin cambios.')
                return redirect(f"{request.path}#mejora-{item.pk}")
            edit_forms[item.pk] = form
        elif action == 'review':
            if plan is None:
                return HttpResponseForbidden('Guarda primero el plan.')
            review_form = ReviewForm(request.POST, prefix='review')
            if review_form.is_valid():
                data = review_form.cleaned_data
                review = security_plan.add_review(plan, request.user, data['summary'], data['internal_note'], data['next_review'])
                messages.success(request, f'Revisión registrada. Próxima: {review.next_review:%d/%m/%Y}.')
                return redirect('security_plan', pk=client.pk)
        else:
            return HttpResponseForbidden('Acción no válida.')
    today = timezone.localdate()
    items = list(PlanItem.objects.filter(client=client).order_by(*security_plan.ORDER).prefetch_related('changes__author'))
    for item in items:
        item.form = edit_forms.get(item.pk) or ItemForm(instance=item, prefix=f'item{item.pk}')
        item.measure_info = security_plan.measure(item.measure)
        item.late = item.status in OPEN and bool(item.due_date and item.due_date < today)
        item.history = list(item.changes.all()[:20])
    open_items = [i for i in items if i.status in OPEN]
    return render(request, 'security_plan.html', {
        'client': client, 'plan': plan, 'plan_form': plan_form, 'item_form': item_form, 'review_form': review_form,
        'open_items': open_items, 'closed_items': [i for i in items if i.status not in OPEN],
        'late': sum(i.late for i in open_items), 'review_due': security_plan.review_due(plan, today),
        'reviews': list(PlanReview.objects.filter(client=client)[:20]),
        'suggestions': security_plan.suggestions(client), 'analyst': security_plan.person(plan.analyst) if plan else '',
        'open_edit': next(iter(edit_forms), None),
    })


@login_required
@never_cache
@require_GET
def plans_view(request):
    if not _allowed(request):
        return HttpResponseForbidden('Permiso de operaciones requerido.')
    today = timezone.localdate()
    clients = Client.objects.filter(active=True).select_related('security_plan__analyst').annotate(
        open_items=Count('plan_items', filter=Q(plan_items__status__in=OPEN)),
        late_items=Count('plan_items', filter=Q(plan_items__status__in=OPEN, plan_items__due_date__lt=today)),
        next_due=Min('plan_items__due_date', filter=Q(plan_items__status__in=OPEN)))
    view = request.GET.get('ver', 'all')
    rows = []
    for client in clients:
        plan = getattr(client, 'security_plan', None)
        if view == 'mine' and (plan is None or plan.analyst_id != request.user.pk):
            continue
        if view == 'none' and plan is not None:
            continue
        if view == 'due' and not (security_plan.review_due(plan, today) or client.late_items):
            continue
        rows.append({'client': client, 'plan': plan, 'analyst': security_plan.person(plan.analyst) if plan else '',
                     'review_due': security_plan.review_due(plan, today)})
    views = [('all', 'Todos'), ('due', 'Revisión o mejoras vencidas'), ('mine', 'Soy el analista'), ('none', 'Sin plan')]
    return render(request, 'security_plans.html', {'rows': rows, 'view': view, 'views': views})


# --- Portal del cliente ------------------------------------------------------------------------

@login_required
@never_cache
@require_GET
def customer_view(request):
    from .service_development import customer_client
    client = customer_client(request)
    if not security_plan.portal_enabled(client):
        raise Http404
    return render(request, 'customer_plan.html', security_plan.customer_context(client))


@login_required
@never_cache
@require_GET
def customer_preview(request, pk):
    from .customer_preview import _render, preview_client
    client = preview_client(request, pk, 'plan')
    if not security_plan.portal_enabled(client):
        raise Http404
    return _render(request, 'customer_plan.html', security_plan.customer_context(client, preview=True))
