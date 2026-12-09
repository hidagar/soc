"""«Respuesta › Métricas de servicio»: tiempos de atención por cliente y mes (core/service_metrics.py)."""
from datetime import date, datetime, time

from django.contrib.auth.decorators import login_required
from django.http import HttpResponseForbidden
from django.shortcuts import render
from django.utils import timezone
from django.views.decorators.http import require_GET

from . import service_metrics
from .models import Client
from .monthly_report import bounds


@login_required
@require_GET
def metrics_view(request):
    if not request.user.has_perm('core.manage_operations'):
        return HttpResponseForbidden('Permiso de operaciones requerido.')
    options = service_metrics.months()
    chosen = request.GET.get('mes', '')
    first = next((m for m, _label in options if m.strftime('%Y-%m') == chosen), options[0][0])
    first, following = bounds(first)
    start = timezone.make_aware(datetime.combine(first, time.min))
    end = timezone.make_aware(datetime.combine(following, time.min))
    view = request.GET.get('ver', 'all')  # all: todas las incidencias; published: las que vio el cliente
    rows, detail = [], None
    selected = request.GET.get('client', '')
    for client in Client.objects.filter(active=True).order_by('name'):
        data = service_metrics.month(client, start, end, published_only=view == 'published')
        if not data['any']:
            continue
        data['client'] = client
        data['by_key'] = {m['key']: m for m in data['milestones']}
        rows.append(data)
        if selected == str(client.pk):
            detail = data
    return render(request, 'service_metrics.html', {
        'rows': rows, 'detail': detail, 'options': [(m.strftime('%Y-%m'), label) for m, label in options],
        'month': first.strftime('%Y-%m'), 'month_label': dict((m.strftime('%Y-%m'), label) for m, label in options)[first.strftime('%Y-%m')],
        'view': view, 'partial': first == date.today().replace(day=1),
    })
