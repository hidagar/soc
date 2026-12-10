"""Páginas de la guardia del SOC: calendario, ajustes, contacto de cada uno y el aviso al que lleva el enlace (core/oncall.py)."""
from datetime import datetime, timedelta

from django.contrib import messages
from django.contrib.auth import get_user_model
from django.contrib.auth.decorators import login_required
from django.http import HttpResponseForbidden
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_GET, require_http_methods

from . import oncall
from .oncall_models import OnCallContact, OnCallSettings, OnCallShift
from .request_values import posted_id
from .security import audit

MAX_SHIFT = timedelta(days=31)


def _moment(value):
    try:
        moment = datetime.strptime(value or '', '%Y-%m-%dT%H:%M')
    except ValueError:
        return None
    return timezone.make_aware(moment)


def _staff(tenant):
    """Personal de la empresa que puede estar de guardia: operadores y administradores activos."""
    return get_user_model().objects.filter(is_active=True, soc_access__tenant=tenant,
                                           soc_access__role__in=('operator', 'manager')).order_by('first_name', 'username')


@login_required
@never_cache
@require_http_methods(['GET', 'POST'])
def oncall_view(request):
    from .tenancy import active_tenant, tenant_wide
    if not request.user.has_perm('core.manage_operations'):
        return HttpResponseForbidden('Permiso de operaciones requerido.')
    tenant = active_tenant.get()
    manager = tenant_wide(request.user)
    settings_row = oncall.config(tenant)
    contact = OnCallContact.objects.filter(user=request.user).first()
    if request.method == 'POST':
        action = request.POST.get('action', '')
        if action in ('settings', 'shift', 'delete') and not manager:
            return HttpResponseForbidden('Solo quien gestiona toda la empresa cambia la guardia.')
        if action == 'settings':
            def minutes(name, default):
                value = request.POST.get(name, '')
                return min(max(int(value), 5), 240) if value.isdigit() else default
            values = {'enabled': bool(request.POST.get('enabled')), 'mode': 'always' if request.POST.get('mode') == 'always' else 'outside',
                      'first_minutes': minutes('first_minutes', 15), 'next_minutes': minutes('next_minutes', 15), 'updated_by': request.user}
            if settings_row:
                OnCallSettings.objects.filter(pk=settings_row.pk).update(**values)
            else:
                OnCallSettings.objects.create(tenant=tenant, **values)
            audit('oncall.settings', None, {'active': values['enabled']})
            messages.success(request, 'Guardado.')
        elif action == 'shift':
            user = _staff(tenant).filter(pk=posted_id(request, 'user')).first()
            starts, ends = _moment(request.POST.get('starts_at')), _moment(request.POST.get('ends_at'))
            role = 'backup' if request.POST.get('role') == 'backup' else 'primary'
            if user is None or not starts or not ends:
                messages.error(request, 'Elige a la persona y las dos fechas.')
            elif ends <= starts or ends - starts > MAX_SHIFT:
                messages.error(request, 'El turno tiene que terminar después de empezar y durar como mucho 31 días.')
            elif ends <= timezone.now():
                messages.error(request, 'Ese turno ya ha pasado.')
            else:
                OnCallShift.objects.create(tenant=tenant, user=user, role=role, starts_at=starts, ends_at=ends,
                                           note=request.POST.get('note', '').strip()[:150], created_by=request.user)
                audit('oncall.shift', None, {'role': role})
                messages.success(request, 'Turno añadido.')
        elif action == 'delete':
            OnCallShift.objects.filter(tenant=tenant, pk=posted_id(request, 'shift')).delete()
            audit('oncall.shift', None, {'status': 'deleted'})
            messages.success(request, 'Turno quitado.')
        elif action == 'contact':
            from .chat_alerts import ChatConfigurationError, encrypt_target, validate_chat_id
            row = contact or OnCallContact(user=request.user)
            chat = request.POST.get('telegram', '').strip()
            try:
                if chat:
                    row.encrypted_telegram = encrypt_target(validate_chat_id(chat))
                elif request.POST.get('clear_telegram'):
                    row.encrypted_telegram = ''
                row.email = request.POST.get('email', '').strip()[:254]
                row.save()
                audit('oncall.contact', None, {'fields': ['telegram', 'email']})
                messages.success(request, 'Contacto de guardia guardado. Envía una prueba para comprobarlo.')
            except (ChatConfigurationError, ValueError) as exc:
                messages.error(request, str(exc))
        elif action == 'test':
            sent, errors = 0, []
            chat, address = oncall.telegram_chat(request.user), oncall.email_of(request.user)
            text = 'Prueba de la guardia del SOC: si lees esto, los avisos de guardia te llegarán por aquí.'
            from .chat_alerts import telegram_ready
            for channel, destination, ready in (('telegram', chat, telegram_ready()), ('email', address, True)):
                if not destination or not ready:
                    continue
                try:
                    oncall.SENDERS[channel](destination, 'Guardia: prueba', text)
                    sent += 1
                except Exception as exc:
                    errors.append(f'{channel}: {str(exc)[:150]}')
            row = contact or OnCallContact.objects.create(user=request.user)
            OnCallContact.objects.filter(pk=row.pk).update(tested_at=timezone.now(), test_error='; '.join(errors)[:250])
            if errors:
                messages.error(request, 'La prueba falló: ' + '; '.join(errors))
            elif sent:
                messages.success(request, f'Prueba enviada por {sent} canal{"es" if sent != 1 else ""}.')
            else:
                messages.error(request, 'No tienes ni Telegram ni correo para la guardia.')
        else:
            return HttpResponseForbidden('Acción no válida.')
        return redirect('oncall')
    now = timezone.now()
    primary, backup = oncall.on_duty(tenant, now)
    shifts = OnCallShift.objects.filter(tenant=tenant, ends_at__gt=now, starts_at__lt=now + timedelta(days=60)).select_related('user')
    from .chat_alerts import telegram_ready
    return render(request, 'oncall.html', {
        'settings': settings_row, 'manager': manager, 'primary': oncall.person(primary), 'backup': oncall.person(backup),
        'shifts': shifts, 'staff': _staff(tenant), 'contact': contact, 'has_telegram': bool(oncall.telegram_chat(request.user)),
        'telegram_ready': telegram_ready(), 'records': oncall.recent(), 'working': oncall.working_hours(tenant, now),
        'now': timezone.localtime(now),
    })


@login_required
@never_cache
@require_GET
def alert_view(request, pk):
    """Página a la que lleva el enlace del aviso de guardia: el aviso, quién está de guardia y el botón de acusar."""
    from .models import UrgentAlert
    alert = get_object_or_404(UrgentAlert.objects.select_related('client', 'acknowledged_by'), pk=pk)
    from .oncall_models import AlertOnCall
    record = AlertOnCall.objects.filter(alert=alert).first()
    return render(request, 'oncall_alert.html', {'alert': alert, 'record': record,
                                                 'pages': list(record.pages.select_related('user')) if record else []})
