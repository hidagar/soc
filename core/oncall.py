"""Guardia del SOC (M9): un aviso urgente sin acusar escala al analista de guardia y, si no responde, al suplente.

- **Calendario** (`OnCallShift`): turnos por empresa con titular y suplente. Si se solapan, manda el que empezó más tarde.
- **Escalado** (dentro del trabajo `notifications`, cada minuto), por empresa y solo si lo activa (`OnCallSettings`):
  - un aviso urgente sin acusar durante `first_minutes` se envía al titular; si sigue sin acusar `next_minutes` más,
    al suplente. Sin titular, va directamente al suplente; sin nadie de guardia, queda registrado y sigue en «Salud
    del SOC» como hasta ahora;
  - con el modo «Solo fuera del horario laboral», dentro del horario (el de los plazos de atención) no se escala: el
    equipo está trabajando y lo ve en el panel. Sin horario configurado, se escala siempre;
  - acusar el aviso lo detiene: cada pasada vuelve a mirar si ya está acusado antes de enviar nada.
- **Canales:** Telegram (el bot de la empresa, al chat de la persona, guardado cifrado) y correo (el de la empresa).
  SMS y llamada quedan para cuando haya proveedor.
- **Contenido** (sin datos del cliente): «aviso urgente sin acusar», el número del aviso, los minutos y el enlace al
  panel. Ni cliente, ni equipo, ni IP, ni firma: el mensaje pasa por Telegram y por el correo personal.
- **Sin repetir** (invariante 6): cada envío se reserva antes de hacerlo (uno por aviso, nivel y canal); si falla o
  queda dudoso no se reintenta solo, y el fallo se ve en la página de la guardia.
- **Registro** (`AlertOnCall`, `OnCallPage`): quién era titular y suplente cuando el aviso se quedó sin acusar, y a quién
  se avisó, por qué canal y cuándo.
"""
from datetime import timedelta
from types import SimpleNamespace

from django.db import IntegrityError, transaction
from django.utils import timezone

from .oncall_models import AlertOnCall, OnCallContact, OnCallPage, OnCallSettings, OnCallShift


def person(user):
    if user is None:
        return ''
    return (user.get_full_name() or user.get_username()).strip()


def config(tenant):
    from .tenancy import own_row
    return own_row(OnCallSettings, tenant)


def on_duty(tenant, at):
    """(titular, suplente) de guardia en `at`; None si no hay."""
    shifts = OnCallShift.objects.filter(tenant=tenant, starts_at__lte=at, ends_at__gt=at, user__is_active=True).select_related('user')
    pick = {}
    for shift in shifts.order_by('-starts_at', '-pk'):
        pick.setdefault(shift.role, shift.user)
    return pick.get('primary'), pick.get('backup')


def working_hours(tenant, now):
    """True si `now` cae en el horario laboral de la empresa (plazos de atención); False sin horario."""
    from . import business_hours, sla
    from .tenancy import using
    with using(tenant):
        calendar = business_hours.calendar_for(sla.config(tenant))
        if calendar is None:
            return False
        window = calendar.window(timezone.localtime(now).date())
    return bool(window and window[0] <= now < window[1])


def message(alert, minutes, level):
    from django.urls import reverse
    from .invitations import origin
    role = 'titular' if level == 1 else 'suplente'
    text = (f'Aviso urgente sin acusar desde hace {minutes} min (n.º {alert.pk}). Estás de guardia como {role}. '
            f'Ábrelo en el panel y acúsalo: {origin()}{reverse("oncall_alert", args=[alert.pk])}')
    return 'Guardia: aviso urgente sin acusar', text


def telegram_chat(user):
    from .chat_alerts import decrypt_target
    contact = OnCallContact.objects.filter(user=user).first()
    if not contact or not contact.encrypted_telegram:
        return ''
    try:
        return decrypt_target(contact.encrypted_telegram)
    except Exception:
        return ''


def email_of(user):
    contact = OnCallContact.objects.filter(user=user).first()
    return (contact.email if contact and contact.email else user.email) or ''


def send_telegram(chat, subject, text):
    from .chat_alerts import send_telegram as send
    send(SimpleNamespace(chat_id=chat), text)


def send_email(address, subject, text):
    from .mail_delivery import send_customer_email
    send_customer_email(address, subject, text, '<p>' + text.replace('&', '&amp;').replace('<', '&lt;') + '</p>')


SENDERS = {'telegram': send_telegram, 'email': send_email}


def _page(record, user, level, alert, minutes, senders):
    """Avisa a `user` por cada canal que tenga, reservando antes cada envío para no repetirlo."""
    from .chat_alerts import telegram_ready
    targets = []
    chat = telegram_chat(user)
    if chat and telegram_ready():
        targets.append(('telegram', chat))
    address = email_of(user)
    if address:
        targets.append(('email', address))
    subject, text = message(alert, minutes, level)
    sent = 0
    for channel, destination in targets:
        try:
            with transaction.atomic():
                page = OnCallPage.objects.create(record=record, user=user, level=level, channel=channel)
        except IntegrityError:
            continue  # ya se envió (o se intentó) en una pasada anterior
        try:
            senders[channel](destination, subject, text)
            OnCallPage.objects.filter(pk=page.pk).update(status='sent')
            sent += 1
        except Exception as exc:  # canal caído o mal configurado: queda a la vista, sin reintento automático
            OnCallPage.objects.filter(pk=page.pk).update(status='failed', error=str(exc)[:250])
    if not targets:
        OnCallPage.objects.get_or_create(record=record, level=level, channel='email',
                                         defaults={'user': user, 'status': 'failed', 'error': 'Sin Telegram ni correo para la guardia.'})
    return sent


def escalate(now=None, senders=None):
    """Recorre los avisos urgentes sin acusar de las empresas con la guardia activa. Devuelve cuántos envíos hizo."""
    from .models import UrgentAlert
    from .tenancy import all_tenants, using
    now = now or timezone.now()
    senders = senders or SENDERS
    total = 0
    for tenant in all_tenants():
        settings_row = config(tenant)
        if not settings_row or not settings_row.enabled:
            continue
        if settings_row.mode == 'outside' and working_hours(tenant, now):
            continue
        with using(tenant):
            first = timedelta(minutes=settings_row.first_minutes)
            second = first + timedelta(minutes=settings_row.next_minutes)
            alerts = UrgentAlert.objects.filter(client__tenant=tenant, client__active=True, acknowledged_at=None,
                                                created_at__lte=now - first, created_at__gte=now - timedelta(days=1)
                                                ).exclude(status__in=('suppressed', 'expired')).order_by('created_at')[:50]
            for alert in alerts:
                if UrgentAlert.objects.filter(pk=alert.pk, acknowledged_at__isnull=False).exists():
                    continue  # acusado mientras tanto
                record = AlertOnCall.objects.filter(alert=alert).first()
                if record is None:
                    primary, backup = on_duty(tenant, now)
                    record, _ = AlertOnCall.objects.get_or_create(alert=alert, defaults={
                        'primary': primary, 'backup': backup, 'primary_name': person(primary), 'backup_name': person(backup),
                        'created_at': now})
                minutes = int((now - alert.created_at).total_seconds() // 60)
                levels = [(1, record.primary or record.backup)]
                if record.primary and record.backup and record.backup != record.primary and now - alert.created_at >= second:
                    levels.append((2, record.backup))
                for level, user in levels:
                    if user is not None:
                        total += _page(record, user, level, alert, minutes, senders)
    return total


def recent(limit=30):
    return AlertOnCall.objects.select_related('alert__client', 'alert__acknowledged_by').prefetch_related('pages__user').order_by('-created_at')[:limit]
