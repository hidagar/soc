"""Guardia del SOC (M9): calendario de guardias por empresa y escalado de los avisos urgentes sin acusar.

Lógica en core/oncall.py y páginas en core/oncall_views.py.
"""
from django.conf import settings
from django.db import models
from django.utils import timezone

from .scope import ScopedManager


class OnCallSettings(models.Model):
    """Una por empresa (como `DeliverySettings`)."""
    MODES = [('always', 'Siempre'), ('outside', 'Solo fuera del horario laboral')]
    tenant = models.OneToOneField('core.Tenant', on_delete=models.CASCADE, null=True, blank=True, related_name='oncall_settings')
    enabled = models.BooleanField('Escalar los avisos urgentes sin acusar a la guardia', default=False)
    mode = models.CharField('Cuándo', max_length=8, choices=MODES, default='outside')
    first_minutes = models.PositiveSmallIntegerField('Minutos sin acusar hasta avisar al titular', default=15)
    next_minutes = models.PositiveSmallIntegerField('Minutos más hasta avisar al suplente', default=15)
    updated_at = models.DateTimeField(auto_now=True)
    updated_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name='+')


class OnCallShift(models.Model):
    ROLES = [('primary', 'Titular'), ('backup', 'Suplente')]
    tenant = models.ForeignKey('core.Tenant', on_delete=models.CASCADE, related_name='oncall_shifts')
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name='oncall_shifts')
    role = models.CharField(max_length=8, choices=ROLES, default='primary')
    starts_at = models.DateTimeField('Desde')
    ends_at = models.DateTimeField('Hasta')
    note = models.CharField('Nota', max_length=150, blank=True)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name='+')
    created_at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ['starts_at', 'role', 'pk']


class OnCallContact(models.Model):
    """Cómo localizar a cada persona de guardia. El chat de Telegram se guarda cifrado."""
    user = models.OneToOneField(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name='oncall_contact')
    encrypted_telegram = models.TextField(blank=True)
    email = models.EmailField('Correo para la guardia', blank=True, help_text='Vacío: el de su cuenta.')
    tested_at = models.DateTimeField(null=True, blank=True)
    test_error = models.CharField(max_length=250, blank=True)
    updated_at = models.DateTimeField(auto_now=True)


class AlertOnCall(models.Model):
    """Quién estaba de guardia cuando un aviso urgente se quedó sin acusar, y a quién se avisó."""
    alert = models.OneToOneField('core.UrgentAlert', on_delete=models.CASCADE, related_name='oncall')
    primary = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name='+')
    backup = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name='+')
    primary_name = models.CharField(max_length=150, blank=True)
    backup_name = models.CharField(max_length=150, blank=True)
    created_at = models.DateTimeField(default=timezone.now)
    objects = ScopedManager()
    customer_lookup = 'alert__client_id'


class OnCallPage(models.Model):
    """Un aviso a una persona de guardia por un canal. No se repite: uno por persona, nivel y canal."""
    record = models.ForeignKey(AlertOnCall, on_delete=models.CASCADE, related_name='pages')
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name='+')
    level = models.PositiveSmallIntegerField()  # 1 titular, 2 suplente
    channel = models.CharField(max_length=10, choices=[('telegram', 'Telegram'), ('email', 'Correo')])
    status = models.CharField(max_length=10, choices=[('sending', 'Enviando'), ('sent', 'Enviado'), ('failed', 'Falló')], default='sending')
    error = models.CharField(max_length=250, blank=True)
    created_at = models.DateTimeField(default=timezone.now)
    objects = ScopedManager()
    customer_lookup = 'record__alert__client_id'

    class Meta:
        ordering = ['created_at', 'pk']
        constraints = [models.UniqueConstraint(fields=['record', 'level', 'channel'], name='unique_oncall_page')]
