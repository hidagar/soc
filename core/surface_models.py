"""Superficie de ataque externa de cada cliente (M5): objetivos autorizados, revisiones y hallazgos.

Lógica en core/surface.py y páginas en core/surface_views.py.
"""
from django.conf import settings
from django.db import models
from django.utils import timezone

from .scope import ScopedManager

SEVERITIES = [('high', 'Alta'), ('medium', 'Media'), ('low', 'Baja'), ('info', 'Informativa')]


class SurfaceSettings(models.Model):
    client = models.OneToOneField('core.Client', on_delete=models.CASCADE, related_name='surface')
    active = models.BooleanField('Revisar la superficie externa', default=False)
    frequency_days = models.PositiveSmallIntegerField('Frecuencia', choices=[(7, 'Cada semana'), (30, 'Cada mes')], default=7)
    requested_at = models.DateTimeField(null=True, blank=True)
    last_run_at = models.DateTimeField(null=True, blank=True)
    updated_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name='+')
    objects = ScopedManager()
    customer_lookup = 'client_id'


class SurfaceTarget(models.Model):
    KINDS = [('ip', 'Dirección IP'), ('domain', 'Dominio')]
    client = models.ForeignKey('core.Client', on_delete=models.CASCADE, related_name='surface_targets')
    kind = models.CharField(max_length=8, choices=KINDS)
    value = models.CharField(max_length=253)
    label = models.CharField('Qué es', max_length=150, blank=True)
    created_at = models.DateTimeField(default=timezone.now)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name='+')
    objects = ScopedManager()
    customer_lookup = 'client_id'

    class Meta:
        ordering = ['kind', 'value']
        constraints = [models.UniqueConstraint(fields=['client', 'value'], name='unique_surface_target')]


class SurfaceAuthorization(models.Model):
    """Autorización del cliente para revisar desde fuera una lista cerrada de objetivos. No se edita: se retira."""
    METHODS = [('portal', 'En el portal, con verificación en dos pasos'), ('written', 'Por escrito, registrada por el SOC')]
    client = models.ForeignKey('core.Client', on_delete=models.CASCADE, related_name='surface_authorizations')
    targets = models.JSONField(default=list)
    method = models.CharField(max_length=8, choices=METHODS)
    granted_name = models.CharField('Quién autoriza', max_length=150)
    granted_role = models.CharField('Cargo', max_length=150, blank=True)
    granted_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name='+')
    reference = models.CharField('Documento o correo', max_length=200, blank=True)
    granted_at = models.DateTimeField(default=timezone.now)
    valid_until = models.DateField()
    recorded_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name='+')
    revoked_at = models.DateTimeField(null=True, blank=True)
    revoked_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name='+')
    objects = ScopedManager()
    customer_lookup = 'client_id'

    class Meta:
        ordering = ['-granted_at', '-pk']


class SurfaceRun(models.Model):
    """Una revisión: qué se comprobó de cada objetivo y qué no se pudo comprobar."""
    client = models.ForeignKey('core.Client', on_delete=models.CASCADE, related_name='surface_runs')
    started_at = models.DateTimeField(default=timezone.now)
    finished_at = models.DateTimeField(null=True, blank=True)
    complete = models.BooleanField(default=False)
    results = models.JSONField(default=list)
    objects = ScopedManager()
    customer_lookup = 'client_id'

    class Meta:
        ordering = ['-started_at', '-pk']


class SurfaceFinding(models.Model):
    KINDS = [('port', 'Servicio expuesto'), ('tls', 'Certificado'), ('spf', 'SPF'), ('dmarc', 'DMARC')]
    client = models.ForeignKey('core.Client', on_delete=models.CASCADE, related_name='surface_findings')
    target = models.CharField(max_length=253)
    kind = models.CharField(max_length=8, choices=KINDS)
    key = models.CharField(max_length=40)
    title = models.CharField(max_length=200)
    detail = models.CharField(max_length=500, blank=True)
    advice = models.CharField(max_length=500, blank=True)
    severity = models.CharField(max_length=8, choices=SEVERITIES)
    first_seen = models.DateTimeField()
    last_seen = models.DateTimeField()
    resolved_at = models.DateTimeField(null=True, blank=True)
    review = models.CharField(max_length=10, choices=[('pending', 'Por revisar'), ('reviewed', 'Revisado')], default='pending')
    reviewed_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name='+')
    reviewed_at = models.DateTimeField(null=True, blank=True)
    objects = ScopedManager()
    customer_lookup = 'client_id'

    class Meta:
        ordering = ['resolved_at', '-last_seen', 'pk']
        constraints = [models.UniqueConstraint(fields=['client', 'target', 'kind', 'key'], name='unique_surface_finding')]
