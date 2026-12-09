"""Barrido retrospectivo de indicadores (ver core/ioc_sweep.py)."""
from django.conf import settings
from django.db import models
from django.utils import timezone

from .scope import ScopedManager


class MispSource(models.Model):
    """Instancia MISP de una empresa (solo lectura). La clave se guarda cifrada y no se muestra."""
    tenant = models.OneToOneField('core.Tenant', on_delete=models.CASCADE, related_name='misp_source')
    url = models.URLField('Dirección de MISP', max_length=255)
    encrypted_key = models.TextField(blank=True)
    ca_certificate = models.TextField('Certificado de la CA (opcional)', blank=True)
    tags = models.CharField('Etiquetas (opcional)', max_length=300, blank=True)
    days = models.PositiveSmallIntegerField('Días de indicadores', default=30)
    active = models.BooleanField(default=True)
    last_sync_at = models.DateTimeField(null=True, blank=True)
    last_ok_at = models.DateTimeField(null=True, blank=True)
    last_error = models.CharField(max_length=240, blank=True)
    last_count = models.PositiveIntegerField(default=0)
    ignored = models.PositiveIntegerField(default=0)  # dominios, hashes y otros tipos que no se pueden cruzar
    updated_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name='+')
    updated_at = models.DateTimeField(auto_now=True)


class SweepIndicator(models.Model):
    """Indicador de MISP o pegado a mano. De una empresa: solo se barre en sus clientes. Dato del SOC, nunca del cliente."""
    SOURCES = [('misp', 'MISP'), ('manual', 'Añadido a mano')]
    KINDS = [('ip', 'IP'), ('net', 'Red')]
    tenant = models.ForeignKey('core.Tenant', on_delete=models.CASCADE, related_name='sweep_indicators')
    source = models.CharField(max_length=8, choices=SOURCES)
    kind = models.CharField(max_length=4, choices=KINDS)
    value = models.CharField(max_length=64)
    label = models.CharField(max_length=200, blank=True)  # evento de MISP o motivo del boletín
    added_at = models.DateTimeField(default=timezone.now)
    seen_at = models.DateTimeField(default=timezone.now)  # última vez que la fuente lo publicaba
    added_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name='+')

    class Meta:
        constraints = [models.UniqueConstraint(fields=['tenant', 'source', 'value'], name='unique_sweep_indicator')]
        indexes = [models.Index(fields=['tenant', 'kind'], name='sweep_indicator_kind_idx')]


class SweepHit(models.Model):
    """Aparición pasada de un indicador en los datos de un cliente. Contexto para investigar: no acredita compromiso."""
    ROLES = [('destination', 'Conexión saliente hacia el indicador'), ('source', 'Tráfico entrante permitido desde el indicador'),
             ('m365', 'Inicio de sesión de Microsoft 365 desde el indicador')]
    REVIEW = [('pending', 'Por revisar'), ('reviewed', 'Revisado'), ('incident', 'Incidencia abierta')]
    client_scope_id = models.PositiveBigIntegerField(db_index=True, editable=False)
    source = models.CharField(max_length=8)  # qfeeds, misp, manual
    indicator = models.CharField(max_length=64)
    ip = models.GenericIPAddressField()
    label = models.CharField(max_length=200, blank=True)
    role = models.CharField(max_length=12, choices=ROLES)
    events = models.PositiveIntegerField(default=0)
    allowed = models.PositiveIntegerField(default=0)
    first_seen = models.DateTimeField()
    last_seen = models.DateTimeField()
    review = models.CharField(max_length=10, choices=REVIEW, default='pending', db_index=True)
    reviewed_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name='+')
    reviewed_at = models.DateTimeField(null=True, blank=True)
    incident = models.ForeignKey('core.Incident', on_delete=models.SET_NULL, null=True, blank=True, related_name='+')
    created_at = models.DateTimeField(default=timezone.now)
    updated_at = models.DateTimeField(default=timezone.now)
    objects = ScopedManager()
    customer_lookup = 'client_scope_id'

    class Meta:
        ordering = ['-last_seen', '-pk']
        constraints = [models.UniqueConstraint(fields=['source', 'indicator', 'ip', 'client_scope_id', 'role'], name='unique_sweep_hit')]
