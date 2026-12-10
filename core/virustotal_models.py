"""Reputación en VirusTotal bajo demanda (M8): clave por empresa y consultas guardadas. Lógica en core/virustotal.py."""
from django.conf import settings
from django.db import models
from django.utils import timezone


class VirusTotalSettings(models.Model):
    """Una por empresa. Sin la confirmación de licencia comercial no se puede activar."""
    tenant = models.OneToOneField('core.Tenant', on_delete=models.CASCADE, null=True, blank=True, related_name='virustotal_settings')
    enabled = models.BooleanField('Activar las consultas', default=False)
    encrypted_key = models.TextField(blank=True)
    commercial_confirmed_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name='+')
    commercial_confirmed_at = models.DateTimeField(null=True, blank=True)
    daily_limit = models.PositiveIntegerField('Consultas al día como mucho', default=200)
    cache_days = models.PositiveSmallIntegerField('Reutilizar una consulta durante (días)', default=7)
    last_error = models.CharField(max_length=250, blank=True)
    updated_at = models.DateTimeField(auto_now=True)
    updated_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name='+')


class VirusTotalLookup(models.Model):
    """Último resultado de un indicador para una empresa (caché). Solo el resumen: nunca la respuesta cruda."""
    KINDS = [('ip', 'IP'), ('domain', 'Dominio'), ('url', 'URL'), ('file', 'Hash de archivo')]
    tenant = models.ForeignKey('core.Tenant', on_delete=models.CASCADE, related_name='virustotal_lookups')
    kind = models.CharField(max_length=8, choices=KINDS)
    value = models.CharField(max_length=500)
    found = models.BooleanField(default=False)
    summary = models.JSONField(default=dict)
    looked_up_at = models.DateTimeField(default=timezone.now)
    looked_up_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name='+')

    class Meta:
        ordering = ['-looked_up_at', '-pk']
        constraints = [models.UniqueConstraint(fields=['tenant', 'kind', 'value'], name='unique_virustotal_lookup')]


class VirusTotalQuery(models.Model):
    """Cada llamada real a VirusTotal (para el límite diario y la auditoría de lo enviado)."""
    tenant = models.ForeignKey('core.Tenant', on_delete=models.CASCADE, related_name='virustotal_queries')
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name='+')
    kind = models.CharField(max_length=8)
    value = models.CharField(max_length=500)
    status = models.CharField(max_length=12)
    at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ['-at', '-pk']
        indexes = [models.Index(fields=['tenant', 'at'], name='vt_query_tenant_at')]
