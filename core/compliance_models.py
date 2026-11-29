"""Evidencias de cumplimiento (NIS2, ENS) congeladas por periodo para un cliente."""
from django.conf import settings
from django.db import models
from django.utils import timezone

from .scope import ScopedManager


class ComplianceSnapshot(models.Model):
    """Fotografía fechada de las evidencias que aporta el SOC sobre un cliente en un periodo.

    `data` es la proyección para el cliente (solo cifras agregadas y textos publicables, invariante 3) y `digest` su
    SHA-256 canónico: si alguien cambia el contenido, deja de coincidir. Se publica en el portal cuando el SOC lo decide;
    retirarla no la borra.
    """
    client = models.ForeignKey('core.Client', on_delete=models.CASCADE, related_name='compliance_snapshots')
    period_start = models.DateTimeField()
    period_end = models.DateTimeField()
    created_at = models.DateTimeField(default=timezone.now)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name='+')
    data = models.JSONField()
    digest = models.CharField(max_length=64)
    published_at = models.DateTimeField(null=True, blank=True)
    objects = ScopedManager()
    customer_lookup = 'client_id'

    class Meta:
        ordering = ['-created_at', '-pk']
