"""Panel central de instalaciones (solo en la instalación de quien vende, SOC_PORTAL_VENDOR=1). Ver core/central.py."""
from django.conf import settings
from django.db import models
from django.utils import timezone


class Installation(models.Model):
    """Instalación vendida: titular, su identificador y lo último que ha informado (sin datos de sus clientes)."""
    name = models.CharField('Nombre', max_length=120)
    licensee = models.CharField('Titular de la licencia', max_length=120)
    contact_email = models.EmailField('Contacto', blank=True)
    installation_id = models.UUIDField('Identificador de la instalación', null=True, blank=True, unique=True)
    notes = models.TextField('Notas', blank=True)
    active = models.BooleanField(default=True)
    created_at = models.DateTimeField(default=timezone.now)
    # Token del informe diario: solo su huella. Se muestra una vez al crearlo.
    token_hash = models.CharField(max_length=64, blank=True, db_index=True)
    token_created_at = models.DateTimeField(null=True, blank=True)
    last_report_at = models.DateTimeField(null=True, blank=True)
    last_version = models.CharField(max_length=20, blank=True)
    last_license_state = models.CharField(max_length=20, blank=True)
    last_license_id = models.CharField(max_length=40, blank=True)
    last_counts = models.JSONField(default=dict, blank=True)

    class Meta:
        ordering = ['name']


class IssuedLicense(models.Model):
    """Licencia emitida para una instalación (la más reciente es la que recibe en su informe diario)."""
    installation = models.ForeignKey(Installation, on_delete=models.CASCADE, related_name='licenses')
    license_id = models.CharField(max_length=40, unique=True)
    license_text = models.TextField()
    expires = models.DateField()
    modules = models.JSONField(default=list)
    max_clients = models.PositiveIntegerField(default=0)
    max_tenants = models.PositiveIntegerField(default=0)
    issued_at = models.DateTimeField(default=timezone.now)
    issued_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name='+')

    class Meta:
        ordering = ['-issued_at', '-pk']
