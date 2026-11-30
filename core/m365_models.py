"""Microsoft 365 y Entra ID (ver core/m365.py)."""
from django.conf import settings
from django.db import models
from django.utils import timezone

from .scope import ScopedManager


class M365App(models.Model):
    """Aplicación multiinquilino de Entra ID de una empresa (permiso ActivityFeed.Read de Office 365 Management APIs).
    El secreto se guarda cifrado y no se vuelve a mostrar."""
    tenant = models.OneToOneField('core.Tenant', on_delete=models.CASCADE, related_name='m365_app')
    client_id = models.CharField('Identificador de la aplicación (client ID)', max_length=36)
    encrypted_secret = models.TextField(blank=True)
    secret_expires = models.DateField('Caducidad del secreto', null=True, blank=True)
    updated_at = models.DateTimeField(auto_now=True)
    updated_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name='+')


class M365Connection(models.Model):
    """Inquilino de Microsoft 365 de un cliente. Sus eventos solo se atribuyen desde `assigned_at` (invariante 2)."""
    STATUSES = [('pending', 'Pendiente de consentimiento'), ('active', 'Recogiendo'), ('paused', 'En pausa'),
                ('error', 'Con error')]
    client = models.OneToOneField('core.Client', on_delete=models.CASCADE, related_name='m365')
    ms_tenant_id = models.UUIDField('Identificador del inquilino', null=True, blank=True, unique=True)
    status = models.CharField(max_length=10, choices=STATUSES, default='pending')
    consent_nonce = models.CharField(max_length=40, blank=True)  # un solo uso: el enlace de consentimiento caduca al usarse
    assigned_at = models.DateTimeField(null=True, blank=True)
    subscribed_at = models.DateTimeField(null=True, blank=True)
    cursors = models.JSONField(default=dict, blank=True)  # tipo de contenido → fin de la última ventana leída entera
    state = models.JSONField(default=dict, blank=True)  # últimos países e inicios de sesión por usuario (acotado)
    last_ok_at = models.DateTimeField(null=True, blank=True)
    last_error = models.CharField(max_length=240, blank=True)
    created_at = models.DateTimeField(default=timezone.now)
    objects = ScopedManager()
    customer_lookup = 'client_id'


class M365Detection(models.Model):
    """Comportamiento de Microsoft 365 que el SOC revisa. Una detección no acredita compromiso (invariante 4)."""
    KINDS = [('foreign_login', 'Acceso desde un país no habitual'), ('impossible_travel', 'Viaje imposible'),
             ('login_failures', 'Muchos inicios de sesión fallidos'), ('mfa_removed', 'MFA desactivado o métodos borrados'),
             ('admin_role', 'Nuevo administrador'), ('app_consent', 'Consentimiento a una aplicación'),
             ('mail_forwarding', 'Reenvío o redirección del correo'), ('mailbox_access', 'Acceso total a un buzón ajeno')]
    REVIEW = [('pending', 'Por revisar'), ('reviewed', 'Revisada'), ('incident', 'Incidencia abierta')]
    connection = models.ForeignKey(M365Connection, on_delete=models.CASCADE, related_name='detections')
    client_scope_id = models.PositiveBigIntegerField(db_index=True, editable=False)  # cliente al observarla
    detection_key = models.CharField(max_length=120)
    kind = models.CharField(max_length=20, choices=KINDS)
    severity = models.CharField(max_length=8, default='medium')  # high, medium
    observed_at = models.DateTimeField(db_index=True)
    user = models.CharField(max_length=254, blank=True)
    ip = models.GenericIPAddressField(null=True, blank=True)
    country = models.CharField(max_length=2, blank=True)
    details = models.JSONField(default=dict, blank=True)  # operación y parámetros acotados, nunca el evento crudo
    review = models.CharField(max_length=10, choices=REVIEW, default='pending', db_index=True)
    reviewed_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name='+')
    reviewed_at = models.DateTimeField(null=True, blank=True)
    incident = models.ForeignKey('core.Incident', on_delete=models.SET_NULL, null=True, blank=True, related_name='+')
    created_at = models.DateTimeField(default=timezone.now)
    objects = ScopedManager()
    customer_lookup = 'client_scope_id'

    class Meta:
        ordering = ['-observed_at', '-pk']
        constraints = [models.UniqueConstraint(fields=['connection', 'detection_key'], name='unique_m365_detection')]
