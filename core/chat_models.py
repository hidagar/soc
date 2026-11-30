"""Avisos urgentes también por Microsoft Teams, Telegram, WhatsApp y webhook (canales del cliente)."""
from django.db import models

from .scope import ScopedManager


class ChatChannel(models.Model):
    """Canal de chat de un cliente para recibir sus avisos urgentes, además del correo.

    Teams: URL de un flujo de Workflows («Publicar en un canal cuando se recibe una solicitud de
    webhook»). La URL lleva su firma y basta para publicar, así que se guarda cifrada y no se muestra.
    Telegram: identificador del grupo; el bot es único para todo el SOC (SOC_PORTAL_TELEGRAM_BOT_TOKEN).
    WhatsApp: hasta 5 números del cliente, cifrados (`encrypted_target`, lista JSON); el número emisor y su
    token son de la empresa que da el servicio («Ajustes de WhatsApp», `WhatsAppSettings`).
    Webhook: URL HTTPS del cliente, cifrada, y el secreto con el que el SOC firma cada envío (`encrypted_secret`).
    """
    class Kind(models.TextChoices):
        TEAMS = 'teams', 'Microsoft Teams'
        TELEGRAM = 'telegram', 'Telegram'
        WHATSAPP = 'whatsapp', 'WhatsApp'
        WEBHOOK = 'webhook', 'Webhook'

    client = models.ForeignKey('core.Client', on_delete=models.CASCADE, related_name='chat_channels')
    kind = models.CharField(max_length=16, choices=Kind.choices)
    enabled = models.BooleanField(default=False)
    # Solo se envían los avisos creados desde la activación: activar no vacía la cola antigua en el chat.
    enabled_at = models.DateTimeField(null=True, blank=True)
    encrypted_target = models.TextField(blank=True)
    encrypted_secret = models.TextField(blank=True)  # webhook: secreto de la firma HMAC
    chat_id = models.CharField(max_length=64, blank=True)
    label = models.CharField('Nombre del canal o grupo', max_length=120, blank=True)
    last_test_at = models.DateTimeField(null=True, blank=True)
    last_test_ok = models.BooleanField(null=True)
    last_test_error = models.CharField(max_length=250, blank=True)
    updated_at = models.DateTimeField(auto_now=True)
    objects = ScopedManager()
    customer_lookup = 'client_id'

    class Meta:
        ordering = ['client', 'kind']
        constraints = [models.UniqueConstraint(fields=['client', 'kind'], name='chat_channel_client_kind')]

    @property
    def configured(self):
        if self.kind == self.Kind.TELEGRAM:
            return bool(self.chat_id)
        if self.kind == self.Kind.WEBHOOK:
            return bool(self.encrypted_target and self.encrypted_secret)
        return bool(self.encrypted_target)


class ChatNotice(models.Model):
    """Un aviso urgente publicado (o intentado) en un canal de chat. Uno por aviso y canal: repetir el
    trabajo no lo vuelve a enviar."""
    class Status(models.TextChoices):
        PENDING = 'pending', 'Pendiente'
        SENDING = 'sending', 'Enviando'
        ACCEPTED = 'accepted', 'Aceptado por el servicio'
        DELIVERED = 'delivered', 'Publicado en Telegram'
        SUPPRESSED = 'suppressed', 'Agrupado o desactivado'
        FAILED = 'failed', 'Error de envío'
        UNCERTAIN = 'uncertain', 'Entrega por comprobar'
        EXPIRED = 'expired', 'Fuera de plazo'

    alert = models.ForeignKey('core.UrgentAlert', on_delete=models.CASCADE, related_name='chat_notices')
    channel = models.ForeignKey(ChatChannel, on_delete=models.CASCADE, related_name='notices')
    status = models.CharField(max_length=16, choices=Status.choices, default=Status.PENDING, db_index=True)
    attempts = models.PositiveSmallIntegerField(default=0)
    next_retry_at = models.DateTimeField(null=True, blank=True)
    last_attempt_at = models.DateTimeField(null=True, blank=True)
    sent_at = models.DateTimeField(null=True, blank=True)
    provider_id = models.CharField(max_length=64, blank=True)
    # WhatsApp: huellas de los números que ya aceptaron el aviso; un reintento no les vuelve a escribir.
    delivered_to = models.JSONField(default=list, blank=True)
    last_error = models.CharField(max_length=250, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    objects = ScopedManager()
    customer_lookup = 'alert__client_id'

    class Meta:
        ordering = ['-created_at']
        constraints = [models.UniqueConstraint(fields=['alert', 'channel'], name='chat_notice_alert_channel')]


class WhatsAppSettings(models.Model):
    """Número emisor de WhatsApp de la empresa que da el servicio (API oficial de Meta, Cloud API). Uno por instalación.

    El token se guarda cifrado y nunca se muestra. Los avisos salen con una plantilla aprobada en WhatsApp Manager
    (Meta exige plantilla para escribir primero): ver docs/reports-and-mail.md.
    """
    tenant = models.OneToOneField('core.Tenant', on_delete=models.CASCADE, null=True, blank=True, related_name='whatsapp_settings')
    phone_number_id = models.CharField('Identificador del número (Phone number ID)', max_length=20, blank=True)
    encrypted_token = models.TextField(blank=True)
    template_name = models.CharField('Nombre de la plantilla', max_length=100, default='aviso_urgente_soc')
    language = models.CharField('Idioma de la plantilla', max_length=8, default='es')
    api_version = models.CharField('Versión de la API Graph', max_length=8, default='v23.0')
    service_name = models.CharField('Nombre del servicio en los mensajes', max_length=80, default='Centro SOC de ib-red')
    display_number = models.CharField(max_length=40, blank=True)  # según Meta, al comprobar
    verified_name = models.CharField(max_length=120, blank=True)
    last_check_at = models.DateTimeField(null=True, blank=True)
    last_check_ok = models.BooleanField(null=True)
    last_check_error = models.CharField(max_length=250, blank=True)
    updated_at = models.DateTimeField(auto_now=True)

    @property
    def ready(self):
        return bool(self.phone_number_id and self.encrypted_token)
