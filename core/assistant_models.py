"""Asistente de IA para analistas con un modelo en el propio servidor (M6). Lógica en core/assistant.py."""
from django.conf import settings
from django.db import models
from django.utils import timezone

from .scope import ScopedManager


class AssistantSettings(models.Model):
    """Una para toda la instalación (el modelo corre en el servidor del SOC); la configura la plataforma."""
    enabled = models.BooleanField('Activar el asistente', default=False)
    url = models.CharField('Dirección de Ollama', max_length=200, default='http://127.0.0.1:11434')
    model = models.CharField('Modelo', max_length=100, default='qwen2.5:7b')
    # Servidor propio fuera de la red (una máquina con GPU publicada en Internet): solo HTTPS verificado y con clave.
    remote = models.BooleanField('Servidor propio publicado en Internet (HTTPS con clave)', default=False)
    encrypted_token = models.TextField(blank=True)
    timeout = models.PositiveSmallIntegerField('Tiempo máximo por respuesta (s)', default=150)
    context_chars = models.PositiveIntegerField('Tamaño máximo del contexto (caracteres)', default=12000)
    test_requested_at = models.DateTimeField(null=True, blank=True)
    tested_at = models.DateTimeField(null=True, blank=True)
    test_seconds = models.FloatField(null=True, blank=True)
    test_tokens_per_second = models.FloatField(null=True, blank=True)
    test_error = models.CharField(max_length=250, blank=True)
    updated_at = models.DateTimeField(auto_now=True)
    updated_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name='+')


class AssistantDraft(models.Model):
    """Un borrador del asistente sobre una incidencia. Nada se aplica sin que una persona lo acepte."""
    KINDS = [('summary', 'Resumen del caso'), ('next_steps', 'Siguientes pasos'), ('customer', 'Borrador para el cliente')]
    STATUSES = [('pending', 'En cola'), ('running', 'Redactando'), ('ready', 'Listo para revisar'), ('failed', 'Falló'),
                ('accepted', 'Aceptado'), ('discarded', 'Descartado')]
    incident = models.ForeignKey('core.Incident', on_delete=models.CASCADE, related_name='assistant_drafts')
    kind = models.CharField(max_length=12, choices=KINDS)
    status = models.CharField(max_length=10, choices=STATUSES, default='pending')
    model = models.CharField(max_length=100, blank=True)
    context_sha256 = models.CharField(max_length=64, blank=True)
    context_chars = models.PositiveIntegerField(default=0)
    text = models.TextField(blank=True)
    final_text = models.TextField(blank=True)
    error = models.CharField(max_length=250, blank=True)
    seconds = models.FloatField(null=True, blank=True)
    requested_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, related_name='+')
    requested_at = models.DateTimeField(default=timezone.now)
    finished_at = models.DateTimeField(null=True, blank=True)
    decided_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name='+')
    decided_at = models.DateTimeField(null=True, blank=True)
    objects = ScopedManager()
    customer_lookup = 'incident__client_id'

    class Meta:
        ordering = ['-requested_at', '-pk']
