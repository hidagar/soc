"""Plan de seguridad de cada cliente (M3): analista asignado, tareas con responsable y fecha, y revisiones periódicas.

Lógica y páginas en core/security_plan.py y core/plan_views.py.
"""
from django.conf import settings
from django.db import models
from django.utils import timezone

from .scope import ScopedManager

OWNERS = [('client', 'Cliente'), ('soc', 'Equipo SOC'), ('provider', 'Proveedor')]
PRIORITIES = [('high', 'Alta'), ('medium', 'Media'), ('low', 'Baja')]
STATUSES = [('planned', 'Pendiente'), ('in_progress', 'En curso'), ('done', 'Hecha'), ('discarded', 'Descartada')]
OPEN = ('planned', 'in_progress')
REVIEW_MONTHS = [(1, 'Cada mes'), (3, 'Cada 3 meses'), (6, 'Cada 6 meses'), (12, 'Cada año')]


class SecurityPlan(models.Model):
    """Datos generales del plan de un cliente. Sin fila, el cliente no tiene plan."""
    client = models.OneToOneField('core.Client', on_delete=models.CASCADE, related_name='security_plan')
    analyst = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name='+',
                                verbose_name='Analista asignado')
    summary = models.TextField('Objetivo del plan (lo ve el cliente)', blank=True, max_length=1500)
    review_months = models.PositiveSmallIntegerField('Revisión', choices=REVIEW_MONTHS, default=3)
    next_review = models.DateField('Próxima revisión', null=True, blank=True)
    published = models.BooleanField('Mostrar el plan en el portal del cliente', default=False)
    updated_at = models.DateTimeField(auto_now=True)
    updated_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name='+')
    objects = ScopedManager()
    customer_lookup = 'client_id'


class PlanItem(models.Model):
    """Una mejora del plan. No se borra: se descarta, y cada cambio queda en `PlanItemChange`."""
    client = models.ForeignKey('core.Client', on_delete=models.CASCADE, related_name='plan_items')
    title = models.CharField('Mejora', max_length=200)
    detail = models.TextField('Qué hay que hacer (lo ve el cliente)', blank=True, max_length=2000)
    internal_note = models.TextField('Nota interna del SOC', blank=True, max_length=2000)
    measure = models.CharField('Medida NIS2/ENS', max_length=24, blank=True)
    owner = models.CharField('Quién actúa', max_length=16, choices=OWNERS, default='client')
    owner_name = models.CharField('Responsable concreto', max_length=120, blank=True)
    priority = models.CharField('Prioridad', max_length=8, choices=PRIORITIES, default='medium')
    due_date = models.DateField('Fecha prevista', null=True, blank=True)
    status = models.CharField('Estado', max_length=16, choices=STATUSES, default='planned')
    visible = models.BooleanField('Mostrar al cliente', default=True)
    created_at = models.DateTimeField(default=timezone.now)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name='+')
    updated_at = models.DateTimeField(auto_now=True)
    completed_at = models.DateTimeField(null=True, blank=True)
    objects = ScopedManager()
    customer_lookup = 'client_id'

    class Meta:
        ordering = [models.F('due_date').asc(nulls_last=True), 'pk']


class PlanItemChange(models.Model):
    """Historial de una mejora: qué cambió, quién y cuándo. No se edita."""
    item = models.ForeignKey(PlanItem, on_delete=models.CASCADE, related_name='changes')
    at = models.DateTimeField(default=timezone.now)
    author = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name='+')
    text = models.CharField(max_length=600)
    note = models.TextField(blank=True, max_length=2000)
    objects = ScopedManager()
    customer_lookup = 'item__client_id'

    class Meta:
        ordering = ['-at', '-pk']


class PlanReview(models.Model):
    """Revisión periódica del plan, con la foto de lo que el cliente veía en ese momento. No se edita."""
    client = models.ForeignKey('core.Client', on_delete=models.CASCADE, related_name='plan_reviews')
    reviewed_at = models.DateTimeField(default=timezone.now)
    reviewer = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name='+')
    reviewer_name = models.CharField(max_length=150, blank=True)
    summary = models.TextField('Conclusiones (las ve el cliente)', max_length=3000)
    internal_note = models.TextField('Nota interna', blank=True, max_length=3000)
    snapshot = models.JSONField(default=dict)
    next_review = models.DateField(null=True, blank=True)
    objects = ScopedManager()
    customer_lookup = 'client_id'

    class Meta:
        ordering = ['-reviewed_at', '-pk']
