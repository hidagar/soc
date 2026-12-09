"""Plan de respuesta a incidentes de cada cliente, ejercicios y notificación NIS2 de las incidencias (M4).

Lógica y páginas en core/response_plan.py y core/response_views.py.
"""
from django.conf import settings
from django.db import models
from django.utils import timezone

from .scope import ScopedManager

NIS2_STATUS = [('unknown', 'Por determinar'), ('essential', 'Entidad esencial'), ('important', 'Entidad importante'),
               ('not_subject', 'No sujeta a NIS2')]
IMPACT = [('high', 'Alto'), ('medium', 'Medio'), ('low', 'Bajo')]


class ResponsePlan(models.Model):
    """Borrador vigente del plan de un cliente. Lo que se acuerda se congela en `ResponsePlanVersion`."""
    client = models.OneToOneField('core.Client', on_delete=models.CASCADE, related_name='response_plan')
    nis2_status = models.CharField('Situación ante NIS2', max_length=16, choices=NIS2_STATUS, default='unknown')
    authority = models.CharField('CSIRT o autoridad a la que notificar', max_length=200, blank=True,
                                 help_text='Por ejemplo, INCIBE-CERT o CCN-CERT, según el sector y el tipo de entidad.')
    authority_contact = models.CharField('Cómo se notifica', max_length=300, blank=True,
                                         help_text='Formulario, dirección o teléfono de la autoridad.')
    activation = models.TextField('Cuándo se activa el plan', blank=True, max_length=3000)
    escalation = models.TextField('Escalado y decisiones', blank=True, max_length=3000)
    communication = models.TextField('Comunicación (empleados, clientes, prensa)', blank=True, max_length=3000)
    recovery = models.TextField('Recuperación y vuelta a la normalidad', blank=True, max_length=3000)
    review_months = models.PositiveSmallIntegerField('Revisión', choices=[(6, 'Cada 6 meses'), (12, 'Cada año')], default=12)
    next_review = models.DateField('Próxima revisión', null=True, blank=True)
    published = models.BooleanField('Mostrar la versión vigente en el portal del cliente', default=False)
    updated_at = models.DateTimeField(auto_now=True)
    updated_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name='+')
    objects = ScopedManager()
    customer_lookup = 'client_id'


class CrisisContact(models.Model):
    client = models.ForeignKey('core.Client', on_delete=models.CASCADE, related_name='crisis_contacts')
    name = models.CharField('Nombre', max_length=150)
    role = models.CharField('Papel en la crisis', max_length=150, help_text='Por ejemplo: decide la desconexión, informática, dirección.')
    organization = models.CharField('Empresa', max_length=150, blank=True, help_text='Vacía: el propio cliente.')
    phone = models.CharField('Teléfono', max_length=40, blank=True)
    email = models.EmailField('Correo', blank=True)
    availability = models.CharField('Disponibilidad', max_length=120, blank=True, help_text='Por ejemplo: 24 h, horario laboral.')
    decides = models.BooleanField('Puede tomar decisiones', default=False)
    position = models.PositiveSmallIntegerField('Orden', default=10)
    objects = ScopedManager()
    customer_lookup = 'client_id'

    class Meta:
        ordering = ['position', 'pk']


class CriticalAsset(models.Model):
    client = models.ForeignKey('core.Client', on_delete=models.CASCADE, related_name='critical_assets')
    name = models.CharField('Activo o servicio', max_length=150)
    description = models.CharField('Para qué sirve', max_length=300, blank=True)
    impact = models.CharField('Impacto si se para', max_length=8, choices=IMPACT, default='high')
    recovery_target = models.CharField('Tiempo máximo sin servicio', max_length=80, blank=True, help_text='Por ejemplo: 4 horas.')
    owner = models.CharField('Responsable', max_length=150, blank=True)
    position = models.PositiveSmallIntegerField('Orden', default=10)
    objects = ScopedManager()
    customer_lookup = 'client_id'

    class Meta:
        ordering = ['position', 'pk']


class ResponsePlanVersion(models.Model):
    """Versión aprobada del plan, tal como se acordó (`data`) y con su SHA-256 canónico. No se edita."""
    client = models.ForeignKey('core.Client', on_delete=models.CASCADE, related_name='response_versions')
    number = models.PositiveIntegerField()
    note = models.CharField('Qué cambia', max_length=300, blank=True)
    data = models.JSONField()
    digest = models.CharField(max_length=64)
    created_at = models.DateTimeField(default=timezone.now)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name='+')
    objects = ScopedManager()
    customer_lookup = 'client_id'

    class Meta:
        ordering = ['-number']
        constraints = [models.UniqueConstraint(fields=['client', 'number'], name='unique_response_version')]


class ResponseExercise(models.Model):
    KINDS = [('tabletop', 'Ejercicio de mesa'), ('technical', 'Prueba técnica'), ('real', 'Incidente real (lecciones aprendidas)')]
    client = models.ForeignKey('core.Client', on_delete=models.CASCADE, related_name='response_exercises')
    held_on = models.DateField('Fecha')
    kind = models.CharField('Tipo', max_length=12, choices=KINDS, default='tabletop')
    scenario = models.CharField('Escenario', max_length=300)
    participants = models.CharField('Participantes', max_length=500, blank=True)
    result = models.TextField('Resultado y lecciones (lo ve el cliente)', max_length=4000)
    internal_note = models.TextField('Nota interna', blank=True, max_length=3000)
    visible = models.BooleanField('Mostrar al cliente', default=True)
    improvements = models.ManyToManyField('core.PlanItem', blank=True, related_name='exercises')
    created_at = models.DateTimeField(default=timezone.now)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name='+')
    objects = ScopedManager()
    customer_lookup = 'client_id'

    class Meta:
        ordering = ['-held_on', '-pk']


class IncidentNotification(models.Model):
    """Notificación a la autoridad de una incidencia (art. 23 NIS2): decisión y fechas de cada envío.

    Los plazos se calculan desde `aware_at` (por defecto, la detección de la incidencia): alerta temprana en 24 h,
    notificación en 72 h e informe final un mes después de la notificación.
    """
    DECISIONS = [('pending', 'Por decidir'), ('yes', 'Significativo: hay que notificar'), ('no', 'No significativo')]
    incident = models.OneToOneField('core.Incident', on_delete=models.CASCADE, related_name='nis2')
    significant = models.CharField('¿Incidente significativo?', max_length=8, choices=DECISIONS, default='pending')
    reason = models.TextField('Por qué', blank=True, max_length=2000)
    aware_at = models.DateTimeField('Conocimiento del incidente')
    early_warning_at = models.DateTimeField('Alerta temprana enviada', null=True, blank=True)
    notification_at = models.DateTimeField('Notificación enviada', null=True, blank=True)
    final_at = models.DateTimeField('Informe final enviado', null=True, blank=True)
    reference = models.CharField('Referencia de la autoridad', max_length=120, blank=True)
    decided_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name='+')
    decided_at = models.DateTimeField(null=True, blank=True)
    updated_at = models.DateTimeField(auto_now=True)
    objects = ScopedManager()
    customer_lookup = 'incident__client_id'
