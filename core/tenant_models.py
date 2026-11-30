"""Empresas (inquilinos) de una instalación multiempresa: cada una con sus clientes y sus usuarios."""
from django.db import models
from django.utils import timezone


class Tenant(models.Model):
    """Empresa que da el servicio SOC a sus clientes (un integrador o MSSP).

    Cada cliente y cada usuario del SOC pertenecen a una. Un usuario con «todos los clientes» ve los de su empresa,
    nunca los de otra. La empresa «plataforma» es la que opera la instalación (copias, correo, Wazuh general, CrowdSec,
    salud): en una instalación con una sola empresa, esa es la plataforma y todo funciona como antes.
    """
    name = models.CharField('Nombre', max_length=120, unique=True)
    slug = models.SlugField('Identificador', max_length=40, unique=True)
    is_platform = models.BooleanField(default=False)
    active = models.BooleanField(default=True)
    # Dirección pública propia (https://soc.empresa.es): enlaces de correos, informes e invitaciones de sus clientes.
    # Vacía: la de la instalación (SOC_PUBLIC_ORIGIN). El dominio debe estar también en ALLOWED_HOSTS y en el proxy.
    public_origin = models.URLField('Dirección pública', max_length=200, blank=True)
    # Avisos internos de la empresa (solicitudes, decisiones de clientes, plazos). Vacío en la plataforma: el de
    # «Copias y recuperación».
    operational_email = models.EmailField('Correo de operaciones', blank=True)
    # Cuotas (fase 3): 0 es sin límite. Las comprueba el alta de clientes y de usuarios del SOC.
    max_clients = models.PositiveIntegerField('Máximo de clientes activos', default=0)
    max_staff = models.PositiveIntegerField('Máximo de usuarios del SOC activos', default=0)
    # Módulos de la licencia que puede usar (core/licensing.py). Vacío (None): todos los de la licencia.
    modules = models.JSONField('Módulos', null=True, blank=True)
    # Datos regionales (core/regional.py). Vacíos: los de la instalación.
    time_zone = models.CharField('Zona horaria', max_length=64, blank=True)
    home_countries = models.CharField('Países habituales de los clientes', max_length=80, blank=True)
    created_at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ['-is_platform', 'name']
        constraints = [models.UniqueConstraint(fields=['is_platform'], condition=models.Q(is_platform=True),
                                               name='single_platform_tenant')]

    def __str__(self):
        return self.name


def platform_tenant_id():
    """Empresa plataforma (la crea si aún no existe): valor por defecto de clientes y usuarios nuevos."""
    tenant = Tenant.objects.filter(is_platform=True).only('pk').first()
    if tenant is None:
        tenant, _ = Tenant.objects.get_or_create(slug='ib-red', defaults={'name': 'ib-red empresas', 'is_platform': True})
    return tenant.pk
