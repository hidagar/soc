"""Ajustes de la empresa que da el servicio (marca e integraciones). Uno por instalación."""
from django.conf import settings
from django.db import models


class CompanySettings(models.Model):
    """Marca con la que el SOC se presenta en el panel, el portal del cliente, los informes, los PDF, los correos y
    los avisos. Los valores por defecto son los de ib-red: una instalación sin ajustes se ve igual que siempre.

    Los logos se guardan en la base (PNG re-codificado, como mucho 1 MB): no dependen de la carpeta de estáticos ni
    del disco, y se sirven en una dirección pública porque los usan los correos y los informes por enlace.
    """
    tenant = models.OneToOneField('core.Tenant', on_delete=models.CASCADE, null=True, blank=True, related_name='brand')
    name = models.CharField('Nombre de la empresa', max_length=80, default='ib-red empresas')
    short_name = models.CharField('Nombre corto', max_length=40, default='ib-red')
    product_name = models.CharField('Nombre del servicio', max_length=60, default='Centro SOC')
    support_email = models.EmailField('Correo de soporte', default='noc@ibred.es')
    support_phone = models.CharField('Teléfono de soporte', max_length=30, blank=True)
    website = models.URLField('Web', blank=True)
    legal_footer = models.CharField('Pie legal de informes y correos', max_length=300, blank=True)
    primary_color = models.CharField('Color principal', max_length=7, default='#0B612D')
    logo_dark = models.BinaryField(blank=True, null=True, editable=True)  # sobre fondo oscuro (menú, cabecera del portal)
    logo_light = models.BinaryField(blank=True, null=True, editable=True)  # sobre fondo claro (PDF, correo, impresión)
    updated_at = models.DateTimeField(auto_now=True)
    updated_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name='+')


class IntegrationSetting(models.Model):
    """Clave o ajuste de un servicio externo guardado desde «Ajustes de la empresa». Si no hay fila, se usa la variable
    de entorno del mismo nombre (instalaciones anteriores). Los valores secretos se guardan cifrados y no se muestran."""
    name = models.CharField(max_length=60)
    # Vacía: de la instalación (la plataforma). Con empresa: solo de esa empresa (p. ej. su bot de Telegram).
    tenant = models.ForeignKey('core.Tenant', on_delete=models.CASCADE, null=True, blank=True, related_name='integration_settings')
    encrypted_value = models.TextField()
    updated_at = models.DateTimeField(auto_now=True)
    updated_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name='+')

    class Meta:
        ordering = ['name']
        constraints = [models.UniqueConstraint(fields=['name', 'tenant'], name='integration_setting_per_tenant'),
                       models.UniqueConstraint(fields=['name'], condition=models.Q(tenant__isnull=True),
                                               name='integration_setting_installation')]
