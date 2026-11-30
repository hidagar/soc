"""Acceso por empresa (multiempresa).

- `scope_ids(access)`: clientes que puede ver un usuario del SOC que no es superusuario. Con «todos los clientes», los
  de su empresa; si no, los que tiene asignados y que sean de su empresa. Es el ámbito del middleware
  (`customer_scope`), así que los modelos acotados por cliente quedan aislados entre empresas sin cambiar cada vista.
- `tenant_wide(user)`: todos los clientes de su empresa (lo que antes era el «acceso global»).
- `platform_access(user)`: superusuario o gestor de todos los clientes de la empresa plataforma. Solo este nivel ve lo
  que es de toda la instalación: correo, copias, salud de los trabajos, auditoría, Wazuh general, CrowdSec, reputación
  propia, bloqueos para todos los clientes, agentes sin asignar, marca, claves y empresas.
- Un superusuario no tiene ámbito (ve todo): las cuentas de superusuario son solo para quien opera la plataforma.
"""


def access_of(user):
    from .models import StaffAccess
    if not getattr(user, 'is_authenticated', False):
        return None
    cached = getattr(user, '_soc_access_cache', False)
    if cached is not False:
        return cached
    access = StaffAccess.objects.select_related('tenant').filter(user=user).first()
    user._soc_access_cache = access
    return access


def tenant_of(user):
    """Empresa del usuario. Un superusuario sin acceso explícito es de la plataforma."""
    from .models import Tenant
    access = access_of(user)
    if access is not None:
        return access.tenant
    return Tenant.objects.filter(is_platform=True).first() if getattr(user, 'is_superuser', False) else None


def tenant_wide(user):
    access = access_of(user)
    return bool(getattr(user, 'is_superuser', False) or (access and access.all_clients and access.role != 'customer'))


def platform_access(user):
    access = access_of(user)
    if getattr(user, 'is_superuser', False):
        return True
    return bool(access and access.all_clients and access.role != 'customer' and access.tenant.is_platform)


def scope_ids(access):
    from .models import Client
    if access is None:
        return []
    own = Client._base_manager.filter(tenant_id=access.tenant_id)
    if access.all_clients and access.role != 'customer':
        return list(own.values_list('pk', flat=True))
    return list(access.clients.filter(tenant_id=access.tenant_id).values_list('pk', flat=True))


def users_of(tenant):
    """Usuarios del SOC de una empresa (para elegir responsables): nunca los de otra."""
    from django.contrib.auth import get_user_model
    return get_user_model().objects.filter(soc_access__tenant=tenant).exclude(soc_access__role='customer')


# --- Empresa activa (fase 2): de quién es la marca, el correo, los canales y los enlaces ------------------------------

from contextlib import contextmanager  # noqa: E402
from contextvars import ContextVar  # noqa: E402

active_tenant = ContextVar('soc_active_tenant', default=None)


def platform():
    from .models import Tenant
    return Tenant.objects.filter(is_platform=True).first()


def current():
    """Empresa de la petición (la del usuario o la del dominio) o la que fija un trabajo con `using`; si no, la plataforma."""
    return active_tenant.get() or platform()


@contextmanager
def using(tenant):
    """Prepara correos, avisos, PDF y enlaces con la marca, el correo, el dominio y la zona horaria de `tenant`
    (p. ej. el del cliente)."""
    from django.utils import timezone
    from .regional import zone_for
    token = active_tenant.set(tenant)
    try:
        with timezone.override(zone_for(tenant)):
            yield tenant
    finally:
        active_tenant.reset(token)


def for_host(host):
    """Empresa cuyo dominio propio es `host` (sin puerto), para las páginas sin sesión (acceso, informes por enlace)."""
    from urllib.parse import urlsplit
    from .models import Tenant
    host = (host or '').split(':')[0].lower()
    if not host:
        return None
    for tenant in Tenant.objects.exclude(public_origin='').only('pk', 'public_origin', 'is_platform', 'active', 'name', 'slug'):
        if (urlsplit(tenant.public_origin).hostname or '').lower() == host:
            return tenant
    return None


def request_tenant(request):
    access = access_of(request.user)
    if access is not None:
        return access.tenant
    if getattr(request.user, 'is_authenticated', False):
        return platform()
    try:
        return for_host(request.get_host())
    except Exception:  # Host no permitido: Django lo rechazará igualmente
        return None


def is_platform(tenant):
    return tenant is None or tenant.is_platform


ACTIVE = object()


def own_row(model, tenant=ACTIVE):
    """Fila de ajustes (marca, correo, WhatsApp) de `tenant` (por defecto, la empresa activa; None es la plataforma).

    La plataforma también usa la fila sin empresa de instalaciones anteriores a la fase 2. Otra empresa solo la suya:
    nunca la de la plataforma ni la de otra empresa.
    """
    from django.db.models import F, Q
    tenant = active_tenant.get() if tenant is ACTIVE else tenant
    if is_platform(tenant):
        return (model.objects.filter(Q(tenant__is_platform=True) | Q(tenant__isnull=True))
                .order_by(F('tenant_id').desc(nulls_last=True), 'pk').first())
    return model.objects.filter(tenant=tenant).first()


def new_row(model, tenant=None):
    """Fila nueva sin guardar para la empresa activa (la página de ajustes la guarda al enviar el formulario)."""
    tenant = tenant if tenant is not None else (active_tenant.get() or platform())
    return model(tenant=tenant)


def mail_config(tenant=None):
    """Cuenta de SendGrid con la que salen los correos de `tenant`: la suya si la tiene activada; si no, la de la
    plataforma (con la marca y el dominio de la empresa, porque los fija la empresa activa)."""
    from .models import MailSettings
    tenant = tenant if tenant is not None else active_tenant.get()
    if not is_platform(tenant):
        row = MailSettings.objects.filter(tenant=tenant, enabled=True).first()
        if row is not None:
            return row
    return own_row(MailSettings, None)


def client_tenant(client):
    """Empresa de un cliente (o de un id de cliente) sin pasar por el ámbito de la petición."""
    from .models import Client, Tenant
    if client is None:
        return None
    tenant_id = client.tenant_id if hasattr(client, 'tenant_id') else (
        Client._base_manager.filter(pk=client).values_list('tenant_id', flat=True).first())
    return Tenant.objects.filter(pk=tenant_id).first() if tenant_id else None


@contextmanager
def for_client(client):
    """`using` con la empresa del cliente: correos, avisos, PDF y enlaces de ese cliente con su marca y su dominio."""
    with using(client_tenant(client) or active_tenant.get()) as tenant:
        yield tenant


def reports_base(tenant=ACTIVE):
    """Dirección HTTPS de los informes por enlace de `tenant` (por defecto, la empresa activa), sin barra final.

    La de su propia cuenta de correo, si la comprobó; si no, su dominio propio (`public_origin`); si tampoco, la de
    la plataforma comprobada. Lanza MailConfigurationError si no hay ninguna.
    """
    from .mail_delivery import MailConfigurationError
    from .models import MailSettings
    from .report_sharing import validate_public_url
    tenant = active_tenant.get() if tenant is ACTIVE else tenant
    if not is_platform(tenant):
        own = MailSettings.objects.filter(tenant=tenant).first()
        if own is not None and own.public_reports_url and own.public_reports_verified:
            return validate_public_url(own.public_reports_url)
        if tenant.public_origin:
            return validate_public_url(tenant.public_origin)
    config = own_row(MailSettings, None)
    if not config or not config.public_reports_url or not config.public_reports_verified:
        raise MailConfigurationError('Configura y comprueba la URL pública HTTPS de informes en Correo del SOC.')
    return validate_public_url(config.public_reports_url)


def reply_address(tenant=ACTIVE):
    """Dirección a la que responden los clientes: la de la cuenta de correo de la empresa o, si usa la de la
    plataforma, su correo de soporte (nunca el de la plataforma)."""
    from . import branding
    tenant = active_tenant.get() if tenant is ACTIVE else tenant
    config = mail_config(tenant)
    if config is None:
        from .mail_delivery import MailConfigurationError
        raise MailConfigurationError('El correo del SOC no está configurado y probado.')
    if not is_platform(tenant) and config.tenant_id != tenant.pk:
        return branding.get(tenant).support_email or ''
    return config.reply_to_email or config.from_email


def operational_email(tenant):
    """Correo de los avisos internos (solicitudes, decisiones, salud): el de la empresa o, en la plataforma sin el
    suyo, el de «Copias y recuperación» si los avisos están activados. Nunca el de otra empresa."""
    if is_platform(tenant):
        own = (tenant or platform())
        if own is not None and own.operational_email:
            return own.operational_email
        from .models import RecoverySettings
        cfg = RecoverySettings.objects.filter(pk=1, notify_enabled=True).first()
        return cfg.operational_email if cfg else ''
    return tenant.operational_email


def by_tenant(items, client_of):
    """Agrupa `items` por la empresa de su cliente (`client_of(item)`, None para la plataforma). Devuelve una lista
    de (empresa, elementos), con la plataforma como None."""
    from .models import Client, Tenant
    groups = {}
    for item in items:
        client = client_of(item)
        tenant_id = None
        if client is not None:
            tenant_id = client.tenant_id if hasattr(client, 'tenant_id') else (
                Client._base_manager.filter(pk=client).values_list('tenant_id', flat=True).first())
        groups.setdefault(tenant_id, []).append(item)
    tenants = Tenant.objects.in_bulk([pk for pk in groups if pk is not None])
    out = []
    for tenant_id, rows in groups.items():
        tenant = tenants.get(tenant_id)
        out.append((None if tenant is None or tenant.is_platform else tenant, rows))
    return out


def all_tenants():
    """Todas las empresas (la plataforma primero), para los trabajos que van empresa por empresa."""
    from .models import Tenant
    return list(Tenant.objects.order_by('-is_platform', 'pk'))


def quota_error(tenant, kind, exclude_user=None):
    """Mensaje si la empresa ya llegó a su cuota de clientes activos (`clients`) o de usuarios del SOC activos
    (`staff`); '' si cabe uno más o no tiene límite (0). La plataforma no tiene cuotas."""
    from .models import Client, StaffAccess, Tenant
    if tenant is not None and not hasattr(tenant, 'max_clients'):
        tenant = Tenant.objects.filter(pk=tenant).first()
    if tenant is None or tenant.is_platform:
        return ''
    if kind == 'clients':
        limit, used = tenant.max_clients, Client._base_manager.filter(tenant=tenant, active=True).count()
        label = 'clientes activos'
    else:
        rows = StaffAccess.objects.filter(tenant=tenant, user__is_active=True).exclude(role='customer')
        if exclude_user is not None:
            rows = rows.exclude(user=exclude_user)
        limit, used = tenant.max_staff, rows.count()
        label = 'usuarios del SOC activos'
    if limit and used >= limit:
        return f'{tenant.name} ya tiene {used} {label}, el máximo contratado. Pide a la plataforma ampliar la cuota.'
    return ''
