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
