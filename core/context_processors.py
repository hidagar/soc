from .navigation import build_navigation, intel_tabs
from .tenancy import platform_access


def _demo():
    from .demo import enabled
    return enabled()


def _license_notice(user):
    """Avisos de licencia (evaluación, caducidad) y de versión nueva, solo para quien opera la plataforma."""
    if not user.is_authenticated or not platform_access(user):
        return ''
    from .licensing import notice
    from .updates import notice as update_notice
    return ' '.join(text for text in (notice(), update_notice()) if text)


def connection_permissions(request):
    user = request.user
    global_access = bool(user.is_authenticated and (user.is_superuser or
        getattr(getattr(user,'soc_access',None),'all_clients',False)))
    return {"can_manage_connections": user.is_authenticated and user.has_perm("core.manage_connections"),
            "soc_global_access":global_access,  # todos los clientes de su empresa
            "soc_platform_access":platform_access(user) if user.is_authenticated else False,  # toda la instalación
            "soc_license_notice":_license_notice(user),
            "soc_demo":_demo(),
            "nav_search": user.is_authenticated and getattr(getattr(user, 'soc_access', None), 'role', '') != 'customer',
            "intel_tabs": intel_tabs(request) if user.is_authenticated else [],
            "nav_groups": build_navigation(request, global_access) if user.is_authenticated else []}
