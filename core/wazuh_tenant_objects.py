"""Tenant-local objects generated from the corporate dashboard components."""
from .wazuh_clientes import load  # noqa: F401  (las pruebas y deploy/ lo usan desde aquí)


def sync_objects(client):
    """Objetos del tenant con el logo, el nombre y los enlaces de la empresa del cliente (`wazuh_clientes.sync_objects`)."""
    from .branding import dashboard_logo_url, get as brand_get
    from .invitations import origin
    from .tenancy import for_client
    from .wazuh_clientes import sync_objects as build
    with for_client(client):
        return build(client.pk, client.name, brand_get().name, dashboard_logo_url(), origin())
