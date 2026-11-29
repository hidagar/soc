"""Etiquetas de marca, disponibles en todas las plantillas (también en correos renderizados sin petición)."""
from django import template

from core import branding

register = template.Library()


@register.simple_tag
def brand(field):
    """Un campo de la marca: name, short_name, product_name, support_email, support_phone, website, legal_footer,
    primary_color, primary_dark."""
    return getattr(branding.get(), field, '') if field in branding.TAG_FIELDS else ''


@register.simple_tag
def brand_logo(kind, absolute=False):
    """URL del logo `dark` (fondo oscuro) o `light` (fondo claro)."""
    return branding.logo_url(kind, absolute=bool(absolute)) if kind in branding.DEFAULT_LOGOS else ''


@register.simple_tag
def soc_origin():
    """Dirección pública de esta instalación (SOC_PUBLIC_ORIGIN), p. ej. https://soc.example.com."""
    from core.invitations import origin
    return origin()


@register.simple_tag
def soc_host():
    from urllib.parse import urlsplit
    from core.invitations import origin
    return urlsplit(origin()).hostname or ''


@register.simple_tag
def brand_css_vars():
    """Regla `:root{…}` con las variables CSS de la marca (solo colores #RRGGBB validados)."""
    from django.utils.safestring import mark_safe
    return mark_safe(':root{' + branding.css_vars() + '}')
