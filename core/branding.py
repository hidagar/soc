"""Marca de la empresa que da el servicio: nombre, soporte, color y logos, para todas las superficies.

- `get()` devuelve la marca de la empresa activa (`tenancy.active_tenant`: la del usuario, la del dominio o la del
  cliente de un trabajo). La plataforma usa por defecto la de ib-red; otra empresa sin marca propia, una neutra con su
  nombre (nunca la de la plataforma ni la de otra empresa). Se guarda 30 segundos en memoria de cada proceso y
  empresa; quien la cambia la invalida en su proceso y el resto la ve en medio minuto.
- Plantillas: `{% brand 'name' %}`, `{% brand_logo 'dark' %}` y `{% brand_logo 'light' absolute=True %}` (cargadas
  para todas las plantillas en `TEMPLATES['OPTIONS']['builtins']`, también en correos sin petición).
- Logos: solo PNG, JPEG o WebP de hasta 1 MB y 2000 px; se abren con Pillow y se guardan re-codificados en PNG, sin
  metadatos ni contenido activo (no se admite SVG). Se sirven en `/marca/logo/<tipo>.png`, pública, porque la usan
  los correos y los informes por enlace; solo devuelve el logo. La de otra empresa lleva su identificador:
  `/marca/<empresa>/logo/<tipo>.png`.
"""
import io
import re
import time
from pathlib import Path
from types import SimpleNamespace

from django.http import FileResponse, Http404, HttpResponse
from django.views.decorators.http import require_GET

STATIC = Path(__file__).resolve().parent.parent / 'static' / 'brand'
DEFAULT_LOGOS = {'dark': 'ibred-empresas-white.png', 'light': 'ibred-empresas-color.png'}
NEUTRAL_LOGOS = {'dark': 'neutral-white.png', 'light': 'neutral-color.png'}
NEUTRAL_COLOR = '#334155'
FIELDS = ('name', 'short_name', 'product_name', 'support_email', 'support_phone', 'website', 'legal_footer', 'primary_color')
TAG_FIELDS = FIELDS + ('primary_dark',)
DEFAULTS = {'name': 'ib-red empresas', 'short_name': 'ib-red', 'product_name': 'Centro SOC', 'support_email': 'noc@ibred.es',
            'support_phone': '', 'website': '', 'legal_footer': '', 'primary_color': '#0B612D'}
COLOR = re.compile(r'^#[0-9A-Fa-f]{6}$')
MAX_LOGO_BYTES = 1024 * 1024
MAX_LOGO_SIDE = 2000
TTL = 30
_cache = {}


REQUIRED = ('name', 'short_name', 'product_name', 'support_email', 'primary_color')


def _defaults(tenant):
    if tenant is None or tenant.is_platform:
        return dict(DEFAULTS)
    return {'name': tenant.name, 'short_name': tenant.name[:40], 'product_name': 'Centro SOC',
            'support_email': tenant.operational_email or '', 'support_phone': '', 'website': '', 'legal_footer': '',
            'primary_color': NEUTRAL_COLOR}


def _tenant():
    from .tenancy import active_tenant
    tenant = active_tenant.get()
    return None if tenant is None or tenant.is_platform else tenant


def _load(tenant):
    from .models import CompanySettings
    from .tenancy import own_row
    defaults = _defaults(tenant)
    values, custom, version = dict(defaults), set(), 0
    row = own_row(CompanySettings, tenant)
    if row:
        for field in FIELDS:
            value = getattr(row, field)
            if value or field not in REQUIRED:  # los obligatorios vacíos vuelven al valor por defecto
                values[field] = value
            elif tenant is not None and field == 'support_email':
                values[field] = defaults[field]
        custom = {kind for kind in DEFAULT_LOGOS if getattr(row, 'logo_' + kind)}
        version = int(row.updated_at.timestamp())
    if not COLOR.match(values['primary_color'] or ''):
        values['primary_color'] = defaults['primary_color']
    return SimpleNamespace(**values, primary_dark=dark(values['primary_color']), version=version, custom_logos=custom,
                           slug=tenant.slug if tenant is not None else '', neutral=tenant is not None)


def dark(color):
    """Tono oscuro del color principal para el menú y la cabecera del portal. El de ib-red se conserva exacto."""
    if color.upper() == DEFAULTS['primary_color']:
        return '#063B2B'
    r, g, b = (int(color[i:i + 2], 16) for i in (1, 3, 5))
    return '#{:02X}{:02X}{:02X}'.format(*(round(c * 0.45) for c in (r, g, b)))


def _mix(color, other, weight):
    a = [int(color[i:i + 2], 16) for i in (1, 3, 5)]
    b = [int(other[i:i + 2], 16) for i in (1, 3, 5)]
    return '#{:02X}{:02X}{:02X}'.format(*(round(x * (1 - weight) + y * weight) for x, y in zip(a, b)))


def css_vars():
    """Variables CSS de la marca. Con el color de ib-red solo las dos básicas: el resto conserva sus tonos originales."""
    brand = get()
    out = f'--brand:{brand.primary_color};--brand-dark:{brand.primary_dark}'
    if brand.primary_color.upper() != DEFAULTS['primary_color']:
        out += (f';--brand-hover:{dark_hover(brand.primary_color)};--brand-search:{_mix(brand.primary_dark, "#FFFFFF", 0.08)}'
                f';--brand-search-border:{_mix(brand.primary_dark, "#FFFFFF", 0.2)}')
    return out


def dark_hover(color):
    return _mix(color, '#000000', 0.25)


def get(tenant=None):
    """Marca de `tenant` o de la empresa activa (SimpleNamespace con los campos de `FIELDS`, `version`,
    `custom_logos`, `slug` y `neutral`)."""
    if tenant is not None and tenant.is_platform:
        tenant = None
    tenant = tenant if tenant is not None else _tenant()
    key = tenant.pk if tenant is not None else 0
    now = time.monotonic()
    at, value = _cache.get(key, (0.0, None))
    if value is None or now - at > TTL:
        try:
            value = _load(tenant)
        except Exception:  # base no disponible (arranque, migraciones): la marca por defecto
            value = SimpleNamespace(**_defaults(tenant), primary_dark=dark(_defaults(tenant)['primary_color']), version=0,
                                    custom_logos=set(), slug=tenant.slug if tenant is not None else '',
                                    neutral=tenant is not None)
        _cache[key] = (now, value)
    return value


def invalidate():
    _cache.clear()


def _static_logo(brand, kind):
    return (NEUTRAL_LOGOS if brand.neutral else DEFAULT_LOGOS)[kind]


def logo_url(kind, absolute=False):
    from django.templatetags.static import static
    from django.urls import reverse
    brand = get()
    if kind in brand.custom_logos:
        path = (reverse('tenant_brand_logo', args=[brand.slug, kind]) if brand.slug else reverse('brand_logo', args=[kind]))
        path += f'?v={brand.version}'
    else:
        path = static('brand/' + _static_logo(brand, kind))
    if absolute:
        from .invitations import origin
        return origin() + path
    return path


def _stored_logo(kind, tenant):
    from .models import CompanySettings
    from .tenancy import own_row
    row = own_row(CompanySettings, tenant)
    return bytes(getattr(row, 'logo_' + kind)) if row is not None and getattr(row, 'logo_' + kind) else None


def logo_bytes(kind):
    """Bytes del logo de la empresa activa (el propio, el de ib-red o el neutro) para los PDF."""
    brand = get()
    return _stored_logo(kind, _tenant()) or (STATIC / _static_logo(brand, kind)).read_bytes()


def pdf_logo(width_mm=40, max_height_mm=22.5):
    """Logo para fondo claro como imagen de reportlab, con su proporción y dentro de 40 x 22,5 mm."""
    from reportlab.lib.units import mm
    from reportlab.lib.utils import ImageReader
    from reportlab.platypus import Image
    data = logo_bytes('light')
    w, h = ImageReader(io.BytesIO(data)).getSize()
    width, height = width_mm * mm, width_mm * mm * h / max(w, 1)
    if height > max_height_mm * mm:
        height, width = max_height_mm * mm, max_height_mm * mm * w / max(h, 1)
    return Image(io.BytesIO(data), width=width, height=height, hAlign='LEFT')


def dashboard_logo_url():
    """Logo para los paneles de Wazuh del cliente: el propio (fondo claro) o la variante de ib-red para el panel."""
    from .invitations import origin
    brand = get()
    if 'light' in brand.custom_logos or brand.neutral:
        return logo_url('light', absolute=True)
    from django.templatetags.static import static
    return origin() + static('brand/ibred-empresas-dashboard.png')


def clean_logo(upload):
    """Valida un logo subido y lo devuelve re-codificado en PNG. Lanza ValueError con el motivo."""
    from PIL import Image, UnidentifiedImageError
    if upload.size > MAX_LOGO_BYTES:
        raise ValueError('El logo pesa más de 1 MB.')
    raw = upload.read(MAX_LOGO_BYTES + 1)
    try:
        with Image.open(io.BytesIO(raw)) as probe:
            kind = probe.format
            probe.verify()
        if kind not in ('PNG', 'JPEG', 'WEBP'):
            raise ValueError('El logo debe ser PNG, JPEG o WebP (SVG no se admite).')
        with Image.open(io.BytesIO(raw)) as image:
            if max(image.size) > MAX_LOGO_SIDE or min(image.size) < 16:
                raise ValueError(f'El logo debe medir entre 16 y {MAX_LOGO_SIDE} píxeles por lado.')
            image = image.convert('RGBA')
            out = io.BytesIO()
            image.save(out, format='PNG', optimize=True)
    except (UnidentifiedImageError, OSError, Image.DecompressionBombError):
        raise ValueError('No se reconoce la imagen del logo.') from None
    return out.getvalue()


@require_GET
def logo(request, kind, tenant=None):
    """Logo propio de la plataforma o, con `tenant` (su identificador), de esa empresa. Sin él, el de ib-red o el
    neutro. Solo devuelve la imagen."""
    if kind not in DEFAULT_LOGOS:
        raise Http404
    from .models import Tenant
    owner = None
    if tenant is not None:
        owner = Tenant.objects.filter(slug=tenant, is_platform=False).first()
        if owner is None:
            raise Http404
    data = _stored_logo(kind, owner)
    if not data:
        return FileResponse(open(STATIC / (NEUTRAL_LOGOS if owner else DEFAULT_LOGOS)[kind], 'rb'), content_type='image/png')
    response = HttpResponse(bytes(data), content_type='image/png')
    response['Cache-Control'] = 'public, max-age=86400'
    response['X-Content-Type-Options'] = 'nosniff'
    response['Content-Security-Policy'] = "default-src 'none'"
    return response


def context(request):
    """Procesador de contexto: `brand` en las plantillas con petición."""
    return {'brand': get()}
