"""Marca de la empresa que da el servicio: nombre, soporte, color y logos, para todas las superficies.

- `get()` devuelve la marca vigente (los valores por defecto son los de ib-red). Se guarda 30 segundos en memoria de
  cada proceso; quien la cambia la invalida en su proceso y el resto la ve en medio minuto.
- Plantillas: `{% brand 'name' %}`, `{% brand_logo 'dark' %}` y `{% brand_logo 'light' absolute=True %}` (cargadas
  para todas las plantillas en `TEMPLATES['OPTIONS']['builtins']`, también en correos sin petición).
- Logos: solo PNG, JPEG o WebP de hasta 1 MB y 2000 px; se abren con Pillow y se guardan re-codificados en PNG, sin
  metadatos ni contenido activo (no se admite SVG). Se sirven en `/marca/logo/<tipo>.png`, pública, porque la usan
  los correos y los informes por enlace; solo devuelve el logo.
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
FIELDS = ('name', 'short_name', 'product_name', 'support_email', 'support_phone', 'website', 'legal_footer', 'primary_color')
TAG_FIELDS = FIELDS + ('primary_dark',)
DEFAULTS = {'name': 'ib-red empresas', 'short_name': 'ib-red', 'product_name': 'Centro SOC', 'support_email': 'noc@ibred.es',
            'support_phone': '', 'website': '', 'legal_footer': '', 'primary_color': '#0B612D'}
COLOR = re.compile(r'^#[0-9A-Fa-f]{6}$')
MAX_LOGO_BYTES = 1024 * 1024
MAX_LOGO_SIDE = 2000
TTL = 30
_cache = {'at': 0.0, 'value': None}


REQUIRED = ('name', 'short_name', 'product_name', 'support_email', 'primary_color')


def _load():
    from .models import CompanySettings
    values, custom, version = dict(DEFAULTS), set(), 0
    row = CompanySettings.objects.filter(pk=1).first()
    if row:
        for field in FIELDS:
            value = getattr(row, field)
            if value or field not in REQUIRED:  # los obligatorios vacíos vuelven al valor por defecto
                values[field] = value
        custom = {kind for kind in DEFAULT_LOGOS if getattr(row, 'logo_' + kind)}
        version = int(row.updated_at.timestamp())
    if not COLOR.match(values['primary_color'] or ''):
        values['primary_color'] = DEFAULTS['primary_color']
    return SimpleNamespace(**values, primary_dark=dark(values['primary_color']), version=version, custom_logos=custom)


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


def get():
    """Marca vigente (SimpleNamespace con los campos de `FIELDS`, `version` y `custom_logos`)."""
    now = time.monotonic()
    if _cache['value'] is None or now - _cache['at'] > TTL:
        try:
            _cache['value'] = _load()
        except Exception:  # base no disponible (arranque, migraciones): la marca por defecto
            _cache['value'] = SimpleNamespace(**DEFAULTS, primary_dark='#063B2B', version=0, custom_logos=set())
        _cache['at'] = now
    return _cache['value']


def invalidate():
    _cache['value'] = None


def logo_url(kind, absolute=False):
    from django.templatetags.static import static
    from django.urls import reverse
    brand = get()
    if kind in brand.custom_logos:
        path = reverse('brand_logo', args=[kind]) + f'?v={brand.version}'
    else:
        path = static('brand/' + DEFAULT_LOGOS[kind])
    if absolute:
        from .invitations import origin
        return origin() + path
    return path


def logo_bytes(kind):
    """Bytes del logo (el propio o el de ib-red) para los PDF."""
    from .models import CompanySettings
    data = CompanySettings.objects.filter(pk=1).values_list('logo_' + kind, flat=True).first()
    return bytes(data) if data else (STATIC / DEFAULT_LOGOS[kind]).read_bytes()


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
    if 'light' in get().custom_logos:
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
def logo(request, kind):
    """Logo propio de la empresa. Sin él, redirige al de ib-red."""
    if kind not in DEFAULT_LOGOS:
        raise Http404
    from .models import CompanySettings
    data = CompanySettings.objects.filter(pk=1).values_list('logo_' + kind, flat=True).first()
    if not data:
        return FileResponse(open(STATIC / DEFAULT_LOGOS[kind], 'rb'), content_type='image/png')
    response = HttpResponse(bytes(data), content_type='image/png')
    response['Cache-Control'] = 'public, max-age=86400'
    response['X-Content-Type-Options'] = 'nosniff'
    response['Content-Security-Policy'] = "default-src 'none'"
    return response


def context(request):
    """Procesador de contexto: `brand` en las plantillas con petición."""
    return {'brand': get()}
