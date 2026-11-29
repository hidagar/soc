"""Claves y ajustes de servicios externos, editables en «Ajustes de la empresa» con respaldo en el entorno.

`value(name)` devuelve el valor guardado en el panel (`IntegrationSetting`, cifrado) o, si no hay, la variable de
entorno del mismo nombre: una instalación que ya tenía sus claves en `/etc/soc-portal/portal.env` sigue igual hasta
que alguien las guarde en el panel. Quitar el valor del panel vuelve al del entorno.

Solo se aceptan los nombres de `SETTINGS`: el panel no sirve para cambiar otras variables (base de datos, claves de
cifrado, dominios), que siguen en la instalación porque dan acceso a todo lo demás.
"""
import os
import re

GROUPS = [
    ('Q-Feeds', [
        ('SOC_PORTAL_QFEEDS_KEY', 'Clave de la API', True, None),
        ('SOC_PORTAL_QFEEDS_FEEDS', 'Listas adicionales (separadas por comas)', False, r'^[a-z0-9_,\- ]{0,300}$'),
    ]),
    ('CrowdSec', [
        ('SOC_PORTAL_CROWDSEC_LAPI_URL', 'URL de la API local (LAPI)', False, r'^https?://[^\s]{3,200}$'),
        ('SOC_PORTAL_CROWDSEC_LAPI_KEY', 'Clave del bouncer de la API local', True, None),
        ('SOC_PORTAL_CROWDSEC_SERVICE_KEY', 'Clave de la Service API (consola)', True, None),
        ('SOC_PORTAL_CROWDSEC_ENGINE_ID', 'Identificador del motor en la consola', False, r'^[A-Za-z0-9_\-]{1,80}$'),
        ('SOC_PORTAL_CROWDSEC_DAILY_LIMIT', 'Consultas CTI al día', False, r'^\d{1,6}$'),
        ('SOC_PORTAL_CROWDSEC_MONTHLY_LIMIT', 'Consultas CTI al mes (0: sin límite propio)', False, r'^\d{1,7}$'),
        ('SOC_PORTAL_CROWDSEC_CTI_PER_RUN', 'Consultas CTI por pasada', False, r'^\d{1,3}$'),
    ]),
    ('Vulnerabilidades (NVD)', [
        ('SOC_PORTAL_NVD_KEY', 'Clave de la API de NVD (opcional)', True, None),
    ]),
    ('Telegram', [
        ('SOC_PORTAL_TELEGRAM_BOT_TOKEN', 'Token del bot del SOC', True, r'^\d{5,16}:[A-Za-z0-9_-]{30,64}$'),
    ]),
    ('Continuidad', [
        ('SOC_PORTAL_HEARTBEAT_URL', 'URL del monitor exterior', True, r'^https://[^\s]{3,500}$'),
        ('SOC_PORTAL_AUDIT_ANCHOR_EMAIL', 'Correo del ancla diaria de la auditoría', False,
         r'^[^@\s]{1,64}@[^@\s]{1,190}\.[^@\s]{2,20}$'),
    ]),
]
SETTINGS = {name: (label, secret, pattern) for _, items in GROUPS for name, label, secret, pattern in items}


def _fernet():
    from .mail_delivery import _fernet as mail_fernet
    return mail_fernet()


def value(name, default=''):
    """Valor del panel o, si no lo hay, del entorno."""
    if name not in SETTINGS:
        raise KeyError(name)
    stored = _stored(name)
    if stored is not None:
        return stored
    return os.environ.get(name, default)


def _stored(name):
    from cryptography.fernet import InvalidToken
    from .models import IntegrationSetting
    try:
        row = IntegrationSetting.objects.filter(name=name).only('encrypted_value').first()
    except Exception:  # base no disponible
        return None
    if row is None:
        return None
    try:
        return _fernet().decrypt(row.encrypted_value.encode('ascii')).decode('utf-8')
    except (InvalidToken, ValueError, UnicodeError):
        return None  # dañado: se usa el entorno
    except Exception:
        return None  # sin la clave de cifrado (SOC_PORTAL_MAIL_KEY): se usa el entorno


def source(name):
    """'panel', 'entorno' o '' (sin configurar)."""
    from .models import IntegrationSetting
    if IntegrationSetting.objects.filter(name=name).exists():
        return 'panel'
    return 'entorno' if os.environ.get(name, '').strip() else ''


def validate(name, raw):
    label, secret, pattern = SETTINGS[name]
    text = (raw or '').strip()
    if any(c in text for c in '\r\n\x00'):
        raise ValueError(f'{label}: sin saltos de línea.')
    if len(text) > 2000:
        raise ValueError(f'{label}: demasiado largo.')
    if pattern and text and not re.match(pattern, text):
        raise ValueError(f'{label}: formato no válido.')
    return text


def save(name, raw, user):
    from .models import IntegrationSetting
    text = validate(name, raw)
    IntegrationSetting.objects.update_or_create(
        name=name, defaults={'encrypted_value': _fernet().encrypt(text.encode('utf-8')).decode('ascii'), 'updated_by': user})


def clear(name):
    from .models import IntegrationSetting
    return IntegrationSetting.objects.filter(name=name).delete()[0]


def rows():
    """Para la página: grupo, nombre, etiqueta, si es secreto, de dónde sale y el valor visible (nunca un secreto)."""
    from .models import IntegrationSetting
    stored = {r.name: r for r in IntegrationSetting.objects.select_related('updated_by')}
    groups = []
    for group, items in GROUPS:
        entries = []
        for name, label, secret, _ in items:
            row = stored.get(name)
            env = bool(os.environ.get(name, '').strip())
            shown = '' if secret else (value(name) if row or env else '')
            entries.append({'name': name, 'label': label, 'secret': secret, 'source': 'panel' if row else 'entorno' if env else '',
                            'shown': shown, 'updated_at': row.updated_at if row else None,
                            'updated_by': row.updated_by.get_username() if row and row.updated_by else ''})
        groups.append((group, entries))
    return groups
