import os
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent.parent
DEBUG = os.environ.get("SOC_PORTAL_DEBUG") == "1"
SECRET_KEY = os.environ.get("SOC_PORTAL_SECRET_KEY", "unsafe-development-key" if DEBUG else "")
if not SECRET_KEY:
    raise RuntimeError("SOC_PORTAL_SECRET_KEY is required outside development mode")
ALLOWED_HOSTS = os.environ.get("SOC_PORTAL_ALLOWED_HOSTS", "127.0.0.1,localhost").split(",")
CSRF_TRUSTED_ORIGINS = [
    origin for origin in os.environ.get("SOC_PORTAL_CSRF_ORIGINS", "").split(",") if origin
]

INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "core",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "core.security.SocSecurityMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]

AUTHENTICATION_BACKENDS = ["core.email_auth.EmailBackend"]

ROOT_URLCONF = "socportal.urls"
TEMPLATES = [{
    "BACKEND": "django.template.backends.django.DjangoTemplates",
    "DIRS": [BASE_DIR / "templates"],
    "APP_DIRS": True,
    "OPTIONS": {"context_processors": [
        "django.template.context_processors.debug",
        "django.template.context_processors.request",
        "django.contrib.auth.context_processors.auth",
        "django.contrib.messages.context_processors.messages",
        "core.context_processors.connection_permissions",
        "core.branding.context",
    ], "builtins": ["core.templatetags.branding"]},
}]
WSGI_APPLICATION = "socportal.wsgi.application"

# SQLite sigue siendo la base por defecto. PostgreSQL es opcional (bloque 4) y
# requiere requirements-postgresql.txt; la contraseña nunca va en Git.
SOC_DB_ENGINE = os.environ.get("SOC_PORTAL_DB_ENGINE", "sqlite")
if SOC_DB_ENGINE == "sqlite":
    DATABASES = {"default": {"ENGINE": "django.db.backends.sqlite3",
                             "NAME": os.environ.get("SOC_PORTAL_SQLITE_PATH") or BASE_DIR / "data" / "portal.sqlite3",
                             "OPTIONS": {"timeout": 30}}}
    if os.environ.get("SOC_PORTAL_DB_TEST_NAME"):
        # Solo pruebas: base de archivo para los ensayos de concurrencia (docs/testing.md).
        DATABASES["default"]["TEST"] = {"NAME": os.environ["SOC_PORTAL_DB_TEST_NAME"]}
elif SOC_DB_ENGINE == "postgresql":
    DATABASES = {"default": {
        "ENGINE": "django.db.backends.postgresql",
        "NAME": os.environ.get("SOC_PORTAL_DB_NAME", "socportal"),
        "USER": os.environ.get("SOC_PORTAL_DB_USER", "socportal"),
        "PASSWORD": os.environ.get("SOC_PORTAL_DB_PASSWORD", ""),
        "HOST": os.environ.get("SOC_PORTAL_DB_HOST", ""),
        "PORT": os.environ.get("SOC_PORTAL_DB_PORT", ""),
        "OPTIONS": {"sslmode": os.environ.get("SOC_PORTAL_DB_SSLMODE", "prefer")},
    }}
else:
    raise RuntimeError("SOC_PORTAL_DB_ENGINE must be 'sqlite' or 'postgresql'")
SOC_MFA_REQUIRED = os.environ.get('SOC_PORTAL_MFA_REQUIRED', '1') == '1'
SOC_PUBLIC_ORIGIN = os.environ.get('SOC_PUBLIC_ORIGIN','https://soc.ibred.es')
# Huella SHA-256 del código de primer arranque (deploy/install.sh); sin ella, no hay asistente (core/first_run.py).
SOC_SETUP_TOKEN_HASH = os.environ.get('SOC_PORTAL_SETUP_TOKEN_HASH', '')
# Licencia (core/licensing.py): 1 en las instalaciones vendidas (deploy/install.sh); claves públicas adicionales.
SOC_LICENSE_REQUIRED = os.environ.get('SOC_PORTAL_LICENSE_REQUIRED', '') == '1'
# Instalación de demostración (core/demo.py): aviso permanente, nada sale hacia fuera y datos ficticios.
SOC_DEMO = os.environ.get('SOC_PORTAL_DEMO', '') == '1'
# Dirección HTTPS de ultima.manifest (core/updates.py): sin ella no se comprueban versiones nuevas (instalación por Git).
SOC_UPDATE_URL = os.environ.get('SOC_PORTAL_UPDATE_URL', '')
# Panel central de instalaciones (core/central.py): solo en la instalación de quien vende. La clave privada en el
# servidor es opcional (sin ella, se firma fuera con licencia_firmar y se registra el texto).
SOC_VENDOR = os.environ.get('SOC_PORTAL_VENDOR', '') == '1'
SOC_VENDOR_KEY_FILE = os.environ.get('SOC_PORTAL_VENDOR_KEY_FILE', '')
# Informe diario opcional de esta instalación al panel central (versión, estado de la licencia y recuentos).
SOC_CENTRAL_URL = os.environ.get('SOC_PORTAL_CENTRAL_URL', '')
SOC_CENTRAL_TOKEN = os.environ.get('SOC_PORTAL_CENTRAL_TOKEN', '')
SOC_LICENSE_PUBLIC_KEYS = os.environ.get('SOC_PORTAL_LICENSE_PUBLIC_KEYS', '')
SOC_WAZUH_PROXY_KEY = os.environ.get('SOC_WAZUH_PROXY_KEY', '')
# Wazuh 5 (M23, S.6): clave ECDSA P-256 con la que el portal firma el JWT del SSO del panel.
SOC_WAZUH_JWT_KEY = os.environ.get('SOC_WAZUH_JWT_KEY', '/etc/soc-portal/wazuh-jwt.key')
# Versión mayor de Wazuh de esta instalación (M22): 4 (por defecto) o 5. Elige los índices y campos que se leen.
SOC_WAZUH_VERSION = int(os.environ.get('SOC_WAZUH_VERSION', '4'))
if SOC_WAZUH_VERSION not in (4, 5):
    raise RuntimeError('SOC_WAZUH_VERSION debe ser 4 o 5.')
# Wazuh en su propia VM (M23): el portal publica el estado deseado firmado y el servicio del SOC de esa VM lo aplica.
SOC_WAZUH_REMOTE = os.environ.get('SOC_WAZUH_REMOTO', '') == '1'
if SOC_WAZUH_REMOTE and SOC_WAZUH_VERSION != 5:
    raise RuntimeError('SOC_WAZUH_REMOTO=1 exige SOC_WAZUH_VERSION=5.')
SOC_NODE_SIGNING_KEY = os.environ.get('SOC_NODO_FIRMA_KEY', '/etc/soc-portal/nodo-firma.key')
SOC_NODE_TOKEN_SHA256 = os.environ.get('SOC_NODO_TOKEN_SHA256', '')
# Claves Fernet de la bóveda «nueva,anterior»; vacío = solo la derivada de SECRET_KEY (comportamiento previo).
SOC_VAULT_KEYS = os.environ.get('SOC_PORTAL_VAULT_KEYS', '')
# Receptor Syslog UDP de Wazuh en la VM. Los valores por defecto son los de la instalación actual.
SOC_RECEIVER_IP = os.environ.get('SOC_PORTAL_RECEIVER_IP', '172.20.10.20')
SOC_RECEIVER_PORT = int(os.environ.get('SOC_PORTAL_RECEIVER_PORT', '5514'))
# Proxies cuyo X-Real-IP identifica al navegador, y fallos de login por IP en 15 minutos.
SOC_TRUSTED_PROXIES = [p.strip() for p in os.environ.get('SOC_PORTAL_TRUSTED_PROXIES', '127.0.0.1,::1').split(',') if p.strip()]
SOC_LOGIN_IP_LIMIT = int(os.environ.get('SOC_PORTAL_LOGIN_IP_LIMIT', '30'))
# URL HTTPS de un servicio de latido externo (p. ej. Healthchecks.io); vacía, sin latido.
SOC_HEARTBEAT_URL = os.environ.get('SOC_PORTAL_HEARTBEAT_URL', '')
SESSION_COOKIE_AGE = 7200
SESSION_EXPIRE_AT_BROWSER_CLOSE = True
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = 'Lax'
CSRF_COOKIE_SAMESITE = 'Lax'
AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator"},
    {"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator", "OPTIONS": {"min_length": 12}},
    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
    {"NAME": "django.contrib.auth.password_validation.NumericPasswordValidator"},
]
LANGUAGE_CODE = "es"
# Zona horaria de la instalación; cada empresa puede tener la suya (core/regional.py).
TIME_ZONE = os.environ.get("SOC_PORTAL_TIME_ZONE", "Europe/Madrid")
USE_I18N = True
USE_TZ = True
STATIC_URL = "/static/"
STATIC_ROOT = BASE_DIR / "staticfiles"
STATICFILES_DIRS = [BASE_DIR / "static"]
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"
EMAIL_BACKEND = os.environ.get("SOC_REPORT_EMAIL_BACKEND", "django.core.mail.backends.smtp.EmailBackend")
EMAIL_TIMEOUT = 20
LOGIN_URL = "login"
LOGIN_REDIRECT_URL = "dashboard"
LOGOUT_REDIRECT_URL = "login"
SESSION_COOKIE_SECURE = not DEBUG
CSRF_COOKIE_SECURE = not DEBUG
SECURE_SSL_REDIRECT = not DEBUG
SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")
SECURE_CONTENT_TYPE_NOSNIFF = True
SECURE_REFERRER_POLICY = "same-origin"
# HSTS: el navegador no vuelve a intentar HTTP con este nombre. Un día por defecto; subirlo (31536000)
# cuando se confirme que nada más se sirve por HTTP con el mismo nombre. Se ignora si se entra por IP.
SECURE_HSTS_SECONDS = 0 if DEBUG else int(os.environ.get('SOC_PORTAL_HSTS_SECONDS', '86400'))
X_FRAME_OPTIONS = "DENY"

# CSRF rejection diagnostics (no request body or credentials) and 500 errors in the journal:
# with DEBUG off Django only mails them to ADMINS (empty), so they were lost.
# Both include the request path: tokens of report links, blocklist feeds and invitations are hidden.
LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {"redacted": {"()": "socportal.log_redaction.RedactingFormatter"}},
    "handlers": {"csrf_console": {"class": "logging.StreamHandler", "formatter": "redacted"},
                 "errors_console": {"class": "logging.StreamHandler", "level": "ERROR", "formatter": "redacted"}},
    "loggers": {"django.security.csrf": {
        "handlers": ["csrf_console"], "level": "WARNING", "propagate": False,
    }, "django.request": {"handlers": ["errors_console"], "level": "ERROR", "propagate": False}},
}
