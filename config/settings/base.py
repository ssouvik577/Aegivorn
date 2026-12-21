"""Settings shared by every environment. Secrets come from the environment only."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import django_stubs_ext
import environ
from celery.schedules import crontab
from csp.constants import NONE, SELF
from redis.backoff import NoBackoff
from redis.retry import Retry

# Lets Django classes such as ModelForm be parametrized at run time.
django_stubs_ext.monkeypatch()

BASE_DIR = Path(__file__).resolve().parents[2]

env = environ.Env()
# Real environment variables win over .env, so containers can override it.
env.read_env(BASE_DIR / ".env", overwrite=False)

SECRET_KEY = env.str("DJANGO_SECRET_KEY")
# Keys the HMAC under which API keys are stored. Changing it invalidates every
# issued key, so it is separate from SECRET_KEY, which is meant to be rotated.
API_KEY_PEPPER = env.str("AEGIVORN_API_KEY_PEPPER")

DEBUG = False
ALLOWED_HOSTS = env.list("DJANGO_ALLOWED_HOSTS", default=["localhost", "127.0.0.1"])
CSRF_TRUSTED_ORIGINS = env.list("DJANGO_CSRF_TRUSTED_ORIGINS", default=[])

INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "csp",
    "django_htmx",
    "rest_framework",
    "drf_spectacular",
    "apps.core",
    "apps.accounts",
    "apps.organizations",
    "apps.projects",
    "apps.api_keys",
    "apps.audit",
    "apps.policies",
    "apps.providers",
    "apps.documents",
    "apps.rules",
    "apps.webhooks",
    "apps.incidents",
    "apps.analytics",
    "apps.developers",
    "apps.gateway",
    "apps.dashboard",
]

MIDDLEWARE = [
    "apps.core.middleware.request_context_middleware",
    "django.middleware.security.SecurityMiddleware",
    "csp.middleware.CSPMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django_htmx.middleware.HtmxMiddleware",
    "apps.core.middleware.htmx_redirect_middleware",
    # Every view requires a login unless it opts out explicitly.
    "django.contrib.auth.middleware.LoginRequiredMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]

ROOT_URLCONF = "config.urls"
WSGI_APPLICATION = "config.wsgi.application"
ASGI_APPLICATION = "config.asgi.application"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [BASE_DIR / "templates"],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
            ],
        },
    },
]

# --- Data stores -----------------------------------------------------------

_database_options: dict[str, Any] = {"connect_timeout": 5}
if env.bool("DB_POOL_ENABLED", default=True):
    # Persistent connections are unsafe under ASGI; a pool is the supported way.
    _database_options["pool"] = {
        "min_size": 1,
        "max_size": env.int("DB_POOL_MAX_SIZE", default=10),
        "timeout": 10,
    }

DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.postgresql",
        "NAME": env.str("POSTGRES_DB", default="aegivorn"),
        "USER": env.str("POSTGRES_USER", default="aegivorn"),
        "PASSWORD": env.str("POSTGRES_PASSWORD"),
        "HOST": env.str("POSTGRES_HOST", default="localhost"),
        "PORT": env.str("POSTGRES_PORT", default="5432"),
        "ATOMIC_REQUESTS": False,
        "OPTIONS": _database_options,
    }
}
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

REDIS_URL = env.str("REDIS_URL", default="redis://localhost:6379/0")
# One immediate retry covers a dropped connection. The library default backs off
# for several seconds, which would tie up every request thread during an outage.
REDIS_CLIENT_OPTIONS: dict[str, Any] = {
    "socket_connect_timeout": 1,
    "socket_timeout": 2,
    "retry": Retry(NoBackoff(), 1),
}
CACHES = {
    "default": {
        "BACKEND": "django.core.cache.backends.redis.RedisCache",
        "LOCATION": REDIS_URL,
        "KEY_PREFIX": "aegivorn",
        "OPTIONS": REDIS_CLIENT_OPTIONS,
    }
}

# --- Celery ----------------------------------------------------------------

CELERY_BROKER_URL = env.str("CELERY_BROKER_URL", default="redis://localhost:6379/1")
CELERY_BROKER_CONNECTION_RETRY_ON_STARTUP = True
CELERY_TASK_IGNORE_RESULT = True
CELERY_TASK_SERIALIZER = "json"
CELERY_ACCEPT_CONTENT = ["json"]
CELERY_TASK_ACKS_LATE = True
CELERY_WORKER_PREFETCH_MULTIPLIER = 1
CELERY_TASK_SOFT_TIME_LIMIT = 60
CELERY_TASK_TIME_LIMIT = 90
CELERY_WORKER_HIJACK_ROOT_LOGGER = False
CELERY_TIMEZONE = "UTC"
# Parsing uploads is left to a worker without access to other networks.
CELERY_TASK_ROUTES = {"documents.*": {"queue": "documents"}}
CELERY_BEAT_SCHEDULE = {
    "background-heartbeat": {
        "task": "core.record_background_heartbeat",
        "schedule": 30.0,
        # A stale beat is worthless; do not let them pile up while a worker is down.
        "options": {"expires": 25},
    },
    "fail-stuck-documents": {
        "task": "maintenance.fail_stuck_documents",
        "schedule": 300.0,
        "options": {"expires": 280},
    },
    "delete-expired-files": {
        "task": "maintenance.delete_expired_files",
        "schedule": crontab(minute="20"),
    },
    "deliver-webhooks": {
        "task": "webhooks.deliver_due",
        "schedule": 60.0,
        "options": {"expires": 55},
    },
    "delete-old-deliveries": {
        "task": "webhooks.delete_old_deliveries",
        "schedule": crontab(hour="3", minute="30"),
    },
    "delete-old-incidents": {
        "task": "incidents.delete_old",
        "schedule": crontab(hour="3", minute="35"),
    },
    "apply-retention": {
        "task": "audit.apply_retention",
        "schedule": crontab(hour="3", minute="45"),
    },
    "clear-expired-sessions": {
        "task": "core.clear_expired_sessions",
        "schedule": crontab(hour="3", minute="15"),
    },
}

# --- Authentication --------------------------------------------------------

AUTH_USER_MODEL = "accounts.User"
LOGIN_URL = "accounts:login"
LOGIN_REDIRECT_URL = "dashboard:home"
LOGOUT_REDIRECT_URL = "accounts:login"
PASSWORD_RESET_TIMEOUT = 60 * 60 * 24

PASSWORD_HASHERS = [
    "django.contrib.auth.hashers.Argon2PasswordHasher",
    "django.contrib.auth.hashers.PBKDF2PasswordHasher",
]
AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator"},
    {
        "NAME": "django.contrib.auth.password_validation.MinimumLengthValidator",
        "OPTIONS": {"min_length": 12},
    },
    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
    {"NAME": "django.contrib.auth.password_validation.NumericPasswordValidator"},
]

SESSION_COOKIE_AGE = 60 * 60 * 12
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
CSRF_COOKIE_HTTPONLY = True
CSRF_COOKIE_SAMESITE = "Lax"
CSRF_FAILURE_VIEW = "apps.core.views.csrf_failure"

# (maximum attempts, window in seconds)
LOGIN_LIMIT_PER_ACCOUNT_AND_IP = (5, 300)
LOGIN_LIMIT_PER_IP = (50, 300)
LOGIN_LIMIT_PER_ACCOUNT = (50, 3600)
PASSWORD_RESET_LIMIT_PER_IP = (10, 3600)
PASSWORD_RESET_LIMIT_PER_ACCOUNT = (3, 3600)

# --- API -------------------------------------------------------------------

API_KEY_DEFAULT_RATE_LIMIT_PER_MINUTE = env.int(
    "API_KEY_DEFAULT_RATE_LIMIT_PER_MINUTE", default=120
)

REST_FRAMEWORK = {
    "DEFAULT_AUTHENTICATION_CLASSES": ["apps.api_keys.authentication.APIKeyAuthentication"],
    # Denies any view that does not declare the scopes it needs.
    "DEFAULT_PERMISSION_CLASSES": ["apps.api_keys.permissions.HasRequiredScopes"],
    "DEFAULT_THROTTLE_CLASSES": ["apps.api_keys.throttling.APIKeyThrottle"],
    "DEFAULT_RENDERER_CLASSES": ["rest_framework.renderers.JSONRenderer"],
    "DEFAULT_PARSER_CLASSES": ["rest_framework.parsers.JSONParser"],
    "DEFAULT_SCHEMA_CLASS": "apps.developers.schema.ScopedAutoSchema",
    "EXCEPTION_HANDLER": "apps.core.api.exception_handler",
}

SPECTACULAR_SETTINGS = {
    "TITLE": "Aegivorn API",
    "DESCRIPTION": "AI security gateway. Authenticate with a project API key as a bearer token.",
    "VERSION": "0.1.0",
    "SERVE_INCLUDE_SCHEMA": False,
    "SERVE_AUTHENTICATION": ["rest_framework.authentication.SessionAuthentication"],
    "SERVE_PERMISSIONS": ["rest_framework.permissions.IsAuthenticated"],
    "ENUM_NAME_OVERRIDES": {
        "DecisionEnum": "aegivorn_engine.core.schemas.Decision",
        "DetectorStatusEnum": "aegivorn_engine.core.schemas.DetectorStatus",
        "DocumentStatusEnum": "apps.documents.models.DocumentStatus",
        "IncidentStatusEnum": "apps.incidents.models.IncidentStatus",
    },
}

# --- Security engine --------------------------------------------------------

SECURITY_RULES_DIR = BASE_DIR / "security_rules"
SECURITY_POLICIES_DIR = BASE_DIR / "security_policies"
MODEL_CONFIG_PATH = BASE_DIR / "model_configs" / "prompt-injection.yaml"
MODELS_DIR = Path(env.str("AEGIVORN_MODELS_DIR", default=str(BASE_DIR / "models")))
# rules, model or hybrid. The last two need a fetched model.
INJECTION_MODE = env.str("AEGIVORN_INJECTION_MODE", default="rules")
# patterns or presidio. The second also finds names and places.
PII_MODE = env.str("AEGIVORN_PII_MODE", default="patterns")
MODEL_USE_GPU = env.bool("AEGIVORN_MODEL_USE_GPU", default=False)
PLAYGROUND_LIMIT_PER_USER = (30, 60)

# --- Model providers -------------------------------------------------------

# Fernet keys, newest first. They encrypt provider credentials.
ENCRYPTION_KEYS = env.list("AEGIVORN_ENCRYPTION_KEYS", default=[])
# The only origins the gateway may contact, whatever users configure.
UPSTREAM_ALLOWLIST = env.list("AEGIVORN_UPSTREAM_ALLOWLIST", default=["https://api.openai.com"])
# Must stay below nginx's proxy_read_timeout.
UPSTREAM_TIMEOUT_SECONDS = env.int("AEGIVORN_UPSTREAM_TIMEOUT", default=60)
UPSTREAM_MAX_CONCURRENCY = env.int("AEGIVORN_UPSTREAM_MAX_CONCURRENCY", default=50)
UPSTREAM_MAX_RESPONSE_BYTES = 4 * 1024 * 1024

# --- Documents -------------------------------------------------------------

# Encrypted files waiting for, or kept after, a scan. Never below a served directory.
DOCUMENTS_DIR = Path(env.str("AEGIVORN_DOCUMENTS_DIR", default=str(BASE_DIR / "quarantine")))
# No policy can allow more. nginx must accept at least as much.
DOCUMENT_MAX_BYTES = 20 * 1024 * 1024
DOCUMENTS_MAX_WAITING = env.int("AEGIVORN_DOCUMENTS_MAX_WAITING", default=50)
UPLOAD_LIMIT_PER_USER = (20, 60)
YARA_RULES_DIR = SECURITY_RULES_DIR / "yara"
# Without a host, checks for malware fail, and the policy decides what that means.
CLAMAV_HOST = env.str("AEGIVORN_CLAMAV_HOST", default="")
CLAMAV_PORT = env.int("AEGIVORN_CLAMAV_PORT", default=3310)
FILE_UPLOAD_HANDLERS = [
    "apps.documents.uploads.LimitedUploadHandler",
    "django.core.files.uploadhandler.MemoryFileUploadHandler",
    "django.core.files.uploadhandler.TemporaryFileUploadHandler",
]

# --- Webhooks ---------------------------------------------------------------

# Hosts that webhooks may reach although they are internal or use plain HTTP.
WEBHOOK_PRIVATE_HOSTS = env.list("AEGIVORN_WEBHOOK_PRIVATE_HOSTS", default=[])

# --- Records and metrics ---------------------------------------------------

AUDIT_RETENTION_DAYS = env.int("AEGIVORN_AUDIT_RETENTION_DAYS", default=365)
# Bearer token for /metrics/. Without one the endpoint does not exist.
METRICS_TOKEN = env.str("AEGIVORN_METRICS_TOKEN", default="")

# --- Web security ----------------------------------------------------------

SECURE_CONTENT_TYPE_NOSNIFF = True
SECURE_REFERRER_POLICY = "same-origin"
SECURE_CROSS_ORIGIN_OPENER_POLICY = "same-origin"
X_FRAME_OPTIONS = "DENY"
CONTENT_SECURITY_POLICY = {
    "DIRECTIVES": {
        "default-src": [NONE],
        "script-src": [SELF],
        "style-src": [SELF],
        "img-src": [SELF, "data:"],
        "font-src": [SELF],
        "connect-src": [SELF],
        "form-action": [SELF],
        "base-uri": [NONE],
        "frame-ancestors": [NONE],
        "object-src": [NONE],
    }
}
DATA_UPLOAD_MAX_MEMORY_SIZE = 2 * 1024 * 1024
DATA_UPLOAD_MAX_NUMBER_FIELDS = 200

# --- Static files, locale, email ------------------------------------------

STATIC_URL = "/static/"
STATIC_ROOT = BASE_DIR / "staticfiles"
STATICFILES_DIRS = [BASE_DIR / "static"]

LANGUAGE_CODE = "en"
TIME_ZONE = "UTC"
USE_I18N = False
USE_TZ = True

EMAIL_BACKEND = env.str(
    "DJANGO_EMAIL_BACKEND", default="django.core.mail.backends.smtp.EmailBackend"
)
EMAIL_HOST = env.str("EMAIL_HOST", default="localhost")
EMAIL_PORT = env.int("EMAIL_PORT", default=25)
EMAIL_HOST_USER = env.str("EMAIL_HOST_USER", default="")
EMAIL_HOST_PASSWORD = env.str("EMAIL_HOST_PASSWORD", default="")
EMAIL_USE_TLS = env.bool("EMAIL_USE_TLS", default=False)
EMAIL_TIMEOUT = 10
DEFAULT_FROM_EMAIL = env.str("DEFAULT_FROM_EMAIL", default="aegivorn@localhost")

# --- Logging ---------------------------------------------------------------

LOG_LEVEL = env.str("LOG_LEVEL", default="INFO")
LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {"json": {"()": "apps.core.log_format.JSONFormatter"}},
    "handlers": {"stdout": {"class": "logging.StreamHandler", "formatter": "json"}},
    "root": {"handlers": ["stdout"], "level": LOG_LEVEL},
    "loggers": {
        # Django attaches its own console and mail handlers; use ours instead.
        "django": {"handlers": [], "propagate": True, "level": LOG_LEVEL},
        "django.server": {"handlers": ["stdout"], "propagate": False, "level": "WARNING"},
        # Logs whole addresses otherwise, and that of a webhook can contain a token.
        "httpx": {"level": "WARNING"},
        "httpcore": {"level": "WARNING"},
    },
}
