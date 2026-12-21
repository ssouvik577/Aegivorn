"""Production settings. Refuses to start with weak or example secrets."""

from cryptography.fernet import Fernet
from django.core.exceptions import ImproperlyConfigured

from config.settings.base import *  # noqa: F403
from config.settings.base import (
    ALLOWED_HOSTS,
    API_KEY_PEPPER,
    DATABASES,
    ENCRYPTION_KEYS,
    SECRET_KEY,
    env,
)

DEBUG = False

for _name, _value, _minimum in (
    ("DJANGO_SECRET_KEY", SECRET_KEY, 50),
    ("AEGIVORN_API_KEY_PEPPER", API_KEY_PEPPER, 43),
    ("POSTGRES_PASSWORD", str(DATABASES["default"]["PASSWORD"]), 16),
):
    if len(_value) < _minimum or _value.startswith("insecure-"):
        raise ImproperlyConfigured(
            f"{_name} must be a random value of at least {_minimum} characters in production."
        )
try:
    _ = [Fernet(key) for key in ENCRYPTION_KEYS]
except ValueError:
    ENCRYPTION_KEYS = []
if not ENCRYPTION_KEYS:
    raise ImproperlyConfigured("AEGIVORN_ENCRYPTION_KEYS must contain valid Fernet keys.")
if "*" in ALLOWED_HOSTS:
    raise ImproperlyConfigured("DJANGO_ALLOWED_HOSTS must not contain a bare wildcard.")

# The scheme reaches Django through the ASGI scope, which gunicorn fills from the
# X-Forwarded-Proto header that nginx overwrites. No header is trusted here.
SECURE_SSL_REDIRECT = True
SECURE_REDIRECT_EXEMPT = [r"^health/live/$", r"^health/ready/$"]
SECURE_HSTS_SECONDS = env.int("DJANGO_HSTS_SECONDS", default=3600)
SECURE_HSTS_INCLUDE_SUBDOMAINS = env.bool("DJANGO_HSTS_INCLUDE_SUBDOMAINS", default=False)
SECURE_HSTS_PRELOAD = env.bool("DJANGO_HSTS_PRELOAD", default=False)
SESSION_COOKIE_SECURE = True
SESSION_COOKIE_NAME = "__Host-sessionid"
CSRF_COOKIE_SECURE = True
CSRF_COOKIE_NAME = "__Host-csrftoken"
