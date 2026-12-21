"""Local use over plain HTTP on localhost. Never expose this to a network."""

from base64 import urlsafe_b64encode
from hashlib import sha256

from config.settings.base import *  # noqa: F403
from config.settings.base import ENCRYPTION_KEYS, LOGGING, SECRET_KEY, env

if not ENCRYPTION_KEYS:
    # Saves a setup step on a developer's machine. Production demands a real key.
    ENCRYPTION_KEYS = [urlsafe_b64encode(sha256(SECRET_KEY.encode()).digest()).decode()]

DEBUG = env.bool("DJANGO_DEBUG", default=False)

EMAIL_BACKEND = env.str(
    "DJANGO_EMAIL_BACKEND", default="django.core.mail.backends.console.EmailBackend"
)

if DEBUG:
    LOGGING["formatters"]["json"]["include_exception_message"] = True  # type: ignore[index]
