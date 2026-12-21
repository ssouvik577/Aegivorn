"""Test settings. Needs the PostgreSQL and Redis from docker-compose.dev.yml."""

import os

# Tests must not depend on the developer's .env, so every value that matters is
# set here first. CI can still override them through real environment variables.
# 127.0.0.1 rather than localhost: Windows tries IPv6 first and waits for it to fail.
for _name, _value in {
    "DJANGO_SECRET_KEY": "insecure-test-secret-key",
    "AEGIVORN_API_KEY_PEPPER": "insecure-test-pepper",
    "AEGIVORN_ENCRYPTION_KEYS": "MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2Nzg5MDE=",
    "AEGIVORN_UPSTREAM_ALLOWLIST": (
        "https://api.openai.com,https://llm.example.com,http://ollama:11434"
    ),
    "AEGIVORN_METRICS_TOKEN": "insecure-metrics-token",
    "POSTGRES_DB": "aegivorn",
    "POSTGRES_USER": "aegivorn",
    "POSTGRES_PASSWORD": "insecure-local-only",
    "POSTGRES_HOST": "127.0.0.1",
    "POSTGRES_PORT": "55434",
    "REDIS_URL": "redis://127.0.0.1:56380/15",
    "CELERY_BROKER_URL": "redis://127.0.0.1:56380/14",
    "DB_POOL_ENABLED": "false",
}.items():
    os.environ.setdefault(_name, _value)

from config.settings.base import *  # noqa: E402, F403

ALLOWED_HOSTS = ["testserver", "localhost"]
# Argon2 is deliberately slow; this keeps the suite fast without changing behaviour.
PASSWORD_HASHERS = ["django.contrib.auth.hashers.MD5PasswordHasher"]
EMAIL_BACKEND = "django.core.mail.backends.locmem.EmailBackend"
