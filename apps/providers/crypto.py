"""Encryption at rest, with Fernet from ``cryptography``."""

from __future__ import annotations

import json
from uuid import UUID

from cryptography.fernet import Fernet, InvalidToken, MultiFernet
from django.conf import settings
from django.core.exceptions import ImproperlyConfigured


class CredentialError(Exception):
    """A stored credential cannot be decrypted."""


def cipher() -> MultiFernet:
    """The first key encrypts; all of them decrypt, which allows rotation."""
    if not settings.ENCRYPTION_KEYS:
        raise ImproperlyConfigured("AEGIVORN_ENCRYPTION_KEYS is not set.")
    try:
        return MultiFernet([Fernet(key) for key in settings.ENCRYPTION_KEYS])
    except ValueError:
        raise ImproperlyConfigured(
            "AEGIVORN_ENCRYPTION_KEYS must contain keys made by Fernet.generate_key()."
        ) from None


def encrypt(secret: str, *, owner: UUID) -> str:
    """Bind the secret to ``owner``, so a ciphertext copied to another row is useless."""
    return cipher().encrypt(json.dumps({"owner": str(owner), "secret": secret}).encode()).decode()


def decrypt(token: str, *, owner: UUID) -> str:
    try:
        data = json.loads(cipher().decrypt(token.encode()))
    except InvalidToken:
        raise CredentialError("The stored credential cannot be decrypted.") from None
    if data["owner"] != str(owner):
        raise CredentialError("The stored credential belongs to something else.")
    return str(data["secret"])


def rotate(token: str) -> str:
    """Encrypt again with the first key."""
    try:
        return cipher().rotate(token.encode()).decode()
    except InvalidToken:
        raise CredentialError("The stored credential cannot be decrypted.") from None
