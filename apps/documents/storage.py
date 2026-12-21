"""The quarantine: files encrypted on disk, outside anything the web server serves.

Encryption keeps a copied volume from exposing documents, and keeps malware in it
from being run or opened by accident.
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
from uuid import UUID

from cryptography.fernet import InvalidToken
from django.conf import settings

from apps.providers.crypto import cipher


class StorageError(Exception):
    """A stored file is missing, damaged or encrypted with an unknown key."""


def _path(key: UUID) -> Path:
    # ``key`` is a UUID object, so it cannot contain a path.
    return Path(settings.DOCUMENTS_DIR) / f"{key.hex}.enc"


def write(key: UUID, data: bytes) -> None:
    path = _path(key)
    path.parent.mkdir(parents=True, exist_ok=True)
    partial = path.with_suffix(".part")
    with partial.open("wb") as file:
        file.write(cipher().encrypt(data))
        file.flush()
        os.fsync(file.fileno())
    partial.replace(path)


def read(key: UUID, *, expected_sha256: str) -> bytes:
    """Return the file. The hash ties it to its row, so files cannot be swapped."""
    try:
        data = cipher().decrypt(_path(key).read_bytes())
    except (OSError, InvalidToken) as exc:
        raise StorageError("the stored file cannot be read") from exc
    if hashlib.sha256(data).hexdigest() != expected_sha256:
        raise StorageError("the stored file is not the one that was uploaded")
    return data


def delete(key: UUID) -> None:
    _path(key).unlink(missing_ok=True)
