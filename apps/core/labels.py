"""Readable names for the engine's enumerations."""

from __future__ import annotations

from enum import StrEnum

_SPECIAL = {"PII": "Personal data"}


def labels(enum: type[StrEnum]) -> list[tuple[str, str]]:
    """As ``choices`` for a field."""
    return [
        (member.value, _SPECIAL.get(member.value) or member.value.replace("_", " ").capitalize())
        for member in enum
    ]
