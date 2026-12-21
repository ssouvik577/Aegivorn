"""Decides which addresses the gateway may contact.

Users type provider addresses, so without a limit they could make the server
reach internal systems. The operator lists permitted origins in
AEGIVORN_UPSTREAM_ALLOWLIST. An internal address is reachable only if listed.
"""

from __future__ import annotations

import re
from urllib.parse import urlsplit

from django.conf import settings
from django.core.exceptions import ValidationError

_PORTS = {"https": 443, "http": 80}
# Printable ASCII without the backslash, which parsers treat differently.
_PLAIN = re.compile(r"[!-\[\]-~]+")
_PATH = re.compile(r"(?:/[A-Za-z0-9._~-]+)*/?")


def _origin(url: str) -> tuple[str, str, int]:
    parts = urlsplit(url)
    if parts.scheme not in _PORTS or not parts.hostname:
        raise ValueError("not an http or https address")
    return parts.scheme, parts.hostname.lower().rstrip("."), parts.port or _PORTS[parts.scheme]


def allowed_origins() -> set[tuple[str, str, int]]:
    return {_origin(url) for url in settings.UPSTREAM_ALLOWLIST}


def clean_base_url(value: str) -> str:
    """Return the address without a trailing slash, or raise ``ValidationError``."""
    if not _PLAIN.fullmatch(value):
        raise ValidationError("Enter a valid http or https address.")
    try:
        parts = urlsplit(value)
        origin = _origin(value)
    except ValueError:
        raise ValidationError("Enter a valid http or https address.") from None
    if parts.username is not None or parts.password is not None or parts.query or parts.fragment:
        raise ValidationError("Enter the address without user name, query or fragment.")
    segments = parts.path.split("/")
    if not _PATH.fullmatch(parts.path) or ".." in segments or "." in segments:
        raise ValidationError("The path of this address is not allowed.")
    if origin not in allowed_origins():
        raise ValidationError(
            "This address is not on the list of permitted providers. "
            "The operator can add it to AEGIVORN_UPSTREAM_ALLOWLIST."
        )
    scheme, host, port = origin
    if ":" in host:
        host = f"[{host}]"
    netloc = host if port == _PORTS[scheme] else f"{host}:{port}"
    return f"{scheme}://{netloc}{parts.path.rstrip('/')}"
