"""Checking that a webhook message comes from Aegivorn."""

from __future__ import annotations

import hashlib
import hmac
import json
import time
from typing import Any

from aegivorn._errors import WebhookSignatureError


def verify_webhook(
    body: bytes, signature: str, secret: str, *, tolerance: float = 300.0
) -> dict[str, Any]:
    """Check and decode a message.

    ``body`` must be the exact bytes received, and ``signature`` the header
    ``X-Aegivorn-Signature``. Messages older than ``tolerance`` seconds are
    refused, so that a recorded one cannot be sent again later. Within that time
    it can arrive twice: remember ``X-Aegivorn-Delivery`` to notice.
    """
    parts = dict(part.partition("=")[::2] for part in signature.split(","))
    try:
        timestamp = int(parts["t"])
        given = parts["v1"]
    except (KeyError, ValueError):
        raise WebhookSignatureError("The signature is missing or malformed.") from None
    expected = hmac.new(
        secret.encode(), f"{timestamp}.".encode() + body, hashlib.sha256
    ).hexdigest()
    if not hmac.compare_digest(given.encode(), expected.encode()):
        raise WebhookSignatureError("The signature does not match.")
    if abs(time.time() - timestamp) > tolerance:
        raise WebhookSignatureError("The message is too old.")
    data: dict[str, Any] = json.loads(body)
    return data
