"""Sends a message to an address that a user typed in.

Such an address must not lead into the operator's network. Checking the name is
not enough: its owner can let it point to an internal address, even between the
check and the connection. So the name is looked up once, every address it has must
be public, and the connection goes to exactly the address that was checked.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import socket
import time
from urllib.parse import urlsplit, urlunsplit

import httpx
from django.conf import settings
from django.core.exceptions import ValidationError

_TIMEOUT = httpx.Timeout(10.0, connect=5.0)
_NAT64 = ipaddress.ip_network("64:ff9b::/96")
_PORTS = {"https": 443, "http": 80}


class DeliveryError(Exception):
    """The message did not arrive. The text is shown to users and holds no details."""


def clean_url(value: str) -> str:
    """Form only. Where the name leads is checked at each delivery."""
    message = "Enter an https address without user name or fragment."
    if not value.isascii() or any(char.isspace() or char in '\\<>"' for char in value):
        raise ValidationError(message)
    try:
        parts = urlsplit(value)
        _ = parts.port
    except ValueError:
        raise ValidationError(message) from None
    plain_allowed = parts.hostname in settings.WEBHOOK_PRIVATE_HOSTS
    if parts.scheme != "https" and not (parts.scheme == "http" and plain_allowed):
        raise ValidationError(message)
    if not parts.hostname or parts.username is not None or parts.fragment:
        raise ValidationError(message)
    return value


def signature(secret: str, body: bytes, timestamp: int) -> str:
    """The time is part of what is signed, so that old messages cannot be replayed."""
    signed = f"{timestamp}.".encode() + body
    digest = hmac.new(secret.encode(), signed, hashlib.sha256).hexdigest()
    return f"t={timestamp},v1={digest}"


def resolve(host: str, port: int) -> str:
    """One checked IP address for ``host``."""
    try:
        found = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError:
        raise DeliveryError("The host name cannot be resolved.") from None
    addresses = [str(entry[4][0]) for entry in found]
    if host not in settings.WEBHOOK_PRIVATE_HOSTS and not all(map(is_public, addresses)):
        raise DeliveryError("The address belongs to an internal network.")
    return addresses[0]


def is_public(address: str) -> bool:
    ip = ipaddress.ip_address(address.partition("%")[0])
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return is_public(str(ip.ipv4_mapped))
        # These carry an IPv4 address inside, which may be internal.
        if ip.sixtofour or ip.teredo or ip in _NAT64:
            return False
    return ip.is_global and not ip.is_multicast


def http_client() -> httpx.Client:
    return httpx.Client(timeout=_TIMEOUT, follow_redirects=False, trust_env=False)


def post(url: str, body: bytes, *, secret: str, event: str, delivery_id: str) -> None:
    """Raises ``DeliveryError`` unless the receiver answers with a 2xx status."""
    try:
        clean_url(url)
    except ValidationError:
        raise DeliveryError("The address is not permitted.") from None
    parts = urlsplit(url)
    host = parts.hostname or ""
    port = parts.port or _PORTS[parts.scheme]
    address = resolve(host, port)
    literal = f"[{address}]" if ":" in address else address
    pinned = urlunsplit((parts.scheme, f"{literal}:{port}", parts.path or "/", parts.query, ""))
    headers = {
        "Host": host if port == _PORTS[parts.scheme] else f"{host}:{port}",
        "Content-Type": "application/json",
        "User-Agent": "Aegivorn-Webhook/1",
        "X-Aegivorn-Event": event,
        "X-Aegivorn-Delivery": delivery_id,
        "X-Aegivorn-Signature": signature(secret, body, int(time.time())),
    }
    try:
        with (
            http_client() as client,
            # The certificate is checked against the name, not the address.
            client.stream(
                "POST", pinned, content=body, headers=headers, extensions={"sni_hostname": host}
            ) as response,
        ):
            status = response.status_code  # the body is not read
    except httpx.TimeoutException:
        raise DeliveryError("The receiver did not answer in time.") from None
    except httpx.HTTPError:
        raise DeliveryError("The receiver cannot be reached.") from None
    if not 200 <= status < 300:
        raise DeliveryError(f"The receiver answered with status {status}.")
