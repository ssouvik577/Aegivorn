"""Sends requests to model providers."""

from __future__ import annotations

import json
import logging
import threading
import time
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any
from uuid import UUID

import httpx
from django.conf import settings

from aegivorn_engine.providers.base import UpstreamRequest

logger = logging.getLogger("aegivorn.upstream")

_FAILURES_TO_OPEN = 5
_OPEN_SECONDS = 30.0


class UpstreamError(Exception):
    """The provider gave no usable answer.

    ``status`` and ``message`` are for the caller. The provider's own message is
    left out: it can quote the prompt or part of the credential.
    """

    def __init__(
        self,
        code: str,
        message: str,
        *,
        status: int = 502,
        upstream_status: int | None = None,
        retry_after: int | None = None,
    ) -> None:
        super().__init__(message)
        self.code, self.message, self.status = code, message, status
        self.upstream_status = upstream_status
        self.retry_after = retry_after


@dataclass(slots=True)
class _Breaker:
    """Stops calling a provider that keeps failing, so that threads do not pile up."""

    failures: int = 0
    open_until: float = 0.0
    lock: threading.Lock = field(default_factory=threading.Lock)

    def check(self) -> None:
        with self.lock:
            remaining = self.open_until - time.monotonic()
        if remaining > 0:
            raise UpstreamError(
                "upstream_unavailable",
                "The provider failed repeatedly and is paused for a moment.",
                status=503,
                retry_after=int(remaining) + 1,
            )

    def report(self, *, ok: bool) -> None:
        with self.lock:
            self.failures = 0 if ok else self.failures + 1
            if self.failures >= _FAILURES_TO_OPEN:
                # After the pause a single further failure opens it again.
                self.failures = _FAILURES_TO_OPEN - 1
                self.open_until = time.monotonic() + _OPEN_SECONDS


_breakers: dict[UUID, _Breaker] = {}


@lru_cache(maxsize=1)
def _slots() -> threading.BoundedSemaphore:
    return threading.BoundedSemaphore(settings.UPSTREAM_MAX_CONCURRENCY)


@lru_cache(maxsize=1)
def http_client() -> httpx.Client:
    """One pool per process.

    Redirects and proxies from the environment are off: both could lead to a
    destination that was never checked.
    """
    limit = settings.UPSTREAM_MAX_CONCURRENCY
    return httpx.Client(
        follow_redirects=False,
        trust_env=False,
        timeout=httpx.Timeout(settings.UPSTREAM_TIMEOUT_SECONDS, connect=5.0, pool=5.0),
        limits=httpx.Limits(max_connections=limit, max_keepalive_connections=20),
    )


def send(request: UpstreamRequest, *, base_url: str, provider_id: UUID) -> Any:
    """POST and return the decoded JSON body. ``base_url`` must have been checked.

    Nothing is retried: the provider may have done, and charged for, the work.
    """
    breaker = _breakers.setdefault(provider_id, _Breaker())
    breaker.check()
    slots = _slots()
    if not slots.acquire(blocking=False):
        raise UpstreamError(
            "gateway_overloaded", "Too many requests are in progress.", status=503, retry_after=1
        )
    try:
        status, body, retry_after = _post(base_url + request.path, request)
    except httpx.TimeoutException:
        breaker.report(ok=False)
        raise UpstreamError(
            "upstream_timeout", "The provider did not answer in time.", status=504
        ) from None
    except httpx.HTTPError as exc:
        breaker.report(ok=False)
        logger.warning("provider unreachable", extra={"error": type(exc).__name__})
        raise UpstreamError("upstream_unavailable", "The provider cannot be reached.") from None
    finally:
        slots.release()
    breaker.report(ok=status < 500)
    _check_status(status, retry_after)
    try:
        return json.loads(body)
    except (ValueError, RecursionError):
        raise UpstreamError(
            "upstream_invalid_response",
            "The provider's answer could not be read.",
            upstream_status=status,
        ) from None


def _post(url: str, request: UpstreamRequest) -> tuple[int, bytes, str | None]:
    deadline = time.monotonic() + settings.UPSTREAM_TIMEOUT_SECONDS
    chunks: list[bytes] = []
    size = 0
    with http_client().stream(
        "POST", url, json=dict(request.body), headers=dict(request.headers)
    ) as response:
        for chunk in response.iter_bytes():
            size += len(chunk)
            if size > settings.UPSTREAM_MAX_RESPONSE_BYTES:
                raise UpstreamError(
                    "upstream_invalid_response", "The provider's answer is too large."
                )
            # httpx limits the wait for each chunk, not for all of them together.
            if time.monotonic() > deadline:
                raise httpx.ReadTimeout("overall deadline exceeded")
            chunks.append(chunk)
        return response.status_code, b"".join(chunks), response.headers.get("retry-after")


def _check_status(status: int, retry_after: str | None) -> None:
    if status == 200:
        return
    if status in (401, 403):
        raise UpstreamError(
            "upstream_authentication_failed",
            "The provider refused the configured credential.",
            upstream_status=status,
        )
    if status == 429:
        seconds = int(retry_after) if retry_after and retry_after.isdecimal() else None
        raise UpstreamError(
            "upstream_rate_limited",
            "The provider's rate limit or quota is exhausted.",
            status=429,
            upstream_status=status,
            retry_after=min(seconds, 86_400) if seconds is not None else None,
        )
    if 400 <= status < 500:
        raise UpstreamError(
            "upstream_rejected_request",
            f"The provider rejected the request with status {status}.",
            status=400,
            upstream_status=status,
        )
    raise UpstreamError(
        "upstream_error", f"The provider failed with status {status}.", upstream_status=status
    )
