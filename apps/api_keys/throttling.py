from __future__ import annotations

from typing import TYPE_CHECKING

from rest_framework.request import Request
from rest_framework.throttling import BaseThrottle

from apps.api_keys.models import APIKey
from apps.core import ratelimit
from apps.core.exceptions import ServiceUnavailable

if TYPE_CHECKING:
    # rest_framework.views imports this module while it is being initialized.
    from rest_framework.views import APIView


class APIKeyThrottle(BaseThrottle):
    """Per-key requests per minute. Refuses requests while Redis is down."""

    _retry_after: int | None = None

    def allow_request(self, request: Request, view: APIView) -> bool:
        api_key = request.auth
        if not isinstance(api_key, APIKey):
            return True  # unauthenticated requests never get past the permission check
        try:
            result = ratelimit.hit(
                "api-key", str(api_key.pk), limit=api_key.effective_rate_limit, window_seconds=60
            )
        except ratelimit.RateLimiterUnavailableError as exc:
            raise ServiceUnavailable from exc
        self._retry_after = result.retry_after_seconds
        return result.allowed

    def wait(self) -> float | None:
        return self._retry_after
