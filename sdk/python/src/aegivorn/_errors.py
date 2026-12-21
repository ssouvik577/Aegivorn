"""Exceptions. All of them are ``AegivornError``.

Treat every one as "not inspected": content must not be used after an error.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from aegivorn._models import Scan


class AegivornError(Exception):
    """Base of all exceptions of this package."""


class APIConnectionError(AegivornError):
    """The gateway could not be reached."""


class APITimeoutError(APIConnectionError):
    """The gateway did not answer in time. It may still have processed the request."""


class InvalidResponseError(AegivornError):
    """The answer is not what this version of the client understands."""


class APIError(AegivornError):
    """The gateway refused the request or failed."""

    def __init__(  # noqa: PLR0913 - keyword-only
        self,
        message: str,
        *,
        status_code: int,
        code: str | None = None,
        request_id: str | None = None,
        fields: Mapping[str, Any] | None = None,
        retry_after: float | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.code = code
        self.request_id = request_id
        self.fields = fields or {}
        self.retry_after = retry_after


class InvalidRequestError(APIError):
    """400. ``fields`` names what is wrong."""


class AuthenticationError(APIError):
    """401. The API key is missing, wrong, expired or revoked."""


class PermissionDeniedError(APIError):
    """403. The API key lacks a scope."""


class NotFoundError(APIError):
    """404. It does not exist, or belongs to another project."""


class ConflictError(APIError):
    """409. Not possible in the present state."""


class ContentTooLargeError(APIError):
    """413."""


class RateLimitError(APIError):
    """429. ``retry_after`` is the number of seconds to wait, if known."""


class ServiceUnavailableError(APIError):
    """5xx. Nothing was inspected."""


class ContentBlockedError(AegivornError):
    """Raised by the ``..._or_raise`` helpers when content must not be used."""

    def __init__(self, scan: Scan) -> None:
        kinds = ", ".join(sorted({finding.type for finding in scan.findings}))
        super().__init__(f"{scan.decision.value}{f': {kinds}' if kinds else ''}")
        self.scan = scan


class DocumentTimeoutError(AegivornError):
    """The scan of a document did not finish within the time given."""


class WebhookSignatureError(AegivornError):
    """The message was not sent by Aegivorn, was changed, or is old."""


BY_STATUS: dict[int, type[APIError]] = {
    400: InvalidRequestError,
    401: AuthenticationError,
    403: PermissionDeniedError,
    404: NotFoundError,
    409: ConflictError,
    413: ContentTooLargeError,
    429: RateLimitError,
}
