"""Client for the Aegivorn AI security gateway."""

from aegivorn._client import AegivornClient, AsyncAegivornClient
from aegivorn._errors import (
    AegivornError,
    APIConnectionError,
    APIError,
    APITimeoutError,
    AuthenticationError,
    ConflictError,
    ContentBlockedError,
    ContentTooLargeError,
    DocumentTimeoutError,
    InvalidRequestError,
    InvalidResponseError,
    NotFoundError,
    PermissionDeniedError,
    RateLimitError,
    ServiceUnavailableError,
    WebhookSignatureError,
)
from aegivorn._models import (
    ContextScan,
    Decision,
    Document,
    Finding,
    Identity,
    ItemScan,
    Scan,
    ToolScan,
)
from aegivorn._webhooks import verify_webhook

__version__ = "0.1.0"

__all__ = [
    "APIConnectionError",
    "APIError",
    "APITimeoutError",
    "AegivornClient",
    "AegivornError",
    "AsyncAegivornClient",
    "AuthenticationError",
    "ConflictError",
    "ContentBlockedError",
    "ContentTooLargeError",
    "ContextScan",
    "Decision",
    "Document",
    "DocumentTimeoutError",
    "Finding",
    "Identity",
    "InvalidRequestError",
    "InvalidResponseError",
    "ItemScan",
    "NotFoundError",
    "PermissionDeniedError",
    "RateLimitError",
    "Scan",
    "ServiceUnavailableError",
    "ToolScan",
    "WebhookSignatureError",
    "verify_webhook",
]
