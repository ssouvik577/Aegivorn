"""Every request the clients can make, described without sending it.

The synchronous and the asynchronous client share this, so that they cannot
drift apart.
"""

from __future__ import annotations

import contextlib
import os
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO, Generic, TypeVar
from uuid import UUID

import httpx

from aegivorn._errors import BY_STATUS, APIError, InvalidResponseError, ServiceUnavailableError
from aegivorn._models import ContextScan, Document, Identity, ItemScan, Json, Scan, ToolScan, parse

T = TypeVar("T")


@dataclass(frozen=True)
class Operation(Generic[T]):
    method: str
    path: str
    build: Callable[[Any], T]
    json: Json | None = None
    file: tuple[str, bytes] | None = None

    @property
    def repeatable(self) -> bool:
        """Scans are not: each one is recorded, and tool calls are counted."""
        return self.method == "GET"

    def result(self, response: httpx.Response) -> T:
        if not response.is_success:
            raise error_from(response)
        try:
            data = None if response.status_code == 204 else response.json()
        except ValueError:
            raise InvalidResponseError("The answer is not JSON.") from None
        return parse(self.build, data)


def error_from(response: httpx.Response) -> APIError:
    status = response.status_code
    kind = ServiceUnavailableError if status >= 500 else BY_STATUS.get(status, APIError)
    body: Any = None
    with contextlib.suppress(ValueError):  # from something between here and the gateway
        body = response.json()
    body = body if isinstance(body, dict) else {}
    error = body.get("error")
    error = error if isinstance(error, dict) else {}
    request_id = body.get("request_id") or response.headers.get("X-Request-ID")
    return kind(
        str(error.get("message") or f"The gateway answered with status {status}."),
        status_code=status,
        code=error.get("code"),
        request_id=request_id,
        fields=error.get("fields"),
        retry_after=retry_after(response),
    )


def retry_after(response: httpx.Response) -> float | None:
    try:
        return max(0.0, float(response.headers["Retry-After"]))
    except (KeyError, ValueError):
        return None


def scan_input(content: str | None, messages: Iterable[Json] | None) -> Operation[Scan]:
    if (content is None) == (messages is None):
        raise ValueError("pass either content or messages")
    body: Json = {"content": content}
    if messages is not None:
        body = {"messages": list(messages)}
    return Operation("POST", "scan/input/", Scan.build, body)


def scan_output(content: str) -> Operation[Scan]:
    return Operation("POST", "scan/output/", Scan.build, {"content": content})


def scan_context(chunks: Sequence[Json]) -> Operation[ContextScan]:
    allowed = ("id", "content", "document_id", "source", "classification")
    body = [{key: chunk[key] for key in allowed if key in chunk} for chunk in chunks]
    return Operation("POST", "scan/context/", ContextScan.build, {"chunks": body})


def scan_batch(items: Sequence[Json]) -> Operation[tuple[ItemScan, ...]]:
    def build(data: Json) -> tuple[ItemScan, ...]:
        return tuple(ItemScan.build(item) for item in data["results"])

    return Operation("POST", "scan/batch/", build, {"items": [dict(item) for item in items]})


def authorize_tool(
    name: str, arguments: Json, session_id: str | None, granted_scopes: Iterable[str]
) -> Operation[ToolScan]:
    body: dict[str, Any] = {
        "tool_name": name,
        "arguments": dict(arguments),
        "granted_scopes": sorted(granted_scopes),
    }
    if session_id is not None:
        body["session_id"] = session_id
    return Operation("POST", "scan/tools/", ToolScan.build, body)


def scan_tool_response(name: str, response: str) -> Operation[ToolScan]:
    return Operation(
        "POST", "scan/tools/", ToolScan.build, {"tool_name": name, "response": response}
    )


def upload_document(
    file: str | os.PathLike[str] | bytes | BinaryIO, filename: str | None
) -> Operation[Document]:
    if isinstance(file, (str, os.PathLike)):
        path = Path(file)
        data, name = path.read_bytes(), filename or path.name
    else:
        data = file if isinstance(file, bytes) else file.read()
        name = filename or Path(str(getattr(file, "name", ""))).name
    if not name:
        raise ValueError("pass a filename, because its ending tells the type")
    return Operation("POST", "documents/upload/", Document.build, file=(name, data))


def get_document(document_id: str | UUID) -> Operation[Document]:
    return Operation("GET", f"documents/{_id(document_id)}/", Document.build)


def get_report(document_id: str | UUID) -> Operation[dict[str, Any]]:
    return Operation("GET", f"documents/{_id(document_id)}/report/", dict)


def delete_document(document_id: str | UUID) -> Operation[None]:
    return Operation("DELETE", f"documents/{_id(document_id)}/", lambda _: None)


def whoami() -> Operation[Identity]:
    return Operation("GET", "whoami/", Identity.build)


def _id(value: str | UUID) -> UUID:
    """Anything else could change the path of the request."""
    return value if isinstance(value, UUID) else UUID(value)


def base_url(value: str, *, allow_insecure: bool) -> httpx.URL:
    url = httpx.URL(value)
    if url.scheme not in ("http", "https") or not url.host:
        raise ValueError("base_url must start with https:// or http://")
    local = url.host in ("localhost", "127.0.0.1", "::1")
    if url.scheme == "http" and not local and not allow_insecure:
        raise ValueError(
            "http would send the API key and all content unencrypted. Use https, or pass "
            "allow_insecure=True inside a network that you trust."
        )
    return url.copy_with(path=url.path.rstrip("/") + "/api/v1/", query=None, fragment=None)


def headers(api_key: str, version: str) -> Mapping[str, str]:
    if not api_key or not api_key.isascii() or any(char.isspace() for char in api_key):
        raise ValueError("api_key is empty or malformed")
    return {
        "Authorization": f"Bearer {api_key}",
        "Accept": "application/json",
        "User-Agent": f"aegivorn-sdk/{version}",
    }
