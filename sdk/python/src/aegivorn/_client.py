"""The synchronous and the asynchronous client."""

from __future__ import annotations

import asyncio
import os
import random
import time
from collections.abc import Iterable, Mapping, Sequence
from types import TracebackType
from typing import Any, BinaryIO, TypeVar
from uuid import UUID

import httpx

from aegivorn import _operations as operations
from aegivorn._errors import APIConnectionError, APITimeoutError, DocumentTimeoutError
from aegivorn._models import ContextScan, Document, Identity, ItemScan, Json, Scan, ToolScan
from aegivorn._operations import Operation

T = TypeVar("T")

VERSION = "0.1.0"
DEFAULT_TIMEOUT = httpx.Timeout(30.0, connect=5.0)
DEFAULT_LIMITS = httpx.Limits(max_connections=50, max_keepalive_connections=20)
_TRY_AGAIN = frozenset({429, 502, 503, 504})
_LONGEST_PAUSE = 30.0


class _Base:
    """Settings and the decision whether to try again."""

    def __init__(self, max_retries: int) -> None:
        if max_retries < 0:
            raise ValueError("max_retries must not be negative")
        self._max_retries = max_retries

    def _pause(
        self, operation: Operation[Any], attempt: int, response: httpx.Response | None
    ) -> float | None:
        """Seconds to wait before another attempt, or None to give up.

        Only requests that read are repeated. Sending a scan twice would record it
        twice, and count a tool call twice.
        """
        if not operation.repeatable or attempt >= self._max_retries:
            return None
        if response is not None:
            if response.status_code not in _TRY_AGAIN:
                return None
            wanted = operations.retry_after(response)
            if wanted is not None:
                return wanted if wanted <= _LONGEST_PAUSE else None
        longest: float = min(0.5 * 2**attempt, _LONGEST_PAUSE)
        return longest * random.uniform(0.5, 1)  # noqa: S311  # nosec B311 - not a secret


def _request(operation: Operation[Any]) -> dict[str, Any]:
    values: dict[str, Any] = {"method": operation.method, "url": operation.path}
    if operation.json is not None:
        values["json"] = operation.json
    if operation.file is not None:
        values["files"] = {"file": operation.file}
    return values


def _connection_error(exc: httpx.HTTPError) -> APIConnectionError:
    if isinstance(exc, httpx.TimeoutException):
        return APITimeoutError("The gateway did not answer in time.")
    return APIConnectionError(f"The gateway could not be reached ({type(exc).__name__}).")


def _options(
    api_key: str,
    base_url: str,
    timeout: float | httpx.Timeout,
    limits: httpx.Limits,
    *,
    allow_insecure: bool,
) -> dict[str, Any]:
    return {
        "base_url": operations.base_url(base_url, allow_insecure=allow_insecure),
        "headers": operations.headers(api_key, VERSION),
        "timeout": timeout,
        "limits": limits,
        # A redirect could lead the content somewhere else.
        "follow_redirects": False,
    }


class AegivornClient(_Base):
    """Synchronous client. Keep one and reuse it: it holds a pool of connections.

    It may be shared between threads. Close it, or use it in a ``with`` block.
    """

    def __init__(  # noqa: PLR0913 - mostly keyword-only
        self,
        api_key: str,
        base_url: str,
        *,
        timeout: float | httpx.Timeout = DEFAULT_TIMEOUT,
        limits: httpx.Limits = DEFAULT_LIMITS,
        max_retries: int = 2,
        allow_insecure: bool = False,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        """``max_retries`` applies to reading requests only, never to scans."""
        super().__init__(max_retries)
        options = _options(api_key, base_url, timeout, limits, allow_insecure=allow_insecure)
        self._http = httpx.Client(**options, transport=transport)

    def __enter__(self) -> AegivornClient:
        return self

    def __exit__(
        self,
        kind: type[BaseException] | None,
        value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.close()

    def close(self) -> None:
        self._http.close()

    def scan_input(
        self, content: str | None = None, *, messages: Iterable[Json] | None = None
    ) -> Scan:
        """Scan what a user wrote: one text, or a conversation as messages."""
        return self._send(operations.scan_input(content, messages))

    def scan_output(self, content: str) -> Scan:
        """Scan what a model answered, before showing it."""
        return self._send(operations.scan_output(content))

    def scan_context(self, chunks: Sequence[Json]) -> ContextScan:
        """Scan retrieved chunks, each with ``id`` and ``content``."""
        return self._send(operations.scan_context(chunks))

    def scan_batch(self, items: Sequence[Json]) -> tuple[ItemScan, ...]:
        """Scan several texts, each with ``id``, ``scan_type`` and ``content``."""
        return self._send(operations.scan_batch(items))

    def authorize_tool(
        self,
        name: str,
        arguments: Mapping[str, Any],
        *,
        session_id: str | None = None,
        granted_scopes: Iterable[str] = (),
    ) -> ToolScan:
        """Ask whether a tool may run. Run it only if the answer is ``authorized``."""
        return self._send(operations.authorize_tool(name, arguments, session_id, granted_scopes))

    def scan_tool_response(self, name: str, response: str) -> ToolScan:
        """Scan what a tool returned, before giving it to the model."""
        return self._send(operations.scan_tool_response(name, response))

    def upload_document(
        self, file: str | os.PathLike[str] | bytes | BinaryIO, *, filename: str | None = None
    ) -> Document:
        """Upload a file, given by its path, as bytes or opened in binary mode."""
        return self._send(operations.upload_document(file, filename))

    def get_document(self, document_id: str | UUID) -> Document:
        return self._send(operations.get_document(document_id))

    def get_report(self, document_id: str | UUID) -> dict[str, Any]:
        return self._send(operations.get_report(document_id))

    def delete_document(self, document_id: str | UUID) -> None:
        self._send(operations.delete_document(document_id))

    def wait_for_document(
        self, document_id: str | UUID, *, timeout: float = 300.0, interval: float = 1.0
    ) -> Document:
        """Wait until the scan has finished. Then check ``approved``."""
        deadline = time.monotonic() + timeout
        while (document := self.get_document(document_id)).waiting:
            if time.monotonic() + interval > deadline:
                raise DocumentTimeoutError(f"Document {document.id} is still {document.status}.")
            time.sleep(interval)
        return document

    def whoami(self) -> Identity:
        """Describe the API key, to check a configuration."""
        return self._send(operations.whoami())

    def _send(self, operation: Operation[T]) -> T:
        attempt = 0
        while True:
            response = None
            try:
                response = self._http.request(**_request(operation))
            except httpx.HTTPError as exc:
                pause = self._pause(operation, attempt, None)
                if pause is None:
                    raise _connection_error(exc) from exc
            else:
                pause = self._pause(operation, attempt, response)
                if pause is None:
                    return operation.result(response)
            time.sleep(pause)
            attempt += 1


class AsyncAegivornClient(_Base):
    """Asynchronous client, with the same methods as ``AegivornClient``."""

    def __init__(  # noqa: PLR0913 - mostly keyword-only
        self,
        api_key: str,
        base_url: str,
        *,
        timeout: float | httpx.Timeout = DEFAULT_TIMEOUT,
        limits: httpx.Limits = DEFAULT_LIMITS,
        max_retries: int = 2,
        allow_insecure: bool = False,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        super().__init__(max_retries)
        options = _options(api_key, base_url, timeout, limits, allow_insecure=allow_insecure)
        self._http = httpx.AsyncClient(**options, transport=transport)

    async def __aenter__(self) -> AsyncAegivornClient:
        return self

    async def __aexit__(
        self,
        kind: type[BaseException] | None,
        value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        await self.close()

    async def close(self) -> None:
        await self._http.aclose()

    async def scan_input(
        self, content: str | None = None, *, messages: Iterable[Json] | None = None
    ) -> Scan:
        return await self._send(operations.scan_input(content, messages))

    async def scan_output(self, content: str) -> Scan:
        return await self._send(operations.scan_output(content))

    async def scan_context(self, chunks: Sequence[Json]) -> ContextScan:
        return await self._send(operations.scan_context(chunks))

    async def scan_batch(self, items: Sequence[Json]) -> tuple[ItemScan, ...]:
        return await self._send(operations.scan_batch(items))

    async def authorize_tool(
        self,
        name: str,
        arguments: Mapping[str, Any],
        *,
        session_id: str | None = None,
        granted_scopes: Iterable[str] = (),
    ) -> ToolScan:
        return await self._send(
            operations.authorize_tool(name, arguments, session_id, granted_scopes)
        )

    async def scan_tool_response(self, name: str, response: str) -> ToolScan:
        return await self._send(operations.scan_tool_response(name, response))

    async def upload_document(
        self, file: str | os.PathLike[str] | bytes | BinaryIO, *, filename: str | None = None
    ) -> Document:
        # Reading a file blocks, so it happens in a thread.
        operation = await asyncio.to_thread(operations.upload_document, file, filename)
        return await self._send(operation)

    async def get_document(self, document_id: str | UUID) -> Document:
        return await self._send(operations.get_document(document_id))

    async def get_report(self, document_id: str | UUID) -> dict[str, Any]:
        return await self._send(operations.get_report(document_id))

    async def delete_document(self, document_id: str | UUID) -> None:
        await self._send(operations.delete_document(document_id))

    async def wait_for_document(
        self,
        document_id: str | UUID,
        *,
        timeout: float = 300.0,
        interval: float = 1.0,
    ) -> Document:
        deadline = time.monotonic() + timeout
        while (document := await self.get_document(document_id)).waiting:
            if time.monotonic() + interval > deadline:
                raise DocumentTimeoutError(f"Document {document.id} is still {document.status}.")
            await asyncio.sleep(interval)
        return document

    async def whoami(self) -> Identity:
        return await self._send(operations.whoami())

    async def _send(self, operation: Operation[T]) -> T:
        attempt = 0
        while True:
            response = None
            try:
                response = await self._http.request(**_request(operation))
            except httpx.HTTPError as exc:
                pause = self._pause(operation, attempt, None)
                if pause is None:
                    raise _connection_error(exc) from exc
            else:
                pause = self._pause(operation, attempt, response)
                if pause is None:
                    return operation.result(response)
            await asyncio.sleep(pause)
            attempt += 1
