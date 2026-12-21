"""Request correlation and HTMX support."""

from __future__ import annotations

import logging
import time
import uuid
from collections.abc import Awaitable, Callable
from urllib.parse import parse_qs, urlencode, urlsplit

from asgiref.sync import iscoroutinefunction
from django.conf import settings
from django.http import HttpRequest, HttpResponse
from django.shortcuts import resolve_url
from django.utils.decorators import sync_and_async_middleware
from django_htmx.http import HttpResponseClientRedirect

from apps.core.log_format import request_id_var

logger = logging.getLogger("aegivorn.request")

GetResponse = Callable[[HttpRequest], HttpResponse]
AsyncGetResponse = Callable[[HttpRequest], Awaitable[HttpResponse]]


def _log_request(request: HttpRequest, response: HttpResponse, started: float) -> None:
    match = request.resolver_match
    logger.info(
        "request",
        extra={
            "method": request.method,
            # The route pattern, not the path: paths can carry reset tokens.
            "route": match.route if match else None,
            "status": response.status_code,
            "duration_ms": round((time.perf_counter() - started) * 1000, 1),
        },
    )


@sync_and_async_middleware
def request_context_middleware(
    get_response: GetResponse | AsyncGetResponse,
) -> Callable[[HttpRequest], HttpResponse | Awaitable[HttpResponse]]:
    """Give each request an identifier that appears in logs and the response.

    The identifier is always generated here. A caller-supplied one could collide
    with, or be used to impersonate, another tenant's request in the audit trail.
    """

    def begin(request: HttpRequest) -> str:
        request_id = f"req_{uuid.uuid4().hex}"
        request.request_id = request_id  # type: ignore[attr-defined]
        return request_id

    if iscoroutinefunction(get_response):

        async def async_middleware(request: HttpRequest) -> HttpResponse:
            started = time.perf_counter()
            request_id = begin(request)
            token = request_id_var.set(request_id)
            try:
                response: HttpResponse = await get_response(request)
                response["X-Request-ID"] = request_id
                _log_request(request, response, started)
                return response
            finally:
                request_id_var.reset(token)

        return async_middleware

    def middleware(request: HttpRequest) -> HttpResponse:
        started = time.perf_counter()
        request_id = begin(request)
        token = request_id_var.set(request_id)
        try:
            response: HttpResponse = get_response(request)  # type: ignore[assignment]
            response["X-Request-ID"] = request_id
            _log_request(request, response, started)
            return response
        finally:
            request_id_var.reset(token)

    return middleware


def _convert_redirect(request: HttpRequest, response: HttpResponse) -> HttpResponse:
    htmx = getattr(request, "htmx", None)
    if not htmx or response.status_code not in (301, 302, 303):
        return response
    location = response["Location"]
    parts = urlsplit(location)
    if parts.path == resolve_url(settings.LOGIN_URL) and "next" in parse_qs(parts.query):
        # The session expired mid-page. Return to the page, not to the fragment.
        page = htmx.current_url_abs_path or "/"
        location = f"{parts.path}?{urlencode({'next': page})}"
    redirect = HttpResponseClientRedirect(location)
    redirect.cookies = response.cookies
    return redirect


@sync_and_async_middleware
def htmx_redirect_middleware(
    get_response: GetResponse | AsyncGetResponse,
) -> Callable[[HttpRequest], HttpResponse | Awaitable[HttpResponse]]:
    """Turn redirects into full-page navigations for HTMX requests.

    Browsers follow a redirect inside an XHR transparently, which would swap a
    whole page into a fragment. With this, views just call ``redirect()`` and
    behave the same with and without JavaScript.
    """
    if iscoroutinefunction(get_response):

        async def async_middleware(request: HttpRequest) -> HttpResponse:
            return _convert_redirect(request, await get_response(request))

        return async_middleware

    def middleware(request: HttpRequest) -> HttpResponse:
        return _convert_redirect(request, get_response(request))  # type: ignore[arg-type]

    return middleware
