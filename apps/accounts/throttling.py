"""Attempt limits for login and password reset."""

from __future__ import annotations

from django.conf import settings
from django.http import HttpRequest

from apps.core import ratelimit


def _retry_after(checks: list[tuple[str, str, tuple[int, int]]]) -> int | None:
    """Count one attempt against each limit; stop at the first that is exhausted."""
    for scope, identifier, (limit, window) in checks:
        result = ratelimit.hit(scope, identifier, limit=limit, window_seconds=window)
        if not result.allowed:
            return result.retry_after_seconds
    return None


def login_retry_after(request: HttpRequest, email: str) -> int | None:
    """Seconds to wait before another login attempt, or None if allowed now.

    The tight limit applies to one account from one address. A tight limit on the
    account alone would let anyone lock its owner out; the loose account-wide one
    only slows down guessing distributed over many addresses.
    """
    ip = ratelimit.client_ip(request)
    return _retry_after(
        [
            ("login-ip", ip, settings.LOGIN_LIMIT_PER_IP),
            ("login-account-ip", f"{email}|{ip}", settings.LOGIN_LIMIT_PER_ACCOUNT_AND_IP),
            ("login-account", email, settings.LOGIN_LIMIT_PER_ACCOUNT),
        ]
    )


def login_succeeded(request: HttpRequest, email: str) -> None:
    ratelimit.reset("login-account-ip", f"{email}|{ratelimit.client_ip(request)}")


def reset_retry_after_for_ip(request: HttpRequest) -> int | None:
    ip = ratelimit.client_ip(request)
    return _retry_after([("reset-ip", ip, settings.PASSWORD_RESET_LIMIT_PER_IP)])


def reset_allowed_for_account(email: str) -> bool:
    limit = settings.PASSWORD_RESET_LIMIT_PER_ACCOUNT
    return _retry_after([("reset-account", email, limit)]) is None
