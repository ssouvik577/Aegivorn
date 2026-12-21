"""Sliding-window rate limiting shared by every process through Redis."""

from __future__ import annotations

import math
from dataclasses import dataclass
from functools import lru_cache

import redis
from django.conf import settings
from django.http import HttpRequest
from django.utils.crypto import salted_hmac

# Two adjacent fixed windows, the older weighted by how much of it still overlaps
# the sliding window. This avoids the double burst a plain fixed window allows at
# its boundary, in constant memory. Redis supplies the clock so that application
# servers with skewed clocks agree. Returns {allowed, remaining, retry_after_ms}.
_SCRIPT = """
local limit, window = tonumber(ARGV[1]), tonumber(ARGV[2])
local time = redis.call('TIME')
local now = time[1] * 1000 + math.floor(time[2] / 1000)
local index = math.floor(now / window)
local data = redis.call('HMGET', KEYS[1], 'w', 'c', 'p')
local w, c, p = tonumber(data[1]), tonumber(data[2]) or 0, tonumber(data[3]) or 0
if w == index - 1 then
  p, c = c, 0
elseif w ~= index then
  p, c = 0, 0
end
local elapsed = now - index * window
local used = p * (window - elapsed) / window + c
if used + 1 > limit then
  local retry
  if c + 1 > limit then
    retry = (window - elapsed) + window * (1 - (limit - 1) / c)
  else
    retry = window * (1 - (limit - c - 1) / p) - elapsed
  end
  return {0, 0, math.ceil(retry)}
end
redis.call('HSET', KEYS[1], 'w', index, 'c', c + 1, 'p', p)
redis.call('PEXPIRE', KEYS[1], window * 2)
return {1, math.floor(limit - used - 1), 0}
"""


class RateLimiterUnavailableError(Exception):
    """Redis cannot be reached. Callers must refuse the request, not skip the check."""


@dataclass(frozen=True, slots=True)
class RateLimitResult:
    allowed: bool
    limit: int
    remaining: int
    retry_after_seconds: int


@lru_cache(maxsize=1)
def redis_client() -> redis.Redis:
    return redis.Redis.from_url(
        settings.REDIS_URL, health_check_interval=30, **settings.REDIS_CLIENT_OPTIONS
    )


def _key(scope: str, identifier: str) -> str:
    # Identifiers may be email or IP addresses, which should not sit in Redis.
    digest = salted_hmac("aegivorn.ratelimit", identifier, algorithm="sha256").hexdigest()
    return f"aegivorn:ratelimit:{scope}:{digest[:32]}"


def hit(scope: str, identifier: str, *, limit: int, window_seconds: int) -> RateLimitResult:
    """Count one attempt. Denied attempts are not counted."""
    if limit < 1:
        raise ValueError("limit must be at least 1")
    try:
        allowed, remaining, retry_ms = redis_client().eval(
            _SCRIPT, 1, _key(scope, identifier), limit, window_seconds * 1000
        )
    except redis.RedisError as exc:
        raise RateLimiterUnavailableError from exc
    return RateLimitResult(
        allowed=bool(allowed),
        limit=limit,
        remaining=int(remaining),
        retry_after_seconds=0 if allowed else max(1, math.ceil(int(retry_ms) / 1000)),
    )


def reset(scope: str, identifier: str) -> None:
    try:
        redis_client().delete(_key(scope, identifier))
    except redis.RedisError as exc:
        raise RateLimiterUnavailableError from exc


def client_ip(request: HttpRequest) -> str:
    """The peer address.

    Gunicorn resolves X-Forwarded-For into this, and only for trusted proxies, so
    no header is read here.
    """
    return str(request.META.get("REMOTE_ADDR") or "unknown")
