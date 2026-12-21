"""Dependency checks behind the readiness endpoint."""

from __future__ import annotations

import logging
import time
from collections.abc import Callable

from django.core.cache import cache
from django.db import connection

logger = logging.getLogger("aegivorn.health")

HEARTBEAT_CACHE_KEY = "background-heartbeat"
HEARTBEAT_MAX_AGE_SECONDS = 120


def record_heartbeat() -> None:
    cache.set(HEARTBEAT_CACHE_KEY, time.time(), timeout=HEARTBEAT_MAX_AGE_SECONDS)


def _database() -> bool:
    with connection.cursor() as cursor:
        cursor.execute("SELECT 1")
        return bool(cursor.fetchone() == (1,))


def _redis() -> bool:
    cache.get("readiness-probe")
    return True


def _background_tasks() -> bool:
    """True when beat recently scheduled a task and a worker ran it."""
    return cache.get(HEARTBEAT_CACHE_KEY) is not None


def _detectors() -> bool:
    """Whether every detector could be built when this process started."""
    from apps.gateway.engine import unavailable_detectors  # noqa: PLC0415 - avoids a cycle

    return not unavailable_detectors()


def _check(name: str, check: Callable[[], bool]) -> str:
    try:
        return "ok" if check() else "unavailable"
    except Exception as exc:  # noqa: BLE001 - any error means the dependency is down
        logger.warning("health check failed", extra={"check": name, "error": type(exc).__name__})
        return "unavailable"


def readiness() -> tuple[bool, dict[str, str]]:
    """Whether this instance can serve requests, and the state of each dependency.

    Background processing and detectors are reported but do not affect readiness:
    they fail alike on every instance, so leaving the rotation would only widen the
    outage. Scans that miss a mandatory detector are blocked by policy instead.
    """
    checks = {
        "database": _check("database", _database),
        "redis": _check("redis", _redis),
    }
    ready = all(state == "ok" for state in checks.values())
    checks["detectors"] = _check("detectors", _detectors)
    checks["background_tasks"] = _check("background_tasks", _background_tasks)
    return ready, checks
