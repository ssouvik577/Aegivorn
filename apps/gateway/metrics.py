"""Counters for Prometheus, kept in Redis.

Every web process adds to the same numbers, so a scrape that reaches any of them
sees the whole. Metrics must never break a request: errors are logged and ignored.
"""

from __future__ import annotations

import logging
from collections.abc import Iterator

import redis

from aegivorn_engine import ScanResult, ScanType
from apps.core.ratelimit import redis_client

logger = logging.getLogger("aegivorn.metrics")

_KEY = "aegivorn:metrics"
_BUCKETS = (1, 5, 10, 25, 50, 100, 250, 500, 1000, 5000, 30000, 60000)

# Name: (type, help). Label values come from fixed sets, never from user text.
_FAMILIES = {
    "aegivorn_scans_total": ("counter", "Scans by type and decision."),
    "aegivorn_findings_total": ("counter", "Findings by category."),
    "aegivorn_detector_failures_total": ("counter", "Detectors that did not finish."),
    "aegivorn_scan_duration_milliseconds": ("histogram", "Duration of a scan."),
    "aegivorn_upstream_requests_total": ("counter", "Provider calls by outcome."),
    "aegivorn_upstream_duration_milliseconds": ("histogram", "Duration of a provider call."),
}


def _labels(**labels: str) -> str:
    return ",".join(f'{name}="{value}"' for name, value in labels.items())


def _observe(name: str, value: float, increments: dict[str, float]) -> None:
    for bucket in _BUCKETS:
        # Also the empty ones, so that every bucket is present from the start.
        increments[f'{name}_bucket|le="{bucket}"'] = 1 if value <= bucket else 0
    increments[f'{name}_bucket|le="+Inf"'] = 1
    increments[f"{name}_count|"] = 1
    increments[f"{name}_sum|"] = value


def _add(increments: dict[str, float]) -> None:
    try:
        pipeline = redis_client().pipeline(transaction=False)
        for field, amount in increments.items():
            pipeline.hincrbyfloat(_KEY, field, amount)
        pipeline.execute()
    except redis.RedisError as exc:
        logger.warning("metrics were lost", extra={"error": type(exc).__name__})


def scan(result: ScanResult, scan_type: ScanType) -> None:
    labels = _labels(scan_type=scan_type.value, decision=result.decision.value)
    increments: dict[str, float] = {f"aegivorn_scans_total|{labels}": 1}
    for finding in result.findings:
        field = f"aegivorn_findings_total|{_labels(category=finding.category.value)}"
        increments[field] = increments.get(field, 0) + 1
    for run in result.detector_runs:
        if run.status.is_failure:
            labels = _labels(detector=run.detector, status=run.status.value)
            increments[f"aegivorn_detector_failures_total|{labels}"] = 1
    _observe("aegivorn_scan_duration_milliseconds", result.processing_time_ms, increments)
    _add(increments)


def upstream(*, provider: str, outcome: str, duration_ms: float) -> None:
    labels = _labels(provider=provider, outcome=outcome)
    increments: dict[str, float] = {f"aegivorn_upstream_requests_total|{labels}": 1}
    _observe("aegivorn_upstream_duration_milliseconds", duration_ms, increments)
    _add(increments)


def render() -> str:
    """Text exposition format. Raises ``RedisError`` if Redis is unreachable."""
    stored = redis_client().hgetall(_KEY)
    values = {
        key.decode() if isinstance(key, bytes) else key: float(value)
        for key, value in stored.items()
    }
    return "\n".join(_lines(values)) + "\n"


def _order(field: str) -> tuple[str, float, str]:
    """By name, and buckets by their numeric bound."""
    name, _, labels = field.partition("|")
    bound = labels.removeprefix('le="').rstrip('"') if name.endswith("_bucket") else "0"
    return name, float(bound), labels


def _lines(values: dict[str, float]) -> Iterator[str]:
    for family, (kind, description) in _FAMILIES.items():
        yield f"# HELP {family} {description}"
        yield f"# TYPE {family} {kind}"
        suffixes = ("_bucket", "_count", "_sum") if kind == "histogram" else ("",)
        names = {family + suffix for suffix in suffixes}
        for field in sorted((f for f in values if f.partition("|")[0] in names), key=_order):
            name, _, labels = field.partition("|")
            yield f"{name}{{{labels}}} {values[field]:g}" if labels else f"{name} {values[field]:g}"
