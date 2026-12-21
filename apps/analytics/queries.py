"""Figures about scans, computed from the records on request.

Percentiles cannot be combined from stored summaries, so there are none. Records
disappear when their retention ends, and with them the figures.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from django.db.models import Aggregate, Avg, Count, FloatField, Q, QuerySet
from django.db.models.functions import TruncDay, TruncHour
from django.utils import timezone

from aegivorn_engine import Decision
from apps.audit.models import FindingRecord, ScanRecord, UpstreamCall
from apps.organizations.models import Organization
from apps.projects.models import Project

PERIODS = {"1": "24 hours", "7": "7 days", "30": "30 days", "90": "90 days"}
DEFAULT_PERIOD = "7"

PASSED = Q(decision__in=[Decision.ALLOW, Decision.FLAG])
MASKED = Q(decision=Decision.SANITIZE)
STOPPED = Q(decision__in=[Decision.BLOCK, Decision.QUARANTINE, Decision.REQUIRE_APPROVAL])


class Percentile(Aggregate):
    """Exact. PostgreSQL only."""

    function = "PERCENTILE_CONT"
    template = "%(function)s(%(fraction)s) WITHIN GROUP (ORDER BY %(expressions)s)"
    output_field = FloatField()

    def __init__(self, expression: str, *, fraction: float, **extra: Any) -> None:
        super().__init__(expression, fraction=float(fraction), **extra)


@dataclass(frozen=True, slots=True)
class Selection:
    """Whose records, and from when. One day is shown by hour, more by day."""

    organization: Organization
    days: int = int(DEFAULT_PERIOD)
    project: Project | None = None

    @property
    def hourly(self) -> bool:
        return self.days == 1

    @property
    def start(self) -> datetime:
        """The beginning of the first step, so that no bar is cut off."""
        now = timezone.now()
        if self.hourly:
            return (now - timedelta(hours=23)).replace(minute=0, second=0, microsecond=0)
        first = now - timedelta(days=self.days - 1)
        return first.replace(hour=0, minute=0, second=0, microsecond=0)

    def _of(self, model: Any) -> QuerySet[Any]:
        records: QuerySet[Any] = model.objects.filter(
            organization=self.organization, created_at__gte=self.start
        ).order_by()
        return records.filter(project=self.project) if self.project else records

    @property
    def scans(self) -> QuerySet[ScanRecord]:
        return self._of(ScanRecord)

    @property
    def upstream_calls(self) -> QuerySet[UpstreamCall]:
        return self._of(UpstreamCall)

    def by_step(self, records: QuerySet[Any]) -> Any:
        truncate = TruncHour if self.hourly else TruncDay
        return records.annotate(step=truncate("created_at")).values("step").order_by("step")

    def steps(self) -> Iterator[datetime]:
        step = timedelta(hours=1) if self.hourly else timedelta(days=1)
        moment, now = self.start, timezone.now()
        while moment <= now:
            yield moment
            moment += step


def overview(selection: Selection) -> dict[str, Any]:
    counts = {
        "total": Count("pk"),
        "passed": Count("pk", filter=PASSED),
        "masked": Count("pk", filter=MASKED),
        "stopped": Count("pk", filter=STOPPED),
    }
    rows = {row["step"]: row for row in selection.by_step(selection.scans).annotate(**counts)}
    return {
        "totals": selection.scans.aggregate(
            **counts,
            critical=Count("pk", filter=Q(risk_level="CRITICAL")),
            incomplete=Count("pk", filter=Q(scan_complete=False)),
        ),
        "series": [
            {"time": step}
            | {name: rows.get(step, {}).get(name, 0) for name in ("passed", "masked", "stopped")}
            for step in selection.steps()
        ],
    }


def threats(selection: Selection) -> dict[str, Any]:
    findings = FindingRecord.objects.filter(scan__in=selection.scans).order_by()
    scans = Count("scan", distinct=True)
    return {
        "categories": list(
            findings.values("category").annotate(scans=scans).order_by("-scans", "category")
        ),
        "types": list(
            findings.values("type", "category")
            .annotate(scans=scans)
            .order_by("-scans", "type")[:10]
        ),
    }


def latency(selection: Selection) -> dict[str, Any]:
    figures = {
        "p50": Percentile("duration_ms", fraction=0.5),
        "p95": Percentile("duration_ms", fraction=0.95),
    }
    # Files take seconds where texts take milliseconds. Together they would say nothing.
    texts = selection.scans.exclude(scan_type="DOCUMENT")
    rows = {row["step"]: row for row in selection.by_step(texts).annotate(**figures)}
    return {
        "totals": _rounded_row(
            texts.aggregate(scans=Count("pk"), average=Avg("duration_ms"), **figures)
        ),
        "series": [
            {"time": step}
            | {name: _rounded(rows.get(step, {}).get(name)) for name in ("p50", "p95")}
            for step in selection.steps()
        ],
        "providers": [
            _rounded_row(row)
            for row in selection.upstream_calls.values("provider", "model")
            .annotate(calls=Count("pk"), failed=Count("pk", filter=~Q(error_code="")), **figures)
            .order_by("-calls", "provider", "model")[:20]
        ],
    }


def _rounded(value: float | None) -> float | None:
    return None if value is None else round(value, 1)


def _rounded_row(row: dict[str, Any]) -> dict[str, Any]:
    return {key: _rounded(v) if isinstance(v, float) else v for key, v in row.items()}
