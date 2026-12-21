"""Writing audit entries and scan records."""

from __future__ import annotations

import logging
from datetime import timedelta
from typing import Any
from uuid import UUID

from django.db import transaction
from django.utils import timezone

from aegivorn_engine import ScanResult, ScanType
from apps.api_keys.models import APIKey
from apps.audit.models import AuditEntry, FindingRecord, ScanRecord, ScanSource
from apps.core.log_format import request_id_var
from apps.projects.models import Project

logger = logging.getLogger("aegivorn.security")

# A document full of addresses can produce thousands. The total is still counted.
MAX_FINDINGS_STORED = 100

Value = UUID | str | int | bool | None


def _plain(values: dict[str, Value]) -> dict[str, Any]:
    return {key: str(value) if isinstance(value, UUID) else value for key, value in values.items()}


def log_event(event: str, **fields: Value) -> None:
    """Write a log line only, for events that strangers could cause in large numbers."""
    logger.info("security event", extra={"event": event, **_plain(fields)})


def record_event(
    event: str,
    *,
    actor_id: UUID | None = None,
    organization_id: UUID | None = None,
    acting_key_id: UUID | None = None,
    **details: Value,
) -> None:
    """Store a management event and log it.

    Call it inside the transaction of the change, so that neither exists without
    the other. Pass identifiers and plain settings: no secrets or free text.
    """
    AuditEntry.objects.create(
        event=event,
        actor_id=actor_id,
        organization_id=organization_id,
        api_key_id=acting_key_id,
        request_id=request_id_var.get() or "",
        details=_plain(details),
    )
    log_event(
        event,
        actor_id=actor_id,
        organization_id=organization_id,
        acting_key_id=acting_key_id,
        **details,
    )


@transaction.atomic
def record_scan(  # noqa: PLR0913 - keyword-only
    result: ScanResult,
    *,
    project: Project,
    api_key: APIKey | None,
    scan_type: ScanType,
    source: ScanSource,
    retention_days: int,
    provider: str = "",
    model: str = "",
    reference: dict[str, str] | None = None,
) -> ScanRecord:
    """Store the outcome of a scan. Evidence was redacted by the engine."""
    record = ScanRecord.objects.create(
        organization_id=project.organization_id,
        project=project,
        api_key=api_key,
        request_id=result.request_id,
        source=source,
        scan_type=scan_type.value,
        decision=result.decision.value,
        evaluated_decision=result.evaluated_decision.value,
        risk_score=result.risk.score,
        risk_level=result.risk.level.value,
        reasons=list(result.reasons),
        policy_name=result.policy.name,
        policy_version=result.policy.version,
        detector_versions={run.detector: run.version for run in result.detector_runs},
        scan_complete=result.scan_complete,
        finding_count=len(result.findings),
        duration_ms=result.processing_time_ms,
        provider=provider,
        model=model,
        reference=reference or {},
        expires_at=timezone.now() + timedelta(days=retention_days),
    )
    FindingRecord.objects.bulk_create(
        FindingRecord(
            scan=record,
            category=finding.category.value,
            type=finding.type[:60],
            severity=finding.severity.value,
            confidence=finding.confidence,
            detector=finding.detector,
            rule_id=finding.rule_id or "",
            action=action.decision.value,
            evidence=(finding.evidence or "")[:200],
        )
        for finding, action in list(zip(result.findings, result.actions, strict=True))[
            :MAX_FINDINGS_STORED
        ]
    )
    return record
