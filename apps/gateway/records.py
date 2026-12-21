"""Keeps the outcome of a scan, and opens an incident where the policy asks for one."""

from __future__ import annotations

from django.db import transaction

from aegivorn_engine import ScanResult, ScanType
from aegivorn_engine.policies.schema import PolicyDocument
from apps.api_keys.models import APIKey
from apps.audit.models import ScanSource
from apps.audit.services import record_scan
from apps.incidents.services import consider
from apps.projects.models import Project


@transaction.atomic
def store(  # noqa: PLR0913 - keyword-only
    result: ScanResult,
    *,
    project: Project,
    api_key: APIKey | None,
    scan_type: ScanType,
    source: ScanSource,
    policy: PolicyDocument,
    provider: str = "",
    model: str = "",
    reference: dict[str, str] | None = None,
) -> None:
    record = record_scan(
        result,
        project=project,
        api_key=api_key,
        scan_type=scan_type,
        source=source,
        retention_days=policy.logging.retention_days,
        provider=provider,
        model=model,
        reference=reference,
    )
    consider(result, record, project, policy.incidents)
