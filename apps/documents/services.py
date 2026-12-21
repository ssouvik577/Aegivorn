"""Receiving, scanning and deleting documents."""

from __future__ import annotations

import hashlib
import logging
import unicodedata
import uuid
from datetime import timedelta
from functools import lru_cache
from pathlib import Path
from typing import Any
from uuid import UUID

from django.conf import settings
from django.db import transaction
from django.utils import timezone

from aegivorn_engine import ScanType
from aegivorn_engine.core.exceptions import EngineError
from aegivorn_engine.core.schemas import Sensitivity
from aegivorn_engine.scanners.document import DocumentReport, DocumentScanner
from aegivorn_engine.scanners.file_types import FileType, RejectedFileError, quick_check
from aegivorn_engine.scanners.malware import ClamdScanner
from aegivorn_engine.scanners.sandbox import Sandbox
from apps.api_keys.models import APIKey
from apps.audit.models import ScanSource
from apps.audit.services import record_event
from apps.documents import storage
from apps.documents.models import Document, DocumentScan, DocumentStatus
from apps.gateway import metrics, records
from apps.gateway.engine import get_engine
from apps.policies.services import effective_policy
from apps.projects.models import Project
from apps.rules.services import protected_for, rules_for
from apps.webhooks.services import Event, notify

logger = logging.getLogger("aegivorn.documents")

MAX_FINDINGS_REPORTED = 200


class DocumentError(Exception):
    """The upload or action is refused. The message is for users."""

    code = "document_refused"


class TooLargeError(DocumentError):
    code = "content_too_large"


class TooManyError(DocumentError):
    code = "too_many_waiting"


@lru_cache(maxsize=1)
def _scanner() -> DocumentScanner:
    return DocumentScanner(
        get_engine().pipeline,
        sandbox=Sandbox(settings.YARA_RULES_DIR, timeout_seconds=60),
        malware=ClamdScanner(settings.CLAMAV_HOST, settings.CLAMAV_PORT),
    )


def clean_filename(name: str) -> str:
    """For display only. Files are never stored under a name from outside."""
    name = name.replace("\\", "/").rsplit("/", 1)[-1]
    visible = "".join(char for char in name if unicodedata.category(char)[0] != "C").strip()
    if len(visible) <= 200:
        return visible or "unnamed"
    path = Path(visible)
    return path.stem[: 200 - len(path.suffix[:20])] + path.suffix[:20]


def receive(
    *,
    project: Project,
    filename: str,
    data: bytes,
    user_id: UUID | None = None,
    api_key: APIKey | None = None,
) -> Document:
    """Check what can be checked without opening the file, store it, queue a scan."""
    policy = effective_policy(project).document
    limit = policy.documents.max_size_mb
    if len(data) > limit * 1024 * 1024:
        raise TooLargeError(f"The file is larger than the {limit} MB that the policy allows.")
    name = clean_filename(filename)
    try:
        file_type = quick_check(name, data)
    except RejectedFileError as exc:
        raise DocumentError(str(exc)) from None
    if file_type not in policy.documents.allowed_types:
        raise DocumentError(f"The policy does not allow {file_type.value} files.")
    waiting = Document.objects.for_organization(project.organization).waiting().count()
    if waiting >= settings.DOCUMENTS_MAX_WAITING:
        raise TooManyError("Too many documents are waiting to be scanned. Try again later.")

    document = Document(
        project=project,
        filename=name,
        file_type=file_type.value,
        size=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
        uploaded_by_id=user_id,
        api_key=api_key,
        file_expires_at=timezone.now() + timedelta(days=policy.documents.file_retention_days),
    )
    storage.write(document.pk, data)
    try:
        with transaction.atomic():
            document.save()
            if user_id is not None:
                _record("document_uploaded", document, user_id)
            request_scan(document)
    except Exception:
        storage.delete(document.pk)
        raise
    return document


@transaction.atomic
def request_scan(document: Document) -> DocumentScan:
    """Queue a first or further scan."""
    locked = Document.objects.select_for_update().get(pk=document.pk)
    if locked.file_deleted_at is not None:
        raise DocumentError("The file has been deleted, so it cannot be scanned again.")
    if locked.status in (DocumentStatus.QUEUED, DocumentStatus.SCANNING):
        raise DocumentError("A scan of this document is already in progress.")
    latest = locked.scans.first()
    scan = DocumentScan.objects.create(
        document=locked,
        number=latest.number + 1 if latest else 1,
        request_id=f"req_{uuid.uuid4().hex}",
    )
    locked.status = document.status = DocumentStatus.QUEUED
    locked.save(update_fields=["status", "updated_at"])
    transaction.on_commit(lambda: _enqueue(scan))
    return scan


def _enqueue(scan: DocumentScan) -> None:
    from apps.documents.tasks import scan_document  # noqa: PLC0415 - tasks import services

    try:
        scan_document.delay(str(scan.pk))
    except Exception as exc:  # noqa: BLE001 - whatever the broker raises
        logger.error("scan could not be queued", extra={"error": type(exc).__name__})
        fail(scan, "The scan could not be started.")


def run_scan(scan_id: UUID) -> None:
    """Executed by the document worker."""
    claimed = Document.objects.filter(scans__pk=scan_id, status=DocumentStatus.QUEUED).update(
        status=DocumentStatus.SCANNING, updated_at=timezone.now()
    )
    if not claimed:
        return  # delivered twice, or deleted in the meantime
    scan = DocumentScan.objects.select_related(
        "document__project__organization",
        "document__project__policy",
        "document__api_key__project",
    ).get(pk=scan_id)
    scan.started_at = timezone.now()
    scan.save(update_fields=["started_at", "updated_at"])
    document, project = scan.document, scan.document.project
    try:
        policy = effective_policy(project)
        report = _scanner().scan(
            storage.read(document.pk, expected_sha256=document.sha256),
            FileType(document.file_type),
            policy,
            request_id=scan.request_id,
            organization_id=str(project.organization_id),
            project_id=str(project.pk),
            sensitivity=Sensitivity(project.sensitivity),
            custom_rules=rules_for(project.organization_id),
            protected=protected_for(project.organization_id),
        )
    except (EngineError, storage.StorageError) as exc:
        logger.error("document scan failed", extra={"error": type(exc).__name__})
        fail(scan, "The document could not be scanned.")
        return
    metrics.scan(report.result, ScanType.DOCUMENT)
    with transaction.atomic():
        records.store(
            report.result,
            project=project,
            api_key=document.api_key,
            scan_type=ScanType.DOCUMENT,
            source=ScanSource.DOCUMENT,
            policy=policy.document,
            reference={"document_id": str(document.pk), "sha256": document.sha256},
        )
        _finish(scan, DocumentStatus(report.verdict.value), _report(report))


def fail(scan: DocumentScan, message: str) -> None:
    _finish(scan, DocumentStatus.FAILED, {"errors": [message]})


@transaction.atomic
def _finish(scan: DocumentScan, verdict: DocumentStatus, report: dict[str, Any]) -> None:
    scan.finished_at = timezone.now()
    scan.verdict = verdict
    scan.report = report
    scan.save()
    Document.objects.filter(pk=scan.document_id).update(status=verdict, updated_at=timezone.now())
    notify(
        scan.document.project,
        Event.DOCUMENT_FINISHED,
        {
            "document_id": str(scan.document_id),
            "scan_number": scan.number,
            "status": verdict.value,
        },
    )


def _report(report: DocumentReport) -> dict[str, Any]:
    """Everything worth keeping. Evidence is redacted; the text itself is left out."""
    result, malware = report.result, report.facts.malware
    findings = list(zip(result.findings, result.actions, strict=True))
    return {
        "decision": result.decision.value,
        "evaluated_decision": result.evaluated_decision.value,
        "reasons": list(result.reasons),
        "risk_score": result.risk.score,
        "risk_level": result.risk.level.value,
        "policy": result.policy.model_dump(),
        "checks": {
            "malware": None if malware is None else malware.model_dump(),
            "structure": report.facts.structure is not None,
            "characters_inspected": report.characters,
            "complete": result.scan_complete,
        },
        "findings": [
            {
                "category": finding.category.value,
                "type": finding.type,
                "severity": finding.severity.value,
                "confidence": finding.confidence,
                "action": action.decision.value,
                "location": report.location(finding.span.segment) if finding.span else None,
                "evidence": finding.evidence,
                "explanation": finding.explanation,
                "detector": finding.detector,
                "rule_id": finding.rule_id,
            }
            for finding, action in findings[:MAX_FINDINGS_REPORTED]
        ],
        "finding_count": len(findings),
        "detectors": {run.detector: run.version for run in result.detector_runs},
        "duration_ms": report.duration_ms,
        "errors": list(report.errors),
    }


def remove(document: Document, *, user_id: UUID | None = None) -> None:
    """Delete file, document and reports. Scan records stay until their retention ends."""
    with transaction.atomic():
        if user_id is not None:
            _record("document_deleted", document, user_id)
        key = document.pk
        document.delete()
    storage.delete(key)


def delete_file(document: Document) -> None:
    storage.delete(document.pk)
    Document.objects.filter(pk=document.pk).update(file_deleted_at=timezone.now())


def _record(event: str, document: Document, user_id: UUID) -> None:
    record_event(
        event,
        actor_id=user_id,
        organization_id=document.project.organization_id,
        project_id=document.project_id,
        document_id=document.pk,
        sha256=document.sha256,
    )
