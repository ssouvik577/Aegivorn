"""Opening, continuing and closing incidents."""

from __future__ import annotations

from typing import Any
from uuid import UUID

from django.db import IntegrityError, transaction
from django.utils import timezone

from aegivorn_engine import Decision, Finding, ScanResult, Severity
from aegivorn_engine.core.schemas import FindingAction
from aegivorn_engine.policies.schema import IncidentPolicy
from apps.audit.models import ScanRecord
from apps.audit.services import record_event
from apps.incidents.models import ACTIVE, IncidentOccurrence, IncidentStatus, SecurityIncident
from apps.projects.models import Project
from apps.webhooks.services import Event, notify

_STOPPING = (Decision.BLOCK, Decision.QUARANTINE)
MAX_EVIDENCE = 20
MAX_OCCURRENCES_LINKED = 200


def consider(
    result: ScanResult, record: ScanRecord, project: Project, policy: IncidentPolicy
) -> SecurityIncident | None:
    """Open or continue an incident if the policy wants one for this result.

    Uses the decision an enforcing policy would make, so that monitor mode shows
    what it would have stopped.
    """
    if not policy.enabled or result.evaluated_decision not in _STOPPING:
        return None
    stopping = [
        finding
        for finding, action in zip(result.findings, result.actions, strict=True)
        if action.decision in _STOPPING
    ]
    if not stopping:
        return None  # stopped by a failed detector or the total risk: nothing to investigate here
    worst = max(stopping, key=lambda f: (f.severity.rank, f.confidence))
    if result.risk.score < policy.min_risk_score and worst.category not in policy.always_for:
        return None
    with transaction.atomic():
        incident, opened = _open_or_continue(result, worst, project)
        if incident.occurrences <= MAX_OCCURRENCES_LINKED:
            IncidentOccurrence.objects.create(incident=incident, scan=record)
        if opened:
            notify(project, Event.INCIDENT_OPENED, payload(incident))
    return incident


def _open_or_continue(
    result: ScanResult, worst: Finding, project: Project
) -> tuple[SecurityIncident, bool]:
    now = timezone.now()
    evidence = _evidence(result)
    active = SecurityIncident.objects.filter(
        project=project, category=worst.category.value, status__in=ACTIVE
    )
    for _ in range(2):
        incident = active.select_for_update().first()
        if incident is not None:
            if worst.severity.rank > Severity(incident.severity).rank:
                incident.severity = worst.severity.value
            fresh = [item for item in evidence if item not in incident.evidence]
            incident.evidence = [*incident.evidence, *fresh][:MAX_EVIDENCE]
            incident.highest_risk = max(incident.highest_risk, result.risk.score)
            incident.decision = result.decision.value
            incident.last_seen_at = now
            incident.occurrences += 1
            incident.save()
            return incident, False
        try:
            with transaction.atomic():
                return (
                    SecurityIncident.objects.create(
                        project=project,
                        category=worst.category.value,
                        severity=worst.severity.value,
                        first_seen_at=now,
                        last_seen_at=now,
                        decision=result.decision.value,
                        highest_risk=result.risk.score,
                        evidence=evidence[:MAX_EVIDENCE],
                    ),
                    True,
                )
        except IntegrityError:
            continue  # opened by a simultaneous scan, which the next round finds
    raise RuntimeError("incident appeared and vanished")


def _evidence(result: ScanResult) -> list[dict[str, Any]]:
    def entry(finding: Finding, action: FindingAction) -> dict[str, Any]:
        return {
            "type": finding.type,
            "severity": finding.severity.value,
            "evidence": finding.evidence,
            "explanation": finding.explanation,
            "action": action.decision.value,
        }

    pairs = zip(result.findings, result.actions, strict=True)
    return [entry(f, a) for f, a in pairs if a.decision in _STOPPING][:5]


@transaction.atomic
def update(  # noqa: PLR0913 - keyword-only
    incident: SecurityIncident,
    *,
    status: IncidentStatus,
    assignee_id: UUID | None,
    notes: str,
    actor_id: UUID | None = None,
    acting_key_id: UUID | None = None,
) -> SecurityIncident:
    """Change what people may change. Raises ``IntegrityError`` when reopening an
    incident while another of the same kind is active."""
    current = SecurityIncident.objects.select_for_update().get(pk=incident.pk)
    was_active, previous = current.is_active, current.status
    current.status, current.assignee_id, current.notes = status, assignee_id, notes
    if was_active and not current.is_active:
        current.closed_at = timezone.now()
    elif current.is_active:
        current.closed_at = None
    current.save()
    project = Project.objects.select_related("organization").get(pk=current.project_id)
    record_event(
        "incident_updated",
        actor_id=actor_id,
        organization_id=project.organization_id,
        acting_key_id=acting_key_id,
        incident_id=current.pk,
        previous=previous,
        status=status.value,
        assignee_id=assignee_id,
    )
    if was_active and not current.is_active:
        notify(project, Event.INCIDENT_CLOSED, payload(current))
    return current


def payload(incident: SecurityIncident) -> dict[str, Any]:
    """For webhooks. Identifiers and kinds only, since it leaves the system."""
    return {
        "incident_id": str(incident.pk),
        "category": incident.category,
        "severity": incident.severity,
        "status": incident.status,
        "decision": incident.decision,
        "highest_risk": incident.highest_risk,
        "occurrences": incident.occurrences,
        "first_seen_at": incident.first_seen_at.isoformat(),
        "last_seen_at": incident.last_seen_at.isoformat(),
    }
