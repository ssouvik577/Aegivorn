"""Deleting a project with everything that belongs to it."""

from __future__ import annotations

from typing import Any
from uuid import UUID

from django.db import models, transaction

from apps.audit.models import FindingRecord, ScanRecord, UpstreamCall
from apps.audit.services import record_event
from apps.documents import storage
from apps.documents.models import Document
from apps.incidents.models import IncidentOccurrence, SecurityIncident
from apps.projects.models import Project


class ProjectBusyError(Exception):
    """Something is still running in the project. The message is for users."""


def contents(project: Project) -> dict[str, int]:
    """What would be lost, for the question before."""
    return {
        "API keys": project.api_keys.count(),
        "model providers": project.providers.count(),
        "webhooks": project.webhooks.count(),
        "documents": project.documents.count(),
        "incidents": project.incidents.count(),
        "scan records": ScanRecord.objects.filter(project=project).count(),
    }


def delete(project: Project, *, actor_id: UUID | None) -> None:
    """Delete the project for good. The audit log keeps the fact that it existed.

    Policies, custom rules and protected texts belong to the organization and stay.
    """
    with transaction.atomic():
        # The lock also holds back scans that want to add records meanwhile.
        locked = Project.objects.select_for_update().get(pk=project.pk)
        documents = Document.objects.filter(project=locked)
        if documents.waiting().exists():
            raise ProjectBusyError("A document is still being scanned. Try again in a minute.")
        files = list(documents.values_list("pk", flat=True))
        record_event(
            "project_deleted",
            actor_id=actor_id,
            organization_id=locked.organization_id,
            project_id=locked.pk,
            slug=locked.slug,
            documents=len(files),
        )
        # Children first, in plain statements: there can be a great many of them.
        for rows in (
            IncidentOccurrence.objects.filter(incident__project=locked),
            SecurityIncident.objects.filter(project=locked),
            FindingRecord.objects.filter(scan__project=locked),
            ScanRecord.objects.filter(project=locked),
            UpstreamCall.objects.filter(project=locked),
        ):
            _delete_plainly(rows)
        documents.delete()
        locked.webhooks.all().delete()
        locked.providers.all().delete()
        locked.api_keys.all().delete()
        locked.delete()
    # After the rows, so that a failure above leaves nothing without its file.
    for key in files:
        storage.delete(key)


def _delete_plainly(rows: models.QuerySet[Any]) -> None:
    """One statement instead of loading every row first."""
    rows._raw_delete(rows.db)
