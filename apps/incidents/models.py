"""Stopped texts that somebody should look at, grouped."""

from __future__ import annotations

from typing import Any, ClassVar

from django.conf import settings
from django.db import models
from django.urls import reverse

from aegivorn_engine import Severity, ThreatCategory
from apps.audit.models import ScanRecord
from apps.core.labels import labels
from apps.core.models import BaseModel
from apps.organizations.models import Organization
from apps.projects.models import Project


class IncidentStatus(models.TextChoices):
    OPEN = "OPEN", "Open"
    INVESTIGATING = "INVESTIGATING", "Investigating"
    RESOLVED = "RESOLVED", "Resolved"
    FALSE_POSITIVE = "FALSE_POSITIVE", "False positive"
    DISMISSED = "DISMISSED", "Dismissed"


ACTIVE = (IncidentStatus.OPEN, IncidentStatus.INVESTIGATING)


class IncidentQuerySet(models.QuerySet["SecurityIncident"]):
    def for_organization(self, organization: Organization) -> IncidentQuerySet:
        return self.filter(project__organization=organization)

    def active(self) -> IncidentQuerySet:
        return self.filter(status__in=ACTIVE)


class SecurityIncident(BaseModel):
    """Occurrences of one kind of threat in one project, until it is closed."""

    project = models.ForeignKey(Project, on_delete=models.PROTECT, related_name="incidents")
    category = models.CharField(
        max_length=30,
        choices=labels(ThreatCategory),
    )
    severity = models.CharField(max_length=10, choices=labels(Severity))
    status = models.CharField(max_length=15, choices=IncidentStatus, default=IncidentStatus.OPEN)
    first_seen_at = models.DateTimeField()
    last_seen_at = models.DateTimeField()
    occurrences = models.PositiveIntegerField(default=1)
    decision = models.CharField(max_length=20, help_text="Of the latest occurrence.")
    highest_risk = models.PositiveSmallIntegerField()
    evidence = models.JSONField(default=list, help_text="Redacted findings of the first scans.")
    assignee = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name="+"
    )
    notes = models.TextField(blank=True, max_length=5000)
    closed_at = models.DateTimeField(null=True, blank=True)

    # The newest scan, filled in by the list. Not stored.
    latest: ScanRecord | None = None

    objects: ClassVar[models.Manager[SecurityIncident]] = IncidentQuerySet.as_manager()

    class Meta:
        ordering = ["-last_seen_at", "id"]
        indexes = [
            models.Index(
                fields=["project", "status", "-last_seen_at"], name="incidents_project_idx"
            )
        ]
        constraints = [
            # Simultaneous scans must join one incident instead of opening several.
            models.UniqueConstraint(
                fields=["project", "category"],
                condition=models.Q(status__in=ACTIVE),
                name="incidents_one_active_per_category",
            )
        ]

    def __str__(self) -> str:
        return f"{self.category} in {self.project_id}"

    def get_absolute_url(self) -> str:
        return reverse("incidents:detail", args=[self.project.organization.slug, self.pk])

    @property
    def findings(self) -> list[dict[str, Any]]:
        """The evidence with repetitions left out."""
        unique = {(item["type"], item["evidence"]): item for item in reversed(self.evidence)}
        return list(reversed(unique.values()))

    @property
    def is_active(self) -> bool:
        return self.status in ACTIVE


class IncidentOccurrence(models.Model):
    incident = models.ForeignKey(
        SecurityIncident, on_delete=models.CASCADE, related_name="occurrence_list"
    )
    scan = models.ForeignKey(ScanRecord, on_delete=models.CASCADE, related_name="+")

    class Meta:
        ordering = ["-id"]

    def __str__(self) -> str:
        return f"{self.incident_id} {self.scan_id}"
