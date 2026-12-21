"""Uploaded files and their scans."""

from __future__ import annotations

from typing import ClassVar

from django.conf import settings
from django.db import models
from django.urls import reverse

from apps.core.models import BaseModel
from apps.organizations.models import Organization
from apps.projects.models import Project


class DocumentStatus(models.TextChoices):
    UPLOADED = "UPLOADED", "Uploaded"
    QUEUED = "QUEUED", "Waiting"
    SCANNING = "SCANNING", "Scanning"
    APPROVED = "APPROVED", "Approved"
    REJECTED = "REJECTED", "Rejected"
    QUARANTINED = "QUARANTINED", "Quarantined"
    FAILED = "FAILED", "Not checked"


WAITING = (DocumentStatus.UPLOADED, DocumentStatus.QUEUED, DocumentStatus.SCANNING)


class DocumentQuerySet(models.QuerySet["Document"]):
    def for_organization(self, organization: Organization) -> DocumentQuerySet:
        return self.filter(project__organization=organization)

    def waiting(self) -> DocumentQuerySet:
        return self.filter(status__in=WAITING)


class Document(BaseModel):
    """The file itself lies encrypted in the quarantine directory, named by ``id``."""

    project = models.ForeignKey(Project, on_delete=models.PROTECT, related_name="documents")
    filename = models.CharField(max_length=200)
    file_type = models.CharField(max_length=10)
    size = models.PositiveIntegerField()
    sha256 = models.CharField(max_length=64, db_index=True)
    status = models.CharField(
        max_length=12, choices=DocumentStatus, default=DocumentStatus.UPLOADED
    )
    uploaded_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, related_name="+"
    )
    api_key = models.ForeignKey(
        "api_keys.APIKey", on_delete=models.SET_NULL, null=True, related_name="+"
    )
    file_expires_at = models.DateTimeField(db_index=True)
    file_deleted_at = models.DateTimeField(null=True, blank=True)

    objects: ClassVar[models.Manager[Document]] = DocumentQuerySet.as_manager()

    class Meta:
        ordering = ["-created_at", "id"]
        indexes = [
            models.Index(fields=["project", "-created_at"], name="documents_project_created_idx"),
            models.Index(fields=["status", "updated_at"], name="documents_status_updated_idx"),
        ]

    def __str__(self) -> str:
        return self.filename

    def get_absolute_url(self) -> str:
        return reverse("documents:detail", args=[self.project.organization.slug, self.pk])

    @property
    def is_waiting(self) -> bool:
        return self.status in WAITING

    @property
    def latest_scan(self) -> DocumentScan | None:
        return self.scans.first()


class DocumentScan(BaseModel):
    document = models.ForeignKey(Document, on_delete=models.CASCADE, related_name="scans")
    number = models.PositiveIntegerField()
    request_id = models.CharField(max_length=64, unique=True)
    started_at = models.DateTimeField(null=True)
    finished_at = models.DateTimeField(null=True)
    verdict = models.CharField(max_length=12, choices=DocumentStatus, blank=True)
    report = models.JSONField(default=dict, help_text="Findings without the document's text.")

    class Meta:
        ordering = ["-number"]
        constraints = [
            models.UniqueConstraint(
                fields=["document", "number"], name="documents_scan_number_unique"
            )
        ]

    def __str__(self) -> str:
        return f"{self.document_id} #{self.number}"
