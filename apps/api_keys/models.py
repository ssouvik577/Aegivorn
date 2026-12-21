"""Project API keys. Only a keyed digest of each key is stored."""

from __future__ import annotations

from datetime import datetime
from typing import ClassVar

from django.conf import settings
from django.contrib.postgres.fields import ArrayField
from django.db import models
from django.utils import timezone

from apps.core.models import BaseModel
from apps.organizations.models import Organization
from apps.organizations.permissions import Permission
from apps.projects.models import Project


class Scope(models.TextChoices):
    """What a key may be used for. Endpoints declare the scopes they require."""

    SCAN = "scan", "Scan input, output and retrieved context"
    GATEWAY = "gateway", "Call models through the gateway"
    DOCUMENTS_READ = "documents:read", "Read document scan results"
    DOCUMENTS_WRITE = "documents:write", "Upload, rescan and delete documents"
    POLICIES_READ = "policies:read", "Read security policies"
    POLICIES_WRITE = "policies:write", "Change policies of the whole organization"
    AUDIT_READ = "audit:read", "Read scan records and audit entries of the organization"
    TOOLS = "tools:authorize", "Request tool-call authorization"
    INCIDENTS_READ = "incidents:read", "Read incidents of the project"
    INCIDENTS_WRITE = "incidents:write", "Change incidents of the project"


# Scopes that a role may lack the right to hand out, and the permission it takes.
PRIVILEGED_SCOPES = {
    Scope.POLICIES_WRITE: Permission.POLICY_MANAGE,
    Scope.AUDIT_READ: Permission.AUDIT_VIEW,
    Scope.INCIDENTS_WRITE: Permission.INCIDENT_MANAGE,
}


class APIKeyStatus(models.TextChoices):
    ACTIVE = "ACTIVE", "Active"
    EXPIRED = "EXPIRED", "Expired"
    REVOKED = "REVOKED", "Revoked"


class APIKeyQuerySet(models.QuerySet["APIKey"]):
    def for_organization(self, organization: Organization) -> APIKeyQuerySet:
        return self.filter(project__organization=organization)

    def active(self) -> APIKeyQuerySet:
        return self.filter(revoked_at=None).filter(
            models.Q(expires_at=None) | models.Q(expires_at__gt=timezone.now())
        )


class APIKey(BaseModel):
    project = models.ForeignKey(Project, on_delete=models.PROTECT, related_name="api_keys")
    name = models.CharField(max_length=100)
    prefix = models.CharField(
        max_length=32, unique=True, editable=False, help_text="Public identifier, not secret."
    )
    digest = models.CharField(
        max_length=64, editable=False, help_text="HMAC-SHA256 of the full key."
    )
    scopes = ArrayField(models.CharField(max_length=40, choices=Scope))
    rate_limit_per_minute = models.PositiveIntegerField(
        null=True, blank=True, help_text="Empty uses the platform default."
    )
    expires_at = models.DateTimeField(null=True, blank=True)
    revoked_at = models.DateTimeField(null=True, blank=True, editable=False)
    last_used_at = models.DateTimeField(null=True, blank=True, editable=False)
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, related_name="+"
    )
    rotated_from = models.ForeignKey(
        "self", on_delete=models.SET_NULL, null=True, editable=False, related_name="+"
    )

    objects: ClassVar[models.Manager[APIKey]] = APIKeyQuerySet.as_manager()

    class Meta:
        verbose_name = "API key"
        ordering = ["-created_at", "id"]
        indexes = [
            models.Index(fields=["project", "-created_at"], name="api_keys_project_created_idx")
        ]
        constraints = [
            models.CheckConstraint(
                condition=models.Q(rate_limit_per_minute=None)
                | models.Q(rate_limit_per_minute__gte=1),
                name="api_keys_rate_limit_positive",
            )
        ]

    def __str__(self) -> str:
        return self.prefix

    def status_at(self, moment: datetime) -> APIKeyStatus:
        if self.revoked_at is not None:
            return APIKeyStatus.REVOKED
        if self.expires_at is not None and self.expires_at <= moment:
            return APIKeyStatus.EXPIRED
        return APIKeyStatus.ACTIVE

    @property
    def status(self) -> APIKeyStatus:
        return self.status_at(timezone.now())

    @property
    def effective_rate_limit(self) -> int:
        return self.rate_limit_per_minute or settings.API_KEY_DEFAULT_RATE_LIMIT_PER_MINUTE

    @property
    def scope_labels(self) -> list[str]:
        return [str(Scope(scope).label) for scope in self.scopes]
