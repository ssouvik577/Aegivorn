"""Records of scans and of management changes. Neither holds any content."""

from __future__ import annotations

from typing import Any, ClassVar, NoReturn

from django.conf import settings
from django.db import models

from aegivorn_engine import Decision, RiskLevel, ScanType, Severity, ThreatCategory
from apps.core.labels import labels
from apps.core.models import BaseModel
from apps.organizations.models import Organization


class ScanSource(models.TextChoices):
    API = "API", "Scan API"
    GATEWAY = "GATEWAY", "Gateway"
    DOCUMENT = "DOCUMENT", "Document"


class ScanRecordQuerySet(models.QuerySet["ScanRecord"]):
    def for_organization(self, organization: Organization) -> ScanRecordQuerySet:
        return self.filter(organization=organization)


class ScanRecord(BaseModel):
    """Outcome of one scan. A gateway call has two with the same request_id."""

    organization = models.ForeignKey(Organization, on_delete=models.PROTECT, related_name="+")
    project = models.ForeignKey("projects.Project", on_delete=models.PROTECT, related_name="+")
    api_key = models.ForeignKey(
        "api_keys.APIKey", on_delete=models.SET_NULL, null=True, related_name="+"
    )
    request_id = models.CharField(max_length=64, db_index=True)
    source = models.CharField(max_length=10, choices=ScanSource)
    scan_type = models.CharField(max_length=20, choices=labels(ScanType))
    decision = models.CharField(max_length=20, choices=labels(Decision))
    evaluated_decision = models.CharField(max_length=20, choices=labels(Decision))
    risk_score = models.PositiveSmallIntegerField()
    risk_level = models.CharField(max_length=10, choices=labels(RiskLevel))
    reasons = models.JSONField(default=list)
    policy_name = models.CharField(max_length=60)
    policy_version = models.PositiveIntegerField()
    detector_versions = models.JSONField(default=dict)
    scan_complete = models.BooleanField()
    finding_count = models.PositiveIntegerField()
    duration_ms = models.FloatField()
    provider = models.CharField(max_length=20, blank=True)
    model = models.CharField(max_length=200, blank=True)
    reference = models.JSONField(
        default=dict, help_text="Document or chunk that was scanned, as named by the caller."
    )
    expires_at = models.DateTimeField(db_index=True, help_text="Deleted after this time.")

    # Filled in by ``origins.attach`` for pages that show it. Not stored.
    origin: Any = None

    objects: ClassVar[models.Manager[ScanRecord]] = ScanRecordQuerySet.as_manager()

    class Meta:
        ordering = ["-created_at", "id"]
        indexes = [
            models.Index(fields=["organization", "-created_at"], name="audit_scan_org_created_idx"),
            models.Index(
                fields=["organization", "decision", "-created_at"], name="audit_scan_decision_idx"
            ),
        ]

    def __str__(self) -> str:
        return f"{self.request_id} {self.decision}"


class FindingRecord(models.Model):
    scan = models.ForeignKey(ScanRecord, on_delete=models.CASCADE, related_name="findings")
    category = models.CharField(max_length=30, choices=labels(ThreatCategory))
    type = models.CharField(max_length=60)
    severity = models.CharField(max_length=10, choices=labels(Severity))
    confidence = models.FloatField()
    detector = models.CharField(max_length=60)
    rule_id = models.CharField(max_length=20, blank=True)
    action = models.CharField(max_length=20, choices=labels(Decision))
    evidence = models.CharField(max_length=200, blank=True, help_text="Redacted.")

    class Meta:
        ordering = ["id"]

    def __str__(self) -> str:
        return f"{self.type} {self.confidence}"


class UpstreamCall(BaseModel):
    """One attempt to reach a provider through the gateway."""

    organization = models.ForeignKey(Organization, on_delete=models.PROTECT, related_name="+")
    project = models.ForeignKey("projects.Project", on_delete=models.PROTECT, related_name="+")
    request_id = models.CharField(max_length=64, db_index=True)
    provider = models.CharField(max_length=20)
    model = models.CharField(max_length=200)
    status_code = models.PositiveSmallIntegerField(null=True)
    error_code = models.CharField(max_length=60, blank=True)
    duration_ms = models.FloatField()
    prompt_tokens = models.PositiveIntegerField(null=True)
    completion_tokens = models.PositiveIntegerField(null=True)
    expires_at = models.DateTimeField(db_index=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self) -> str:
        return f"{self.request_id} {self.provider}"


class AppendOnlyError(Exception):
    """An audit entry was about to be changed or deleted."""


class AuditEntryQuerySet(models.QuerySet["AuditEntry"]):
    def for_organization(self, organization: Organization) -> AuditEntryQuerySet:
        return self.filter(organization=organization)

    def update(self, **kwargs: Any) -> NoReturn:
        raise AppendOnlyError

    def delete(self) -> NoReturn:
        raise AppendOnlyError

    def purge_older_than(self, moment: Any) -> int:
        """The only way entries leave: the retention task."""
        queryset = self.filter(created_at__lt=moment)
        return int(queryset._raw_delete(queryset.db))


class AuditEntry(models.Model):
    """A management change or sign-in. Append-only within the application.

    Whoever administers the database can still alter rows. Ship the log lines,
    which carry the same events, to a separate system if that matters.
    """

    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    organization = models.ForeignKey(
        Organization, on_delete=models.PROTECT, null=True, related_name="+"
    )
    actor = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.DO_NOTHING,
        null=True,
        related_name="+",
        db_constraint=False,
    )
    api_key_id = models.UUIDField(null=True, help_text="Set when a key made the change.")
    event = models.CharField(max_length=60)
    request_id = models.CharField(max_length=64, blank=True)
    details = models.JSONField(default=dict)

    objects: ClassVar[models.Manager[AuditEntry]] = AuditEntryQuerySet.as_manager()

    class Meta:
        verbose_name_plural = "audit entries"
        ordering = ["-created_at", "-id"]
        indexes = [
            models.Index(fields=["organization", "-created_at"], name="audit_entry_org_created_idx")
        ]

    def __str__(self) -> str:
        return f"{self.event} {self.created_at:%Y-%m-%d %H:%M}"

    def save(self, *args: Any, **kwargs: Any) -> None:
        if not self._state.adding:
            raise AppendOnlyError
        super().save(*args, **kwargs)

    def delete(self, *args: Any, **kwargs: Any) -> NoReturn:
        raise AppendOnlyError
