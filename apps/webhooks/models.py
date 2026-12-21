"""Addresses that are told about events, and the messages to them."""

from __future__ import annotations

from typing import ClassVar
from urllib.parse import urlsplit

from django.contrib.postgres.fields import ArrayField
from django.db import models

from apps.core.models import BaseModel
from apps.projects.models import Project
from apps.providers import crypto


class Event(models.TextChoices):
    INCIDENT_OPENED = "incident.opened", "Incident opened"
    INCIDENT_CLOSED = "incident.closed", "Incident closed"
    DOCUMENT_FINISHED = "document.finished", "Document scan finished"
    TEST = "webhook.test", "Test"


# A test is sent on request only.
SUBSCRIBABLE = [choice for choice in Event.choices if choice[0] != Event.TEST]


class WebhookConfiguration(BaseModel):
    project = models.ForeignKey(Project, on_delete=models.PROTECT, related_name="webhooks")
    url = models.CharField("address", max_length=500)
    events = ArrayField(models.CharField(max_length=30, choices=SUBSCRIBABLE))
    encrypted_secret = models.TextField(editable=False)
    is_active = models.BooleanField("active", default=True)

    class Meta:
        ordering = ["created_at"]

    def __str__(self) -> str:
        return self.host

    @property
    def host(self) -> str:
        """The rest of an address often contains a token of the receiver."""
        return urlsplit(self.url).hostname or ""

    def set_secret(self, secret: str) -> None:
        self.encrypted_secret = crypto.encrypt(secret, owner=self.pk)

    def get_secret(self) -> str:
        return crypto.decrypt(self.encrypted_secret, owner=self.pk)


class DeliveryStatus(models.TextChoices):
    PENDING = "PENDING", "Waiting"
    DELIVERED = "DELIVERED", "Delivered"
    FAILED = "FAILED", "Failed"


class WebhookDelivery(BaseModel):
    """The identifier is sent along, so that receivers can ignore repetitions."""

    webhook = models.ForeignKey(
        WebhookConfiguration, on_delete=models.CASCADE, related_name="deliveries"
    )
    event = models.CharField(max_length=30, choices=Event)
    payload = models.JSONField()
    status = models.CharField(max_length=10, choices=DeliveryStatus, default=DeliveryStatus.PENDING)
    attempts = models.PositiveSmallIntegerField(default=0)
    next_attempt_at = models.DateTimeField(db_index=True)
    last_error = models.CharField(max_length=100, blank=True)

    objects: ClassVar[models.Manager[WebhookDelivery]] = models.Manager()

    class Meta:
        verbose_name_plural = "webhook deliveries"
        ordering = ["-created_at"]

    def __str__(self) -> str:
        return f"{self.event} {self.status}"
