"""Creating and sending webhook messages."""

from __future__ import annotations

import json
import logging
import secrets
from datetime import timedelta
from typing import Any
from uuid import UUID

from django.db import transaction
from django.utils import timezone

from apps.projects.models import Project
from apps.providers.crypto import CredentialError
from apps.webhooks import client
from apps.webhooks.models import DeliveryStatus, Event, WebhookConfiguration, WebhookDelivery

__all__ = ["Event", "create", "deliver", "due", "notify", "send_test"]

logger = logging.getLogger("aegivorn.webhooks")

# Waiting time after each failed attempt. After the last one the message is given up.
RETRY_AFTER = (60, 300, 1800, 7200)
# Longer than an attempt can take, so that no two workers send the same message.
_CLAIM = timedelta(minutes=2)


def create(
    *, project: Project, url: str, events: list[str], is_active: bool = True
) -> tuple[WebhookConfiguration, str]:
    """Returns the secret, which is shown once and then only used for signing."""
    secret = f"whsec_{secrets.token_urlsafe(32)}"
    webhook = WebhookConfiguration(
        project=project, url=client.clean_url(url), events=events, is_active=is_active
    )
    webhook.set_secret(secret)
    webhook.save()
    return webhook, secret


def notify(project: Project, event: Event, data: dict[str, Any]) -> None:
    """Queue a message for every interested webhook, within the caller's transaction."""
    webhooks = WebhookConfiguration.objects.filter(
        project=project, is_active=True, events__contains=[event.value]
    )
    _queue(project, list(webhooks), event, data)


def send_test(webhook: WebhookConfiguration) -> None:
    _queue(webhook.project, [webhook], Event.TEST, {"message": "It works."})


def _queue(
    project: Project, webhooks: list[WebhookConfiguration], event: Event, data: dict[str, Any]
) -> None:
    now = timezone.now()
    payload = {
        "event": event.value,
        "created_at": now.isoformat(),
        "organization_id": str(project.organization_id),
        "project_id": str(project.pk),
        "data": data,
    }
    WebhookDelivery.objects.bulk_create(
        WebhookDelivery(webhook=webhook, event=event.value, next_attempt_at=now, payload=payload)
        for webhook in webhooks
    )
    if webhooks:
        transaction.on_commit(_wake_up)


def _wake_up() -> None:
    from apps.webhooks.tasks import deliver_due  # noqa: PLC0415 - tasks import services

    try:
        deliver_due.delay()
    except Exception as exc:  # noqa: BLE001 - beat starts the task every minute anyway
        logger.warning("delivery was not started", extra={"error": type(exc).__name__})


def due(limit: int = 100) -> list[UUID]:
    """Claim messages whose time has come, so that only one worker sends each."""
    now = timezone.now()
    with transaction.atomic():
        claimed = list(
            WebhookDelivery.objects.select_for_update(skip_locked=True)
            .filter(status=DeliveryStatus.PENDING, next_attempt_at__lte=now)
            .order_by("next_attempt_at")
            .values_list("pk", flat=True)[:limit]
        )
        WebhookDelivery.objects.filter(pk__in=claimed).update(next_attempt_at=now + _CLAIM)
    return claimed


def deliver(delivery_id: UUID) -> None:
    """One attempt. It is counted before it starts, so that a receiver who keeps
    the worker busy until it is stopped cannot get endless attempts."""
    delivery = WebhookDelivery.objects.select_related("webhook").get(pk=delivery_id)
    webhook = delivery.webhook
    if not webhook.is_active or delivery.attempts > len(RETRY_AFTER):
        delivery.status = DeliveryStatus.FAILED
        if not webhook.is_active:
            delivery.last_error = "The webhook was switched off."
        delivery.save()
        return
    delivery.attempts += 1
    delivery.save(update_fields=["attempts", "updated_at"])
    try:
        client.post(
            webhook.url,
            json.dumps(delivery.payload, separators=(",", ":")).encode(),
            secret=webhook.get_secret(),
            event=delivery.event,
            delivery_id=str(delivery.pk),
        )
    except (client.DeliveryError, CredentialError) as exc:
        delivery.last_error = str(exc)[:100]
        if delivery.attempts > len(RETRY_AFTER):
            delivery.status = DeliveryStatus.FAILED
        else:
            pause = timedelta(seconds=RETRY_AFTER[delivery.attempts - 1])
            delivery.next_attempt_at = timezone.now() + pause
    else:
        delivery.status, delivery.last_error = DeliveryStatus.DELIVERED, ""
    delivery.save()
