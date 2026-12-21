"""Sending webhook messages."""

from __future__ import annotations

import logging
from datetime import timedelta

from celery import shared_task
from django.utils import timezone

from apps.webhooks import services
from apps.webhooks.models import DeliveryStatus, WebhookDelivery

logger = logging.getLogger("aegivorn.webhooks")
_KEEP = timedelta(days=30)


@shared_task(name="webhooks.deliver_due", soft_time_limit=100, time_limit=110)
def deliver_due() -> None:
    """Started after an event, and by beat for repetitions."""
    # Five attempts of up to 15 seconds fit into the claim on these messages.
    for delivery_id in services.due(limit=5):
        try:
            services.deliver(delivery_id)
        except WebhookDelivery.DoesNotExist:
            continue  # the webhook was deleted
        except Exception as exc:  # noqa: BLE001 - one broken message must not stop the rest
            logger.error("delivery failed unexpectedly", extra={"error": type(exc).__name__})
    if WebhookDelivery.objects.filter(
        status=DeliveryStatus.PENDING, next_attempt_at__lte=timezone.now()
    ).exists():
        deliver_due.delay()


@shared_task(name="webhooks.delete_old_deliveries")
def delete_old_deliveries() -> None:
    WebhookDelivery.objects.filter(created_at__lt=timezone.now() - _KEEP).exclude(
        status=DeliveryStatus.PENDING
    ).delete()
