"""Deletes closed incidents after the same time as audit entries."""

from datetime import timedelta

from celery import shared_task
from django.conf import settings
from django.utils import timezone

from apps.incidents.models import SecurityIncident


@shared_task(name="incidents.delete_old")
def delete_old() -> None:
    oldest = timezone.now() - timedelta(days=settings.AUDIT_RETENTION_DAYS)
    SecurityIncident.objects.filter(closed_at__lt=oldest).delete()
