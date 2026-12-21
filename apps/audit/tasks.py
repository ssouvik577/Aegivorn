"""Deletes records whose retention has ended."""

from datetime import timedelta

from celery import shared_task
from django.conf import settings
from django.utils import timezone

from apps.audit.models import AuditEntry, ScanRecord, UpstreamCall
from apps.audit.services import log_event

_BATCH = 5000


@shared_task(name="audit.apply_retention", time_limit=1800, soft_time_limit=1740)
def apply_retention() -> None:
    now = timezone.now()
    counts = {}
    for model in (ScanRecord, UpstreamCall):
        deleted = 0
        # In batches, so that no single transaction holds locks for long.
        while ids := list(
            model.objects.filter(expires_at__lte=now).values_list("pk", flat=True)[:_BATCH]
        ):
            model.objects.filter(pk__in=ids).delete()
            deleted += len(ids)
        counts[model.__name__] = deleted
    oldest = now - timedelta(days=settings.AUDIT_RETENTION_DAYS)
    entries = AuditEntry.objects.all().purge_older_than(oldest)
    log_event(
        "retention_applied",
        scans=counts["ScanRecord"],
        upstream_calls=counts["UpstreamCall"],
        audit_entries=entries,
    )
