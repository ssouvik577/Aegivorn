"""Background work on documents."""

from __future__ import annotations

from datetime import timedelta
from uuid import UUID

from celery import shared_task
from django.utils import timezone

from apps.documents import services
from apps.documents.models import Document, DocumentStatus

STUCK_AFTER = timedelta(minutes=15)


@shared_task(name="documents.scan", soft_time_limit=240, time_limit=270)
def scan_document(scan_id: str) -> None:
    services.run_scan(UUID(scan_id))


# The names below do not start with "documents.", which is the document worker's
# queue: they must also run when that worker is the one that is down.


@shared_task(name="maintenance.fail_stuck_documents")
def fail_stuck_documents() -> None:
    """A worker that died leaves its document behind. Say so, instead of waiting forever."""
    stuck = Document.objects.waiting().filter(updated_at__lt=timezone.now() - STUCK_AFTER)
    for document in stuck[:500]:
        scan = document.latest_scan
        if scan is not None:
            services.fail(scan, "The scan did not finish. Start it again.")
        else:
            Document.objects.filter(pk=document.pk).update(status=DocumentStatus.FAILED)


@shared_task(name="maintenance.delete_expired_files", soft_time_limit=1740, time_limit=1800)
def delete_expired_files() -> None:
    expired = Document.objects.filter(
        file_deleted_at=None, file_expires_at__lte=timezone.now()
    ).exclude(status=DocumentStatus.SCANNING)
    for document in expired.iterator(chunk_size=500):
        services.delete_file(document)
