"""The report of a document in the form that is downloaded and returned by the API."""

from __future__ import annotations

from typing import Any

from apps.documents.models import Document


def full_report(document: Document) -> dict[str, Any]:
    scan = document.latest_scan
    return {
        "document_id": str(document.pk),
        "filename": document.filename,
        "file_type": document.file_type,
        "size": document.size,
        "sha256": document.sha256,
        "status": document.status,
        "uploaded_at": document.created_at.isoformat(),
        "scan": None
        if scan is None
        else {
            "number": scan.number,
            "request_id": scan.request_id,
            "finished_at": scan.finished_at.isoformat() if scan.finished_at else None,
            **scan.report,
        },
    }
