"""Says in plain words where a scanned text came from, and leads there."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from aegivorn_engine import ScanType
from apps.audit.models import ScanRecord, ScanSource
from apps.documents.models import Document
from apps.organizations.models import Organization

_API_NAMES = {
    ScanType.USER_INPUT: "User input",
    ScanType.MODEL_OUTPUT: "Model output",
    ScanType.RAG_CONTEXT: "Retrieved text",
    ScanType.TOOL_CALL: "Call of a tool",
    ScanType.TOOL_RESPONSE: "Response of a tool",
    ScanType.DOCUMENT: "Document",
}


@dataclass(frozen=True, slots=True)
class Origin:
    """``name`` is what somebody would recognize, ``kind`` the way it came in."""

    kind: str
    name: str
    url: str = ""


def attach(records: Iterable[ScanRecord], organization: Organization) -> None:
    """Fill in ``origin`` of each record, with one query for all documents."""
    records = list(records)
    wanted = {r.reference.get("document_id") for r in records if r.source == ScanSource.DOCUMENT}
    documents = {
        str(document.pk): document
        for document in Document.objects.for_organization(organization)
        .filter(pk__in=[key for key in wanted if key])
        .select_related("project__organization")
    }
    for record in records:
        record.origin = _origin(record, documents)


def _origin(record: ScanRecord, documents: dict[str, Document]) -> Origin:
    key = f", key “{record.api_key.name}”" if record.api_key else ""
    if record.source == ScanSource.DOCUMENT:
        document = documents.get(str(record.reference.get("document_id")))
        if document is None:
            return Origin("Document", "A document that was deleted")
        return Origin("Document", document.filename, document.get_absolute_url())
    if record.source == ScanSource.GATEWAY:
        answer = record.scan_type == ScanType.MODEL_OUTPUT
        name = "Answer of the model" if answer else "Message of the user"
        return Origin(f"Chat with {record.model}{key}", name)
    # What the caller said about the text, if anything.
    reference = record.reference
    detail = next(
        (
            reference[name]
            for name in ("tool_name", "source", "document_id", "chunk_id")
            if reference.get(name)
        ),
        None,
    )
    label = _API_NAMES[ScanType(record.scan_type)]
    return Origin(f"API{key}", f"{label}: {detail}" if detail else label)
