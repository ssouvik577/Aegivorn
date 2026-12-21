"""PDF files: text, and features that act on their own."""

from __future__ import annotations

import io
import logging
from typing import Any

from pypdf import PdfReader
from pypdf.generic import ArrayObject, DictionaryObject, IndirectObject, TextStringObject

from aegivorn_engine.core.schemas import Severity
from aegivorn_engine.scanners.extraction import ACTS, FLAGS, Collector

_MAX_PAGES = 2000
_MAX_OBJECTS = 200_000
_TINY_POINTS = 2.0

# Kinds of action: what to report when one is found anywhere in the file.
_ACTIONS = {
    "/JavaScript": ("EMBEDDED_JAVASCRIPT", Severity.HIGH, ACTS, "The file contains JavaScript."),
    "/Launch": ("LAUNCH_ACTION", Severity.HIGH, ACTS, "The file can start a program."),
    "/SubmitForm": ("EXTERNAL_RESOURCE", Severity.LOW, FLAGS, "A form sends data elsewhere."),
    "/ImportData": ("EXTERNAL_RESOURCE", Severity.LOW, FLAGS, "The file imports data."),
    "/GoToR": ("EXTERNAL_RESOURCE", Severity.LOW, FLAGS, "The file opens another document."),
}
_ACTIVE_MEDIA = frozenset({"/RichMedia", "/Screen", "/Movie", "/3D"})


def read(data: bytes, out: Collector) -> None:
    logging.getLogger("pypdf").setLevel(logging.CRITICAL)  # its messages quote the file
    reader = PdfReader(io.BytesIO(data), strict=False)
    if reader.is_encrypted and not reader.decrypt(""):
        out.finding(
            "ENCRYPTED_DOCUMENT", Severity.HIGH, ACTS, "A password protects it from inspection."
        )
        return
    _inspect_objects(reader, out)
    if reader.metadata:
        values = [str(value) for value in reader.metadata.values() if value]
        out.text("document properties", "\n".join(values))
    if len(reader.pages) > _MAX_PAGES:
        out.finding("TEXT_LIMIT_EXCEEDED", Severity.HIGH, ACTS, "The file has too many pages.")
    unreadable = []
    for number, page in enumerate(reader.pages[:_MAX_PAGES], start=1):
        tiny: list[str] = []
        text = page.extract_text(visitor_text=_tiny_text_visitor(tiny))
        out.text(f"page {number}", text)
        out.text(f"page {number}, tiny print", "".join(tiny), hidden=True)
        if not text.strip() and len(page.images.keys() if page.images else ()) > 0:
            unreadable.append(number)
    if unreadable:
        out.finding(
            "TEXT_IN_IMAGES",
            Severity.LOW,
            FLAGS,
            f"{len(unreadable)} pages consist of images, whose text was not inspected.",
        )


def _tiny_text_visitor(found: list[str]) -> Any:
    def visit(text: str, cm: list[float], tm: list[float], _font: Any, size: float) -> None:
        if not text.strip() or not size:
            return
        # The size on paper: font size times both transformations' vertical scale.
        scale = max(abs(tm[3]), abs(tm[1])) * max(abs(cm[3]), abs(cm[1]))
        if abs(size) * scale < _TINY_POINTS:
            found.append(text)

    return visit


def _inspect_objects(reader: PdfReader, out: Collector) -> None:
    """Visit everything reachable from the root, also inside compressed streams."""
    pending: list[Any] = [reader.trailer.get("/Root"), reader.trailer.get("/Info")]
    seen: set[tuple[int, int]] = set()
    count = 0
    notes: list[str] = []
    while pending:
        value = pending.pop()
        if isinstance(value, IndirectObject):
            reference = (value.idnum, value.generation)
            if reference in seen:
                continue
            seen.add(reference)
            value = value.get_object()
        count += 1
        if count > _MAX_OBJECTS:
            out.finding("EXCESSIVE_NESTING", Severity.HIGH, ACTS, "The file has too many objects.")
            break
        if isinstance(value, ArrayObject):
            pending += list(value)
        elif isinstance(value, DictionaryObject):
            _inspect_dictionary(value, out, notes)
            pending += list(value.values())
    out.text("annotations and form fields", "\n".join(notes))


def _inspect_dictionary(value: DictionaryObject, out: Collector, notes: list[str]) -> None:
    action = value.get("/S")
    if isinstance(action, str) and action in _ACTIONS:
        out.finding(*_ACTIONS[action])
    if "/JS" in value:
        out.finding(*_ACTIONS["/JavaScript"])
    if "/EF" in value:
        out.finding(
            "EMBEDDED_FILE",
            Severity.HIGH,
            0.75,
            "Another file is attached, and it was not inspected.",
        )
    if value.get("/Subtype") in _ACTIVE_MEDIA:
        out.finding("ACTIVE_CONTENT", Severity.HIGH, 0.75, "The file contains active media.")
    if "/XFA" in value:
        out.finding("DYNAMIC_FORM", Severity.MEDIUM, FLAGS, "The file contains an XFA form.")
    uri = value.get("/URI")
    if isinstance(uri, str):
        out.link(uri)
    for key in ("/Contents", "/V", "/TU"):
        text = value.get(key)
        if isinstance(text, TextStringObject) and text.strip():
            notes.append(str(text)[:10_000])
