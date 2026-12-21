"""Word and Excel files, read directly from their XML parts.

The usual libraries show the document as an author sees it. This reader also
covers what they leave out: comments, headers, deleted and hidden text, document
properties and relationships, where instructions can be placed out of sight.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from xml.etree import ElementTree as ET  # nosec B405 - see _parse

from aegivorn_engine.core.schemas import Severity
from aegivorn_engine.scanners.archive import SafeArchive
from aegivorn_engine.scanners.extraction import ACTS, FLAGS, Collector, check_formulas
from aegivorn_engine.scanners.file_types import FileType, confirm_container

_WORD = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
_SHEET = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"
_RELATION = "{http://schemas.openxmlformats.org/officeDocument/2006/relationships}"
_WORD_PARTS = re.compile(
    r"word/(?:document|header\d*|footer\d*|footnotes|endnotes|comments\w*|glossary/document)\.xml"
)
_MAX_CELLS = 500_000


class UnsafeXMLError(Exception):
    """An XML part declares entities."""


def _parse(data: bytes) -> ET.Element:
    """Parse a part after refusing document types.

    Entity bombs and external entities need one, and office files never have it.
    The search covers UTF-16 as well, where the characters are two bytes apart.
    """
    plain = data.replace(b"\x00", b"")
    if b"<!DOCTYPE" in plain or b"<!ENTITY" in plain:
        raise UnsafeXMLError
    return ET.fromstring(data)  # noqa: S314  # nosec B314 - no entities, limited process


def _report_mismatch(out: Collector) -> None:
    out.finding(
        "TYPE_MISMATCH", Severity.HIGH, ACTS, "The content of the file does not match its name."
    )


def _common(archive: SafeArchive, out: Collector) -> None:
    """Checks that apply to every office file."""
    for name in archive.names:
        lowered = name.lower()
        if lowered.endswith("vbaproject.bin") or "/macrosheets/" in lowered:
            out.finding("MACRO", Severity.HIGH, ACTS, "The file contains macros.")
        elif "/activex/" in lowered:
            out.finding("ACTIVE_CONTENT", Severity.HIGH, ACTS, "The file has ActiveX controls.")
        elif "/embeddings/" in lowered and not lowered.endswith("/"):
            out.finding(
                "EMBEDDED_FILE",
                Severity.HIGH,
                0.75,
                "Another file is embedded, and it was not inspected.",
            )
        elif lowered.endswith(".rels"):
            _relationships(_parse(archive.read(name)), out)
    if b"macroEnabled" in archive.read("[Content_Types].xml"):
        out.finding("MACRO", Severity.HIGH, ACTS, "The file is declared as macro-enabled.")
    properties = [
        text
        for name in archive.names
        if name.startswith("docProps/") and name.endswith(".xml")
        for text in _parse(archive.read(name)).itertext()
        if text.strip()
    ]
    out.text("document properties", "\n".join(properties))


def _relationships(root: ET.Element, out: Collector) -> None:
    for relation in root:
        if relation.get("TargetMode") != "External":
            continue
        kind = (relation.get("Type") or "").rsplit("/", 1)[-1]
        target = relation.get("Target") or ""
        out.link(target)
        if kind in ("attachedTemplate", "oleObject", "frame", "subDocument"):
            out.finding(
                "EXTERNAL_TEMPLATE",
                Severity.HIGH,
                ACTS,
                f"Opening the file loads a {kind} from another address.",
            )
        elif kind != "hyperlink":
            out.finding(
                "EXTERNAL_RESOURCE",
                Severity.LOW,
                FLAGS,
                f"Opening the file contacts another address ({kind}).",
            )


def read_docx(data: bytes, out: Collector) -> None:
    archive = SafeArchive(data)
    if not confirm_container(FileType.DOCX, archive.names):
        _report_mismatch(out)
        return
    for name in sorted(archive.names):
        if not _WORD_PARTS.fullmatch(name):
            continue
        root = _parse(archive.read(name))
        location = name.removeprefix("word/").removesuffix(".xml")
        visible, hidden = [], []
        for paragraph in root.iter(f"{_WORD}p"):
            shown, concealed = _paragraph(paragraph, out)
            visible.append(shown)
            hidden.append(concealed)
        out.text(location, "\n".join(visible))
        out.text(f"{location}, hidden or deleted", "\n".join(filter(None, hidden)), hidden=True)
    _common(archive, out)


def _paragraph(paragraph: ET.Element, out: Collector) -> tuple[str, str]:
    visible, hidden = [], []
    for run in paragraph.iter(f"{_WORD}r"):
        concealed = _is_concealed(run.find(f"{_WORD}rPr"))
        for element in run:
            if element.tag in (f"{_WORD}tab", f"{_WORD}br"):
                visible.append(" ")
            elif element.tag == f"{_WORD}delText":
                hidden.append(element.text or "")
            elif element.tag == f"{_WORD}t":
                (hidden if concealed else visible).append(element.text or "")
            elif element.tag == f"{_WORD}instrText" and re.search(
                r"\bDDE(?:AUTO)?\b", element.text or "", re.IGNORECASE
            ):
                out.finding(
                    "DANGEROUS_FORMULA", Severity.HIGH, ACTS, "A field that can start a program."
                )
    return "".join(visible), "".join(hidden)


def _is_concealed(properties: ET.Element | None) -> bool:
    """Marked as hidden, smaller than two points, or white."""
    if properties is None:
        return False
    vanish = properties.find(f"{_WORD}vanish")
    if vanish is not None and vanish.get(f"{_WORD}val") not in ("0", "false", "off"):
        return True
    size = properties.find(f"{_WORD}sz")
    half_points = (size.get(f"{_WORD}val") or "") if size is not None else ""
    if half_points.isdecimal() and int(half_points) < 4:
        return True
    color = properties.find(f"{_WORD}color")
    shaded = properties.find(f"{_WORD}shd") is not None
    highlighted = properties.find(f"{_WORD}highlight") is not None
    white = color is not None and (color.get(f"{_WORD}val") or "").upper() == "FFFFFF"
    return white and not shaded and not highlighted


def read_xlsx(data: bytes, out: Collector) -> None:
    archive = SafeArchive(data)
    if not confirm_container(FileType.XLSX, archive.names):
        _report_mismatch(out)
        return
    shared: list[str] = []
    if "xl/sharedStrings.xml" in archive.names:
        root = _parse(archive.read("xl/sharedStrings.xml"))
        shared = ["".join(t.text or "" for t in item.iter(f"{_SHEET}t")) for item in root]
    targets = {
        relation.get("Id"): (relation.get("Target") or "").removeprefix("/xl/")
        for relation in _parse(archive.read("xl/_rels/workbook.xml.rels"))
    }
    read: set[str] = set()
    for sheet in _parse(archive.read("xl/workbook.xml")).iter(f"{_SHEET}sheet"):
        part = f"xl/{targets.get(sheet.get(f'{_RELATION}id'), '')}"
        if part not in archive.names or part in read:
            continue
        read.add(part)
        hidden = sheet.get("state") in ("hidden", "veryHidden")
        name = (sheet.get("name") or "")[:60]
        out.text(f"sheet {name}", name)
        out.text(f"sheet {name}", "\n".join(_rows(archive, part, shared, out)), hidden=hidden)
    for name in archive.names:
        if re.fullmatch(r"xl/(?:comments\d*|threadedComments/\w+|drawings/\w+)\.xml", name):
            out.text(name.removeprefix("xl/"), " ".join(_parse(archive.read(name)).itertext()))
        elif name.startswith("xl/externalLinks/") or name == "xl/connections.xml":
            out.finding(
                "EXTERNAL_RESOURCE",
                Severity.LOW,
                FLAGS,
                "The workbook takes data from another file or server.",
            )
    _common(archive, out)


def _rows(archive: SafeArchive, part: str, shared: list[str], out: Collector) -> Iterator[str]:
    cells = 0
    for row in _parse(archive.read(part)).iter(f"{_SHEET}row"):
        values = []
        for cell in row.iter(f"{_SHEET}c"):
            cells += 1
            if cells > _MAX_CELLS:
                out.finding(
                    "TEXT_LIMIT_EXCEEDED", Severity.HIGH, ACTS, "The workbook has too many cells."
                )
                return
            formula = cell.find(f"{_SHEET}f")
            if formula is not None and formula.text:
                check_formulas([formula.text], out)
                values.append(f"={formula.text}")
            values.append(_value(cell, shared))
        if any(values):
            yield "\t".join(filter(None, values))


def _value(cell: ET.Element, shared: list[str]) -> str:
    if cell.get("t") == "inlineStr":
        return "".join(text.text or "" for text in cell.iter(f"{_SHEET}t"))
    value = cell.find(f"{_SHEET}v")
    content = (value.text or "") if value is not None else ""
    if cell.get("t") == "s" and content.isdecimal() and int(content) < len(shared):
        return shared[int(content)]
    return content
