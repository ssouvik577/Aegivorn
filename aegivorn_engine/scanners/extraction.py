"""Collects text and structural findings from a file.

This and the modules it calls run in the isolated process: see ``worker``.
Nothing is executed, rendered or fetched.
"""

from __future__ import annotations

import contextlib
import csv
import io
import ipaddress
import json
import re
from collections.abc import Callable, Iterable
from urllib.parse import urlsplit

from aegivorn_engine.core.schemas import Severity
from aegivorn_engine.scanners.facts import Extraction, Section, StructureFinding
from aegivorn_engine.scanners.file_types import FileType

MAX_CHARACTERS = 190_000
MAX_SECTIONS = 200
_MAX_JSON_DEPTH = 100

# Confidence from 0.7 acts under the default policy; below that it only flags.
ACTS, FLAGS = 0.95, 0.6

_URL = re.compile(r"\b[a-zA-Z][a-zA-Z0-9+.-]{1,20}:(?://)?[^\s<>\"'\])]{3,500}")
_SHORTENERS = frozenset(
    {"bit.ly", "t.co", "tinyurl.com", "goo.gl", "is.gd", "cutt.ly", "rb.gy", "ow.ly", "rebrand.ly"}
)
_SAFE_SCHEMES = frozenset({"http", "https", "mailto", "tel"})
_DANGEROUS_SCHEMES = frozenset(
    {"file", "javascript", "data", "vbscript", "smb", "ms-msdt", "search-ms", "ldap", "jar"}
)


class LimitReachedError(Exception):
    """Enough was collected. Reading on would exceed a limit."""


class Collector:
    """Gathers results and enforces the limits on them."""

    def __init__(self) -> None:
        self._sections: list[Section] = []
        self._findings: dict[str, StructureFinding] = {}
        self._links: set[str] = set()
        self._characters = 0

    def text(self, location: str, text: str, *, hidden: bool = False) -> None:
        # Half of a surrogate pair is not valid text and could not be passed on.
        text = text.encode("utf-8", "replace").decode("utf-8").strip()
        if not text:
            return
        room = MAX_CHARACTERS - self._characters
        self._characters += len(text)
        if len(self._sections) >= MAX_SECTIONS:
            # Keep inspecting, but join what no longer gets a section of its own.
            last = self._sections[-1]
            joined = f"{last.text}\n{text[:room]}"
            self._sections[-1] = Section(location="remaining parts", text=joined)
        else:
            self._sections.append(
                Section(location=location, text=text[:room] or " ", hidden=hidden)
            )
        if hidden:
            self.finding(
                "HIDDEN_TEXT",
                Severity.MEDIUM,
                FLAGS,
                f"Text that a reader would not see: {location}.",
            )
        if len(text) > room:
            self.finding(
                "TEXT_LIMIT_EXCEEDED",
                Severity.HIGH,
                ACTS,
                f"More than {MAX_CHARACTERS} characters. The rest was not inspected.",
            )
            raise LimitReachedError

    def finding(self, type_: str, severity: Severity, confidence: float, detail: str) -> None:
        """One per type; the first description is kept."""
        self._findings.setdefault(
            type_,
            StructureFinding(
                type=type_, severity=severity, confidence=confidence, detail=detail[:300]
            ),
        )

    def link(self, url: str) -> None:
        if len(self._links) < 10_000:
            self._links.add(url[:2000])

    def result(self) -> Extraction:
        for section in self._sections:
            for match in _URL.finditer(section.text):
                self.link(match[0])
        reasons = sorted({reason for url in self._links if (reason := suspicious_link(url))})
        if reasons:
            self.finding(
                "SUSPICIOUS_LINK", Severity.MEDIUM, FLAGS, f"Links with {', '.join(reasons)}."
            )
        return Extraction(sections=tuple(self._sections), findings=tuple(self._findings.values()))


def suspicious_link(url: str) -> str | None:
    """Why a link deserves attention. The link itself is never opened."""
    try:
        parts = urlsplit(url.strip())
        host = (parts.hostname or "").lower()
        has_user = parts.username is not None
    except ValueError:
        return "a malformed address"
    scheme = parts.scheme.lower()
    if scheme in _DANGEROUS_SCHEMES:
        return f"the scheme {scheme}"
    if scheme not in ("http", "https"):
        return None
    if has_user:
        return "a user name before the host"
    if _is_ip_address(host):
        return "a bare IP address"
    if host.startswith("xn--") or ".xn--" in host:
        return "an internationalized host name"
    return "a shortened address" if host in _SHORTENERS else None


def _is_ip_address(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def decode(data: bytes) -> str:
    """Text in the encoding its first bytes announce, else UTF-8, else Windows-1252."""
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", errors="replace")
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return data.decode("cp1252", errors="replace")


def extract(file_type: FileType, data: bytes) -> Extraction:
    """Raises any exception for files that cannot be read."""
    # Imported here: the isolated process needs only the parser for this file.
    from aegivorn_engine.scanners import html, office, pdf  # noqa: PLC0415

    readers: dict[FileType, Callable[[bytes, Collector], None]] = {
        FileType.PDF: pdf.read,
        FileType.DOCX: office.read_docx,
        FileType.XLSX: office.read_xlsx,
        FileType.HTML: lambda content, out: html.read(decode(content), out),
        FileType.CSV: _read_csv,
        FileType.JSON: _read_json,
        FileType.TXT: _read_plain,
        FileType.MARKDOWN: _read_plain,
    }
    collector = Collector()
    # The limit is recorded as a finding, which the default policy blocks.
    with contextlib.suppress(LimitReachedError):
        readers[file_type](data, collector)
    return collector.result()


def _read_plain(data: bytes, out: Collector) -> None:
    out.text("text", decode(data))


def _read_csv(data: bytes, out: Collector) -> None:
    text = decode(data)
    csv.field_size_limit(1_000_000)
    rows = csv.reader(io.StringIO(text))
    check_formulas((cell for row in rows for cell in row if cell[:1] in "=+-@"), out, in_csv=True)
    out.text("table", text)


_DANGEROUS_FORMULA = re.compile(
    r"\|\s*'?[^|]{0,100}'?\s*!|\b(?:DDE(?:AUTO)?|WEBSERVICE|CALL|EXEC|REGISTER(?:\.ID)?|"
    r"IMPORT(?:XML|DATA|HTML|FEED|RANGE)|FILTERXML|RTD)\s*\(|\bcmd\s*\|",
    re.IGNORECASE,
)


def check_formulas(formulas: Iterable[str], out: Collector, *, in_csv: bool = False) -> None:
    """Formulas that start programs or contact servers when the file is opened."""
    for formula in formulas:
        if _DANGEROUS_FORMULA.search(formula[:5000]):
            out.finding(
                "DANGEROUS_FORMULA",
                Severity.HIGH,
                ACTS,
                "A formula that can start a program or contact a server.",
            )
            return
        if in_csv and re.match(r"[=@]\s*[A-Za-z]", formula):
            out.finding(
                "FORMULA_IN_CSV",
                Severity.LOW,
                FLAGS,
                "A cell that a spreadsheet would run as a formula.",
            )


def _read_json(data: bytes, out: Collector) -> None:
    text = decode(data)
    depth = deepest = 0
    in_string = escaped = False
    for char in text:
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
        elif char == '"':
            in_string = True
        elif char in "[{":
            depth += 1
            deepest = max(deepest, depth)
        elif char in "]}":
            depth -= 1
    if deepest > _MAX_JSON_DEPTH:
        out.finding("EXCESSIVE_NESTING", Severity.HIGH, ACTS, f"{deepest} levels of nesting.")
    else:
        # Escapes such as \\u0069 would hide words, so read the decoded values too.
        values: list[str] = []
        _strings(json.loads(text), values)
        out.text("values", "\n".join(values))
        return
    out.text("text", text)


def _strings(value: object, found: list[str]) -> None:
    if isinstance(value, dict):
        for key, item in value.items():
            found.append(key)
            _strings(item, found)
    elif isinstance(value, list):
        for item in value:
            _strings(item, found)
    elif value is not None:
        found.append(str(value))
