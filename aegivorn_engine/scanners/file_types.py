"""Decides what a file is from its content, and refuses disguises."""

from __future__ import annotations

from enum import StrEnum
from pathlib import PurePath

from aegivorn_engine.core.exceptions import EngineError


class FileType(StrEnum):
    PDF = "pdf"
    DOCX = "docx"
    XLSX = "xlsx"
    TXT = "txt"
    MARKDOWN = "md"
    CSV = "csv"
    JSON = "json"
    HTML = "html"


EXTENSIONS = {
    ".pdf": FileType.PDF,
    ".docx": FileType.DOCX,
    ".xlsx": FileType.XLSX,
    ".txt": FileType.TXT,
    ".md": FileType.MARKDOWN,
    ".markdown": FileType.MARKDOWN,
    ".csv": FileType.CSV,
    ".json": FileType.JSON,
    ".html": FileType.HTML,
    ".htm": FileType.HTML,
}
_OFFICE_PARTS = {"word/document.xml": FileType.DOCX, "xl/workbook.xml": FileType.XLSX}

# Formats that must not arrive under any of the permitted names.
_FOREIGN_SIGNATURES = {
    b"MZ": "a Windows program",
    b"\x7fELF": "a Linux program",
    b"\xca\xfe\xba\xbe": "a Java or macOS program",
    b"\xcf\xfa\xed\xfe": "a macOS program",
    b"#!": "a script",
    b"\xd0\xcf\x11\xe0": "an old Office file",
    b"Rar!": "an archive",
    b"7z\xbc\xaf": "an archive",
    b"\x1f\x8b": "an archive",
    b"{\\rtf": "an RTF file",
    b"\x89PNG": "an image",
    b"\xff\xd8\xff": "an image",
    b"GIF8": "an image",
}


class RejectedFileError(EngineError):
    """The file is not acceptable at all. The message is for users."""

    code = "file_rejected"


def type_from_name(filename: str) -> FileType:
    suffix = PurePath(filename).suffix.lower()
    if suffix not in EXTENSIONS:
        raise RejectedFileError(
            f"Files of this kind are not supported. Use {', '.join(sorted(EXTENSIONS))}."
        )
    return EXTENSIONS[suffix]


def quick_check(filename: str, data: bytes) -> FileType:
    """Compare the name with the first bytes, without opening containers.

    Safe to run anywhere: it parses nothing. ``confirm_container`` does the rest
    in the isolated process.
    """
    claimed = type_from_name(filename)
    if not data:
        raise RejectedFileError("The file is empty.")
    for signature, description in _FOREIGN_SIGNATURES.items():
        if data.startswith(signature):
            raise RejectedFileError(f"The file is {description}, whatever its name says.")
    is_pdf, is_archive = b"%PDF-" in data[:1024], data.startswith(b"PK")
    if claimed is FileType.PDF:
        matches = is_pdf
    elif claimed in (FileType.DOCX, FileType.XLSX):
        matches = is_archive
    else:
        is_utf16 = data.startswith((b"\xff\xfe", b"\xfe\xff"))
        matches = not data.startswith((b"%PDF-", b"PK\x03\x04")) and (
            is_utf16 or b"\x00" not in data
        )
    if not matches:
        raise RejectedFileError("The content of the file does not match its name.")
    return claimed


def confirm_container(claimed: FileType, names: tuple[str, ...]) -> bool:
    """Whether an archive with these entries is the office file it claims to be."""
    wanted = {part for part, file_type in _OFFICE_PARTS.items() if file_type is claimed}
    return "[Content_Types].xml" in names and wanted <= set(names)
