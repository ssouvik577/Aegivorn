"""What is known about a document before its text is judged."""

from __future__ import annotations

from aegivorn_engine.core.schemas import FrozenModel, Severity, UnitInterval


class Section(FrozenModel):
    """A piece of extracted text and where a person would look for it."""

    location: str
    text: str
    hidden: bool = False


class StructureFinding(FrozenModel):
    type: str
    severity: Severity
    confidence: UnitInterval
    detail: str


class Extraction(FrozenModel):
    """Result of reading a file in the isolated process."""

    sections: tuple[Section, ...]
    findings: tuple[StructureFinding, ...]


class MalwareVerdict(FrozenModel):
    infected: bool
    signature: str | None = None
    engine: str


class DocumentFacts(FrozenModel):
    """``None`` means that a check did not take place, which is not a clean result."""

    malware: MalwareVerdict | None = None
    structure: tuple[StructureFinding, ...] | None = None
    locations: tuple[str, ...] = ()
