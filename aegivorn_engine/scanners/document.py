"""Scans a whole file: malware, structure, then the extracted text."""

from __future__ import annotations

import hashlib
import logging
import tempfile
import time
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

from aegivorn_engine.core.context import ContentSegment, ScanContext
from aegivorn_engine.core.exceptions import EngineError
from aegivorn_engine.core.pipeline import SecurityPipeline
from aegivorn_engine.core.schemas import (
    ContentSource,
    Decision,
    ScanResult,
    ScanType,
    Sensitivity,
)
from aegivorn_engine.policies.evaluator import DocumentPolicyEvaluator
from aegivorn_engine.protected import ProtectedText
from aegivorn_engine.rules.loader import CustomRule
from aegivorn_engine.scanners.facts import DocumentFacts, Extraction, MalwareVerdict
from aegivorn_engine.scanners.file_types import FileType
from aegivorn_engine.scanners.malware import MalwareScanner
from aegivorn_engine.scanners.sandbox import Sandbox

logger = logging.getLogger("aegivorn.documents")


class Verdict(StrEnum):
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    QUARANTINED = "QUARANTINED"
    FAILED = "FAILED"


@dataclass(frozen=True, slots=True)
class DocumentReport:
    verdict: Verdict
    result: ScanResult
    facts: DocumentFacts
    characters: int
    duration_ms: float
    errors: tuple[str, ...]

    def location(self, segment: int) -> str | None:
        locations = self.facts.locations
        return locations[segment] if segment < len(locations) else None


class DocumentScanner:
    def __init__(
        self, pipeline: SecurityPipeline, *, sandbox: Sandbox, malware: MalwareScanner
    ) -> None:
        self._pipeline = pipeline
        self._sandbox = sandbox
        self._malware = malware

    def scan(  # noqa: PLR0913 - keyword-only
        self,
        data: bytes,
        file_type: FileType,
        policy: DocumentPolicyEvaluator,
        *,
        request_id: str,
        organization_id: str,
        project_id: str,
        sensitivity: Sensitivity = Sensitivity.STANDARD,
        custom_rules: tuple[CustomRule, ...] = (),
        protected: tuple[ProtectedText, ...] = (),
    ) -> DocumentReport:
        started = time.perf_counter()
        errors: list[str] = []
        verdict = self._check_malware(data, policy, errors)
        extraction = None
        if verdict is None or not verdict.infected:
            # Known malware is not handed to a parser as well.
            extraction = self._extract(data, file_type, errors)
        sections = extraction.sections if extraction else ()
        facts = DocumentFacts(
            malware=verdict,
            structure=extraction.findings if extraction else None,
            locations=tuple(section.location for section in sections),
        )
        texts = [section.text for section in sections] or [""]
        context = ScanContext(
            request_id=request_id,
            organization_id=organization_id,
            project_id=project_id,
            scan_type=ScanType.DOCUMENT,
            segments=tuple(
                ContentSegment(text=text, source=ContentSource.DOCUMENT) for text in texts
            ),
            sensitivity=sensitivity,
            restricted_keywords=policy.document.restricted_keywords,
            custom_rules=custom_rules,
            protected=protected,
            document=facts,
        )
        result = self._pipeline.scan(context, policy)
        return DocumentReport(
            verdict=judge(result, facts),
            result=result,
            facts=facts,
            characters=sum(map(len, texts)),
            duration_ms=round((time.perf_counter() - started) * 1000, 1),
            errors=tuple(errors),
        )

    def _check_malware(
        self, data: bytes, policy: DocumentPolicyEvaluator, errors: list[str]
    ) -> MalwareVerdict | None:
        if not policy.document.effective_detectors["document_malware"].enabled:
            return None
        try:
            return self._malware.scan(data)
        except EngineError as exc:
            logger.warning("malware check did not happen", extra={"error_code": exc.code})
            errors.append(exc.code)
            return None

    def _extract(self, data: bytes, file_type: FileType, errors: list[str]) -> Extraction | None:
        with tempfile.TemporaryDirectory(prefix="aegivorn-") as directory:
            path = Path(directory) / "document"
            path.write_bytes(data)
            try:
                return self._sandbox.extract(path, file_type)
            except EngineError as exc:
                logger.warning(
                    "document could not be read",
                    extra={
                        "error_code": exc.code,
                        "sha256": hashlib.sha256(data).hexdigest(),
                        "detail": str(exc),
                    },
                )
                errors.append(f"{exc.code}: {exc}")
                return None


def judge(result: ScanResult, facts: DocumentFacts) -> Verdict:
    """Turn the policy's decision into what happens to the file.

    Two outcomes do not depend on the policy's mode. Known malware is always
    quarantined, and a file that a mandatory check could not examine is never
    approved, because monitor mode is about trying out rules for text.
    """
    if facts.malware is not None and facts.malware.infected:
        return Verdict.QUARANTINED
    if any(run.mandatory and run.status.is_failure for run in result.detector_runs):
        return Verdict.FAILED
    if result.decision is Decision.QUARANTINE:
        return Verdict.QUARANTINED
    if result.decision in (Decision.BLOCK, Decision.REQUIRE_APPROVAL):
        return Verdict.REJECTED
    return Verdict.APPROVED
