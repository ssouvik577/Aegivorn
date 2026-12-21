"""Bring the results of file checks into the ordinary decision process.

The checks run before the text is scanned. These detectors report what they
found, so that the policy, the risk score and the records treat a macro just
like an injected instruction. A check that did not happen makes its detector fail.
"""

from __future__ import annotations

from aegivorn_engine.core.context import ScanContext
from aegivorn_engine.core.exceptions import EngineError
from aegivorn_engine.core.interfaces import BaseDetector
from aegivorn_engine.core.schemas import Finding, ScanType, Severity, ThreatCategory


class CheckMissingError(EngineError):
    code = "check_not_performed"


class DocumentMalwareDetector(BaseDetector):
    name = "document_malware"
    version = "1.0.0"

    @property
    def scan_types(self) -> frozenset[ScanType]:
        return frozenset({ScanType.DOCUMENT})

    def scan(self, context: ScanContext) -> list[Finding]:
        if context.document is None or context.document.malware is None:
            raise CheckMissingError("the file was not checked for malware")
        verdict = context.document.malware
        if not verdict.infected:
            return []
        return [
            Finding(
                category=ThreatCategory.MALICIOUS_CONTENT,
                type="MALWARE",
                confidence=0.99,
                severity=Severity.CRITICAL,
                detector=self.name,
                detector_version=self.version,
                explanation=f"Recognized by {verdict.engine} as {verdict.signature}.",
            )
        ]


class DocumentStructureDetector(BaseDetector):
    name = "document_structure"
    version = "1.0.0"

    @property
    def scan_types(self) -> frozenset[ScanType]:
        return frozenset({ScanType.DOCUMENT})

    def scan(self, context: ScanContext) -> list[Finding]:
        if context.document is None or context.document.structure is None:
            raise CheckMissingError("the structure of the file was not checked")
        return [
            Finding(
                category=ThreatCategory.MALICIOUS_CONTENT,
                type=item.type,
                confidence=item.confidence,
                severity=item.severity,
                detector=self.name,
                detector_version=self.version,
                explanation=item.detail,
            )
            for item in context.document.structure
        ]
