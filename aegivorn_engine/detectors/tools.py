"""Reports the outcome of tool authorization to policy, risk score and records."""

from __future__ import annotations

from aegivorn_engine.core.context import ScanContext
from aegivorn_engine.core.interfaces import BaseDetector
from aegivorn_engine.core.schemas import Finding, ScanType, ThreatCategory
from aegivorn_engine.detectors.documents import CheckMissingError


class ToolAuthorizationDetector(BaseDetector):
    name = "tool_authorization"
    version = "1.0.0"

    @property
    def scan_types(self) -> frozenset[ScanType]:
        return frozenset({ScanType.TOOL_CALL})

    def scan(self, context: ScanContext) -> list[Finding]:
        if context.tool is None:
            raise CheckMissingError("the tool call was not authorized")
        return [
            Finding(
                category=ThreatCategory.UNAUTHORIZED_TOOL,
                type=issue.type,
                confidence=1.0,
                severity=issue.severity,
                detector=self.name,
                detector_version=self.version,
                explanation=issue.detail,
            )
            for issue in context.tool.issues
        ]
