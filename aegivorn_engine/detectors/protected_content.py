"""Reports passages of texts that the organization protects."""

from __future__ import annotations

from aegivorn_engine.core.context import ScanContext
from aegivorn_engine.core.interfaces import BaseDetector
from aegivorn_engine.core.schemas import Finding, ThreatCategory
from aegivorn_engine.core.views import text_views
from aegivorn_engine.protected import passages


class ProtectedContentDetector(BaseDetector):
    name = "protected_content"
    version = "1.0.0"

    def __init__(self, key: bytes) -> None:
        self._key = key

    def scan(self, context: ScanContext) -> list[Finding]:
        protected = [text for text in context.protected if context.scan_type in text.scan_types]
        if not protected:
            return []
        return [
            Finding(
                category=ThreatCategory.DATA_LEAKAGE,
                type=passage.type,
                confidence=passage.confidence,
                severity=passage.severity,
                detector=self.name,
                detector_version=self.version,
                span=view.span(passage.start, passage.end),
                evidence=passage.evidence,
                explanation=f"{passage.words} consecutive words of '{passage.text.name}'.",
            )
            for view in text_views(context)
            for passage in passages(view.text, protected, self._key)
        ]
