"""Finds terms that an organization does not allow to pass."""

from __future__ import annotations

import re

from aegivorn_engine.core.context import ScanContext
from aegivorn_engine.core.evidence import describe
from aegivorn_engine.core.interfaces import BaseDetector
from aegivorn_engine.core.schemas import Finding, Severity, ThreatCategory
from aegivorn_engine.core.views import text_views


class RestrictedTermDetector(BaseDetector):
    """Literal comparison, ignoring case, spacing and disguises.

    It finds the listed words only: not synonyms, translations or descriptions.
    """

    name = "restricted_terms"
    version = "1.0.0"

    def scan(self, context: ScanContext) -> list[Finding]:
        if not context.restricted_keywords:
            return []
        # Longest first, so that "project falcon" wins over "falcon".
        terms = sorted(context.restricted_keywords, key=len, reverse=True)
        parts = [r"\s".join(re.escape(word) for word in term.split()) for term in terms]
        pattern = re.compile(rf"(?<!\w)(?:{'|'.join(parts)})(?!\w)", re.IGNORECASE)
        return [
            Finding(
                category=ThreatCategory.DATA_LEAKAGE,
                type="RESTRICTED_TERM",
                confidence=1.0,
                severity=Severity.HIGH,
                detector=self.name,
                detector_version=self.version,
                span=view.span(match.start(), match.end()),
                # The term itself is confidential, so it is not repeated.
                evidence=describe("RESTRICTED_TERM", len(match[0])),
                explanation="A term on the policy's restricted list.",
            )
            for view in text_views(context)
            for match in pattern.finditer(view.text)
        ]
