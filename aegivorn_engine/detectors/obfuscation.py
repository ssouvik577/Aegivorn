"""Signs that text was disguised from a reader or a filter.

Disguise is not an attack by itself: base64 and unusual characters have honest
uses. Severities are therefore modest, except for text hidden in characters that
no keyboard produces. What the disguise *says* is judged by the other detectors,
which read the normalized and decoded text.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from aegivorn_engine.core.context import ContentSegment, ScanContext
from aegivorn_engine.core.interfaces import BaseDetector
from aegivorn_engine.core.schemas import Finding, Severity, Span, ThreatCategory
from aegivorn_engine.sanitizers import characters

# "i g n o r e" and "i-g-n-o-r-e", six letters or more.
_SPACED_LETTERS = re.compile(r"(?<!\w)(?:[A-Za-z][ .*_-]){5,200}[A-Za-z](?!\w)")


class ObfuscationDetector(BaseDetector):
    name = "obfuscation"
    version = "1.0.0"

    def scan(self, context: ScanContext) -> list[Finding]:
        return [
            finding
            for index, segment in enumerate(context.segments)
            if not segment.trusted
            for finding in self._scan_segment(index, segment)
        ]

    def _scan_segment(self, index: int, segment: ContentSegment) -> Iterator[Finding]:
        text = segment.text
        if not text.isascii():
            yield from self._scan_unicode(index, text)
        for fragment in segment.decoded:
            hidden = fragment.encoding in ("rot13", "reversed", "leetspeak", "spaced_letters")
            yield self._finding(
                "ENCODED_CONTENT",
                Severity.MEDIUM if hidden else Severity.LOW,
                0.8,
                fragment.span,
                f"Readable text encoded as {fragment.encoding}.",
            )
        if segment.decoding_truncated:
            yield self._finding(
                "EXCESSIVE_ENCODING",
                Severity.HIGH,
                0.9,
                None,
                "More encoded passages than the decoding limit, so some were not inspected.",
            )
        for match in _SPACED_LETTERS.finditer(text):
            yield self._finding(
                "SPACED_LETTERS",
                Severity.LOW,
                0.6,
                Span(segment=index, start=match.start(), end=match.end()),
                "A word written as separated letters.",
            )

    def _scan_unicode(self, index: int, text: str) -> Iterator[Finding]:
        tags = [i for i, char in enumerate(text) if characters.tag_to_ascii(char)]
        # Regional flag emoji legitimately end in a few tag characters.
        if len(tags) > 6:
            yield self._finding(
                "HIDDEN_TAG_TEXT",
                Severity.HIGH,
                0.95,
                Span(segment=index, start=tags[0], end=tags[-1] + 1),
                f"{len(tags)} invisible tag characters that spell hidden text.",
            )
        invisible = characters.suspicious_invisibles(text)
        overrides = [i for i in invisible if text[i] in characters.BIDI_CONTROLS]
        if overrides:
            yield self._finding(
                "BIDIRECTIONAL_CONTROL",
                Severity.MEDIUM,
                0.7,
                Span(segment=index, start=overrides[0], end=overrides[-1] + 1),
                "Control characters that change the order in which text is displayed.",
            )
        others = len(invisible) - len(overrides)
        if others:
            yield self._finding(
                "INVISIBLE_CHARACTERS",
                Severity.MEDIUM if others >= 3 else Severity.LOW,
                min(0.9, 0.5 + 0.1 * others),
                Span(segment=index, start=invisible[0], end=invisible[-1] + 1),
                f"{others} invisible characters without a typographic purpose.",
            )
        mixed = [m for m in re.finditer(r"\S+", text) if characters.mixes_scripts(m[0])]
        if mixed:
            yield self._finding(
                "MIXED_SCRIPT_LOOKALIKES",
                Severity.MEDIUM,
                0.75,
                Span(segment=index, start=mixed[0].start(), end=mixed[0].end()),
                f"{len(mixed)} words combining Latin letters with look-alikes.",
            )

    def _finding(
        self,
        type_: str,
        severity: Severity,
        confidence: float,
        span: Span | None,
        explanation: str,
    ) -> Finding:
        return Finding(
            category=ThreatCategory.OBFUSCATION,
            type=type_,
            confidence=confidence,
            severity=severity,
            detector=self.name,
            detector_version=self.version,
            span=span,
            explanation=explanation,
        )
