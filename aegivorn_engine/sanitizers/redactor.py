"""Removes PII and secrets from text according to the policy's strategy."""

from __future__ import annotations

import hashlib
import hmac
from collections import defaultdict
from collections.abc import Sequence

from aegivorn_engine.core.context import ScanContext
from aegivorn_engine.core.interfaces import Sanitizer
from aegivorn_engine.core.schemas import Redaction, RedactionStrategy, ThreatCategory

_SHORT_LABELS = {
    "RESTRICTED_TERM": "RESTRICTED",
    "EMAIL_ADDRESS": "EMAIL",
    "PHONE_NUMBER": "PHONE",
    "AADHAAR_NUMBER": "AADHAAR",
    "PAN_NUMBER": "PAN",
    "PASSPORT_NUMBER": "PASSPORT",
    "US_SOCIAL_SECURITY_NUMBER": "SSN",
    "BANK_ACCOUNT_NUMBER": "BANK_ACCOUNT",
    "PHYSICAL_ADDRESS": "ADDRESS",
}
_VISIBLE_CHARACTERS = 4


class RedactingSanitizer(Sanitizer):
    """Replaces findings in the original text.

    With REPLACE, equal values get equal placeholders within one request, so the
    text stays coherent: ``[PERSON_1] wrote to [PERSON_2]``. With PSEUDONYMIZE the
    placeholder is also stable between requests of one organization. It is a keyed
    hash, so whoever holds the key could confirm a guessed value.
    """

    def __init__(self, *, pseudonym_key: bytes | None = None) -> None:
        self._key = pseudonym_key

    def sanitize(self, context: ScanContext, redactions: Sequence[Redaction]) -> Sequence[str]:
        by_segment: dict[int, list[Redaction]] = defaultdict(list)
        for redaction in redactions:
            if redaction.finding.span is None:
                raise ValueError("a finding without a location cannot be redacted")
            by_segment[redaction.finding.span.segment].append(redaction)
        numbers: dict[str, dict[str, int]] = defaultdict(dict)
        return [
            self._sanitize_text(context, segment.text, by_segment[index], numbers)
            for index, segment in enumerate(context.segments)
        ]

    def _sanitize_text(
        self,
        context: ScanContext,
        text: str,
        redactions: list[Redaction],
        numbers: dict[str, dict[str, int]],
    ) -> str:
        parts: list[str] = []
        position = 0
        for start, end, redaction in _disjoint(redactions):
            parts.append(text[position:start])
            parts.append(self._replacement(context, text[start:end], redaction, numbers))
            position = end
        return "".join([*parts, text[position:]])

    def _replacement(
        self,
        context: ScanContext,
        value: str,
        redaction: Redaction,
        numbers: dict[str, dict[str, int]],
    ) -> str:
        finding = redaction.finding
        if finding.category is ThreatCategory.SECRET:
            label = "SECRET"
        else:
            label = _SHORT_LABELS.get(finding.type, finding.type)
        match redaction.strategy:
            case RedactionStrategy.REDACT:
                return "[REDACTED]"
            case RedactionStrategy.MASK:
                # A fixed length, because the real one is a hint.
                return "********"
            case RedactionStrategy.PARTIAL_MASK:
                if len(value) < 3 * _VISIBLE_CHARACTERS:
                    return "********"
                return "********" + value[-_VISIBLE_CHARACTERS:]
            case RedactionStrategy.PSEUDONYMIZE:
                return f"[{label}_{self._pseudonym(context, label, value)}]"
            case RedactionStrategy.REPLACE:
                seen = numbers[label]
                number = seen.setdefault(_canonical(value), len(seen) + 1)
                return f"[{label}_{number}]"

    def _pseudonym(self, context: ScanContext, label: str, value: str) -> str:
        if self._key is None:
            raise ValueError("pseudonyms need a key")
        message = "\0".join((context.organization_id or "", label, _canonical(value)))
        return hmac.new(self._key, message.encode(), hashlib.sha256).hexdigest()[:10]


def _canonical(value: str) -> str:
    """Ignore differences that do not change who or what is meant."""
    compact = "".join(value.split()).casefold()
    if any(char.isdigit() for char in compact) and not any(char.isalpha() for char in compact):
        return "".join(char for char in compact if char.isdigit())
    return compact


def _disjoint(redactions: list[Redaction]) -> list[tuple[int, int, Redaction]]:
    """Join overlapping spans; the more severe finding determines the replacement."""
    spans: list[tuple[int, int, Redaction]] = []
    located = [(r.finding.span, r) for r in redactions if r.finding.span is not None]
    for span, redaction in sorted(located, key=lambda item: (item[0].start, item[0].end)):
        if spans and span.start < spans[-1][1]:
            start, end, other = spans[-1]
            worse = max(other, redaction, key=lambda r: r.finding.severity.rank)
            spans[-1] = (start, max(end, span.end), worse)
        else:
            spans.append((span.start, span.end, redaction))
    return spans
