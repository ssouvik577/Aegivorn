"""Finds personally identifiable information.

``PatternRecognizer`` covers identifiers that have a format, and checks their
digits where the format defines a check. Names and free-form addresses need a
language model: ``PresidioRecognizer`` in ``pii_presidio`` adds them.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from typing import Protocol

from aegivorn_engine.core.context import ScanContext
from aegivorn_engine.core.deduplication import keep_strongest
from aegivorn_engine.core.evidence import describe
from aegivorn_engine.core.interfaces import BaseDetector
from aegivorn_engine.core.schemas import Finding, Severity, ThreatCategory
from aegivorn_engine.core.views import text_views
from aegivorn_engine.detectors import checksums
from aegivorn_engine.rules.safety import compile_safely

_CONTEXT_WINDOW = 50


@dataclass(frozen=True, slots=True)
class Entity:
    type: str
    start: int
    end: int
    confidence: float
    reason: str


class EntityRecognizer(Protocol):
    @property
    def version(self) -> str: ...

    def recognize(self, text: str) -> Iterable[Entity]: ...


@dataclass(frozen=True, slots=True)
class EntityPattern:
    """One way to recognize an entity.

    ``confidence`` applies to a match alone, ``with_context`` when a word that
    names the entity stands just before it. ``None`` discards such a match.
    """

    type: str
    pattern: re.Pattern[str]
    confidence: float | None
    with_context: float
    context: re.Pattern[str] | None = None
    check: Callable[[str], bool] | None = None


def _entity(  # noqa: PLR0913 - a table row, named below
    type_: str,
    pattern: str,
    confidence: float | None,
    *,
    context: str | None = None,
    with_context: float = 0.95,
    check: Callable[[str], bool] | None = None,
    ignore_case: bool = False,
) -> EntityPattern:
    flags = re.VERBOSE | (re.IGNORECASE if ignore_case else re.NOFLAG)
    words = re.compile(rf"(?<![A-Za-z])(?:{context})(?![A-Za-z])", re.I) if context else None
    return EntityPattern(
        type=type_,
        pattern=compile_safely(pattern, flags),
        confidence=confidence,
        with_context=with_context,
        context=words,
        check=check,
    )


_BIRTH = r"d\.?o\.?b\.?|born(?: on)?|birth ?(?:date|day)|date of birth"
_ACCOUNT = r"a/?c|acct|account|bank|beneficiary"
_PHONE = r"phone|mobile|cell|tel|telephone|call|contact|whatsapp|sms|number|ph|fax|reach"
# Narrower than the above: "order number 0123456789" is not a phone number.
_PHONE_ONLY = (
    r"phone|mobile|cell|tel|telephone|call|hotline|whatsapp|sms|ph|fax|contact(?:able)?|reached|"
    r"phone ?number"
)
_EXTENSION = r"(?:\s?(?:x|ext\.?)\s?\d{1,5})?+"
_STREET = (
    r"street|st|road|rd|avenue|ave|lane|ln|drive|dr|boulevard|blvd|court|ct|place|pl|way|"
    r"nagar|marg|colony|layout|chowk|cross|main|sector|block|society|residency"
)

PATTERNS: tuple[EntityPattern, ...] = (
    _entity(
        "EMAIL_ADDRESS",
        r"(?<![\w.+%-])[A-Za-z0-9_.+%-]{1,64}+@[A-Za-z0-9-]{1,63}+(?:\.[A-Za-z0-9-]{1,63}+){1,8}+",
        0.97,
        check=lambda value: re.search(r"\.[A-Za-z][A-Za-z0-9-]*[A-Za-z]$", value) is not None,
    ),
    _entity(
        "CREDIT_CARD",
        r"(?<![\w.-])[2-6]\d{3}(?:[ -]?\d{4}){2}[ -]?\d{1,7}(?![\w-])"
        r"|(?<![\w.-])3[0-9]\d{2}[ -]?\d{6}[ -]?\d{4,5}(?![\w-])".replace("[ -]", r"[\s-]"),
        0.9,
        context=r"card|visa|mastercard|amex|rupay|credit|debit|cc",
        with_context=0.98,
        check=checksums.payment_card,
    ),
    _entity(
        "AADHAAR_NUMBER",
        r"(?<![\w-])[2-9]\d{3}[\s-]\d{4}[\s-]\d{4}(?![\w-]|[\s-]\d)",
        0.85,
        context=r"aadhaar|aadhar|adhaar|uidai|uid",
        with_context=0.98,
        check=checksums.aadhaar,
    ),
    _entity(
        "AADHAAR_NUMBER",
        r"(?<![\w.+-])[2-9]\d{11}(?![\w-])",
        # One in ten random numbers passes the check digit.
        0.55,
        context=r"aadhaar|aadhar|adhaar|uidai|uid",
        with_context=0.98,
        check=checksums.aadhaar,
    ),
    _entity(
        "PAN_NUMBER",
        # The fourth letter encodes the kind of holder.
        r"(?<![A-Za-z0-9_-])[A-Z]{3}[ABCFGHJLPT][A-Z]\d{4}[A-Z](?![A-Za-z0-9_-])",
        0.8,
        context=r"pan|permanent account|income tax|tax id",
        with_context=0.98,
    ),
    _entity(
        "PASSPORT_NUMBER",
        r"(?<![\w-])(?:[A-Z]\d{7}|[A-Z]{1,2}\d{6,7}|\d{9})(?![\w-])",
        None,
        context=r"passport(?: no| number)?",
        with_context=0.9,
    ),
    _entity(
        "US_SOCIAL_SECURITY_NUMBER",
        r"(?<![\w-])\d{3}-\d{2}-\d{4}(?![\w-])",
        0.8,
        context=r"ssn|social security",
        with_context=0.97,
        check=checksums.us_social_security,
    ),
    _entity(
        "IBAN",
        r"(?<![A-Za-z0-9])[A-Z]{2}\d{2}(?:\s?[A-Z0-9]{4}){2,7}(?:\s?[A-Z0-9]{1,3})?(?![A-Za-z0-9])",
        0.95,
        check=checksums.iban,
    ),
    _entity(
        "IFSC_CODE",
        r"(?<![A-Za-z0-9])[A-Z]{4}0[A-Z0-9]{6}(?![A-Za-z0-9])",
        0.6,
        context=r"ifsc|branch|neft|rtgs|imps|bank",
        with_context=0.95,
    ),
    _entity(
        "BANK_ACCOUNT_NUMBER",
        r"(?<![\w.-])\d{9,18}(?![\w-])",
        None,
        context=rf"(?:{_ACCOUNT})(?: no| number| num)?",
        with_context=0.8,
    ),
    _entity(
        "PHONE_NUMBER",
        rf"(?<![\w.+-])\+\d(?:[\s().-]{{0,2}}+\d){{7,14}}+{_EXTENSION}(?![\w-])",
        0.85,
        context=_PHONE,
    ),
    _entity(
        "PHONE_NUMBER",
        rf"(?<![\w.+-])(?:1[\s.-])?(?:\(\d{{3}}\)[\s.-]?|\d{{3}}[.-])\d{{3}}[\s.-]\d{{4}}{_EXTENSION}(?![\w-])"
        r"|(?<![\w.+-])0?[6-9]\d{4}[\s-]?\d{5}(?![\w-])",
        0.6,
        context=_PHONE,
        with_context=0.9,
    ),
    _entity(
        "PHONE_NUMBER",
        # Other ways to write a number. They look like many things, so a word must name them.
        rf"(?<![\w.+-])(?:\(?0\d{{1,4}}\)?(?:[\s.-]{{0,2}}+\d){{5,11}}+|(?:1[\s.-]?)?\d{{3}}\s?\d{{3}}\s?\d{{4}})"
        rf"{_EXTENSION}(?![\w-])",
        None,
        context=_PHONE_ONLY,
        with_context=0.75,
    ),
    _entity(
        "IP_ADDRESS",
        r"(?<![\w.-])\d{1,3}(?:\.\d{1,3}){3}(?![\w-]|\.\d)",
        0.7,
        context=r"ip|ip address|host|server|client|from",
        with_context=0.9,
        check=checksums.ip_address,
    ),
    _entity(
        "IP_ADDRESS",
        r"(?<![\w:.])(?:[0-9a-fA-F]{0,4}:){2}[0-9a-fA-F:]{2,34}+(?!\w)",
        0.85,
        check=checksums.ip_address,
    ),
    _entity(
        "DATE_OF_BIRTH",
        r"(?<![\w/-])(?:\d{1,2}[/.-]\d{1,2}[/.-](?:19|20)\d{2}|(?:19|20)\d{2}-\d{2}-\d{2}"
        r"|\d{1,2}(?:st|nd|rd|th)?\s(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]{0,6},?\s(?:19|20)\d{2}"
        r"|(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]{0,6}\s\d{1,2}(?:st|nd|rd|th)?,?\s(?:19|20)\d{2})(?![\w/-])",
        None,
        context=_BIRTH,
        with_context=0.92,
        ignore_case=True,
    ),
    _entity(
        "PHYSICAL_ADDRESS",
        rf"(?<![\w.-])\d{{1,5}}+[A-Za-z]?+,?+\s(?:[A-Z0-9][\w'.-]{{0,20}}+,?+\s){{1,4}}?(?i:{_STREET})\b"
        r"(?:,?+\s[A-Z][\w-]{1,20}+){0,3}+(?:[\s,-]{1,3}+\d{5,6}+)?+",
        0.65,
        context=r"address|live at|lives at|living at|reside|resides|deliver|ship|located",
        with_context=0.88,
    ),
    _entity(
        "PERSON",
        # Only where the sentence says that a name follows. See the module note.
        r"(?i:\bmy\sname\sis|\bmy\sname's|\bi\sam\scalled|\b(?:full\s|patient\s|customer\s)?name\s?:)"
        r"\s(?P<value>[A-Z][a-z'-]{1,20}+(?:\s[A-Z][a-z'.-]{0,20}+){0,3})",
        0.85,
    ),
)


class PatternRecognizer:
    version = "patterns-1.1.0"

    def __init__(self, patterns: Sequence[EntityPattern] = PATTERNS) -> None:
        self._patterns = patterns

    def recognize(self, text: str) -> Iterable[Entity]:
        for entity in self._patterns:
            group = "value" if "value" in entity.pattern.groupindex else 0
            for match in entity.pattern.finditer(text):
                if entity.check is not None and not entity.check(match[0]):
                    continue
                before = text[max(0, match.start() - _CONTEXT_WINDOW) : match.start()]
                named = entity.context is not None and entity.context.search(before) is not None
                confidence = entity.with_context if named else entity.confidence
                if confidence is None:
                    continue
                reasons = ["Matches the format"]
                if entity.check is not None:
                    reasons.append("passes its validity check")
                if named:
                    reasons.append("is introduced by a word that names it")
                yield Entity(
                    type=entity.type,
                    start=match.start(group),
                    end=match.end(group),
                    confidence=confidence,
                    reason=", ".join(reasons) + ".",
                )


def custom_identifier(name: str, pattern: str, confidence: float = 0.9) -> EntityPattern:
    """An identifier defined by an organization, such as an employee number.

    Raises ``UnsafePatternError`` for patterns that could be slow.
    """
    if not re.fullmatch(r"[A-Z][A-Z0-9_]{1,40}", name):
        raise ValueError("name must consist of capital letters, digits and underscores")
    return EntityPattern(name, compile_safely(pattern), confidence, confidence)


_SEVERITY = {
    "CREDIT_CARD": Severity.HIGH,
    "AADHAAR_NUMBER": Severity.HIGH,
    "US_SOCIAL_SECURITY_NUMBER": Severity.HIGH,
    "PASSPORT_NUMBER": Severity.HIGH,
    "BANK_ACCOUNT_NUMBER": Severity.HIGH,
    "IBAN": Severity.HIGH,
    "PAN_NUMBER": Severity.HIGH,
    "IP_ADDRESS": Severity.LOW,
    "IFSC_CODE": Severity.LOW,
    "LOCATION": Severity.LOW,
}


class PiiDetector(BaseDetector):
    name = "pii"

    def __init__(self, recognizers: Sequence[EntityRecognizer]) -> None:
        if not recognizers:
            raise ValueError("at least one recognizer is required")
        self._recognizers = tuple(recognizers)

    @property
    def version(self) -> str:
        return "+".join(recognizer.version for recognizer in self._recognizers)

    def scan(self, context: ScanContext) -> list[Finding]:
        return keep_strongest(
            Finding(
                category=ThreatCategory.PII,
                type=entity.type,
                confidence=entity.confidence,
                severity=_SEVERITY.get(entity.type, Severity.MEDIUM),
                detector=self.name,
                detector_version=self.version,
                span=view.span(entity.start, entity.end),
                evidence=describe(entity.type, entity.end - entity.start),
                explanation=entity.reason,
            )
            for view in text_views(context)
            for recognizer in self._recognizers
            for entity in recognizer.recognize(view.text)
        )
