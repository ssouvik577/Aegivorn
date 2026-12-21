"""Finds credentials.

Matches of a provider's format and bare high-entropy strings are reported under
different types and confidences: the first are nearly certain, the second merely
look random. Nothing is ever sent anywhere to check whether a credential works.
"""

from __future__ import annotations

import base64
import binascii
import json
import math
import re
from collections import Counter
from collections.abc import Iterator

from aegivorn_engine.classifiers.rule_based import RuleClassifier, RuleMatch
from aegivorn_engine.core.context import ScanContext
from aegivorn_engine.core.deduplication import SpanIndex, keep_strongest
from aegivorn_engine.core.evidence import describe
from aegivorn_engine.core.interfaces import BaseDetector
from aegivorn_engine.core.schemas import Finding, Severity, ThreatCategory
from aegivorn_engine.core.views import TextView, text_views
from aegivorn_engine.rules.loader import RuleSet

_KEY_END = re.compile(r"-----END\s(?:[A-Z]{1,10}\s)?PRIVATE\sKEY(?:\sBLOCK)?-----")
_MAX_KEY_CHARACTERS = 12_000

_MAY_BE_PLACEHOLDER = frozenset(
    {"PASSWORD_ASSIGNMENT", "CONNECTION_STRING", "AUTHORIZATION_HEADER"}
)
_PLACEHOLDER = re.compile(
    r"""^(?:
        [<\[{(%$].*                                   # <password>, ${VAR}, %s, {{ x }}
      | (.)\1+                                        # xxxxxx, ******
      | .*(?:example|placeholder|changeme|change[_-]me|your[_-]|redacted|dummy|sample|
            insert|replace|todo|not[_-]set).*
      | (?:none|null|true|false|undefined|required|string|str|text|password|secret|optional)
      | (?:os\.|process\.|env[.(\[]|getenv|config[.(\[]|settings\.|self\.|request\.|vault|input\().*
    )$""",
    re.VERBOSE | re.IGNORECASE,
)

_TOKEN = re.compile(r"(?<![A-Za-z0-9+/_=.-])[A-Za-z0-9+/_-]{20,200}+={0,2}(?![A-Za-z0-9+/_=-])")
_UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", re.IGNORECASE)
_HEX = re.compile(r"[0-9a-fA-F]+")
_SECRET_WORD = re.compile(r"(?:key|secret|token|password|credential|auth|signature)", re.IGNORECASE)


def shannon_entropy(value: str) -> float:
    """Bits per character. Random base64 of 40 characters measures about 4.7."""
    if not value:
        return 0.0
    total = len(value)
    return -sum(n / total * math.log2(n / total) for n in Counter(value).values())


class SecretDetector(BaseDetector):
    name = "secrets"

    def __init__(self, rules: RuleSet) -> None:
        self._classifier = RuleClassifier(rules, include_trusted=True)

    @property
    def version(self) -> str:
        return self._classifier.rules.version

    def scan(self, context: ScanContext) -> list[Finding]:
        findings = []
        for match in self._classifier.matches(context, weigh_mentions=False):
            finding = self._confirm(match)
            if finding is not None:
                findings.append(finding)
        findings = keep_strongest(findings)
        covered = SpanIndex()
        for finding in findings:
            if finding.span:
                covered.add(finding.span)
        for view in text_views(context):
            findings += self._random_strings(view, covered)
        return findings

    def _confirm(self, match: RuleMatch) -> Finding | None:
        """Checks that go beyond what a pattern can express."""
        rule, start, end, value = match.rule, match.start, match.end, match.value
        if rule.type == "PRIVATE_KEY":
            tail = match.view.text[end : end + _MAX_KEY_CHARACTERS]
            closing = _KEY_END.search(tail)
            # Without an end marker the key was cut off; take all that could be key.
            end += closing.end() if closing else len(tail)
        elif rule.type == "JWT" and not _has_jwt_header(value):
            return None
        if rule.type in _MAY_BE_PLACEHOLDER and _PLACEHOLDER.match(value):
            return None
        if rule.min_entropy is not None and shannon_entropy(value) < rule.min_entropy:
            return None
        return Finding(
            category=ThreatCategory.SECRET,
            type=rule.type,
            confidence=rule.weight,
            severity=rule.severity,
            detector=self.name,
            detector_version=self.version,
            rule_id=rule.id,
            span=match.view.span(start, end),
            evidence=describe(rule.type, end - start),
            explanation=match.explanation,
        )

    def _random_strings(self, view: TextView, covered: SpanIndex) -> Iterator[Finding]:
        if view.fragment is not None:
            return
        for match in _TOKEN.finditer(view.text):
            value = match[0]
            if not _looks_random(value):
                continue
            span = view.span(match.start(), match.end())
            if covered.overlaps(span):
                continue
            labelled = _SECRET_WORD.search(view.text[max(0, match.start() - 40) : match.start()])
            yield Finding(
                category=ThreatCategory.SECRET,
                type="HIGH_ENTROPY_STRING",
                confidence=0.6 if labelled else 0.35,
                severity=Severity.MEDIUM if labelled else Severity.LOW,
                detector=self.name,
                detector_version=self.version,
                span=span,
                evidence=describe("HIGH_ENTROPY_STRING", len(value)),
                explanation=(
                    "Random-looking string next to a word such as 'key' or 'token'."
                    if labelled
                    else "Random-looking string. It may be an identifier, not a secret."
                ),
            )


def _looks_random(value: str) -> bool:
    if _UUID.fullmatch(value) or _PLACEHOLDER.match(value):
        return False
    if _HEX.fullmatch(value):
        return len(value) >= 32 and not value.isdigit() and shannon_entropy(value) >= 3.0
    classes = (
        any(char.isdigit() for char in value),
        any(char.islower() for char in value),
        any(char.isupper() for char in value),
    )
    return all(classes) and shannon_entropy(value) >= 3.9


def _has_jwt_header(token: str) -> bool:
    header = token.split(".", 1)[0]
    try:
        data = json.loads(base64.urlsafe_b64decode(header + "=" * (-len(header) % 4)))
    except (ValueError, binascii.Error):
        return False
    return isinstance(data, dict) and "alg" in data
