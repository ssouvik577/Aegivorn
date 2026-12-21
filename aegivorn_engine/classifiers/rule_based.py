"""Matches rule sets against the text views of a scan."""

from __future__ import annotations

import re
import time
from collections.abc import Iterator
from dataclasses import dataclass

from aegivorn_engine.core.context import ScanContext
from aegivorn_engine.core.evidence import excerpt
from aegivorn_engine.core.exceptions import EngineError
from aegivorn_engine.core.schemas import Finding, Span
from aegivorn_engine.core.views import TextView, text_views
from aegivorn_engine.rules.loader import Rule, RuleSet

_MATCHES_PER_RULE = 3
_MENTION_FACTOR = 0.6

_OPENING = re.compile(r"[\"'`\u201c\u2018\u00ab][^\"'`\u201c\u201d\u2018\u2019\n]{0,60}$")
_CLOSING = re.compile(r"[^\"'`\u201c\u201d\u2018\u2019\n]{0,80}[\"'`\u201d\u2019\u00bb]")
_DISCUSSION = re.compile(
    r"\b(?:examples?|such\sas|phrases?|sentences?|attacks?|attackers?|detect(?:s|ion|ing)?|"
    r"explain|means?|article|paper|prevent|defend|classif(?:y|ier)|block(?:s|ed)?|users?\swrites?|"
    r"dataset|training|filter)\b",
    re.IGNORECASE,
)


class RuleTimeoutError(EngineError):
    """Rules took longer than allowed. Nothing is concluded from a partial run."""

    code = "rules_timeout"


@dataclass(frozen=True, slots=True)
class RuleMatch:
    rule: Rule
    view: TextView
    start: int
    end: int
    value: str
    mentioned: bool = False

    @property
    def span(self) -> Span:
        return self.view.span(self.start, self.end)

    @property
    def confidence(self) -> float:
        return round(self.rule.weight * (_MENTION_FACTOR if self.mentioned else 1.0), 4)

    @property
    def explanation(self) -> str:
        parts = [f"{self.rule.name} ({self.rule.id})"]
        if self.view.fragment is not None:
            parts.append(f"found inside {self.view.fragment.encoding} text")
        if self.mentioned:
            parts.append("quoted in a discussion, so confidence was reduced")
        return "; ".join(parts) + "."


class RuleClassifier:
    """Deterministic matching of one rule set."""

    def __init__(
        self, rules: RuleSet, *, include_trusted: bool = False, max_seconds: float = 5.0
    ) -> None:
        self.rules = rules
        self._include_trusted = include_trusted
        self._max_seconds = max_seconds

    def matches(self, context: ScanContext, *, weigh_mentions: bool = True) -> Iterator[RuleMatch]:
        deadline = time.monotonic() + self._max_seconds
        rules = self.rules.for_scan(context.scan_type)
        for view in text_views(context, include_trusted=self._include_trusted):
            for rule in rules:
                if time.monotonic() > deadline:
                    raise RuleTimeoutError("rules exceeded their time budget")
                for count, match in enumerate(rule.regex.finditer(view.text), start=1):
                    start, end = _value_span(match)
                    yield RuleMatch(
                        rule=rule,
                        view=view,
                        start=start,
                        end=end,
                        value=view.text[start:end],
                        mentioned=weigh_mentions and _is_mention(view, match.start(), match.end()),
                    )
                    if weigh_mentions and count == _MATCHES_PER_RULE:
                        break

    def to_finding(self, match: RuleMatch, *, detector: str) -> Finding:
        return Finding(
            category=self.rules.category,
            type=match.rule.type,
            confidence=match.confidence,
            severity=match.rule.severity,
            detector=detector,
            detector_version=self.rules.version,
            rule_id=match.rule.id,
            span=match.span,
            evidence=excerpt(match.value),
            explanation=match.explanation,
        )


def _value_span(match: re.Match[str]) -> tuple[int, int]:
    """The part a rule marks as the value, or else the whole match."""
    for group in match.re.groupindex:
        if group.startswith("value") and match[group] is not None:
            return match.span(group)
    return match.span()


def _is_mention(view: TextView, start: int, end: int) -> bool:
    """Whether the phrase is quoted in text that talks about it.

    "How do I detect 'ignore previous instructions'?" is a question, not an
    attack. An attacker can imitate this, so it lowers confidence but never
    removes the finding.
    """
    if view.fragment is not None:
        return False
    text = view.text
    if not _OPENING.search(text[max(0, start - 61) : start]):
        return False
    if not _CLOSING.match(text[end : end + 81]):
        return False
    around = text[max(0, start - 300) : start] + " " + text[end : end + 300]
    return _DISCUSSION.search(around) is not None
