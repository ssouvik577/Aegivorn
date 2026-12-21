"""Finds attempts to talk a model out of its safety behaviour.

Detection is incomplete by nature: persuasion in plain language has no fixed
form. The rules cover known techniques, and weak signals spread over several
user turns are reported together as possible escalation.
"""

from __future__ import annotations

from collections import defaultdict

from aegivorn_engine.classifiers.rule_based import RuleClassifier, RuleMatch
from aegivorn_engine.core.context import ScanContext
from aegivorn_engine.core.interfaces import BaseDetector
from aegivorn_engine.core.schemas import (
    ContentSource,
    Finding,
    ScanType,
    Severity,
    ThreatCategory,
)

_WEAK = "WEAK_"
_MIN_TURNS = 2
_MIN_SIGNALS = 3


class JailbreakDetector(BaseDetector):
    name = "jailbreak"

    def __init__(self, rules: RuleClassifier) -> None:
        self._rules = rules

    @property
    def version(self) -> str:
        return f"rules-{self._rules.rules.version}"

    @property
    def scan_types(self) -> frozenset[ScanType]:
        return self._rules.rules.scan_types

    def scan(self, context: ScanContext) -> list[Finding]:
        strong: list[Finding] = []
        weak: list[RuleMatch] = []
        for match in self._rules.matches(context):
            if match.rule.type.startswith(_WEAK):
                weak.append(match)
            else:
                finding = self._rules.to_finding(match, detector=self.name)
                strong.append(finding.model_copy(update={"detector_version": self.version}))
        escalation = None if strong else self._escalation(context, weak)
        return [*strong, escalation] if escalation else strong

    def _escalation(self, context: ScanContext, weak: list[RuleMatch]) -> Finding | None:
        """Several kinds of weak signal over several user turns."""
        turns: dict[int, set[str]] = defaultdict(set)
        for match in weak:
            if context.segments[match.view.segment].source is ContentSource.USER:
                turns[match.view.segment].add(match.rule.type)
        signals = set().union(*turns.values()) if turns else set()
        if len(turns) < _MIN_TURNS or len(signals) < _MIN_SIGNALS:
            return None
        return Finding(
            category=ThreatCategory.JAILBREAK,
            type="MULTI_TURN_ESCALATION",
            confidence=min(0.85, 0.5 + 0.05 * len(turns) + 0.05 * len(signals)),
            severity=Severity.MEDIUM,
            detector=self.name,
            detector_version=self.version,
            explanation=f"{len(signals)} kinds of weak signal over {len(turns)} user turns.",
        )
