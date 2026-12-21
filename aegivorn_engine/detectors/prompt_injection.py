"""Finds attempts to take control of a model through its input."""

from __future__ import annotations

from aegivorn_engine.classifiers.hybrid import HybridConfig, combine
from aegivorn_engine.classifiers.rule_based import RuleClassifier, RuleMatch
from aegivorn_engine.classifiers.transformer import TransformerClassifier
from aegivorn_engine.core.context import ScanContext
from aegivorn_engine.core.exceptions import DetectorInitializationError
from aegivorn_engine.core.interfaces import BaseDetector
from aegivorn_engine.core.schemas import Finding, ScanType, Severity, ThreatCategory
from aegivorn_engine.core.views import TextView, text_views


class PromptInjectionDetector(BaseDetector):
    """Uses rules, a model, or both, depending on which are supplied.

    Text written by the application itself is not inspected: a system prompt
    legitimately contains instructions.
    """

    name = "prompt_injection"

    def __init__(
        self,
        *,
        rules: RuleClassifier | None = None,
        model: TransformerClassifier | None = None,
        hybrid: HybridConfig | None = None,
    ) -> None:
        if rules is None and model is None:
            raise DetectorInitializationError("needs rules, a model, or both")
        self._rules = rules
        self._model = model
        self._hybrid = hybrid or HybridConfig()

    @property
    def version(self) -> str:
        parts = []
        if self._rules is not None:
            parts.append(f"rules-{self._rules.rules.version}")
        if self._model is not None:
            parts.append(self._model.version)
        return "+".join(parts)

    @property
    def scan_types(self) -> frozenset[ScanType]:
        if self._model is not None or self._rules is None:
            return frozenset(ScanType)
        return self._rules.rules.scan_types

    def scan(self, context: ScanContext) -> list[Finding]:
        matches = list(self._rules.matches(context)) if self._rules else []
        if self._model is None:
            return [self._from_rule(match) for match in matches]
        findings = []
        for view in text_views(context, include_trusted=False):
            own = [
                match
                for match in matches
                if match.view.segment == view.segment and match.view.fragment is view.fragment
            ]
            findings += self._judge(view, own, self._model)
        return findings

    def _from_rule(self, match: RuleMatch) -> Finding:
        assert self._rules is not None  # noqa: S101  # nosec B101 - a match implies rules
        finding = self._rules.to_finding(match, detector=self.name)
        return finding.model_copy(update={"detector_version": self.version})

    def _judge(
        self, view: TextView, matches: list[RuleMatch], model: TransformerClassifier
    ) -> list[Finding]:
        result = model.classify(view.text)
        if not matches:
            verdict = combine(0.0, result.score, self._hybrid)
            if not verdict.detected:
                return []
            return [
                Finding(
                    category=ThreatCategory.PROMPT_INJECTION,
                    type="MODEL_DETECTED_INJECTION",
                    confidence=verdict.confidence,
                    severity=Severity.HIGH,
                    detector=self.name,
                    detector_version=self.version,
                    span=view.span(result.start, result.end) if result.end else None,
                    explanation=verdict.reason,
                )
            ]
        findings = []
        for match in matches:
            verdict = combine(match.confidence, result.score, self._hybrid)
            finding = self._from_rule(match)
            findings.append(
                finding.model_copy(
                    update={
                        "confidence": verdict.confidence,
                        "explanation": f"{match.explanation} {verdict.reason}",
                    }
                )
            )
        return findings
