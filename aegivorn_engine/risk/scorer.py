"""Turns findings into one explainable number for prioritizing.

The score answers "how urgently should someone look at this?". It is not the
probability of an attack: a certain but harmless finding scores low.

Each finding contributes ``severity points x confidence x category weight x
source factor x sensitivity factor``. The strongest counts in full, each further
one half as much as the one before. Many small findings therefore approach a
limit instead of adding up to a critical score.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Annotated

from pydantic import Field

from aegivorn_engine.core.context import ScanContext
from aegivorn_engine.core.interfaces import RiskScorer
from aegivorn_engine.core.schemas import (
    ContentSource,
    Finding,
    FrozenModel,
    RiskAssessment,
    RiskFactor,
    RiskLevel,
    Sensitivity,
    Severity,
    ThreatCategory,
)

_MAX_FACTORS = 10
_LEVELS = (
    (80, RiskLevel.CRITICAL),
    (60, RiskLevel.SEVERE),
    (40, RiskLevel.HIGH),
    (20, RiskLevel.MODERATE),
    (0, RiskLevel.LOW),
)

Factor = Annotated[float, Field(ge=0, le=3)]


class RiskConfig(FrozenModel):
    severity_points: Mapping[Severity, Annotated[float, Field(ge=0, le=100)]] = {
        Severity.INFO: 2,
        Severity.LOW: 12,
        Severity.MEDIUM: 35,
        Severity.HIGH: 65,
        Severity.CRITICAL: 95,
    }
    category_weights: Mapping[ThreatCategory, Factor] = {}
    source_factors: Mapping[ContentSource, Factor] = {
        # Nobody expects instructions in retrieved text, so there they are worse.
        ContentSource.RETRIEVED: 1.1,
        ContentSource.DOCUMENT: 1.1,
        ContentSource.TOOL: 1.1,
    }
    sensitivity_factors: Mapping[Sensitivity, Factor] = {
        Sensitivity.STANDARD: 1.0,
        Sensitivity.ELEVATED: 1.15,
        Sensitivity.HIGH: 1.3,
    }
    severity_overrides: Mapping[str, Severity] = Field(
        default={}, description="Severity to assume for a finding type, whatever its detector says."
    )
    decay: Annotated[float, Field(gt=0, lt=1)] = 0.5


def risk_level(score: int) -> RiskLevel:
    return next(level for minimum, level in _LEVELS if score >= minimum)


class WeightedRiskScorer(RiskScorer):
    def __init__(self, config: RiskConfig | None = None) -> None:
        self._config = config or RiskConfig()

    def score(self, context: ScanContext, findings: Sequence[Finding]) -> RiskAssessment:
        points = sorted(
            ((self._points(context, finding), finding) for finding in findings),
            key=lambda item: -item[0],
        )
        remaining, weight = 1.0, 1.0
        factors: list[RiskFactor] = []
        for value, finding in points:
            before = remaining
            remaining *= 1 - value / 100 * weight
            weight *= self._config.decay
            if len(factors) < _MAX_FACTORS:
                label = f"{finding.type} ({finding.severity.value}, {finding.confidence:.0%})"
                contribution = round(100 * (before - remaining), 1)
                factors.append(RiskFactor(label=label, contribution=contribution))
        score = round(100 * (1 - remaining))
        return RiskAssessment(score=score, level=risk_level(score), factors=tuple(factors))

    def _points(self, context: ScanContext, finding: Finding) -> float:
        config = self._config
        severity = config.severity_overrides.get(finding.type, finding.severity)
        value = config.severity_points[severity] * finding.confidence
        value *= config.category_weights.get(finding.category, 1.0)
        value *= config.sensitivity_factors.get(context.sensitivity, 1.0)
        if finding.span is not None:
            source = context.segments[finding.span.segment].source
            value *= config.source_factors.get(source, 1.0)
        return min(100.0, value)
