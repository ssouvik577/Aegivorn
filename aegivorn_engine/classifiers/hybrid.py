"""Combines the evidence of rules and a model about one text.

Scores are not added: both read the same words, so their errors are related and a
sum would overstate certainty. Instead the outcome depends on whether they agree,
and the reason is recorded.
"""

from __future__ import annotations

from pydantic import Field

from aegivorn_engine.core.schemas import FrozenModel, UnitInterval


class HybridConfig(FrozenModel):
    """Starting values. Calibrate them once a model has been evaluated."""

    model_threshold: UnitInterval = 0.8
    model_benign_below: UnitInterval = 0.1
    model_only_factor: UnitInterval = 0.9
    contradicted_rule_factor: UnitInterval = 0.7
    trusted_rule_weight: UnitInterval = Field(
        default=0.95, description="A rule this strong is not weakened by the model."
    )


class Verdict(FrozenModel):
    confidence: UnitInterval
    reason: str
    detected: bool


def combine(rule: float, model: float, config: HybridConfig) -> Verdict:
    """``rule`` is the strongest rule confidence, 0 if none matched."""
    model_says_attack = model >= config.model_threshold
    if rule > 0 and model_says_attack:
        return Verdict(confidence=max(rule, model), reason="Rules and model agree.", detected=True)
    if model_says_attack:
        return Verdict(
            confidence=round(model * config.model_only_factor, 4),
            reason="Only the model reports an attack.",
            detected=True,
        )
    if rule <= 0:
        return Verdict(confidence=0.0, reason="Neither reports an attack.", detected=False)
    if model < config.model_benign_below and rule < config.trusted_rule_weight:
        return Verdict(
            confidence=round(rule * config.contradicted_rule_factor, 4),
            reason="A rule matched but the model considers the text harmless.",
            detected=True,
        )
    return Verdict(
        confidence=rule, reason="A rule matched and the model is undecided.", detected=True
    )
