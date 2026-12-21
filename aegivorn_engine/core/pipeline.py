"""The scan pipeline: validate, normalize, detect, score, decide, sanitize."""

from __future__ import annotations

import logging
import time
from collections.abc import Callable
from typing import Annotated

from pydantic import Field

from aegivorn_engine.core.context import ScanContext
from aegivorn_engine.core.deduplication import deduplicate
from aegivorn_engine.core.exceptions import InputValidationError, PipelineStageError
from aegivorn_engine.core.execution import DetectorExecutor
from aegivorn_engine.core.interfaces import (
    DetectorPlan,
    Normalizer,
    PolicyEvaluator,
    RiskScorer,
    Sanitizer,
)
from aegivorn_engine.core.schemas import (
    Decision,
    DetectorRun,
    Finding,
    FrozenModel,
    PolicyOutcome,
    Redaction,
    RedactionStrategy,
    RiskAssessment,
    ScanResult,
)

logger = logging.getLogger("aegivorn.engine")


class PipelineLimits(FrozenModel):
    """Hard ceilings applied before any work is done, whatever the policy says."""

    max_segments: Annotated[int, Field(ge=1)] = 256
    max_total_characters: Annotated[int, Field(ge=1)] = 200_000


class SecurityPipeline:
    """Orchestrates one scan.

    Stages are injected. The executor is shared between pipelines so its
    concurrency bound holds for the whole process, and is closed by its owner.
    """

    def __init__(
        self,
        *,
        executor: DetectorExecutor,
        normalizer: Normalizer,
        scorer: RiskScorer,
        sanitizer: Sanitizer,
        limits: PipelineLimits | None = None,
    ) -> None:
        self._executor = executor
        self._normalizer = normalizer
        self._scorer = scorer
        self._sanitizer = sanitizer
        self._limits = limits or PipelineLimits()

    def scan(self, context: ScanContext, policy: PolicyEvaluator) -> ScanResult:
        """Scan ``context`` under ``policy``.

        Raises ``InputValidationError`` for oversized input and
        ``PipelineStageError`` when no decision could be reached. Both mean the
        content must not be let through. Detector failures do not raise; they are
        passed to the policy and recorded in the result.
        """
        started = time.perf_counter()
        self._validate(context)
        normalized = _stage("normalization", lambda: self._normalize(context))
        plans = _stage("policy_plan", lambda: _plan(policy, normalized))
        report = self._executor.run(normalized, plans)
        findings = deduplicate(report.findings)
        risk = _stage("risk_scoring", lambda: self._scorer.score(normalized, findings))
        outcome = _stage(
            "policy_evaluation",
            lambda: _decide(policy, normalized, findings, risk, report.runs),
        )
        outcome, sanitized = self._apply_sanitization(normalized, findings, outcome)
        return ScanResult(
            request_id=context.request_id,
            decision=outcome.decision,
            evaluated_decision=outcome.evaluated_decision,
            reasons=outcome.reasons,
            risk=risk,
            policy=outcome.policy,
            findings=findings,
            actions=outcome.actions,
            detector_runs=report.runs,
            sanitized_segments=sanitized,
            processing_time_ms=round((time.perf_counter() - started) * 1000, 3),
            scan_complete=report.complete,
        )

    def _validate(self, context: ScanContext) -> None:
        if len(context.segments) > self._limits.max_segments:
            raise InputValidationError(f"More than {self._limits.max_segments} content segments")
        if context.total_characters > self._limits.max_total_characters:
            raise InputValidationError(
                f"Content exceeds {self._limits.max_total_characters} characters"
            )

    def _normalize(self, context: ScanContext) -> ScanContext:
        normalized = self._normalizer.normalize(context)
        # Spans and sanitization index into the original text, so a normalizer
        # that altered it would corrupt everything downstream.
        if [s.text for s in normalized.segments] != [s.text for s in context.segments]:
            raise ValueError("normalizer changed the original text")
        return normalized

    def _apply_sanitization(
        self, context: ScanContext, findings: tuple[Finding, ...], outcome: PolicyOutcome
    ) -> tuple[PolicyOutcome, tuple[str, ...] | None]:
        if outcome.decision is not Decision.SANITIZE:
            return outcome, None
        redactions = tuple(
            Redaction(finding=finding, strategy=action.strategy or RedactionStrategy.REDACT)
            for finding, action in zip(findings, outcome.actions, strict=True)
            if action.decision is Decision.SANITIZE
        )
        try:
            return outcome, _stage("sanitization", lambda: self._sanitize(context, redactions))
        except PipelineStageError:
            # Without sanitized text the only safe form of SANITIZE is BLOCK.
            blocked = outcome.model_copy(
                update={
                    "decision": Decision.BLOCK,
                    "reasons": (*outcome.reasons, "sanitization_failed"),
                }
            )
            return blocked, None

    def _sanitize(self, context: ScanContext, redactions: tuple[Redaction, ...]) -> tuple[str, ...]:
        sanitized = tuple(self._sanitizer.sanitize(context, redactions))
        if len(sanitized) != len(context.segments):
            raise ValueError("sanitizer must return one text per segment")
        return sanitized


def _plan(policy: PolicyEvaluator, context: ScanContext) -> tuple[DetectorPlan, ...]:
    plans = tuple(policy.plan(context))
    if len({plan.detector for plan in plans}) != len(plans):
        raise ValueError("policy planned the same detector twice")
    return plans


def _decide(
    policy: PolicyEvaluator,
    context: ScanContext,
    findings: tuple[Finding, ...],
    risk: RiskAssessment,
    runs: tuple[DetectorRun, ...],
) -> PolicyOutcome:
    outcome = policy.evaluate(context, findings, risk, runs)
    if len(outcome.actions) != len(findings):
        raise ValueError("policy must return one action per finding")
    return outcome


def _stage[T](name: str, call: Callable[[], T]) -> T:
    try:
        return call()
    except Exception as exc:  # noqa: BLE001 - every failure must become a denial
        # Type only, and no chained traceback: the message could quote content.
        logger.error("pipeline stage failed", extra={"stage": name, "error": type(exc).__name__})
        raise PipelineStageError(name) from None
