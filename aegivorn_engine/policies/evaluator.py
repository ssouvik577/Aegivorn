"""Applies a policy document to the outcome of a scan."""

from __future__ import annotations

from collections.abc import Collection, Sequence

from aegivorn_engine.core.context import ScanContext
from aegivorn_engine.core.interfaces import DetectorPlan, PolicyEvaluator
from aegivorn_engine.core.schemas import (
    Decision,
    DetectorRun,
    Finding,
    FindingAction,
    PolicyOutcome,
    PolicyReference,
    RiskAssessment,
    ScanType,
)
from aegivorn_engine.policies.schema import (
    DOCUMENT_DETECTORS,
    TOOL_DETECTORS,
    DetectorPolicy,
    MandatoryFailure,
    OptionalFailure,
    PolicyDocument,
    PolicyMode,
)

# When rules disagree, the first of these that any of them demands applies.
PRECEDENCE = (
    Decision.BLOCK,
    Decision.QUARANTINE,
    Decision.REQUIRE_APPROVAL,
    Decision.SANITIZE,
    Decision.FLAG,
    Decision.ALLOW,
)


class DocumentPolicyEvaluator(PolicyEvaluator):
    """Deterministic: the same findings always give the same decision.

    Strict mode differs from enforcement in two ways. Findings that would only be
    flagged get the detector's full action, and any detector failure blocks.
    Monitor mode evaluates as enforcement does but allows all content. Only tool
    authorization remains in force.
    """

    def __init__(self, document: PolicyDocument) -> None:
        self.document = document

    def restricted_to(self, detectors: Collection[str]) -> DocumentPolicyEvaluator:
        """The same policy with only some of its enabled detectors."""
        effective = self.document.effective_detectors
        selected = {
            name: policy
            for name, policy in effective.items()
            if name in detectors and policy.enabled
        }
        for name in ("custom_rules", "protected_content"):
            if name not in selected:
                # Left out, it would be added again with its defaults.
                selected[name] = effective[name].model_copy(update={"enabled": False})
        changes: dict[str, object] = {"detectors": selected}
        if "restricted_terms" not in selected:
            changes["restricted_keywords"] = ()
        return DocumentPolicyEvaluator(
            PolicyDocument.model_validate(self.document.model_dump() | changes)
        )

    def plan(self, context: ScanContext) -> Sequence[DetectorPlan]:
        skipped: set[str] = set()
        if context.scan_type is not ScanType.DOCUMENT:
            skipped.update(DOCUMENT_DETECTORS)
        if context.scan_type is not ScanType.TOOL_CALL:
            skipped.update(TOOL_DETECTORS)
        if not context.custom_rules:
            skipped.add("custom_rules")
        if not context.protected:
            skipped.add("protected_content")
        return [
            DetectorPlan(
                detector=name,
                mandatory=policy.mandatory,
                timeout_seconds=policy.timeout_seconds,
            )
            for name, policy in self.document.effective_detectors.items()
            if policy.enabled and name not in skipped
        ]

    def evaluate(
        self,
        context: ScanContext,
        findings: Sequence[Finding],
        risk: RiskAssessment,
        runs: Sequence[DetectorRun],
    ) -> PolicyOutcome:
        actions = tuple(self._action(finding) for finding in findings)
        demands = [
            (action.decision, f"{finding.detector}:{finding.type}")
            for finding, action in zip(findings, actions, strict=True)
        ]
        demands += self._failures(runs)
        demands += self._risk(risk)
        decision = min((d for d, _ in demands), key=PRECEDENCE.index, default=Decision.ALLOW)
        reasons = sorted({reason for d, reason in demands if d is decision})
        if decision is Decision.ALLOW:
            reasons = []
        enforced = decision
        if self.document.mode is PolicyMode.MONITOR:
            # Monitor mode tries out rules for content. Authorization stays in force.
            binding = [d for d, reason in demands if reason.split(":")[0] in TOOL_DETECTORS]
            enforced = min(binding, key=PRECEDENCE.index, default=Decision.ALLOW)
        return PolicyOutcome(
            decision=enforced,
            evaluated_decision=decision,
            policy=PolicyReference(name=self.document.name, version=self.document.version),
            actions=actions,
            reasons=tuple(reasons),
        )

    def _action(self, finding: Finding) -> FindingAction:
        policy = self.document.effective_detectors.get(finding.detector, DetectorPolicy())
        strict = self.document.mode is PolicyMode.STRICT
        if finding.confidence >= (policy.flag_threshold if strict else policy.threshold):
            decision = policy.type_actions.get(finding.type, policy.action)
        elif finding.confidence >= policy.flag_threshold:
            decision = Decision.FLAG
        else:
            decision = Decision.ALLOW
        if decision is not Decision.SANITIZE:
            return FindingAction(decision=decision)
        strategy = policy.type_strategies.get(finding.type, policy.strategy)
        return FindingAction(decision=decision, strategy=strategy)

    def _failures(self, runs: Sequence[DetectorRun]) -> list[tuple[Decision, str]]:
        behavior = self.document.failure_behavior
        strict = self.document.mode is PolicyMode.STRICT
        demands = []
        for run in runs:
            if not run.status.is_failure:
                continue
            reason = f"detector_failed:{run.detector}"
            if strict or (
                run.mandatory and behavior.mandatory_detector is MandatoryFailure.FAIL_CLOSED
            ):
                demands.append((Decision.BLOCK, reason))
            elif run.mandatory or behavior.optional_detector is OptionalFailure.FLAG:
                demands.append((Decision.FLAG, reason))
        return demands

    def _risk(self, risk: RiskAssessment) -> list[tuple[Decision, str]]:
        if risk.score >= self.document.risk.block_threshold:
            return [(Decision.BLOCK, "risk_score")]
        if risk.score >= self.document.risk.review_threshold:
            return [(Decision.FLAG, "risk_score")]
        return []
