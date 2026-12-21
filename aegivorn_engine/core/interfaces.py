"""Contracts for pluggable pipeline stages."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Sequence
from typing import Annotated

from pydantic import Field

from aegivorn_engine.core.context import ScanContext
from aegivorn_engine.core.schemas import (
    DetectorRun,
    Finding,
    FrozenModel,
    PolicyOutcome,
    Redaction,
    RiskAssessment,
    ScanType,
)


class BaseDetector(ABC):
    """Finds one family of threats.

    Implementations must be thread-safe, must not mutate shared state in
    ``scan`` and must return redacted evidence only. Raising is the correct way
    to signal failure; returning an empty list means "looked and found nothing".
    """

    @property
    @abstractmethod
    def name(self) -> str: ...

    @property
    @abstractmethod
    def version(self) -> str: ...

    @property
    def scan_types(self) -> frozenset[ScanType]:
        """Scan types this detector applies to. Defaults to all."""
        return frozenset(ScanType)

    @abstractmethod
    def scan(self, context: ScanContext) -> list[Finding]: ...


class DetectorPlan(FrozenModel):
    """How the active policy wants one detector to run."""

    detector: str
    mandatory: bool = False
    timeout_seconds: Annotated[float, Field(gt=0, le=300)] = 5.0


class Normalizer(ABC):
    @abstractmethod
    def normalize(self, context: ScanContext) -> ScanContext:
        """Return a context whose segments carry ``normalized`` text.

        The original ``text`` of every segment must be left unchanged.
        """


class RiskScorer(ABC):
    @abstractmethod
    def score(self, context: ScanContext, findings: Sequence[Finding]) -> RiskAssessment: ...


class PolicyEvaluator(ABC):
    """One evaluator instance represents one immutable policy version."""

    @abstractmethod
    def plan(self, context: ScanContext) -> Sequence[DetectorPlan]:
        """Select the detectors to run for this scan, each at most once."""

    @abstractmethod
    def evaluate(
        self,
        context: ScanContext,
        findings: Sequence[Finding],
        risk: RiskAssessment,
        runs: Sequence[DetectorRun],
    ) -> PolicyOutcome:
        """Decide. ``runs`` includes failures, which the policy must account for."""


class Sanitizer(ABC):
    @abstractmethod
    def sanitize(self, context: ScanContext, redactions: Sequence[Redaction]) -> Sequence[str]:
        """Return the sanitized text of every segment, in order.

        Must raise if any redaction cannot be carried out.
        """
