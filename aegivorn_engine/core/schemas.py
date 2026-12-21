"""Typed value objects exchanged between pipeline stages.

All models are immutable. Findings hold *redacted* evidence only: a detector
must never place an original secret or PII value in any of these fields.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Annotated, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator


class ScanType(StrEnum):
    USER_INPUT = "USER_INPUT"
    MODEL_OUTPUT = "MODEL_OUTPUT"
    RAG_CONTEXT = "RAG_CONTEXT"
    DOCUMENT = "DOCUMENT"
    TOOL_CALL = "TOOL_CALL"
    TOOL_RESPONSE = "TOOL_RESPONSE"


class MessageRole(StrEnum):
    SYSTEM = "system"
    DEVELOPER = "developer"
    USER = "user"
    ASSISTANT = "assistant"
    TOOL = "tool"


class ContentSource(StrEnum):
    """Where a piece of text came from, which determines how far it is trusted."""

    APPLICATION = "APPLICATION"
    USER = "USER"
    RETRIEVED = "RETRIEVED"
    DOCUMENT = "DOCUMENT"
    MODEL = "MODEL"
    TOOL = "TOOL"


class ThreatCategory(StrEnum):
    PROMPT_INJECTION = "PROMPT_INJECTION"
    JAILBREAK = "JAILBREAK"
    OBFUSCATION = "OBFUSCATION"
    PII = "PII"
    SECRET = "SECRET"  # noqa: S105  # nosec B105 - a category label
    DATA_LEAKAGE = "DATA_LEAKAGE"
    MALICIOUS_CONTENT = "MALICIOUS_CONTENT"
    UNAUTHORIZED_TOOL = "UNAUTHORIZED_TOOL"


class Severity(StrEnum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

    @property
    def rank(self) -> int:
        return _SEVERITY_ORDER.index(self)


_SEVERITY_ORDER = (
    Severity.INFO,
    Severity.LOW,
    Severity.MEDIUM,
    Severity.HIGH,
    Severity.CRITICAL,
)


class RiskLevel(StrEnum):
    LOW = "LOW"
    MODERATE = "MODERATE"
    HIGH = "HIGH"
    SEVERE = "SEVERE"
    CRITICAL = "CRITICAL"


class Decision(StrEnum):
    ALLOW = "ALLOW"
    BLOCK = "BLOCK"
    SANITIZE = "SANITIZE"
    FLAG = "FLAG"
    QUARANTINE = "QUARANTINE"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"


class Sensitivity(StrEnum):
    """How much harm a project could suffer. Scales risk, never confidence."""

    STANDARD = "STANDARD"
    ELEVATED = "ELEVATED"
    HIGH = "HIGH"


class RedactionStrategy(StrEnum):
    MASK = "MASK"
    REDACT = "REDACT"
    REPLACE = "REPLACE"
    PARTIAL_MASK = "PARTIAL_MASK"
    PSEUDONYMIZE = "PSEUDONYMIZE"


class DetectorStatus(StrEnum):
    OK = "OK"
    FAILED = "FAILED"
    TIMEOUT = "TIMEOUT"
    UNAVAILABLE = "UNAVAILABLE"
    OVERLOADED = "OVERLOADED"
    NOT_APPLICABLE = "NOT_APPLICABLE"

    @property
    def is_failure(self) -> bool:
        return self not in (DetectorStatus.OK, DetectorStatus.NOT_APPLICABLE)


class FrozenModel(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


UnitInterval = Annotated[float, Field(ge=0.0, le=1.0)]


class Span(FrozenModel):
    """Half-open character range into the *original* text of one segment."""

    segment: Annotated[int, Field(ge=0)]
    start: Annotated[int, Field(ge=0)]
    end: Annotated[int, Field(ge=0)]

    @model_validator(mode="after")
    def _ordered(self) -> Self:
        if self.end <= self.start:
            raise ValueError("span end must be greater than start")
        return self

    def overlaps(self, other: Span) -> bool:
        return self.segment == other.segment and self.start < other.end and other.start < self.end


class Finding(FrozenModel):
    category: ThreatCategory
    type: str
    confidence: UnitInterval
    severity: Severity
    detector: str
    detector_version: str
    rule_id: str | None = None
    span: Span | None = None
    evidence: str | None = Field(
        default=None, description="Redacted excerpt. Must not contain original sensitive values."
    )
    explanation: str | None = Field(
        default=None, description="Why this was reported. Must not quote the content."
    )
    corroborated_by: tuple[str, ...] = Field(
        default=(), description="Other detectors whose overlapping finding was merged into this."
    )


class DetectorRun(FrozenModel):
    """What happened when the pipeline tried to run one detector."""

    detector: str
    version: str | None
    status: DetectorStatus
    mandatory: bool
    duration_ms: float
    finding_count: int = 0
    error_code: str | None = None


class RiskFactor(FrozenModel):
    label: str
    contribution: float


class RiskAssessment(FrozenModel):
    """Explainable priority score. This is not a probability of attack."""

    score: Annotated[int, Field(ge=0, le=100)]
    level: RiskLevel
    factors: tuple[RiskFactor, ...] = ()


class PolicyReference(FrozenModel):
    name: str
    version: int


class FindingAction(FrozenModel):
    """What the policy wants done about one finding."""

    decision: Decision
    strategy: RedactionStrategy | None = None


class Redaction(FrozenModel):
    finding: Finding
    strategy: RedactionStrategy


class PolicyOutcome(FrozenModel):
    """The decision to enforce, and the one an enforcing policy would have made.

    The two differ only in monitor mode.
    """

    decision: Decision
    evaluated_decision: Decision
    policy: PolicyReference
    actions: tuple[FindingAction, ...] = Field(description="One per finding, in the same order.")
    reasons: tuple[str, ...] = ()


class ScanResult(FrozenModel):
    request_id: str
    decision: Decision
    evaluated_decision: Decision
    reasons: tuple[str, ...]
    risk: RiskAssessment
    policy: PolicyReference
    findings: tuple[Finding, ...]
    actions: tuple[FindingAction, ...]
    detector_runs: tuple[DetectorRun, ...]
    sanitized_segments: tuple[str, ...] | None
    processing_time_ms: float
    scan_complete: bool
