"""The policy document: what to look for and what to do about it.

Unknown keys are errors, so a misspelt setting cannot be ignored unnoticed.
"""

from __future__ import annotations

from collections.abc import Mapping
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Any, Literal, Self

import yaml
from pydantic import BeforeValidator, Field, ValidationError, model_validator

from aegivorn_engine.core.exceptions import EngineError
from aegivorn_engine.core.schemas import (
    Decision,
    FrozenModel,
    RedactionStrategy,
    ThreatCategory,
    UnitInterval,
)
from aegivorn_engine.providers.base import ProviderKind
from aegivorn_engine.scanners.file_types import FileType
from aegivorn_engine.tools.policy import ToolsPolicy

_MAX_FILE_BYTES = 128 * 1024

# Detectors whose findings mark exactly the text to remove. For the others,
# cutting out the matched words would leave the attack's intent in place.
SANITIZABLE = frozenset({"pii", "secrets", "restricted_terms", "custom_rules", "protected_content"})


# Detectors that apply to one kind of scan only.
DOCUMENT_DETECTORS = ("document_malware", "document_structure")
TOOL_DETECTORS = ("tool_authorization",)


class PolicyError(EngineError):
    """A policy document is unreadable or inconsistent."""

    code = "invalid_policy"


class PolicyMode(StrEnum):
    MONITOR = "monitor"
    ENFORCEMENT = "enforcement"
    STRICT = "strict"


class MandatoryFailure(StrEnum):
    FAIL_CLOSED = "fail_closed"
    FLAG = "flag"


class OptionalFailure(StrEnum):
    FLAG = "flag"
    IGNORE = "ignore"


def _upper(value: object) -> object:
    return value.upper() if isinstance(value, str) else value


Action = Annotated[Decision, BeforeValidator(_upper)]
Strategy = Annotated[RedactionStrategy, BeforeValidator(_upper)]


class DetectorPolicy(FrozenModel):
    enabled: bool = True
    mandatory: bool = False
    threshold: UnitInterval = Field(default=0.7, description="Least confidence for the action.")
    flag_threshold: UnitInterval = Field(
        default=0.4, description="Least confidence for flagging without acting."
    )
    action: Action = Decision.BLOCK
    strategy: Strategy = RedactionStrategy.REPLACE
    type_actions: Mapping[str, Action] = Field(
        default={}, description="Actions for particular finding types."
    )
    type_strategies: Mapping[str, Strategy] = {}
    timeout_seconds: Annotated[float, Field(gt=0, le=60)] = 5.0

    @model_validator(mode="after")
    def _ordered(self) -> Self:
        if self.flag_threshold > self.threshold:
            raise ValueError("flag_threshold must not exceed threshold")
        return self


def _implied_detectors() -> dict[str, DetectorPolicy]:
    """Settings for detectors that a policy does not mention.

    A policy may predate them, or its author may be unaware of them. Leaving them
    out silently would let unchecked files and unlisted tools through.
    """
    return {
        "custom_rules": DetectorPolicy(mandatory=True, action=Decision.BLOCK),
        "protected_content": DetectorPolicy(mandatory=True, action=Decision.BLOCK),
        "tool_authorization": DetectorPolicy(
            mandatory=True,
            action=Decision.BLOCK,
            type_actions={"TOOL_NEEDS_APPROVAL": Decision.REQUIRE_APPROVAL},
        ),
        "document_malware": DetectorPolicy(mandatory=True, action=Decision.QUARANTINE),
        "document_structure": DetectorPolicy(mandatory=True, action=Decision.BLOCK),
    }


class DocumentPolicy(FrozenModel):
    allowed_types: Annotated[tuple[FileType, ...], Field(min_length=1)] = tuple(FileType)
    max_size_mb: Annotated[int, Field(ge=1, le=20)] = 10
    file_retention_days: Annotated[int, Field(ge=1, le=365)] = Field(
        default=7, description="The file is deleted after this; its report is kept like others."
    )


class IncidentPolicy(FrozenModel):
    """When a stopped text also becomes an incident for somebody to look at."""

    enabled: bool = True
    min_risk_score: Annotated[int, Field(ge=0, le=100)] = 60
    always_for: tuple[ThreatCategory, ...] = (ThreatCategory.MALICIOUS_CONTENT,)


class RiskPolicy(FrozenModel):
    block_threshold: Annotated[int, Field(ge=1, le=100)] = 80
    review_threshold: Annotated[int, Field(ge=1, le=100)] = 60

    @model_validator(mode="after")
    def _ordered(self) -> Self:
        if self.review_threshold > self.block_threshold:
            raise ValueError("review_threshold must not exceed block_threshold")
        return self


class FailurePolicy(FrozenModel):
    mandatory_detector: MandatoryFailure = MandatoryFailure.FAIL_CLOSED
    optional_detector: OptionalFailure = OptionalFailure.FLAG


class LimitPolicy(FrozenModel):
    max_prompt_characters: Annotated[int, Field(ge=1, le=200_000)] = 100_000


class LoggingPolicy(FrozenModel):
    store_raw_content: Literal[False] = Field(
        default=False, description="Raw content is never stored. Present to make that explicit."
    )
    retention_days: Annotated[int, Field(ge=1, le=3650)] = 30


Keyword = Annotated[str, Field(min_length=3, max_length=100)]


class PolicyDocument(FrozenModel):
    name: Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9-]{0,59}$")]
    version: Annotated[int, Field(ge=1)] = 1
    description: Annotated[str, Field(max_length=300)] = ""
    mode: PolicyMode = PolicyMode.ENFORCEMENT
    detectors: Annotated[Mapping[str, DetectorPolicy], Field(min_length=1)]
    risk: RiskPolicy = RiskPolicy()
    failure_behavior: FailurePolicy = FailurePolicy()
    restricted_keywords: Annotated[tuple[Keyword, ...], Field(max_length=500)] = ()
    allowed_providers: Annotated[tuple[ProviderKind, ...], Field(min_length=1)] = tuple(
        ProviderKind
    )
    limits: LimitPolicy = LimitPolicy()
    documents: DocumentPolicy = DocumentPolicy()
    tools: ToolsPolicy = ToolsPolicy()
    incidents: IncidentPolicy = IncidentPolicy()
    logging: LoggingPolicy = LoggingPolicy()

    @property
    def effective_detectors(self) -> dict[str, DetectorPolicy]:
        """Detectors including the defaults for those that were not mentioned."""
        return _implied_detectors() | dict(self.detectors)

    def to_yaml(self) -> str:
        data: dict[str, Any] = self.model_dump(mode="json")
        return yaml.safe_dump(data, sort_keys=False, allow_unicode=True)

    @model_validator(mode="after")
    def _actions_make_sense(self) -> Self:
        if not any(detector.enabled for detector in self.detectors.values()):
            raise ValueError("at least one detector must be enabled")
        if "tool_authorization" in self.detectors and not (
            self.detectors["tool_authorization"].enabled
        ):
            raise ValueError("tool_authorization cannot be switched off; list the tools instead")
        for name, detector in self.detectors.items():
            actions = {detector.action, *detector.type_actions.values()}
            if Decision.SANITIZE in actions and name not in SANITIZABLE:
                raise ValueError(f"{name} findings cannot be sanitized")
            if name in ("secrets", "restricted_terms"):
                strategies = {detector.strategy, *detector.type_strategies.values()}
                if strategies & {RedactionStrategy.PARTIAL_MASK, RedactionStrategy.PSEUDONYMIZE}:
                    raise ValueError(f"{name} must be removed completely")
        if self.restricted_keywords:
            terms = self.detectors.get("restricted_terms")
            if terms is None or not terms.enabled:
                raise ValueError("restricted_keywords need the restricted_terms detector")
        return self


def parse_policy(text: str) -> PolicyDocument:
    if len(text.encode()) > _MAX_FILE_BYTES:
        raise PolicyError(f"policy is larger than {_MAX_FILE_BYTES} bytes")
    try:
        data = yaml.safe_load(text)
    except (yaml.YAMLError, ValueError, RecursionError):
        raise PolicyError("policy is not valid YAML") from None
    return policy_from_data(data)


def policy_from_data(data: object) -> PolicyDocument:
    try:
        return PolicyDocument.model_validate(data)
    except ValidationError as exc:
        problems = "; ".join(
            f"{'.'.join(map(str, error['loc'])) or 'policy'}: {error['msg']}"
            for error in exc.errors()
        )
        raise PolicyError(problems) from None


def load_policy(path: Path) -> PolicyDocument:
    try:
        return parse_policy(path.read_text("utf-8"))
    except (OSError, UnicodeDecodeError) as exc:
        raise PolicyError(f"cannot read {path.name}") from exc
