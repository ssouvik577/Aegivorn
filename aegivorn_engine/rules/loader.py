"""Versioned detection rules stored as YAML.

Patterns are compiled case-insensitively and in verbose mode: spaces and line
breaks in a pattern are ignored, so write ``\\s`` for a space. They run against
normalized text, where any run of whitespace is a single character.

``definitions`` hold fragments that patterns include as ``{{name}}``.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Annotated, Self

import yaml
from pydantic import Field, PrivateAttr, ValidationError, model_validator

from aegivorn_engine.core.exceptions import EngineError
from aegivorn_engine.core.schemas import (
    FrozenModel,
    ScanType,
    Severity,
    ThreatCategory,
    UnitInterval,
)
from aegivorn_engine.rules.safety import UnsafePatternError, compile_safely

_MAX_FILE_BYTES = 512 * 1024
_INCLUDE = re.compile(r"\{\{(\w+)\}\}")


class RuleError(EngineError):
    """A rule file is missing, malformed or unsafe."""

    code = "invalid_rules"


class Rule(FrozenModel):
    id: Annotated[str, Field(pattern=r"^[A-Z]{2,5}-\d{3}$")]
    name: str
    description: str
    type: Annotated[str, Field(pattern=r"^[A-Z][A-Z0-9_]+$")]
    severity: Severity
    weight: UnitInterval = Field(
        description="How strongly a match suggests the threat. A judgement, not a probability."
    )
    pattern: str
    enabled: bool = True
    scan_types: frozenset[ScanType] = frozenset(ScanType)
    case_sensitive: bool = False
    verbose: bool = Field(default=True, description="Ignore spaces and line breaks in the pattern.")
    min_entropy: float | None = Field(
        default=None, description="Least Shannon entropy, in bits per character, of 'value'."
    )

    _compiled: re.Pattern[str] = PrivateAttr()

    @model_validator(mode="after")
    def _compile(self) -> Self:
        flags = re.VERBOSE if self.verbose else re.NOFLAG
        if not self.case_sensitive:
            flags |= re.IGNORECASE
        try:
            self._compiled = compile_safely(self.pattern, flags)
        except UnsafePatternError as exc:
            raise ValueError(f"{self.id}: {exc}") from None
        if self.min_entropy is not None and "value" not in self._compiled.groupindex:
            raise ValueError(f"{self.id}: min_entropy needs a group named 'value'")
        return self

    @property
    def regex(self) -> re.Pattern[str]:
        return self._compiled


class CustomRule(Rule):
    """A rule of one organization. Each has its own category."""

    category: ThreatCategory


class RuleSet(FrozenModel):
    version: str
    category: ThreatCategory
    rules: tuple[Rule, ...]

    @model_validator(mode="after")
    def _unique(self) -> Self:
        ids = [rule.id for rule in self.rules]
        if len(set(ids)) != len(ids):
            raise ValueError("rule identifiers must be unique")
        return self

    def for_scan(self, scan_type: ScanType) -> tuple[Rule, ...]:
        return tuple(r for r in self.rules if r.enabled and scan_type in r.scan_types)

    @property
    def scan_types(self) -> frozenset[ScanType]:
        return frozenset().union(*(rule.scan_types for rule in self.rules if rule.enabled))


def load_rules(path: Path) -> RuleSet:
    try:
        if path.stat().st_size > _MAX_FILE_BYTES:
            raise RuleError(f"{path.name} is larger than {_MAX_FILE_BYTES} bytes")
        data = yaml.safe_load(path.read_text("utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        raise RuleError(f"Cannot read {path.name}: {type(exc).__name__}") from exc
    if not isinstance(data, dict):
        raise RuleError(f"{path.name} must contain a mapping")
    definitions = data.pop("definitions", {})
    try:
        for rule in data.get("rules", []):
            rule["pattern"] = _INCLUDE.sub(
                lambda match: f"(?:{definitions[match[1]]})", rule["pattern"]
            )
        return RuleSet.model_validate(data)
    except KeyError as exc:
        raise RuleError(f"{path.name}: missing {exc}") from None
    except (ValidationError, TypeError) as exc:
        raise RuleError(f"{path.name}: {exc}") from None
