"""Which tools an AI agent may use, and how."""

from __future__ import annotations

from collections.abc import Mapping
from enum import StrEnum
from typing import Annotated, Any

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError
from pydantic import BeforeValidator, Field, field_validator

from aegivorn_engine.core.schemas import Decision, FrozenModel
from aegivorn_engine.rules.safety import UnsafePatternError, compile_safely

_MAX_SCHEMA_DEPTH = 20
_MAX_SCHEMA_NODES = 2000
_PERMITTED = (Decision.ALLOW, Decision.REQUIRE_APPROVAL, Decision.BLOCK)


class Operation(StrEnum):
    """Whether a tool only looks, or changes something."""

    READ = "read"
    WRITE = "write"


def _tool_decision(value: object) -> object:
    decision = Decision(str(value).upper())
    if decision not in _PERMITTED:
        raise ValueError("must be allow, require_approval or block")
    return decision


ToolDecision = Annotated[Decision, BeforeValidator(_tool_decision)]
ToolName = Annotated[str, Field(pattern=r"^[A-Za-z0-9_.:/-]{1,100}$")]
Host = Annotated[str, Field(pattern=r"^(?:\*\.)?[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63}){0,8}$")]


class ToolRule(FrozenModel):
    """Conditions for one tool. Without a decision, reading is allowed and writing is held."""

    operation: Operation = Operation.WRITE
    decision: ToolDecision | None = None
    arguments: dict[str, Any] | None = Field(
        default=None, description="JSON Schema that the arguments must satisfy."
    )
    allowed_hosts: tuple[Host, ...] | None = Field(
        default=None,
        description="Hosts that addresses in the arguments may name; *.x for all below x.",
    )
    required_scopes: tuple[str, ...] = ()
    max_calls: Annotated[int, Field(ge=1, le=10_000)] | None = Field(
        default=None, description="Most calls within one session."
    )

    @property
    def effective_decision(self) -> Decision:
        if self.decision is not None:
            return self.decision
        reading = self.operation is Operation.READ
        return Decision.ALLOW if reading else Decision.REQUIRE_APPROVAL

    @field_validator("arguments")
    @classmethod
    def _safe_schema(cls, schema: dict[str, Any] | None) -> dict[str, Any] | None:
        if schema is not None:
            _check_schema(schema)
        return schema


class ToolsPolicy(FrozenModel):
    unknown_tools: ToolDecision = Field(
        default=Decision.BLOCK, description="What happens to tools that are not listed."
    )
    tools: Annotated[Mapping[ToolName, ToolRule], Field(max_length=500)] = {}


def _check_schema(schema: dict[str, Any]) -> None:
    """Refuse schemas that are invalid or could make validation slow.

    Patterns in a schema run against what a model wrote, so they need the same
    care as detection rules. References could loop or point outside.
    """
    pending: list[tuple[Any, int]] = [(schema, 0)]
    count = 0
    while pending:
        node, depth = pending.pop()
        count += 1
        if depth > _MAX_SCHEMA_DEPTH or count > _MAX_SCHEMA_NODES:
            raise ValueError("the schema is too large or too deeply nested")
        if isinstance(node, list):
            pending += [(item, depth + 1) for item in node]
        elif isinstance(node, dict):
            if any(key in node for key in ("$ref", "$dynamicRef", "$recursiveRef")):
                raise ValueError("references are not supported in schemas")
            patterns = [node["pattern"]] if isinstance(node.get("pattern"), str) else []
            if isinstance(node.get("patternProperties"), dict):
                patterns += list(node["patternProperties"])
            for pattern in patterns:
                try:
                    compile_safely(pattern, allow_empty=True)
                except UnsafePatternError as exc:
                    raise ValueError(f"unsafe pattern in the schema: {exc}") from None
            pending += [(item, depth + 1) for item in node.values()]
    try:
        Draft202012Validator.check_schema(schema)
    except SchemaError as exc:
        raise ValueError(f"not a valid JSON Schema: {exc.message[:200]}") from None
