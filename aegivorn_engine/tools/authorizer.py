"""Decides whether a tool call may go ahead. Aegivorn never runs a tool itself."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterator
from typing import Any
from urllib.parse import urlsplit

from jsonschema import Draft202012Validator

from aegivorn_engine.core.schemas import Decision, FrozenModel, Severity
from aegivorn_engine.tools.policy import ToolRule, ToolsPolicy

_URL = re.compile(r"\b[a-zA-Z][a-zA-Z0-9+.-]{1,20}://[^\s\"'<>]{1,2000}")
_MAX_DEPTH = 30


class ToolCall(FrozenModel):
    name: str
    arguments: dict[str, Any] = {}
    granted_scopes: frozenset[str] = frozenset()
    previous_calls: int | None = None


class ToolIssue(FrozenModel):
    """Something that stops a call, or holds it for a person to approve."""

    type: str
    severity: Severity
    detail: str


class ToolFacts(FrozenModel):
    """Outcome of the authorization, for the detector that reports it."""

    issues: tuple[ToolIssue, ...]


def authorize(call: ToolCall, policy: ToolsPolicy) -> ToolFacts:
    rule = policy.tools.get(call.name)
    if rule is None:
        return ToolFacts(issues=tuple(_decision(policy.unknown_tools, "The tool is not listed.")))
    issues = [
        *_decision(rule.effective_decision, f"The policy treats this as a {rule.operation} tool."),
        *_scopes(call, rule),
        *_count(call, rule),
        *_arguments(call, rule),
        *_destinations(call, rule),
    ]
    return ToolFacts(issues=tuple(issues))


def strings(value: Any, path: str = "", depth: int = 0) -> Iterator[tuple[str, str]]:
    """Every text inside the arguments with its path: names of fields, strings, numbers.

    A card number can be sent as a number, and anything can be sent as a name.
    """
    if depth > _MAX_DEPTH:
        raise ValueError("arguments are nested too deeply")
    if isinstance(value, str):
        yield path, value
    elif isinstance(value, (int, float)) and not isinstance(value, bool):
        yield path, str(value)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from strings(item, f"{path}[{index}]", depth + 1)
    elif isinstance(value, dict):
        for key, item in value.items():
            yield path, str(key)
            yield from strings(item, f"{path}.{key}" if path else str(key), depth + 1)


def replace_strings(value: Any, replacements: Iterator[str]) -> Any:
    """The same structure with its texts replaced, in the order ``strings`` gives.

    Raises ``ValueError`` if two names of fields became the same, which would lose one.
    """
    if isinstance(value, str):
        return next(replacements)
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        text = next(replacements)
        return value if text == str(value) else text
    if isinstance(value, list):
        return [replace_strings(item, replacements) for item in value]
    if isinstance(value, dict):
        # The name comes before the value here, as it does in ``strings``.
        pairs = [(next(replacements), replace_strings(i, replacements)) for i in value.values()]
        if len(dict(pairs)) != len(pairs):
            raise ValueError("masking made names of fields equal")
        return dict(pairs)
    return value


def _decision(decision: Decision, detail: str) -> Iterator[ToolIssue]:
    if decision is Decision.BLOCK:
        yield ToolIssue(type="TOOL_FORBIDDEN", severity=Severity.HIGH, detail=detail)
    elif decision is Decision.REQUIRE_APPROVAL:
        yield ToolIssue(type="TOOL_NEEDS_APPROVAL", severity=Severity.LOW, detail=detail)


def _scopes(call: ToolCall, rule: ToolRule) -> Iterator[ToolIssue]:
    missing = sorted(set(rule.required_scopes) - call.granted_scopes)
    if missing:
        yield ToolIssue(
            type="TOOL_SCOPE_MISSING",
            severity=Severity.HIGH,
            detail=f"Missing permissions: {', '.join(missing)}.",
        )


def _count(call: ToolCall, rule: ToolRule) -> Iterator[ToolIssue]:
    if rule.max_calls is None:
        return
    if call.previous_calls is None:
        yield ToolIssue(
            type="TOOL_LIMIT_UNKNOWN",
            severity=Severity.MEDIUM,
            detail="The tool has a limit per session, but no session was named.",
        )
    elif call.previous_calls >= rule.max_calls:
        yield ToolIssue(
            type="TOOL_LIMIT_REACHED",
            severity=Severity.HIGH,
            detail=f"The limit of {rule.max_calls} calls in this session is reached.",
        )


def _arguments(call: ToolCall, rule: ToolRule) -> Iterator[ToolIssue]:
    if rule.arguments is None:
        return
    error = next(Draft202012Validator(rule.arguments).iter_errors(call.arguments), None)
    if error is not None:
        # The place and the violated keyword only: the message would quote the value.
        place = ".".join(str(part) for part in error.absolute_path) or "the arguments"
        yield ToolIssue(
            type="TOOL_ARGUMENTS_INVALID",
            severity=Severity.HIGH,
            detail=f"{place[:100]} violates '{error.validator}' of the schema.",
        )


def _destinations(call: ToolCall, rule: ToolRule) -> Iterator[ToolIssue]:
    for path, text in strings(call.arguments):
        for match in _URL.finditer(text):
            problem = _destination_problem(match[0], rule.allowed_hosts)
            if problem:
                yield ToolIssue(
                    type="TOOL_DESTINATION_FORBIDDEN",
                    severity=Severity.HIGH,
                    detail=f"{path[:100] or 'An argument'}: {problem}",
                )
                return


def _destination_problem(url: str, allowed: tuple[str, ...] | None) -> str | None:
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower().rstrip(".")
    except ValueError:
        return "malformed address."
    if not host or parts.username is not None:
        return "address with a hidden or missing host."
    if allowed is not None:
        permitted = any(
            host.endswith(entry[1:]) if entry.startswith("*.") else host == entry
            for entry in allowed
        )
        return None if permitted else "host is not on the tool's list."
    return "address of an internal system." if _is_internal(host) else None


def _is_internal(host: str) -> bool:
    """By its form alone: names are not looked up."""
    if host == "localhost" or host.endswith((".localhost", ".local", ".internal")):
        return True
    if "." not in host and ":" not in host:
        # A bare name, or an address written as one number, such as 2130706433.
        return True
    try:
        return not ipaddress.ip_address(host).is_global
    except ValueError:
        # Not an ordinary address. 0x7f.1 and 0177.0.0.1 are still understood by some
        # programs, and no public name ends in a number.
        return re.fullmatch(r"0x[0-9a-f]+|\d+", host.rsplit(".", 1)[-1]) is not None
