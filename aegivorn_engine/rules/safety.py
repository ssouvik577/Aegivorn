"""Rejects regular expressions that could take excessive time.

Python's ``re`` backtracks and holds the interpreter lock while it does, so a slow
pattern cannot be timed out from another thread: it would freeze the process. The
only defence is never to run one. This module computes an upper bound for the
number of ways a pattern can match from one position and refuses high ones.

Write bounded repeats (``{0,40}`` rather than ``*``) and make inner repeats
possessive (``\\w{1,20}+``), which forbids backtracking into them.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from re import _constants as op  # type: ignore[attr-defined]
from re import _parser as parser  # type: ignore[attr-defined]
from typing import Any

from aegivorn_engine.core.exceptions import EngineError

MAX_PATTERN_LENGTH = 4000
MAX_REPEAT = 8000
MAX_PATHS = 10_000


class UnsafePatternError(EngineError):
    """A pattern is invalid or could be too slow."""

    code = "unsafe_pattern"


def compile_safely(
    pattern: str, flags: re.RegexFlag = re.NOFLAG, *, allow_empty: bool = False
) -> re.Pattern[str]:
    if len(pattern) > MAX_PATTERN_LENGTH:
        raise UnsafePatternError(f"Pattern is longer than {MAX_PATTERN_LENGTH} characters")
    try:
        compiled = re.compile(pattern, flags)
        tree = parser.parse(pattern, flags)
    except (re.error, OverflowError, RecursionError) as exc:
        raise UnsafePatternError(f"Invalid pattern: {exc}") from None
    paths = _sequence(tree)
    if paths > MAX_PATHS:
        raise UnsafePatternError(
            f"Pattern can match in up to {paths} ways from one position; the limit is {MAX_PATHS}"
        )
    if not allow_empty and compiled.match(""):
        raise UnsafePatternError("Pattern matches empty text")
    return compiled


def _sequence(items: Iterable[Any]) -> int:
    total = 1
    for item in items:
        total = min(total * _node(item), 10**12)
    return total


def _node(item: tuple[Any, Any]) -> int:
    kind, value = item
    if kind in (op.MAX_REPEAT, op.MIN_REPEAT, op.POSSESSIVE_REPEAT):
        low, high, body = value
        if high is op.MAXREPEAT or high > MAX_REPEAT:
            raise UnsafePatternError(f"Every repeat needs an upper limit of at most {MAX_REPEAT}")
        low, high = int(low), int(high)
        inner = _sequence(body)
        if kind is op.POSSESSIVE_REPEAT:
            return inner
        if inner == 1:
            return high - low + 1
        total = 0
        for count in range(low, high + 1):
            total += int(inner**count)
            if total > MAX_PATHS:
                return total
        return total
    if kind is op.BRANCH:
        return _branches(value[1])
    if kind is op.SUBPATTERN:
        return _sequence(value[3])
    if kind is op.ATOMIC_GROUP:
        return _sequence(value)
    if kind in (op.ASSERT, op.ASSERT_NOT):
        return _sequence(value[1])
    if kind in (op.GROUPREF, op.GROUPREF_EXISTS, op.GROUPREF_IGNORE):
        raise UnsafePatternError("Backreferences are not allowed")
    return 1


def _branches(alternatives: list[Any]) -> int:
    """Alternatives that start with different letters exclude each other."""
    by_first: dict[str | None, list[Any]] = {}
    for alternative in alternatives:
        items = list(alternative)
        first = chr(items[0][1]).lower() if items and items[0][0] is op.LITERAL else None
        by_first.setdefault(first, []).append(items)
    anywhere = sum(_sequence(items) for items in by_first.pop(None, []))
    return anywhere + max((_same_start(group) for group in by_first.values()), default=0)


def _same_start(group: list[Any]) -> int:
    if all(kind is op.LITERAL for items in group for kind, _ in items):
        # Plain words: at one position only those that are prefixes of each
        # other can match together.
        words = ["".join(chr(value).lower() for _, value in items) for items in group]
        return max(sum(word.startswith(other) for other in words) for word in words)
    return sum(_sequence(items) for items in group)
