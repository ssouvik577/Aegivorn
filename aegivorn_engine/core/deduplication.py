"""Merges findings that describe the same thing. Runs in O(n log n)."""

from __future__ import annotations

from bisect import bisect_left
from collections import defaultdict
from collections.abc import Iterable

from aegivorn_engine.core.schemas import Finding, Span


def _strength(finding: Finding) -> tuple[int, float, str, str]:
    return (
        -finding.severity.rank,
        -finding.confidence,
        finding.detector,
        finding.rule_id or "",
    )


def deduplicate(findings: Iterable[Finding]) -> tuple[Finding, ...]:
    """Collapse findings of equal category and type whose spans overlap.

    The strongest finding survives with its own confidence, its span widened to
    cover what it absorbed, and the other detectors listed in
    ``corroborated_by``. Confidence is deliberately not increased: detectors
    looking at the same text are correlated, so agreement between them is not
    independent evidence.
    """
    groups: dict[tuple[str, str, int], list[Finding]] = defaultdict(list)
    for finding in findings:
        segment = finding.span.segment if finding.span else -1
        groups[finding.category, finding.type, segment].append(finding)
    merged: list[Finding] = []
    for (_, _, segment), group in groups.items():
        if segment < 0:
            merged.append(_merge(group, None))
        else:
            merged += _merge_overlapping(group)
    return tuple(sorted(merged, key=lambda f: (*_strength(f), _position(f.span))))


def keep_strongest(findings: Iterable[Finding]) -> list[Finding]:
    """Keep one finding per stretch of text, whatever the types.

    For detectors whose types exclude each other: a run of digits is a card number
    or an account number, not both. Certainty counts before severity here. Otherwise a
    vague suspicion of something worse would hide what is known, and then be ignored
    for being vague.
    """
    index = SpanIndex()
    ranked = sorted(findings, key=lambda f: (-f.confidence, *_strength(f), _position(f.span)))
    return [finding for finding in ranked if finding.span is None or index.add(finding.span)]


class SpanIndex:
    """A set of spans that do not overlap, with fast overlap queries."""

    def __init__(self) -> None:
        self._spans: dict[int, list[tuple[int, int]]] = defaultdict(list)

    def overlaps(self, span: Span) -> bool:
        spans = self._spans[span.segment]
        position = bisect_left(spans, (span.start, span.end))
        before = position > 0 and spans[position - 1][1] > span.start
        after = position < len(spans) and spans[position][0] < span.end
        return before or after

    def add(self, span: Span) -> bool:
        """Insert unless it overlaps; report whether it was inserted."""
        if self.overlaps(span):
            return False
        spans = self._spans[span.segment]
        spans.insert(bisect_left(spans, (span.start, span.end)), (span.start, span.end))
        return True


def _position(span: Span | None) -> tuple[int, int, int]:
    return (span.segment, span.start, span.end) if span else (-1, -1, -1)


def _merge_overlapping(group: list[Finding]) -> list[Finding]:
    merged: list[Finding] = []
    run: list[Finding] = []
    end = 0
    for finding in sorted(group, key=lambda f: _position(f.span)):
        assert finding.span is not None  # noqa: S101  # nosec B101 - grouped by segment
        if run and finding.span.start >= end:
            merged.append(_merge(run, end))
            run = []
        end = max(end, finding.span.end) if run else finding.span.end
        run.append(finding)
    merged.append(_merge(run, end))
    return merged


def _merge(run: list[Finding], end: int | None) -> Finding:
    if len(run) == 1:
        return run[0]
    strongest = min(run, key=_strength)
    others = {finding.detector for finding in run}
    others.update(*(finding.corroborated_by for finding in run))
    span = run[0].span
    if span is not None and end is not None:
        span = Span(segment=span.segment, start=span.start, end=end)
    return strongest.model_copy(
        update={"span": span, "corroborated_by": tuple(sorted(others - {strongest.detector}))}
    )
