"""The texts a detector should read, each able to trace matches to the original."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass

from aegivorn_engine.core.context import DecodedFragment, NormalizedText, ScanContext
from aegivorn_engine.core.schemas import Span


@dataclass(frozen=True, slots=True)
class TextView:
    """Normalized text of a segment, or text decoded from inside one."""

    segment: int
    normalized: NormalizedText
    fragment: DecodedFragment | None = None

    @property
    def text(self) -> str:
        return self.normalized.text

    def span(self, start: int, end: int) -> Span:
        """Original location of a match. For decoded text that is the whole blob."""
        if self.fragment is not None:
            return self.fragment.span
        return self.normalized.to_original(self.segment, start, end)


def text_views(context: ScanContext, *, include_trusted: bool = True) -> Iterator[TextView]:
    for index, segment in enumerate(context.segments):
        if segment.trusted and not include_trusted:
            continue
        yield TextView(index, segment.normalized or NormalizedText.identity(segment.text))
        for fragment in segment.decoded:
            yield TextView(index, NormalizedText.identity(fragment.text), fragment)
