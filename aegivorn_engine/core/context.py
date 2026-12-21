"""Input to a scan."""

from __future__ import annotations

from collections.abc import Mapping
from itertools import pairwise
from typing import Annotated, Self

from pydantic import Field, JsonValue, model_validator

from aegivorn_engine.core.schemas import (
    ContentSource,
    FrozenModel,
    MessageRole,
    ScanType,
    Sensitivity,
    Span,
)
from aegivorn_engine.protected import ProtectedText
from aegivorn_engine.rules.loader import CustomRule
from aegivorn_engine.scanners.facts import DocumentFacts
from aegivorn_engine.tools.authorizer import ToolFacts


class NormalizedText(FrozenModel):
    """Normalized text plus a map back to the original.

    ``offsets[i]`` is the original index of normalized character ``i``; a final
    sentinel holds the original length. It allows detectors to match against
    normalized text while still reporting spans into the original.
    """

    text: str
    offsets: tuple[int, ...]

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if len(self.offsets) != len(self.text) + 1:
            raise ValueError("offsets must have one entry per character plus a sentinel")
        if any(a > b for a, b in pairwise(self.offsets)):
            raise ValueError("offsets must be non-decreasing")
        return self

    @classmethod
    def identity(cls, text: str) -> Self:
        return cls(text=text, offsets=tuple(range(len(text) + 1)))

    def to_original(self, segment: int, start: int, end: int) -> Span:
        """Translate a half-open range of normalized text into an original span."""
        if not 0 <= start < end <= len(self.text):
            raise ValueError("range is outside the normalized text")
        # One original character may expand to several normalized ones, so make
        # sure the span always covers the last matched character in full.
        original_end = max(self.offsets[end], self.offsets[end - 1] + 1)
        return Span(segment=segment, start=self.offsets[start], end=original_end)


class DecodedFragment(FrozenModel):
    """Readable text that was found encoded inside a segment."""

    text: str
    encoding: str
    span: Span = Field(description="Where the encoded form sits in the original text.")


class ContentSegment(FrozenModel):
    """One message, chunk or document section. ``text`` is never modified."""

    text: str
    source: ContentSource
    role: MessageRole | None = None
    normalized: NormalizedText | None = None
    decoded: tuple[DecodedFragment, ...] = ()
    decoding_truncated: bool = False

    @property
    def trusted(self) -> bool:
        """Only application-authored content is trusted.

        The role label alone proves nothing: a caller can write "system" on
        anything, so trust derives from the source the gateway assigned.
        """
        return self.source is ContentSource.APPLICATION


class ScanContext(FrozenModel):
    request_id: Annotated[str, Field(min_length=1, max_length=128)]
    organization_id: str | None = None
    project_id: str | None = None
    scan_type: ScanType
    segments: Annotated[tuple[ContentSegment, ...], Field(min_length=1)]
    sensitivity: Sensitivity = Sensitivity.STANDARD
    restricted_keywords: tuple[str, ...] = Field(
        default=(), description="Terms the policy does not allow to pass."
    )
    custom_rules: tuple[CustomRule, ...] = ()
    protected: tuple[ProtectedText, ...] = Field(default=(), repr=False)
    tool: ToolFacts | None = Field(
        default=None, description="Result of tool authorization. Set for tool calls only."
    )
    document: DocumentFacts | None = Field(
        default=None, description="Results of file checks. Set for documents only."
    )
    metadata: Mapping[str, JsonValue] = Field(default_factory=dict)

    @property
    def total_characters(self) -> int:
        return sum(len(segment.text) for segment in self.segments)
