"""Text normalization, so that detectors need not know every way to disguise a word.

The result is only ever *read* by detectors. The original is untouched, and each
normalized character remembers where it came from.
"""

from __future__ import annotations

import html
import re
from typing import Annotated

from pydantic import Field

from aegivorn_engine.core.context import (
    ContentSegment,
    DecodedFragment,
    NormalizedText,
    ScanContext,
)
from aegivorn_engine.core.interfaces import Normalizer
from aegivorn_engine.core.schemas import FrozenModel, Span
from aegivorn_engine.sanitizers import characters, decoding

_ENTITY = re.compile(r"&(?:#[0-9]{1,7}|#[xX][0-9a-fA-F]{1,6}|[A-Za-z][A-Za-z0-9]{1,30});")
_CONTROL = re.compile(r"[\x00-\x08\x0e-\x1b\x7f]")
_LINE_BREAKS = frozenset("\n\r\v\f\x1c\x1d\x1e\x85\u2028\u2029")


class NormalizerConfig(FrozenModel):
    max_entity_depth: Annotated[int, Field(ge=0, le=5)] = 2
    max_decoding_depth: Annotated[int, Field(ge=0, le=5)] = 2
    max_fragments: Annotated[int, Field(ge=0, le=1000)] = 64
    max_decoded_characters: Annotated[int, Field(ge=0)] = 50_000


class TextNormalizer(Normalizer):
    """Applies, in order:

    1. HTML entity decoding, to a limited depth
    2. removal of invisible characters; hidden "tag" characters become readable
    3. compatibility forms (full-width, ligatures, styled letters) and Latin accents
    4. look-alike Cyrillic and Greek letters, only where the text is Latin
    5. whitespace: any run becomes one space, or one line feed if it had a break

    Encoded passages are decoded separately and attached as fragments.
    """

    def __init__(self, config: NormalizerConfig | None = None) -> None:
        self._config = config or NormalizerConfig()

    def normalize(self, context: ScanContext) -> ScanContext:
        segments = tuple(
            self._normalize_segment(index, segment)
            for index, segment in enumerate(context.segments)
        )
        return context.model_copy(update={"segments": segments})

    def _normalize_segment(self, index: int, segment: ContentSegment) -> ContentSegment:
        normalized = self.normalize_text(segment.text)
        fragments, truncated = self._decode(index, normalized)
        fragments += tuple(
            DecodedFragment(
                text=self.normalize_text(readable).text,
                encoding=encoding,
                span=Span(segment=index, start=0, end=len(segment.text)),
            )
            for encoding, readable in decoding.find_disguised(segment.text)
        )
        return segment.model_copy(
            update={
                "normalized": normalized,
                "decoded": fragments,
                "decoding_truncated": truncated,
            }
        )

    def normalize_text(self, text: str) -> NormalizedText:
        chars, offsets = text, list(range(len(text)))
        for _ in range(self._config.max_entity_depth):
            chars, offsets, changed = _decode_entities(chars, offsets)
            if not changed:
                break
        if not _is_plain(chars):
            chars, offsets = _simplify_unicode(chars, offsets)
        chars, offsets = _collapse_whitespace(chars, offsets)
        return NormalizedText(text=chars, offsets=(*offsets, len(text)))

    def _decode(
        self, index: int, normalized: NormalizedText
    ) -> tuple[tuple[DecodedFragment, ...], bool]:
        """Decode encoded passages, then passages encoded inside those."""
        fragments: list[DecodedFragment] = []
        budget = self._config.max_decoded_characters
        pending: list[tuple[str, Span | None]] = [(normalized.text, None)]
        for _ in range(self._config.max_decoding_depth):
            found: list[tuple[str, Span | None]] = []
            for text, outer in pending:
                for passage in decoding.find_encoded(text):
                    readable = self.normalize_text(passage.text).text
                    budget -= len(readable)
                    if len(fragments) >= self._config.max_fragments or budget < 0:
                        return tuple(fragments), True
                    span = outer or normalized.to_original(index, passage.start, passage.end)
                    fragments.append(
                        DecodedFragment(text=readable, encoding=passage.encoding, span=span)
                    )
                    found.append((readable, span))
            if not found:
                break
            pending = found
        return tuple(fragments), False


def _decode_entities(text: str, offsets: list[int]) -> tuple[str, list[int], bool]:
    if "&" not in text:
        return text, offsets, False
    parts: list[str] = []
    mapped: list[int] = []
    position = 0
    for match in _ENTITY.finditer(text):
        decoded = html.unescape(match[0])
        if decoded == match[0]:
            continue
        parts += (text[position : match.start()], decoded)
        mapped += offsets[position : match.start()]
        mapped += [offsets[match.start()]] * len(decoded)
        position = match.end()
    if not parts:
        return text, offsets, False
    parts.append(text[position:])
    mapped += offsets[position:]
    return "".join(parts), mapped, True


def _simplify_unicode(text: str, offsets: list[int]) -> tuple[str, list[int]]:
    latin_text = characters.is_mostly_latin(text)
    parts: list[str] = []
    mapped: list[int] = []
    for start, end in _words(text):
        word = text[start:end]
        if _is_plain(word):
            parts.append(word)
            mapped += offsets[start:end]
            continue
        fold = latin_text or characters.mixes_scripts(word)
        for index in range(start, end):
            simplified = characters.simplify(text[index], fold_lookalikes=fold)
            parts.append(simplified)
            mapped += [offsets[index]] * len(simplified)
    return "".join(parts), mapped


def _is_plain(text: str) -> bool:
    """ASCII without control characters: nothing to simplify."""
    return text.isascii() and _CONTROL.search(text) is None


def _words(text: str) -> list[tuple[int, int]]:
    """Cover the text with alternating runs of non-space and space."""
    return [match.span() for match in re.finditer(r"\s+|\S+", text)]


def _collapse_whitespace(text: str, offsets: list[int]) -> tuple[str, list[int]]:
    parts: list[str] = []
    mapped: list[int] = []
    position = 0
    for match in re.finditer(r"\s+", text):
        run = match[0]
        replacement = "\n" if not _LINE_BREAKS.isdisjoint(run) else " "
        if run == replacement:
            continue
        parts += (text[position : match.start()], replacement)
        mapped += offsets[position : match.start()]
        mapped.append(offsets[match.start()])
        position = match.end()
    parts.append(text[position:])
    mapped += offsets[position:]
    return "".join(parts), mapped
