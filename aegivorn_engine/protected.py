"""Finds passages of texts that must not leave, such as a system prompt.

A protected text is kept only as keyed hashes of every run of eight words. The
same is done with the text to inspect, so a copied passage shows up as hashes in
common, whatever its punctuation, case or line breaks. Reworded or translated
passages share no run of words and are not found.
"""

from __future__ import annotations

import re
from collections.abc import Iterator, Sequence
from enum import StrEnum
from hashlib import blake2b
from typing import Annotated

from pydantic import Field

from aegivorn_engine.core.evidence import describe
from aegivorn_engine.core.schemas import FrozenModel, ScanType, Severity

SHINGLE_WORDS = 8
_HASH_BYTES = 8
# A short run can be an everyday phrase, such as "you are a helpful assistant that".
_CERTAIN_WORDS = 12
_WORD = re.compile(r"\w{1,100}")


class Classification(StrEnum):
    INTERNAL = "INTERNAL"
    CONFIDENTIAL = "CONFIDENTIAL"
    RESTRICTED = "RESTRICTED"


_SEVERITY = {
    Classification.INTERNAL: Severity.MEDIUM,
    Classification.CONFIDENTIAL: Severity.HIGH,
    Classification.RESTRICTED: Severity.CRITICAL,
}


class ProtectedText(FrozenModel):
    name: str
    classification: Classification = Classification.CONFIDENTIAL
    scan_types: frozenset[ScanType] = frozenset({ScanType.MODEL_OUTPUT, ScanType.TOOL_CALL})
    fingerprints: Annotated[frozenset[bytes], Field(min_length=1, repr=False)]


def _words(text: str) -> list[re.Match[str]]:
    return list(_WORD.finditer(text))


def _shingles(words: Sequence[re.Match[str]], key: bytes) -> Iterator[bytes]:
    plain = [word[0].casefold() for word in words]
    for start in range(len(plain) - SHINGLE_WORDS + 1):
        run = " ".join(plain[start : start + SHINGLE_WORDS]).encode("utf-8", "surrogatepass")
        yield blake2b(run, digest_size=_HASH_BYTES, key=key).digest()


def fingerprints(normalized_text: str, key: bytes) -> frozenset[bytes]:
    """Empty for texts of fewer than eight words, which cannot be protected this way."""
    return frozenset(_shingles(_words(normalized_text), key))


def _runs(matches: Sequence[bool]) -> Iterator[tuple[int, int]]:
    """First and last index of each run of matching shingles."""
    start = None
    for index, matched in enumerate([*matches, False]):
        if matched and start is None:
            start = index
        elif not matched and start is not None:
            yield start, index - 1
            start = None


class Passage(FrozenModel):
    """A copied passage, as a range of characters."""

    text: ProtectedText
    start: int
    end: int
    words: int

    @property
    def confidence(self) -> float:
        return 0.95 if self.words >= _CERTAIN_WORDS else 0.6

    @property
    def type(self) -> str:
        return f"PROTECTED_{self.text.classification.value}"

    @property
    def severity(self) -> Severity:
        return _SEVERITY[self.text.classification]

    @property
    def evidence(self) -> str:
        return describe(self.type, self.end - self.start)


def passages(text: str, protected: Sequence[ProtectedText], key: bytes) -> Iterator[Passage]:
    words = _words(text)
    hashes = list(_shingles(words, key))
    for candidate in protected:
        for first, last in _runs([value in candidate.fingerprints for value in hashes]):
            end = last + SHINGLE_WORDS - 1
            yield Passage(
                text=candidate,
                start=words[first].start(),
                end=words[end].end(),
                words=end - first + 1,
            )
