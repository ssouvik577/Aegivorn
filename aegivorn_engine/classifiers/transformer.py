"""Scores text with a local transformer classifier.

The classifier works on any ``Tokenizer`` and ``Session``; ``classifiers.onnx``
supplies them from files on disk. Long text is cut into overlapping windows and
the highest window score counts. That finds an attack hidden anywhere in a long
text, but each window is another chance of a false alarm, so the false-positive
rate grows with length. Text beyond the window limit is an error, never skipped.
"""

from __future__ import annotations

import math
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Annotated, Protocol, Self

from pydantic import Field, model_validator

from aegivorn_engine.core.exceptions import EngineError
from aegivorn_engine.core.schemas import FrozenModel


class ModelError(EngineError):
    """The model is missing, altered or gave unusable output."""

    code = "model_unavailable"


class TextTooLongError(EngineError):
    code = "text_too_long_for_model"


class Tokenizer(Protocol):
    def encode(self, text: str) -> tuple[Sequence[int], Sequence[tuple[int, int]]]:
        """Token ids without special tokens, and the characters each one covers."""


class Session(Protocol):
    def run(
        self, input_ids: list[list[int]], attention_mask: list[list[int]]
    ) -> Sequence[Sequence[float]]:
        """Logits, one row per input."""


class ClassifierConfig(FrozenModel):
    """Describes one pinned model. Loaded from ``model_configs``."""

    name: str
    revision: str = Field(description="Exact commit of the model repository.")
    labels: Annotated[tuple[str, ...], Field(min_length=2)]
    attack_label: str
    max_tokens: Annotated[int, Field(ge=16)] = 512
    overlap: Annotated[int, Field(ge=0)] = 64
    max_windows: Annotated[int, Field(ge=1)] = 64
    batch_size: Annotated[int, Field(ge=1)] = 8
    start_token: int
    end_token: int
    padding_token: int

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.attack_label not in self.labels:
            raise ValueError("attack_label must be one of labels")
        if self.overlap >= self.max_tokens - 2:
            raise ValueError("overlap must be smaller than a window")
        return self


@dataclass(frozen=True, slots=True)
class ModelScore:
    """Highest attack score and the characters of the window that produced it."""

    score: float
    start: int
    end: int
    windows: int


class TransformerClassifier:
    def __init__(self, config: ClassifierConfig, tokenizer: Tokenizer, session: Session) -> None:
        self.config = config
        self._tokenizer = tokenizer
        self._session = session

    @property
    def version(self) -> str:
        return f"{self.config.name}@{self.config.revision[:12]}"

    def classify(self, text: str) -> ModelScore:
        ids, offsets = self._tokenizer.encode(text)
        if not ids:
            return ModelScore(0.0, 0, 0, 0)
        windows = self._windows(len(ids))
        scores: list[float] = []
        for first in range(0, len(windows), self.config.batch_size):
            batch = windows[first : first + self.config.batch_size]
            scores += self._score([list(ids[start:end]) for start, end in batch])
        best = max(range(len(scores)), key=scores.__getitem__)
        start, end = windows[best]
        return ModelScore(scores[best], offsets[start][0], offsets[end - 1][1], len(windows))

    def warm_up(self) -> None:
        """Run once, so that a broken model is found before a real request."""
        self.classify("warm up")

    def _windows(self, tokens: int) -> list[tuple[int, int]]:
        size = self.config.max_tokens - 2
        step = size - self.config.overlap
        count = 1 + max(0, math.ceil((tokens - size) / step))
        if count > self.config.max_windows:
            raise TextTooLongError(f"text needs {count} windows; limit {self.config.max_windows}")
        return [(i * step, min(i * step + size, tokens)) for i in range(count)]

    def _score(self, batch: list[list[int]]) -> list[float]:
        config = self.config
        rows = [[config.start_token, *ids, config.end_token] for ids in batch]
        width = max(len(row) for row in rows)
        masks = [[1] * len(row) + [0] * (width - len(row)) for row in rows]
        padded = [row + [config.padding_token] * (width - len(row)) for row in rows]
        logits = self._session.run(padded, masks)
        if len(logits) != len(batch):
            raise ModelError("model returned a different number of rows than it was given")
        attack = config.labels.index(config.attack_label)
        return [self._probability(row, attack) for row in logits]

    def _probability(self, logits: Sequence[float], index: int) -> float:
        values = [float(value) for value in logits]
        if len(values) != len(self.config.labels) or not all(map(math.isfinite, values)):
            raise ModelError("model returned unusable scores")
        largest = max(values)
        weights = [math.exp(value - largest) for value in values]
        return weights[index] / sum(weights)
