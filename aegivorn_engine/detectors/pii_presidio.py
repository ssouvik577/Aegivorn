"""Names and places through Microsoft Presidio and a local spaCy model.

Optional: needs ``presidio-analyzer`` and a spaCy model, which are imported only
when this recognizer is created. If they are missing, creation fails and the PII
detector is reported as unavailable. It never falls back to patterns silently.
"""

from __future__ import annotations

from collections.abc import Iterable
from importlib import import_module
from typing import Any, Self

from aegivorn_engine.core.exceptions import EngineError
from aegivorn_engine.detectors.pii import Entity

# Presidio also has recognizers for formatted identifiers. Those are left to
# PatternRecognizer, so that each entity has one definition and one confidence.
_ENTITIES = {"PERSON": "PERSON", "LOCATION": "LOCATION"}
_MAX_CHARACTERS = 100_000


class PresidioRecognizer:
    def __init__(self, analyzer: Any, *, version: str, min_score: float = 0.5) -> None:
        self._analyzer = analyzer
        self._min_score = min_score
        self.version = version

    @classmethod
    def load(cls, model: str = "en_core_web_sm") -> Self:
        analyzer_module = import_module("presidio_analyzer")
        nlp_module = import_module("presidio_analyzer.nlp_engine")
        spacy = import_module("spacy")
        # Presidio downloads a missing model on its own. Loading it first turns
        # that into an error: nothing may be fetched while serving requests.
        meta = spacy.load(model).meta
        engine = nlp_module.NlpEngineProvider(
            nlp_configuration={
                "nlp_engine_name": "spacy",
                "models": [{"lang_code": "en", "model_name": model}],
            }
        ).create_engine()
        analyzer = analyzer_module.AnalyzerEngine(nlp_engine=engine, supported_languages=["en"])
        return cls(analyzer, version=f"presidio-{model}-{meta['version']}")

    def recognize(self, text: str) -> Iterable[Entity]:
        if len(text) > _MAX_CHARACTERS:
            raise EngineError("text is too long for entity recognition")
        results = self._analyzer.analyze(
            text=text, language="en", entities=sorted(_ENTITIES), score_threshold=self._min_score
        )
        for result in results:
            yield Entity(
                type=_ENTITIES[result.entity_type],
                start=result.start,
                end=result.end,
                confidence=min(1.0, float(result.score)),
                reason="Recognized by the language model.",
            )
