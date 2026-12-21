"""Assembles a ready-to-use engine from configuration."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Self

from pydantic import Field

from aegivorn_engine.classifiers.onnx import load_classifier, load_thresholds
from aegivorn_engine.classifiers.rule_based import RuleClassifier
from aegivorn_engine.core.context import ScanContext
from aegivorn_engine.core.exceptions import EngineError
from aegivorn_engine.core.execution import DetectorExecutor
from aegivorn_engine.core.interfaces import PolicyEvaluator
from aegivorn_engine.core.pipeline import PipelineLimits, SecurityPipeline
from aegivorn_engine.core.registry import DetectorRegistry
from aegivorn_engine.core.schemas import FrozenModel, ScanResult
from aegivorn_engine.detectors.custom_rules import CustomRuleDetector
from aegivorn_engine.detectors.documents import (
    DocumentMalwareDetector,
    DocumentStructureDetector,
)
from aegivorn_engine.detectors.jailbreak import JailbreakDetector
from aegivorn_engine.detectors.obfuscation import ObfuscationDetector
from aegivorn_engine.detectors.pii import EntityRecognizer, PatternRecognizer, PiiDetector
from aegivorn_engine.detectors.pii_presidio import PresidioRecognizer
from aegivorn_engine.detectors.prompt_injection import PromptInjectionDetector
from aegivorn_engine.detectors.protected_content import ProtectedContentDetector
from aegivorn_engine.detectors.restricted_terms import RestrictedTermDetector
from aegivorn_engine.detectors.secrets import SecretDetector
from aegivorn_engine.detectors.tools import ToolAuthorizationDetector
from aegivorn_engine.risk.scorer import RiskConfig, WeightedRiskScorer
from aegivorn_engine.rules.loader import load_rules
from aegivorn_engine.sanitizers.normalizer import NormalizerConfig, TextNormalizer
from aegivorn_engine.sanitizers.redactor import RedactingSanitizer

logger = logging.getLogger("aegivorn.engine")


class InjectionMode(StrEnum):
    RULES = "rules"
    MODEL = "model"
    HYBRID = "hybrid"


class PiiMode(StrEnum):
    """PATTERNS finds identifiers with a format; PRESIDIO adds names and places."""

    PATTERNS = "patterns"
    PRESIDIO = "presidio"


class EngineConfig(FrozenModel):
    rules_dir: Path
    injection_mode: InjectionMode = InjectionMode.RULES
    pii_mode: PiiMode = PiiMode.PATTERNS
    model_config_path: Path | None = None
    models_dir: Path | None = None
    use_gpu: bool = False
    spacy_model: str = "en_core_web_sm"
    max_workers: Annotated[int, Field(ge=1, le=64)] = 4
    max_pending: Annotated[int, Field(ge=0, le=1024)] = 64
    limits: PipelineLimits = PipelineLimits()
    normalizer: NormalizerConfig = NormalizerConfig()
    risk: RiskConfig = RiskConfig()


@dataclass(frozen=True, slots=True)
class Engine:
    config: EngineConfig
    registry: DetectorRegistry
    executor: DetectorExecutor
    pipeline: SecurityPipeline

    @classmethod
    def build(
        cls,
        config: EngineConfig,
        *,
        pseudonym_key: bytes | None = None,
        fingerprint_key: bytes = b"",
    ) -> Self:
        """``fingerprint_key`` is the one that protected texts were hashed with."""
        registry = build_registry(config, fingerprint_key)
        executor = DetectorExecutor(
            registry, max_workers=config.max_workers, max_pending=config.max_pending
        )
        pipeline = SecurityPipeline(
            executor=executor,
            normalizer=TextNormalizer(config.normalizer),
            scorer=WeightedRiskScorer(config.risk),
            sanitizer=RedactingSanitizer(pseudonym_key=pseudonym_key),
            limits=config.limits,
        )
        return cls(config, registry, executor, pipeline)

    def scan(self, context: ScanContext, policy: PolicyEvaluator) -> ScanResult:
        return self.pipeline.scan(context, policy)

    def warm_up(self) -> dict[str, str | None]:
        """Build every detector now. Returns the error code of each that failed."""
        outcome: dict[str, str | None] = {}
        for name in sorted(self.registry.names()):
            try:
                self.registry.get(name)
                outcome[name] = None
            except EngineError as exc:
                outcome[name] = exc.code
                cause = type(exc.__cause__).__name__ if exc.__cause__ else None
                logger.error("detector unavailable", extra={"detector": name, "cause": cause})
        return outcome

    def close(self) -> None:
        self.executor.close()


def build_registry(config: EngineConfig, fingerprint_key: bytes = b"") -> DetectorRegistry:
    rules = config.rules_dir

    def injection() -> PromptInjectionDetector:
        mode = config.injection_mode
        classifier = model = hybrid = None
        if mode is not InjectionMode.MODEL:
            classifier = RuleClassifier(load_rules(rules / "prompt_injection.yaml"))
        if mode is not InjectionMode.RULES:
            if config.model_config_path is None or config.models_dir is None:
                raise EngineError("the selected mode needs a model")
            model = load_classifier(
                config.model_config_path, config.models_dir, use_gpu=config.use_gpu
            )
            model.warm_up()
            hybrid = load_thresholds(config.model_config_path)
        return PromptInjectionDetector(rules=classifier, model=model, hybrid=hybrid)

    def pii() -> PiiDetector:
        recognizers: list[EntityRecognizer] = [PatternRecognizer()]
        if config.pii_mode is PiiMode.PRESIDIO:
            recognizers.append(PresidioRecognizer.load(config.spacy_model))
        return PiiDetector(recognizers)

    registry = DetectorRegistry()
    registry.register("obfuscation", ObfuscationDetector)
    registry.register("prompt_injection", injection)
    registry.register(
        "jailbreak", lambda: JailbreakDetector(RuleClassifier(load_rules(rules / "jailbreak.yaml")))
    )
    registry.register("pii", pii)
    registry.register("custom_rules", CustomRuleDetector)
    registry.register("protected_content", lambda: ProtectedContentDetector(fingerprint_key))
    registry.register("tool_authorization", ToolAuthorizationDetector)
    registry.register("document_malware", DocumentMalwareDetector)
    registry.register("document_structure", DocumentStructureDetector)
    registry.register("restricted_terms", RestrictedTermDetector)
    registry.register("secrets", lambda: SecretDetector(load_rules(rules / "secrets.yaml")))
    return registry
