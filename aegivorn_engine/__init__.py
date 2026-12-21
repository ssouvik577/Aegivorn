"""Aegivorn security engine.

Framework-independent: importing this package must never require Django, a
database or a network connection. ``tests/engine/test_independence.py`` enforces
that.
"""

from aegivorn_engine.core.context import ContentSegment, NormalizedText, ScanContext
from aegivorn_engine.core.exceptions import EngineError, InputValidationError, PipelineStageError
from aegivorn_engine.core.execution import DetectorExecutor
from aegivorn_engine.core.interfaces import (
    BaseDetector,
    DetectorPlan,
    Normalizer,
    PolicyEvaluator,
    RiskScorer,
    Sanitizer,
)
from aegivorn_engine.core.pipeline import PipelineLimits, SecurityPipeline
from aegivorn_engine.core.registry import DetectorRegistry
from aegivorn_engine.core.schemas import (
    ContentSource,
    Decision,
    DetectorStatus,
    Finding,
    MessageRole,
    RiskLevel,
    ScanResult,
    ScanType,
    Severity,
    Span,
    ThreatCategory,
)

__all__ = [
    "BaseDetector",
    "ContentSegment",
    "ContentSource",
    "Decision",
    "DetectorExecutor",
    "DetectorPlan",
    "DetectorRegistry",
    "DetectorStatus",
    "EngineError",
    "Finding",
    "InputValidationError",
    "MessageRole",
    "NormalizedText",
    "Normalizer",
    "PipelineLimits",
    "PipelineStageError",
    "PolicyEvaluator",
    "RiskLevel",
    "RiskScorer",
    "Sanitizer",
    "ScanContext",
    "ScanResult",
    "ScanType",
    "SecurityPipeline",
    "Severity",
    "Span",
    "ThreatCategory",
]
