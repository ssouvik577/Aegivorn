"""The process-wide security engine."""

from __future__ import annotations

import logging
import threading
from collections.abc import Sequence
from uuid import UUID

from django.conf import settings
from django.utils.crypto import salted_hmac

from aegivorn_engine import (
    ContentSegment,
    ContentSource,
    MessageRole,
    ScanContext,
    ScanResult,
    ScanType,
)
from aegivorn_engine.core.exceptions import InputValidationError
from aegivorn_engine.core.schemas import Sensitivity
from aegivorn_engine.engine import Engine, EngineConfig, InjectionMode, PiiMode
from aegivorn_engine.policies.evaluator import DocumentPolicyEvaluator
from aegivorn_engine.tools.authorizer import ToolFacts
from apps.core.log_format import request_id_var
from apps.gateway import metrics
from apps.projects.models import Project
from apps.rules.services import fingerprint_key, protected_for, rules_for

logger = logging.getLogger("aegivorn.gateway")

SOURCE_BY_SCAN_TYPE = {
    ScanType.USER_INPUT: ContentSource.USER,
    ScanType.MODEL_OUTPUT: ContentSource.MODEL,
    ScanType.RAG_CONTEXT: ContentSource.RETRIEVED,
    ScanType.DOCUMENT: ContentSource.DOCUMENT,
    ScanType.TOOL_CALL: ContentSource.MODEL,
    ScanType.TOOL_RESPONSE: ContentSource.TOOL,
}

_lock = threading.Lock()
_engine: Engine | None = None
_unavailable: dict[str, str] = {}


def engine_config() -> EngineConfig:
    return EngineConfig(
        rules_dir=settings.SECURITY_RULES_DIR,
        injection_mode=InjectionMode(settings.INJECTION_MODE),
        pii_mode=PiiMode(settings.PII_MODE),
        model_config_path=settings.MODEL_CONFIG_PATH,
        models_dir=settings.MODELS_DIR,
        use_gpu=settings.MODEL_USE_GPU,
        max_pending=256,
    )


def get_engine() -> Engine:
    """Built on first use, in the process that uses it: threads do not survive a fork."""
    global _engine  # noqa: PLW0603
    if _engine is None:
        with _lock:
            if _engine is None:
                key = salted_hmac("aegivorn.pseudonym", "", algorithm="sha256").digest()
                _engine = Engine.build(
                    engine_config(), pseudonym_key=key, fingerprint_key=fingerprint_key()
                )
    return _engine


def warm_up() -> None:
    """Build all detectors. A broken one is logged; scans that need it are blocked."""
    outcome = get_engine().warm_up()
    _unavailable.clear()
    _unavailable.update({name: code for name, code in outcome.items() if code})


def unavailable_detectors() -> dict[str, str]:
    return dict(_unavailable)


def segment(text: str, scan_type: ScanType, role: MessageRole | None = None) -> ContentSegment:
    """Wrap text from outside. Callers cannot mark their own text as trusted."""
    return ContentSegment(text=text, source=SOURCE_BY_SCAN_TYPE[scan_type], role=role)


def scan(  # noqa: PLR0913 - keyword-only
    *,
    scan_type: ScanType,
    segments: Sequence[ContentSegment],
    organization_id: UUID,
    policy: DocumentPolicyEvaluator,
    project: Project | None = None,
    suffix: str = "",
    tool: ToolFacts | None = None,
) -> ScanResult:
    """Scan under ``policy`` and log the outcome, without any of the content."""
    document = policy.document
    context = ScanContext(
        request_id=f"{request_id_var.get() or 'req_none'}{suffix}",
        organization_id=str(organization_id),
        project_id=str(project.pk) if project else None,
        scan_type=scan_type,
        segments=tuple(segments),
        sensitivity=Sensitivity(project.sensitivity) if project else Sensitivity.STANDARD,
        restricted_keywords=document.restricted_keywords,
        custom_rules=rules_for(organization_id),
        protected=protected_for(organization_id),
        tool=tool,
    )
    limit = document.limits.max_prompt_characters
    if scan_type is ScanType.USER_INPUT and context.total_characters > limit:
        raise InputValidationError(f"Content exceeds the policy's limit of {limit} characters")
    result = get_engine().scan(context, policy)
    metrics.scan(result, scan_type)
    logger.info(
        "scan",
        extra={
            "organization_id": context.organization_id,
            "project_id": context.project_id,
            "scan_type": scan_type.value,
            "decision": result.decision.value,
            "evaluated_decision": result.evaluated_decision.value,
            "risk_score": result.risk.score,
            "finding_types": sorted({finding.type for finding in result.findings}),
            "policy": f"{result.policy.name}:{result.policy.version}",
            "scan_complete": result.scan_complete,
            "duration_ms": result.processing_time_ms,
        },
    )
    return result
