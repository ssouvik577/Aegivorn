"""The life of a chat completion: inspect, forward, inspect, deliver."""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass
from datetime import timedelta
from typing import Any

from django.core.exceptions import ValidationError
from django.utils import timezone

from aegivorn_engine import (
    ContentSegment,
    ContentSource,
    Decision,
    MessageRole,
    ScanResult,
    ScanType,
)
from aegivorn_engine.core.exceptions import InputValidationError, PipelineStageError
from aegivorn_engine.policies.evaluator import DocumentPolicyEvaluator
from aegivorn_engine.policies.schema import PolicyError
from aegivorn_engine.providers.base import (
    ChatCompletion,
    ChatRequest,
    ChatRequestError,
    ProviderResponseError,
    parse_chat_request,
)
from aegivorn_engine.providers.registry import adapter_for
from apps.api_keys.models import APIKey
from apps.audit.models import ScanSource, UpstreamCall
from apps.core.log_format import request_id_var
from apps.gateway import engine, metrics, records, upstream
from apps.gateway.upstream import UpstreamError
from apps.policies.services import effective_policy
from apps.providers.crypto import CredentialError
from apps.providers.destinations import clean_base_url
from apps.providers.models import ProviderConfiguration

logger = logging.getLogger("aegivorn.gateway")

PASSING = frozenset({Decision.ALLOW, Decision.FLAG, Decision.SANITIZE})


class GatewayError(Exception):
    """An answer other than a completion, in the terms of the OpenAI API."""

    def __init__(
        self,
        status: int,
        code: str,
        message: str,
        *,
        param: str | None = None,
        retry_after: int | None = None,
    ) -> None:
        super().__init__(message)
        self.status, self.code, self.message = status, code, message
        self.param, self.retry_after = param, retry_after


@dataclass(frozen=True, slots=True)
class Completion:
    body: dict[str, Any]
    input_decision: Decision
    output_decision: Decision


@dataclass(frozen=True, slots=True)
class _Call:
    """What stays the same throughout one request."""

    api_key: APIKey
    policy: DocumentPolicyEvaluator
    provider: ProviderConfiguration
    model: str


def complete(api_key: APIKey, data: object) -> Completion:
    """Run one request. Anything unexpected ends in an error, never in delivery."""
    try:
        request = parse_chat_request(data)
        policy = effective_policy(api_key.project)
        provider = _provider_for(api_key, request.model, policy)
        adapter_for(provider.provider_kind).check(request)
        call = _Call(api_key, policy, provider, request.model)
        request, input_decision = _inspect_input(call, request)
        completion, output_decision = _inspect_output(call, _forward(call, request))
    except ChatRequestError as exc:
        raise GatewayError(400, exc.code, str(exc), param=exc.param) from None
    except InputValidationError as exc:
        raise GatewayError(413, "content_too_large", str(exc)) from None
    except (PipelineStageError, PolicyError) as exc:
        logger.error("inspection impossible", extra={"error": exc.code})
        raise GatewayError(
            503, "inspection_failed", "The content could not be inspected, so it was stopped."
        ) from None
    id_ = f"chatcmpl-{str(request_id_var.get()).removeprefix('req_')}"
    return Completion(
        body=completion.to_openai(id_=id_, created=int(time.time())),
        input_decision=input_decision,
        output_decision=output_decision,
    )


def _provider_for(
    api_key: APIKey, model: str, policy: DocumentPolicyEvaluator
) -> ProviderConfiguration:
    provider = ProviderConfiguration.objects.filter(
        project_id=api_key.project_id, is_active=True, model_names__contains=[model]
    ).first()
    if provider is None:
        raise GatewayError(
            404, "model_not_found", "This project has no provider for that model.", param="model"
        )
    if provider.provider_kind not in policy.document.allowed_providers:
        raise GatewayError(
            403, "provider_not_allowed", "The security policy does not allow this provider."
        )
    return provider


def _segments(call: _Call, request: ChatRequest) -> list[ContentSegment]:
    """Label each message by where it can be assumed to come from."""
    segments = []
    for message in request.messages:
        role = MessageRole(message.role)
        source = ContentSource.USER
        if role is MessageRole.ASSISTANT:
            source = ContentSource.MODEL
        elif role is not MessageRole.USER and call.api_key.project.trust_system_messages:
            source = ContentSource.APPLICATION
        segments.append(ContentSegment(text=message.content, source=source, role=role))
    return segments


def _inspect_input(call: _Call, request: ChatRequest) -> tuple[ChatRequest, Decision]:
    segments = _segments(call, request)
    extra = request.free_text_options
    if extra:
        segments.append(ContentSegment(text=extra, source=ContentSource.USER))
    result = _scan(call, ScanType.USER_INPUT, segments)
    if result.decision not in PASSING:
        raise _stopped(result, "request")
    if result.sanitized_segments is None:
        return request, result.decision
    if extra and result.sanitized_segments[-1] != extra:
        # Replacing text inside a schema or stop sequence would change its meaning.
        raise GatewayError(
            403,
            "content_blocked",
            "Sensitive data was found in stop, user or response_format, where it cannot be masked.",
        )
    contents = result.sanitized_segments[: len(request.messages)]
    return request.with_contents(contents), result.decision


def _inspect_output(call: _Call, completion: ChatCompletion) -> tuple[ChatCompletion, Decision]:
    segments = [engine.segment(c.content, ScanType.MODEL_OUTPUT) for c in completion.choices]
    result = _scan(call, ScanType.MODEL_OUTPUT, segments)
    if result.decision not in PASSING:
        raise _stopped(result, "response")
    if result.sanitized_segments is None:
        return completion, result.decision
    return completion.with_contents(result.sanitized_segments), result.decision


def _scan(call: _Call, scan_type: ScanType, segments: list[ContentSegment]) -> ScanResult:
    project = call.api_key.project
    result = engine.scan(
        scan_type=scan_type,
        segments=segments,
        organization_id=project.organization_id,
        project=project,
        policy=call.policy,
    )
    # Recorded before anything moves on: what cannot be recorded does not pass.
    records.store(
        result,
        project=project,
        api_key=call.api_key,
        scan_type=scan_type,
        source=ScanSource.GATEWAY,
        policy=call.policy.document,
        provider=call.provider.kind,
        model=call.model,
    )
    return result


def _stopped(result: ScanResult, what: str) -> GatewayError:
    """Name the kinds of finding, which helps honest callers, but no rule or score."""
    if result.decision is Decision.REQUIRE_APPROVAL:
        return GatewayError(
            403, "approval_required", f"The security policy requires approval for this {what}."
        )
    kinds = sorted(
        {
            finding.category.value.lower()
            for finding, action in zip(result.findings, result.actions, strict=True)
            if action.decision is result.decision
        }
    )
    reason = f" Reason: {', '.join(kinds)}." if kinds else ""
    code = "content_blocked" if what == "request" else "response_blocked"
    return GatewayError(403, code, f"The security policy blocked the {what}.{reason}")


def _forward(call: _Call, request: ChatRequest) -> ChatCompletion:
    provider, project = call.provider, call.api_key.project
    adapter = adapter_for(provider.provider_kind)
    record = UpstreamCall(
        organization_id=project.organization_id,
        project_id=project.pk,
        request_id=str(request_id_var.get()),
        provider=provider.kind,
        model=request.model,
        expires_at=timezone.now() + timedelta(days=call.policy.document.logging.retention_days),
    )
    started = time.perf_counter()
    try:
        # Checked again, because the operator may have shortened the list since.
        base_url = clean_base_url(provider.base_url)
        payload = upstream.send(
            adapter.build(request, provider.get_credential()),
            base_url=base_url,
            provider_id=provider.pk,
        )
        record.status_code = 200
        completion = adapter.parse(payload)
        if completion.usage is not None:
            record.prompt_tokens = completion.usage.prompt_tokens
            record.completion_tokens = completion.usage.completion_tokens
    except UpstreamError as exc:
        record.status_code, record.error_code = exc.upstream_status, exc.code
        raise GatewayError(exc.status, exc.code, exc.message, retry_after=exc.retry_after) from None
    except ProviderResponseError as exc:
        record.error_code = exc.code
        raise GatewayError(
            502, exc.code, "The provider's answer contains something that cannot be inspected."
        ) from None
    except (ValidationError, CredentialError) as exc:
        record.error_code = "provider_misconfigured"
        logger.error("provider misconfigured", extra={"error": type(exc).__name__})
        raise GatewayError(
            503, "provider_misconfigured", "The provider configuration is not usable."
        ) from None
    finally:
        record.duration_ms = round((time.perf_counter() - started) * 1000, 1)
        record.save()
        metrics.upstream(
            provider=provider.kind,
            outcome=record.error_code or "ok",
            duration_ms=record.duration_ms,
        )
    return completion
