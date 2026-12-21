"""Scan API."""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, ClassVar, cast

import redis
from django.conf import settings
from django.contrib.auth.decorators import login_not_required
from django.http import Http404, HttpRequest, HttpResponse
from django.utils.crypto import constant_time_compare
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_safe
from drf_spectacular.utils import extend_schema
from rest_framework import serializers
from rest_framework.exceptions import ParseError
from rest_framework.parsers import JSONParser
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView

from aegivorn_engine import ContentSegment, Decision, MessageRole, ScanResult, ScanType
from aegivorn_engine.core.exceptions import InputValidationError, PipelineStageError
from aegivorn_engine.policies.evaluator import DocumentPolicyEvaluator
from aegivorn_engine.policies.schema import PolicyError
from aegivorn_engine.tools.authorizer import ToolFacts, replace_strings
from apps.api_keys.models import APIKey, Scope
from apps.audit.models import ScanSource
from apps.core.api import ErrorSerializer, exception_handler
from apps.core.exceptions import ContentTooLarge, ServiceUnavailable
from apps.core.log_format import request_id_var
from apps.gateway import engine, metrics, records, tools
from apps.gateway import serializers as formats
from apps.gateway.completions import GatewayError, complete
from apps.policies.services import effective_policy

USABLE = frozenset({Decision.ALLOW, Decision.FLAG, Decision.SANITIZE})

ERRORS = dict.fromkeys((400, 401, 403, 413, 429, 503), ErrorSerializer)


_REFERENCES = ("document_id", "source", "classification")


@dataclass(frozen=True, slots=True)
class Item:
    """One of several texts in a request, with what the caller said about it."""

    id: str
    scan_type: ScanType
    text: str
    reference: dict[str, str] = field(default_factory=dict)


class SafeJSONParser(JSONParser):
    """Answers absurdly nested JSON with a 400 instead of a server error."""

    def parse(
        self,
        stream: Any,
        media_type: str | None = None,
        parser_context: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        try:
            return super().parse(stream, media_type, parser_context)
        except RecursionError:
            raise ParseError("The request body is nested too deeply.") from None


def _scan_failed() -> ServiceUnavailable:
    return ServiceUnavailable(
        "The scan failed, so the content must not be used.", code="scan_failed"
    )


class ScanAPIView(APIView):
    required_scopes: ClassVar[tuple[Scope, ...]] = (Scope.SCAN,)
    parser_classes = (SafeJSONParser,)
    request_serializer: ClassVar[type[serializers.Serializer[Any]]]

    def validated(self, request: Request) -> dict[str, Any]:
        serializer = self.request_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        return cast("dict[str, Any]", serializer.validated_data)

    def policy(self, request: Request) -> DocumentPolicyEvaluator:
        try:
            return effective_policy(cast(APIKey, request.auth).project)
        except PolicyError:
            raise _scan_failed() from None

    def scan(  # noqa: PLR0913 - mostly keyword-only
        self,
        request: Request,
        scan_type: ScanType,
        segments: list[ContentSegment],
        *,
        suffix: str = "",
        reference: dict[str, str] | None = None,
        tool: ToolFacts | None = None,
    ) -> ScanResult:
        api_key = cast(APIKey, request.auth)
        project = api_key.project
        policy = self.policy(request)
        try:
            result = engine.scan(
                scan_type=scan_type,
                segments=segments,
                organization_id=project.organization_id,
                project=project,
                policy=policy,
                suffix=suffix,
                tool=tool,
            )
        except InputValidationError as exc:
            raise ContentTooLarge(str(exc)) from None
        except (PipelineStageError, PolicyError):
            raise _scan_failed() from None
        records.store(
            result,
            project=project,
            api_key=api_key,
            scan_type=scan_type,
            source=ScanSource.API,
            policy=policy.document,
            reference=reference,
        )
        return result

    def scan_items(self, request: Request, items: list[Item]) -> list[Any]:
        """Scan texts independently. Their combined size has the limit of one scan."""
        if sum(len(item.text) for item in items) > formats.MAX_CHARACTERS:
            raise ContentTooLarge(f"Together at most {formats.MAX_CHARACTERS} characters.")
        results = []
        for number, item in enumerate(items, start=1):
            digest = hashlib.sha256(item.text.encode("utf-8", "surrogatepass")).hexdigest()
            result = self.scan(
                request,
                item.scan_type,
                [engine.segment(item.text, item.scan_type)],
                suffix=f"-{number}",
                reference=item.reference | {"content_sha256": digest},
            )
            results.append(
                {"id": item.id, "content_sha256": digest} | formats.result_to_data(result)
            )
        return results


class InputScanView(ScanAPIView):
    request_serializer = formats.InputScanSerializer

    @extend_schema(
        summary="Scan user input",
        description=(
            "Send one text as content, or a conversation as messages. Every message is treated "
            "as untrusted, whatever its role."
        ),
        tags=["Scanning"],
        request=formats.InputScanSerializer,
        responses={200: formats.InputScanResponseSerializer, **ERRORS},
    )
    def post(self, request: Request) -> Response:
        data = self.validated(request)
        messages = data.get("messages")
        if messages is None:
            segments = [engine.segment(data["content"], ScanType.USER_INPUT)]
        else:
            segments = [
                engine.segment(m["content"], ScanType.USER_INPUT, MessageRole(m["role"]))
                for m in messages
            ]
        result = self.scan(request, ScanType.USER_INPUT, segments)
        body = formats.result_to_data(result) | {"sanitized_messages": None}
        if messages is not None:
            body["sanitized_content"] = None
            if result.sanitized_segments is not None:
                body["sanitized_messages"] = [
                    {"role": message["role"], "content": text}
                    for message, text in zip(messages, result.sanitized_segments, strict=True)
                ]
        return Response(body)


class OutputScanView(ScanAPIView):
    request_serializer = formats.OutputScanSerializer

    @extend_schema(
        summary="Scan model output",
        tags=["Scanning"],
        request=formats.OutputScanSerializer,
        responses={200: formats.ScanResponseSerializer, **ERRORS},
    )
    def post(self, request: Request) -> Response:
        content = self.validated(request)["content"]
        segments = [engine.segment(content, ScanType.MODEL_OUTPUT)]
        return Response(formats.result_to_data(self.scan(request, ScanType.MODEL_OUTPUT, segments)))


class ContextScanView(ScanAPIView):
    request_serializer = formats.ContextScanSerializer

    @extend_schema(
        summary="Scan retrieved context",
        description=(
            "Scans each chunk on its own, so that suspicious ones can be left out. This does not "
            "replace access control in the vector database."
        ),
        tags=["Scanning"],
        request=formats.ContextScanSerializer,
        responses={200: formats.ContextScanResponseSerializer, **ERRORS},
    )
    def post(self, request: Request) -> Response:
        chunks = self.validated(request)["chunks"]
        items = [
            Item(
                chunk["id"],
                ScanType.RAG_CONTEXT,
                chunk["content"],
                {"chunk_id": chunk["id"]}
                | {name: chunk[name] for name in _REFERENCES if name in chunk},
            )
            for chunk in chunks
        ]
        results = self.scan_items(request, items)
        return Response(
            {
                "request_id": request_id_var.get(),
                "usable_chunk_ids": [r["id"] for r in results if Decision(r["decision"]) in USABLE],
                "results": results,
            }
        )


class BatchScanView(ScanAPIView):
    request_serializer = formats.BatchScanSerializer

    @extend_schema(
        summary="Scan several texts",
        tags=["Scanning"],
        request=formats.BatchScanSerializer,
        responses={200: formats.BatchScanResponseSerializer, **ERRORS},
    )
    def post(self, request: Request) -> Response:
        items = self.validated(request)["items"]
        results = self.scan_items(
            request, [Item(i["id"], ScanType(i["scan_type"]), i["content"]) for i in items]
        )
        return Response({"request_id": request_id_var.get(), "results": results})


class ToolScanView(ScanAPIView):
    """Both halves of a tool call: before it runs, and what came back."""

    required_scopes = (Scope.TOOLS,)
    request_serializer = formats.ToolScanSerializer

    @extend_schema(
        summary="Authorize a tool call, or scan its response",
        description=(
            "Send arguments before running a tool, and response with what it returned before "
            "giving that to the model. Run the tool only if authorized is true, and use "
            "sanitized_arguments where they are set. REQUIRE_APPROVAL means that a person has to "
            "agree first; asking them is up to the application. Aegivorn never runs a tool."
        ),
        tags=["Agents"],
        request=formats.ToolScanSerializer,
        responses={200: formats.ToolScanResponseSerializer, **ERRORS},
    )
    def post(self, request: Request) -> Response:
        data = self.validated(request)
        sanitized = None
        if "response" in data:
            segments = [engine.segment(data["response"], ScanType.TOOL_RESPONSE)]
            reference = {"tool_name": data["tool_name"]}
            result = self.scan(request, ScanType.TOOL_RESPONSE, segments, reference=reference)
            body = formats.result_to_data(result)
        else:
            result = self._authorize(request, data)
            body = formats.result_to_data(result) | {"sanitized_content": None}
            if result.sanitized_segments is not None:
                sanitized = self._masked(data["arguments"], result.sanitized_segments)
        return Response(
            body
            | {
                "tool_name": data["tool_name"],
                "authorized": result.decision in USABLE,
                "sanitized_arguments": sanitized,
            }
        )

    @staticmethod
    def _masked(arguments: dict[str, Any], texts: tuple[str, ...]) -> dict[str, Any]:
        try:
            return cast("dict[str, Any]", replace_strings(arguments, iter(texts)))
        except ValueError:
            raise ParseError(
                "Sensitive data in names of fields cannot be masked without losing a field.",
                code="cannot_sanitize",
            ) from None

    def _authorize(self, request: Request, data: dict[str, Any]) -> ScanResult:
        texts = tools.texts_of(data["arguments"])
        authorization = tools.Authorization(
            project=cast(APIKey, request.auth).project,
            policy=self.policy(request).document.tools,
            tool=data["tool_name"],
            arguments=data["arguments"],
            granted_scopes=data["granted_scopes"],
            session=data.get("session_id"),
        )
        result = None
        try:
            result = self.scan(
                request,
                ScanType.TOOL_CALL,
                [engine.segment(text, ScanType.TOOL_CALL) for text in texts],
                reference={"tool_name": data["tool_name"]},
                tool=authorization.facts,
            )
        finally:
            authorization.finish(result)
        return result


class ChatCompletionView(APIView):
    """OpenAI-compatible, including the format of its errors."""

    required_scopes: ClassVar[tuple[Scope, ...]] = (Scope.GATEWAY,)
    parser_classes = (SafeJSONParser,)

    def get_exception_handler(self) -> Any:
        return openai_exception_handler

    @extend_schema(
        summary="Create a chat completion",
        description=(
            "Inspects the messages, forwards them to the provider configured for the model, and "
            "inspects the answer before returning it. Streaming, tools and images are refused. "
            "A request or answer stopped by the policy gives status 403 with the code "
            "`content_blocked` or `response_blocked`."
        ),
        tags=["Gateway"],
        request=formats.ChatCompletionRequestSerializer,
        responses={
            200: formats.ChatCompletionResponseSerializer,
            **dict.fromkeys(
                (400, 401, 403, 404, 413, 429, 502, 503, 504), formats.OpenAIErrorSerializer
            ),
        },
    )
    def post(self, request: Request) -> Response:
        completion = complete(cast(APIKey, request.auth), request.data)
        response = Response(completion.body)
        response["X-Aegivorn-Input-Decision"] = completion.input_decision.value
        response["X-Aegivorn-Output-Decision"] = completion.output_decision.value
        return response


def openai_exception_handler(exc: Exception, context: dict[str, Any]) -> Response | None:
    if isinstance(exc, GatewayError):
        kind = "invalid_request_error" if exc.status < 500 else "server_error"
        response = Response(
            {
                "error": {
                    "message": exc.message,
                    "type": kind,
                    "param": exc.param,
                    "code": exc.code,
                }
            },
            status=exc.status,
        )
        if exc.retry_after is not None:
            response["Retry-After"] = str(exc.retry_after)
        return response
    shared = exception_handler(exc, context)
    if shared is not None:
        error = shared.data["error"]
        shared.data = {
            "error": {
                "message": error["message"],
                "type": "invalid_request_error",
                "param": None,
                "code": error["code"],
            }
        }
    return shared


@login_not_required
@never_cache
@require_safe
def metrics_view(request: HttpRequest) -> HttpResponse:
    """For Prometheus. Hidden unless the caller presents the configured token."""
    expected = settings.METRICS_TOKEN
    given = request.headers.get("Authorization", "").removeprefix("Bearer ")
    if not expected or not constant_time_compare(given, expected):
        raise Http404
    try:
        body = metrics.render()
    except redis.RedisError:
        return HttpResponse(status=503)
    return HttpResponse(body, content_type="text/plain; version=0.0.4; charset=utf-8")
