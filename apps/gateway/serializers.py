"""Request and response formats of the scan API."""

from __future__ import annotations

from typing import Any

from rest_framework import serializers

from aegivorn_engine import Decision, MessageRole, RiskLevel, ScanResult, ScanType, Severity
from aegivorn_engine.core.schemas import DetectorStatus, ThreatCategory

MAX_CHARACTERS = 200_000
MAX_MESSAGES = 200
MAX_CHUNKS = 64
MAX_BATCH = 32

Data = dict[str, Any]


def _choices(enum: Any) -> list[str]:
    return [member.value for member in enum]


class TextField(serializers.CharField):
    """Content exactly as sent: not trimmed, and empty is allowed."""

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(
            trim_whitespace=False, allow_blank=True, max_length=MAX_CHARACTERS, **kwargs
        )


class MessageSerializer(serializers.Serializer[Data]):
    role = serializers.ChoiceField(choices=_choices(MessageRole))
    content = TextField()


class InputScanSerializer(serializers.Serializer[Data]):
    """Either one text or a conversation, which allows multi-turn detection."""

    content = TextField(required=False)
    messages = MessageSerializer(many=True, required=False, allow_empty=False)

    def validate(self, attrs: Data) -> Data:
        if ("content" in attrs) == ("messages" in attrs):
            raise serializers.ValidationError("Send either content or messages.")
        if len(attrs.get("messages", ())) > MAX_MESSAGES:
            raise serializers.ValidationError(f"At most {MAX_MESSAGES} messages are allowed.")
        return attrs


class OutputScanSerializer(serializers.Serializer[Data]):
    content = TextField()


class ChunkSerializer(serializers.Serializer[Data]):
    """The optional fields are kept with the scan record, to trace a chunk later."""

    id = serializers.CharField(max_length=200)
    content = TextField()
    document_id = serializers.CharField(max_length=200, required=False)
    source = serializers.CharField(max_length=500, required=False)  # type: ignore[assignment]
    classification = serializers.ChoiceField(
        choices=["PUBLIC", "INTERNAL", "CONFIDENTIAL", "RESTRICTED"], required=False
    )


def _unique_ids(items: list[Data]) -> list[Data]:
    if len({item["id"] for item in items}) != len(items):
        raise serializers.ValidationError("Every id must be unique.")
    return items


class ContextScanSerializer(serializers.Serializer[Data]):
    chunks = ChunkSerializer(many=True, allow_empty=False, max_length=MAX_CHUNKS)  # type: ignore[call-arg]

    def validate_chunks(self, value: list[Data]) -> list[Data]:
        return _unique_ids(value)


class BatchItemSerializer(serializers.Serializer[Data]):
    id = serializers.CharField(max_length=200)
    scan_type = serializers.ChoiceField(
        choices=[
            ScanType.USER_INPUT.value,
            ScanType.MODEL_OUTPUT.value,
            ScanType.RAG_CONTEXT.value,
            ScanType.TOOL_RESPONSE.value,
        ]
    )
    content = TextField()


class BatchScanSerializer(serializers.Serializer[Data]):
    items = BatchItemSerializer(many=True, allow_empty=False, max_length=MAX_BATCH)  # type: ignore[call-arg]

    def validate_items(self, value: list[Data]) -> list[Data]:
        return _unique_ids(value)


class ToolScanSerializer(serializers.Serializer[Data]):
    """Either the arguments of a call or the response to one."""

    tool_name = serializers.CharField(max_length=100)
    arguments = serializers.DictField(required=False, help_text="Before the tool runs.")
    response = TextField(required=False, help_text="What the tool returned, as text.")
    session_id = serializers.CharField(
        max_length=200,
        required=False,
        help_text="The agent's run or conversation. Needed for tools with a limit of calls.",
    )
    granted_scopes = serializers.ListField(
        child=serializers.CharField(max_length=100),
        max_length=100,
        default=list,
        help_text="What the user on whose behalf the agent acts may do, as your application knows.",
    )

    def validate(self, attrs: Data) -> Data:
        if ("arguments" in attrs) == ("response" in attrs):
            raise serializers.ValidationError("Send either arguments or response.")
        return attrs


# --- Responses ---------------------------------------------------------------


class PolicySerializer(serializers.Serializer[Data]):
    name = serializers.CharField()
    version = serializers.IntegerField()


class RiskFactorSerializer(serializers.Serializer[Data]):
    label = serializers.CharField()  # type: ignore[assignment]
    contribution = serializers.FloatField()


class FindingSerializer(serializers.Serializer[Data]):
    category = serializers.ChoiceField(choices=_choices(ThreatCategory))
    type = serializers.CharField()
    severity = serializers.ChoiceField(choices=_choices(Severity))
    confidence = serializers.FloatField(min_value=0, max_value=1)
    detector = serializers.CharField()
    rule_id = serializers.CharField(allow_null=True)
    action = serializers.ChoiceField(choices=_choices(Decision))
    evidence = serializers.CharField(allow_null=True, help_text="Redacted excerpt.")
    explanation = serializers.CharField(allow_null=True)


class DetectorRunSerializer(serializers.Serializer[Data]):
    name = serializers.CharField()
    version = serializers.CharField(allow_null=True)
    status = serializers.ChoiceField(choices=_choices(DetectorStatus))
    duration_ms = serializers.FloatField()
    error_code = serializers.CharField(allow_null=True)


class ScanResponseSerializer(serializers.Serializer[Data]):
    request_id = serializers.CharField()
    status = serializers.CharField(help_text="completed, or incomplete if a detector failed.")
    decision = serializers.ChoiceField(choices=_choices(Decision))
    evaluated_decision = serializers.ChoiceField(
        choices=_choices(Decision), help_text="Differs from decision in monitor mode only."
    )
    reasons = serializers.ListField(child=serializers.CharField())
    risk_score = serializers.IntegerField(
        min_value=0, max_value=100, help_text="Urgency, not the probability of an attack."
    )
    risk_level = serializers.ChoiceField(choices=_choices(RiskLevel))
    risk_factors = RiskFactorSerializer(many=True)
    policy = PolicySerializer()
    findings = FindingSerializer(many=True)
    detectors = DetectorRunSerializer(many=True)
    sanitized_content = serializers.CharField(
        allow_null=True, help_text="Set only when the decision is SANITIZE."
    )
    processing_time_ms = serializers.FloatField()
    scan_complete = serializers.BooleanField()


class InputScanResponseSerializer(ScanResponseSerializer):
    sanitized_messages = MessageSerializer(many=True, allow_null=True)


class ToolScanResponseSerializer(ScanResponseSerializer):
    tool_name = serializers.CharField()
    authorized = serializers.BooleanField(
        help_text="Whether the tool may run, or its response may be used."
    )
    sanitized_arguments = serializers.DictField(
        allow_null=True, help_text="Use these instead of the original ones if they are set."
    )


class ItemResultSerializer(ScanResponseSerializer):
    id = serializers.CharField()
    content_sha256 = serializers.CharField(help_text="Of the content as it was sent.")


class ContextScanResponseSerializer(serializers.Serializer[Data]):
    request_id = serializers.CharField()
    usable_chunk_ids = serializers.ListField(
        child=serializers.CharField(),
        help_text="Chunks that may be given to the model, in their sanitized form if there is one.",
    )
    results = ItemResultSerializer(many=True)


class BatchScanResponseSerializer(serializers.Serializer[Data]):
    request_id = serializers.CharField()
    results = ItemResultSerializer(many=True)


class ChatMessageSerializer(serializers.Serializer[Data]):
    role = serializers.ChoiceField(choices=["system", "developer", "user", "assistant"])
    content = serializers.CharField(help_text="Text, or a list of parts of type text.")


class ChatCompletionRequestSerializer(serializers.Serializer[Data]):
    """For documentation. ``parse_chat_request`` in the engine validates."""

    model = serializers.CharField()
    messages = ChatMessageSerializer(many=True)
    temperature = serializers.FloatField(required=False)
    top_p = serializers.FloatField(required=False)
    max_tokens = serializers.IntegerField(required=False)
    max_completion_tokens = serializers.IntegerField(required=False)
    n = serializers.IntegerField(required=False)
    stop = serializers.ListField(child=serializers.CharField(), required=False)
    seed = serializers.IntegerField(required=False)
    presence_penalty = serializers.FloatField(required=False)
    frequency_penalty = serializers.FloatField(required=False)
    response_format = serializers.DictField(required=False)
    user = serializers.CharField(required=False)


class ChatAnswerSerializer(serializers.Serializer[Data]):
    role = serializers.CharField()
    content = serializers.CharField(allow_null=True)
    refusal = serializers.CharField(allow_null=True)


class ChatChoiceSerializer(serializers.Serializer[Data]):
    index = serializers.IntegerField()
    message = ChatAnswerSerializer()
    finish_reason = serializers.CharField(allow_null=True)


class ChatUsageSerializer(serializers.Serializer[Data]):
    prompt_tokens = serializers.IntegerField()
    completion_tokens = serializers.IntegerField()
    total_tokens = serializers.IntegerField()


class ChatCompletionResponseSerializer(serializers.Serializer[Data]):
    id = serializers.CharField()
    object = serializers.CharField()
    created = serializers.IntegerField()
    model = serializers.CharField()
    choices = ChatChoiceSerializer(many=True)
    usage = ChatUsageSerializer(required=False)


class OpenAIErrorDetailSerializer(serializers.Serializer[Data]):
    message = serializers.CharField()
    type = serializers.CharField()
    param = serializers.CharField(allow_null=True)
    code = serializers.CharField()


class OpenAIErrorSerializer(serializers.Serializer[Data]):
    error = OpenAIErrorDetailSerializer()


def result_to_data(result: ScanResult) -> Data:
    """Plain data for JSON. Sanitized text is joined only for single texts."""
    sanitized = result.sanitized_segments
    return {
        "request_id": result.request_id,
        "status": "completed" if result.scan_complete else "incomplete",
        "decision": result.decision.value,
        "evaluated_decision": result.evaluated_decision.value,
        "reasons": list(result.reasons),
        "risk_score": result.risk.score,
        "risk_level": result.risk.level.value,
        "risk_factors": [factor.model_dump() for factor in result.risk.factors],
        "policy": result.policy.model_dump(),
        "findings": [
            {
                "category": finding.category.value,
                "type": finding.type,
                "severity": finding.severity.value,
                "confidence": finding.confidence,
                "detector": finding.detector,
                "rule_id": finding.rule_id,
                "action": action.decision.value,
                "evidence": finding.evidence,
                "explanation": finding.explanation,
            }
            for finding, action in zip(result.findings, result.actions, strict=True)
        ],
        "detectors": [
            {
                "name": run.detector,
                "version": run.version,
                "status": run.status.value,
                "duration_ms": run.duration_ms,
                "error_code": run.error_code,
            }
            for run in result.detector_runs
        ],
        "sanitized_content": sanitized[0] if sanitized and len(sanitized) == 1 else None,
        "processing_time_ms": result.processing_time_ms,
        "scan_complete": result.scan_complete,
    }
