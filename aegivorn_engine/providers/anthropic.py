"""Anthropic's Messages API."""

from __future__ import annotations

from typing import Any, ClassVar

from pydantic import ValidationError

from aegivorn_engine.providers.base import (
    ChatCompletion,
    ChatRequest,
    ChatRequestError,
    Choice,
    ProviderAdapter,
    ProviderKind,
    ProviderResponseError,
    UpstreamRequest,
    Usage,
)

_API_VERSION = "2023-06-01"
# The API demands a limit, while the OpenAI format leaves it optional.
_DEFAULT_MAX_TOKENS = 4096
_FINISH_REASONS = {
    "end_turn": "stop",
    "stop_sequence": "stop",
    "max_tokens": "length",
    "model_context_window_exceeded": "length",
    "refusal": "content_filter",
}


class AnthropicAdapter(ProviderAdapter):
    kind: ClassVar[ProviderKind] = ProviderKind.ANTHROPIC
    supported_options: ClassVar[frozenset[str]] = frozenset(
        {"temperature", "top_p", "max_tokens", "max_completion_tokens", "stop", "n"}
    )

    def check(self, request: ChatRequest) -> None:
        super().check(request)
        if request.n not in (None, 1):
            raise ChatRequestError(
                "The provider of this model returns one choice only.",
                param="n",
                code="unsupported_parameter",
            )
        if request.temperature is not None and request.temperature > 1:
            raise ChatRequestError(
                "The provider of this model accepts temperatures up to 1.", param="temperature"
            )
        roles = [message.role for message in request.messages]
        conversation = [role for role in roles if role in ("user", "assistant")]
        if not conversation or conversation[0] != "user":
            raise ChatRequestError(
                "The conversation must start with a user message.", param="messages"
            )

    def build(self, request: ChatRequest, credential: str | None) -> UpstreamRequest:
        instructions = [m.content for m in request.messages if m.role in ("system", "developer")]
        body: dict[str, Any] = {
            "model": request.model,
            "max_tokens": request.max_completion_tokens
            or request.max_tokens
            or _DEFAULT_MAX_TOKENS,
            "messages": [
                {"role": message.role, "content": message.content}
                for message in request.messages
                if message.role in ("user", "assistant")
            ],
        }
        if instructions:
            body["system"] = "\n\n".join(instructions)
        for name in ("temperature", "top_p"):
            if (value := getattr(request, name)) is not None:
                body[name] = value
        if request.stop is not None:
            stop = [request.stop] if isinstance(request.stop, str) else list(request.stop)
            body["stop_sequences"] = stop
        headers = {"x-api-key": credential or "", "anthropic-version": _API_VERSION}
        return UpstreamRequest(path="/messages", headers=headers, body=body)

    def parse(self, payload: object) -> ChatCompletion:
        if not isinstance(payload, dict):
            raise ProviderResponseError("response is not an object")
        try:
            blocks, reason, usage = payload["content"], payload["stop_reason"], payload["usage"]
            # Reasoning is left out like any other part that is not the answer.
            if any(
                block["type"] not in ("text", "thinking", "redacted_thinking") for block in blocks
            ):
                raise ProviderResponseError("response contains parts that are not inspected")
            text = "".join(block["text"] for block in blocks if block["type"] == "text")
            return ChatCompletion(
                model=payload["model"],
                choices=(
                    Choice(
                        index=0, content=text, finish_reason=_FINISH_REASONS.get(reason, "stop")
                    ),
                ),
                usage=Usage(
                    prompt_tokens=usage["input_tokens"], completion_tokens=usage["output_tokens"]
                ),
            )
        except (KeyError, TypeError, ValidationError):
            raise ProviderResponseError("response has an unexpected structure") from None
