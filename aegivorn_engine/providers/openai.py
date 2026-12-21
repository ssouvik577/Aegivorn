"""OpenAI, and services that implement the same chat completions interface."""

from __future__ import annotations

from typing import Any, ClassVar

from pydantic import ValidationError

from aegivorn_engine.providers.base import (
    ChatCompletion,
    ChatRequest,
    Choice,
    ProviderAdapter,
    ProviderKind,
    ProviderResponseError,
    UpstreamRequest,
    Usage,
)


class OpenAIAdapter(ProviderAdapter):
    kind: ClassVar[ProviderKind] = ProviderKind.OPENAI
    supported_options: ClassVar[frozenset[str]] = frozenset(ChatRequest.model_fields) - {
        "model",
        "messages",
    }

    def build(self, request: ChatRequest, credential: str | None) -> UpstreamRequest:
        headers = {"Authorization": f"Bearer {credential}"} if credential else {}
        body = request.model_dump(mode="json", exclude_none=True) | {"stream": False}
        return UpstreamRequest(path="/chat/completions", headers=headers, body=body)

    def parse(self, payload: object) -> ChatCompletion:
        if not isinstance(payload, dict):
            raise ProviderResponseError("response is not an object")
        try:
            usage = payload.get("usage")
            return ChatCompletion(
                model=payload["model"],
                choices=tuple(_choice(choice) for choice in payload["choices"]),
                usage=Usage(
                    prompt_tokens=usage["prompt_tokens"],
                    completion_tokens=usage.get("completion_tokens", 0),
                )
                if usage
                else None,
            )
        except (KeyError, TypeError, AttributeError, ValidationError):
            raise ProviderResponseError("response has an unexpected structure") from None


class OpenAICompatibleAdapter(OpenAIAdapter):
    kind: ClassVar[ProviderKind] = ProviderKind.OPENAI_COMPATIBLE


def _choice(choice: dict[str, Any]) -> Choice:
    message = choice["message"]
    if message.get("tool_calls") or message.get("function_call") or message.get("audio"):
        raise ProviderResponseError("response contains parts that are not inspected")
    content, refusal = message.get("content"), message.get("refusal")
    if content is None and refusal is None:
        raise ProviderResponseError("response has no text")
    if content and refusal:
        raise ProviderResponseError("response has both an answer and a refusal")
    return Choice(
        index=choice["index"],
        content=refusal if content is None else content,
        refusal=content is None,
        finish_reason=choice.get("finish_reason"),
    )
