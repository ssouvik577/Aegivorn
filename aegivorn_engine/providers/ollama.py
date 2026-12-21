"""Ollama's native chat interface."""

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

_OPTIONS = {
    "temperature": "temperature",
    "top_p": "top_p",
    "seed": "seed",
    "presence_penalty": "presence_penalty",
    "frequency_penalty": "frequency_penalty",
    "max_tokens": "num_predict",
    "max_completion_tokens": "num_predict",
}


class OllamaAdapter(ProviderAdapter):
    kind: ClassVar[ProviderKind] = ProviderKind.OLLAMA
    supported_options: ClassVar[frozenset[str]] = frozenset(
        {*_OPTIONS, "stop", "response_format", "n"}
    )

    def check(self, request: ChatRequest) -> None:
        super().check(request)
        if request.n not in (None, 1):
            raise ChatRequestError(
                "The provider of this model returns one choice only.",
                param="n",
                code="unsupported_parameter",
            )
        _format(request)

    def build(self, request: ChatRequest, credential: str | None) -> UpstreamRequest:
        values = request.options
        options: dict[str, Any] = {
            target: values[name] for name, target in _OPTIONS.items() if name in values
        }
        if request.stop is not None:
            options["stop"] = [request.stop] if isinstance(request.stop, str) else request.stop
        body: dict[str, Any] = {
            "model": request.model,
            "messages": [
                {
                    "role": "system" if message.role == "developer" else message.role,
                    "content": message.content,
                }
                for message in request.messages
            ],
            "stream": False,
            "options": options,
        }
        output_format = _format(request)
        if output_format is not None:
            body["format"] = output_format
        headers = {"Authorization": f"Bearer {credential}"} if credential else {}
        return UpstreamRequest(path="/api/chat", headers=headers, body=body)

    def parse(self, payload: object) -> ChatCompletion:
        if not isinstance(payload, dict):
            raise ProviderResponseError("response is not an object")
        message = payload.get("message")
        if not isinstance(message, dict) or message.get("tool_calls"):
            raise ProviderResponseError("response contains parts that are not inspected")
        try:
            return ChatCompletion(
                model=payload["model"],
                choices=(
                    Choice(
                        index=0,
                        content=message["content"],
                        finish_reason=payload.get("done_reason") or "stop",
                    ),
                ),
                usage=Usage(
                    prompt_tokens=payload.get("prompt_eval_count", 0),
                    completion_tokens=payload.get("eval_count", 0),
                ),
            )
        except (KeyError, TypeError, ValidationError):
            raise ProviderResponseError("response has an unexpected structure") from None


def _format(request: ChatRequest) -> Any:
    """Translate response_format, or None for plain text."""
    wanted = request.response_format
    if wanted is None or wanted.get("type") == "text":
        return None
    if wanted.get("type") == "json_object":
        return "json"
    schema = wanted.get("json_schema")
    if wanted.get("type") == "json_schema" and isinstance(schema, dict) and "schema" in schema:
        return schema["schema"]
    raise ChatRequestError("response_format is not valid.", param="response_format")
