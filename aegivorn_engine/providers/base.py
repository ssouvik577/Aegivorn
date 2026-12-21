"""Chat requests and responses, and the translation to each provider.

Adapters only translate: they perform no network access. Whoever sends the
``UpstreamRequest`` is responsible for where it may go.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Mapping, Sequence
from enum import StrEnum
from typing import Annotated, Any, ClassVar, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, JsonValue, ValidationError, field_validator

from aegivorn_engine.core.exceptions import EngineError


class ProviderKind(StrEnum):
    OPENAI = "openai"
    OPENAI_COMPATIBLE = "openai_compatible"
    OLLAMA = "ollama"
    AZURE_OPENAI = "azure_openai"
    ANTHROPIC = "anthropic"


class ChatRequestError(EngineError):
    """The request is invalid or asks for something that is not supported."""

    code = "invalid_request"

    def __init__(self, message: str, *, param: str | None = None, code: str | None = None) -> None:
        super().__init__(message)
        self.param = param
        self.code = code or self.code


class ProviderResponseError(EngineError):
    """The provider answered with something that cannot be inspected."""

    code = "upstream_invalid_response"


class Model(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class ChatMessage(Model):
    role: Literal["system", "developer", "user", "assistant"]
    content: str

    @field_validator("content", mode="before")
    @classmethod
    def _join_text_parts(cls, value: object) -> object:
        """Accept a list of text parts. Images and audio could not be inspected."""
        if not isinstance(value, list):
            return value
        texts = []
        for part in value:
            if not isinstance(part, dict) or part.get("type") != "text":
                raise ValueError("only text content is supported")
            text = part.get("text")
            if set(part) != {"type", "text"} or not isinstance(text, str):
                raise ValueError("a text part needs exactly the fields type and text")
            texts.append(text)
        return "\n".join(texts)


class ChatRequest(Model):
    """The supported part of the OpenAI chat completions request."""

    model: Annotated[str, Field(min_length=1, max_length=200)]
    messages: Annotated[tuple[ChatMessage, ...], Field(min_length=1, max_length=200)]
    temperature: Annotated[float, Field(ge=0, le=2)] | None = None
    top_p: Annotated[float, Field(ge=0, le=1)] | None = None
    max_tokens: Annotated[int, Field(ge=1)] | None = None
    max_completion_tokens: Annotated[int, Field(ge=1)] | None = None
    n: Annotated[int, Field(ge=1, le=8)] | None = None
    stop: str | Annotated[tuple[str, ...], Field(max_length=4)] | None = None
    seed: int | None = None
    presence_penalty: Annotated[float, Field(ge=-2, le=2)] | None = None
    frequency_penalty: Annotated[float, Field(ge=-2, le=2)] | None = None
    response_format: dict[str, JsonValue] | None = None
    user: Annotated[str, Field(max_length=200)] | None = None

    @property
    def options(self) -> dict[str, Any]:
        """Optional parameters that were set."""
        return self.model_dump(exclude={"model", "messages"}, exclude_none=True)

    @property
    def free_text_options(self) -> str:
        """Text outside the messages that would also reach the provider."""
        stop = [self.stop] if isinstance(self.stop, str) else list(self.stop or ())
        texts = [*stop, self.user or ""]
        if self.response_format is not None:
            texts += _strings(self.response_format)
        return "\n".join(text for text in texts if text)

    def with_contents(self, contents: Sequence[str]) -> Self:
        """The same request with the text of every message replaced."""
        messages = tuple(
            ChatMessage(role=message.role, content=content)
            for message, content in zip(self.messages, contents, strict=True)
        )
        return self.model_copy(update={"messages": messages})


def _strings(value: JsonValue) -> list[str]:
    """Every string inside a JSON value, names of fields included."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [text for item in value for text in _strings(item)]
    if isinstance(value, dict):
        return [text for key, item in value.items() for text in (key, *_strings(item))]
    return []


def parse_chat_request(data: object) -> ChatRequest:
    """Validate a request body. Nothing that was sent is ignored silently."""
    if not isinstance(data, dict):
        raise ChatRequestError("The request body must be a JSON object.")
    if data.get("stream"):
        raise ChatRequestError(
            "Streaming is not supported, because a response is inspected before it is delivered. "
            "Set stream to false.",
            param="stream",
            code="streaming_unsupported",
        )
    present = {key: value for key, value in data.items() if key != "stream" and value is not None}
    for key in present:
        if key not in ChatRequest.model_fields:
            raise ChatRequestError(
                f"The parameter '{key[:60]}' is not supported.",
                param=key[:60],
                code="unsupported_parameter",
            )
    try:
        return ChatRequest.model_validate(present)
    except ValidationError as exc:
        error = exc.errors()[0]
        param = ".".join(str(part) for part in error["loc"])
        # Pydantic's message describes the rule, not the rejected value.
        raise ChatRequestError(f"{param}: {error['msg']}", param=param) from None


class Usage(Model):
    prompt_tokens: int
    completion_tokens: int


class Choice(Model):
    index: int
    content: str
    refusal: bool = False
    finish_reason: Annotated[str, Field(pattern=r"^[a-z_]{1,40}$")] | None = None


class ChatCompletion(Model):
    """A response reduced to fields that were inspected or cannot carry a message."""

    model: Annotated[str, Field(pattern=r"^[\w.:/@+-]{1,200}$")]
    choices: Annotated[tuple[Choice, ...], Field(min_length=1)]
    usage: Usage | None = None

    def with_contents(self, contents: Sequence[str]) -> Self:
        choices = tuple(
            choice.model_copy(update={"content": content})
            for choice, content in zip(self.choices, contents, strict=True)
        )
        return self.model_copy(update={"choices": choices})

    def to_openai(self, *, id_: str, created: int) -> dict[str, Any]:
        body: dict[str, Any] = {
            "id": id_,
            "object": "chat.completion",
            "created": created,
            "model": self.model,
            "choices": [
                {
                    "index": choice.index,
                    "message": {
                        "role": "assistant",
                        "content": None if choice.refusal else choice.content,
                        "refusal": choice.content if choice.refusal else None,
                    },
                    "finish_reason": choice.finish_reason,
                    "logprobs": None,
                }
                for choice in self.choices
            ],
        }
        if self.usage is not None:
            body["usage"] = self.usage.model_dump() | {
                "total_tokens": self.usage.prompt_tokens + self.usage.completion_tokens
            }
        return body


class UpstreamRequest(Model):
    path: str
    headers: Mapping[str, str]
    body: Mapping[str, Any]


class ProviderAdapter(ABC):
    kind: ClassVar[ProviderKind]
    supported_options: ClassVar[frozenset[str]]

    def check(self, request: ChatRequest) -> None:
        """Refuse parameters that this provider would ignore."""
        for option in request.options:
            if option not in self.supported_options:
                raise ChatRequestError(
                    f"The parameter '{option}' is not supported by the provider of this model.",
                    param=option,
                    code="unsupported_parameter",
                )

    @abstractmethod
    def build(self, request: ChatRequest, credential: str | None) -> UpstreamRequest: ...

    @abstractmethod
    def parse(self, payload: object) -> ChatCompletion:
        """Raises ``ProviderResponseError`` for anything that cannot be inspected."""
