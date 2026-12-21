"""Typed answers.

Fields that a newer gateway adds are ignored here and available in ``raw``. An
unknown decision is an error instead: guessing could let blocked content pass.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, TypeVar

from aegivorn._errors import ContentBlockedError, InvalidResponseError

Json = Mapping[str, Any]
T = TypeVar("T")


class Decision(str, Enum):
    ALLOW = "ALLOW"
    FLAG = "FLAG"
    SANITIZE = "SANITIZE"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"
    BLOCK = "BLOCK"
    QUARANTINE = "QUARANTINE"


_USABLE = frozenset({Decision.ALLOW, Decision.FLAG, Decision.SANITIZE})


def parse(build: Callable[[Any], T], data: Any) -> T:
    try:
        return build(data)
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        # The text of these can contain parts of the answer, so name the kind only.
        raise InvalidResponseError(
            f"The answer has an unexpected form ({type(exc).__name__})."
        ) from None


@dataclass(frozen=True)
class Finding:
    """Something a detector found. ``evidence`` is redacted."""

    category: str
    type: str
    severity: str
    confidence: float
    detector: str
    action: Decision
    rule_id: str | None = None
    evidence: str | None = None
    explanation: str | None = None

    @classmethod
    def build(cls, data: Json) -> Finding:
        return cls(
            category=data["category"],
            type=data["type"],
            severity=data["severity"],
            confidence=data["confidence"],
            detector=data["detector"],
            action=Decision(data["action"]),
            rule_id=data.get("rule_id"),
            evidence=data.get("evidence"),
            explanation=data.get("explanation"),
        )


@dataclass(frozen=True)
class Scan:
    """The outcome for one text or conversation."""

    request_id: str
    decision: Decision
    evaluated_decision: Decision
    risk_score: int
    risk_level: str
    findings: tuple[Finding, ...]
    reasons: tuple[str, ...]
    sanitized_content: str | None = field(repr=False)
    sanitized_messages: tuple[Json, ...] | None = field(repr=False)
    scan_complete: bool
    raw: Json = field(repr=False, compare=False)

    @classmethod
    def values(cls, data: Json) -> dict[str, Any]:
        messages = data.get("sanitized_messages")
        return {
            "request_id": data["request_id"],
            "decision": Decision(data["decision"]),
            "evaluated_decision": Decision(data["evaluated_decision"]),
            "risk_score": data["risk_score"],
            "risk_level": data["risk_level"],
            "findings": tuple(Finding.build(item) for item in data["findings"]),
            "reasons": tuple(data["reasons"]),
            "sanitized_content": data.get("sanitized_content"),
            "sanitized_messages": None if messages is None else tuple(messages),
            "scan_complete": data["scan_complete"],
            "raw": data,
        }

    @classmethod
    def build(cls, data: Json) -> Scan:
        return cls(**cls.values(data))

    @property
    def usable(self) -> bool:
        """Whether the content may be used, in its sanitized form if there is one."""
        return self.decision in _USABLE

    def text_or_raise(self, original: str) -> str:
        """The text to go on with: sanitized if necessary, otherwise ``original``.

        Raises ``ContentBlockedError`` if it must not be used.
        """
        self._check(masked=self.sanitized_content is not None)
        return original if self.sanitized_content is None else self.sanitized_content

    def messages_or_raise(self, original: Iterable[Json]) -> list[dict[str, Any]]:
        """Like ``text_or_raise``, for a conversation."""
        self._check(masked=self.sanitized_messages is not None)
        chosen = original if self.sanitized_messages is None else self.sanitized_messages
        return [dict(message) for message in chosen]

    def _check(self, *, masked: bool) -> None:
        if not self.usable:
            raise ContentBlockedError(self)
        if self.decision is Decision.SANITIZE and not masked:
            # Otherwise the caller would go on with the text that had to be masked.
            raise InvalidResponseError("The answer lacks the sanitized form.")


@dataclass(frozen=True)
class ItemScan(Scan):
    """The outcome for one of several texts."""

    id: str

    @classmethod
    def build(cls, data: Json) -> ItemScan:
        return cls(**cls.values(data), id=data["id"])


@dataclass(frozen=True)
class ContextScan:
    """The outcome for retrieved chunks."""

    request_id: str
    usable_chunk_ids: tuple[str, ...]
    results: tuple[ItemScan, ...]

    @classmethod
    def build(cls, data: Json) -> ContextScan:
        return cls(
            request_id=data["request_id"],
            usable_chunk_ids=tuple(data["usable_chunk_ids"]),
            results=tuple(ItemScan.build(item) for item in data["results"]),
        )

    def usable_chunks(self, original: Sequence[Json]) -> list[dict[str, Any]]:
        """The chunks that may go to the model, sanitized where necessary."""
        by_id = {result.id: result for result in self.results}
        return [
            {**chunk, "content": by_id[chunk["id"]].text_or_raise(chunk["content"])}
            for chunk in original
            if chunk["id"] in by_id and by_id[chunk["id"]].usable
        ]


@dataclass(frozen=True)
class ToolScan(Scan):
    """The outcome for a tool call, or for what a tool returned."""

    tool_name: str
    authorized: bool
    sanitized_arguments: Json | None = field(repr=False)

    @classmethod
    def build(cls, data: Json) -> ToolScan:
        if not isinstance(data["authorized"], bool):
            raise TypeError
        return cls(
            **cls.values(data),
            tool_name=data["tool_name"],
            authorized=data["authorized"],
            sanitized_arguments=data.get("sanitized_arguments"),
        )

    @property
    def usable(self) -> bool:
        return self.authorized and super().usable

    @property
    def needs_approval(self) -> bool:
        """A person has to agree before the tool may run."""
        return self.decision is Decision.REQUIRE_APPROVAL

    def arguments_or_raise(self, original: Json) -> dict[str, Any]:
        """The arguments to run the tool with. Raises unless the call is authorized."""
        self._check(masked=self.sanitized_arguments is not None)
        chosen = original if self.sanitized_arguments is None else self.sanitized_arguments
        return dict(chosen)


@dataclass(frozen=True)
class Document:
    id: str
    status: str
    filename: str
    file_type: str
    size: int
    sha256: str
    raw: Json = field(repr=False, compare=False)

    @classmethod
    def build(cls, data: Json) -> Document:
        names = ("id", "status", "filename", "file_type", "size", "sha256")
        return cls(**{name: data[name] for name in names}, raw=data)

    @property
    def waiting(self) -> bool:
        return self.status in ("QUEUED", "SCANNING")

    @property
    def approved(self) -> bool:
        """The only status in which a document may be used."""
        return self.status == "APPROVED"


@dataclass(frozen=True)
class Identity:
    """What the API key belongs to."""

    organization_id: str
    project_id: str
    project_name: str
    key_prefix: str
    scopes: tuple[str, ...]
    rate_limit_per_minute: int

    @classmethod
    def build(cls, data: Json) -> Identity:
        return cls(
            organization_id=data["organization_id"],
            project_id=data["project_id"],
            project_name=data["project_name"],
            key_prefix=data["key_prefix"],
            scopes=tuple(data["scopes"]),
            rate_limit_per_minute=data["rate_limit_per_minute"],
        )
