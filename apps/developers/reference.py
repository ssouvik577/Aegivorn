"""Turns the description of the API into what the reference page shows.

It is the description that the application derives from its own code, so the page
cannot disagree with the API.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from functools import lru_cache
from typing import Any

from drf_spectacular.generators import SchemaGenerator

from apps.api_keys.models import Scope
from apps.developers import samples

_MAX_DEPTH = 3

# In the order in which somebody new will need them.
GROUPS = {
    "Identity": ("Check your key", "Which project a key belongs to, and what it may do."),
    "Gateway": (
        "Chat through Aegivorn",
        "Works like the API of OpenAI. Questions and answers are checked on the way.",
    ),
    "Scanning": (
        "Check texts",
        "Send a text and get a decision. Use this when you call the AI yourself.",
    ),
    "Agents": ("Tools of AI agents", "Ask before an agent runs a tool, and check what came back."),
    "Documents": ("Check files", "Upload a file and wait until it is approved or rejected."),
    "Incidents": ("Incidents", "Read serious threats, and close them from another system."),
    "Policies": ("Policies", "Manage what happens with findings."),
    "Analytics": ("Analytics", "Figures for your own reports."),
    "Audit": ("Records", "Every scan and every change, for an archive or a security system."),
}

# Within a group these come first. The others follow by their address.
FIRST = (
    "POST /api/v1/scan/input/",
    "POST /api/v1/scan/output/",
    "POST /api/v1/scan/context/",
    "POST /api/v1/documents/upload/",
    "GET /api/v1/documents/{document_id}/status/",
    "GET /api/v1/documents/{document_id}/report/",
    "GET /api/v1/analytics/overview/",
)

MEANINGS = {
    "400": "The request is wrong. The answer says which field.",
    "401": "The key is missing, wrong, expired or revoked.",
    "403": "The key lacks the permission, or the policy stopped the text.",
    "404": "It does not exist, or belongs to somebody else.",
    "409": "Not possible in the present state.",
    "413": "The text or file is too large.",
    "429": "Too many requests. Wait as long as Retry-After says.",
    "502": "The AI provider failed.",
    "503": "Something needed is unavailable. Nothing was checked.",
    "504": "The AI provider did not answer in time.",
}


@dataclass(frozen=True, slots=True)
class Field:
    name: str
    type: str
    required: bool = False
    help: str = ""
    choices: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class Endpoint:
    key: str
    method: str
    path: str
    summary: str
    description: str
    scopes: tuple[tuple[str, str], ...]
    path_parameters: tuple[Field, ...]
    query_parameters: tuple[Field, ...]
    body: tuple[Field, ...]
    answer: tuple[Field, ...]
    errors: tuple[tuple[str, str], ...]
    example: str
    upload: bool
    samples: dict[str, str]


@dataclass(frozen=True, slots=True)
class Group:
    key: str
    title: str
    text: str
    endpoints: tuple[Endpoint, ...]


@lru_cache(maxsize=1)
def _groups() -> tuple[Group, ...]:
    document = SchemaGenerator().get_schema(request=None, public=True)  # type: ignore[no-untyped-call]
    by_tag: dict[str, list[Endpoint]] = {tag: [] for tag in GROUPS}
    for path, methods in document["paths"].items():
        for method, operation in methods.items():
            endpoint = _endpoint(document, method.upper(), path, operation)
            by_tag[operation["tags"][0]].append(endpoint)
    return tuple(
        Group(tag.lower(), *GROUPS[tag], tuple(sorted(endpoints, key=_position)))
        for tag, endpoints in by_tag.items()
    )


def _position(endpoint: Endpoint) -> tuple[int, str]:
    name = f"{endpoint.method} {endpoint.path}"
    return (FIRST.index(name) if name in FIRST else len(FIRST), endpoint.path)


def groups(base: str) -> tuple[Group, ...]:
    """With samples that use the address under which the application was opened."""
    return tuple(
        replace(
            group,
            endpoints=tuple(
                replace(e, samples=samples.samples(e.method, e.path, base=base, upload=e.upload))
                for e in group.endpoints
            ),
        )
        for group in _groups()
    )


def _endpoint(document: Any, method: str, path: str, operation: Any) -> Endpoint:
    sent = (operation.get("requestBody") or {}).get("content", {})
    upload = "multipart/form-data" in sent
    parameters = operation.get("parameters", [])
    answers = operation["responses"]
    success = [
        answers[code].get("content", {}) for code in ("200", "201", "202") if code in answers
    ]
    body, answer = _format(sent), _format(success[0]) if success else None
    example = samples.BODIES.get(f"{method} {path}")
    return Endpoint(
        key=operation["operationId"].replace("_", "-"),
        method=method,
        path=path,
        summary=operation["summary"],
        description=operation.get("description", "").replace("`", ""),
        scopes=tuple((scope, str(Scope(scope).label)) for scope in operation["x-scopes"]),
        path_parameters=_parameters(document, parameters, "path"),
        query_parameters=_parameters(document, parameters, "query"),
        body=tuple(_fields(document, body)) if body else (),
        answer=tuple(_fields(document, answer)) if answer else (),
        errors=tuple((c, MEANINGS[c]) for c in sorted(answers) if c in MEANINGS),
        example="" if example is None else samples.body_text(example),
        upload=upload,
        samples={},
    )


def _format(content: dict[str, Any]) -> Any:
    """The one format in which something is sent or answered, if any."""
    return next((item.get("schema") for item in content.values()), None)


def _parameters(document: Any, parameters: list[Any], place: str) -> tuple[Field, ...]:
    return tuple(
        _field(document, p["name"], p["schema"], p.get("required", False), p.get("description", ""))
        for p in parameters
        if p["in"] == place
    )


def _resolved(document: Any, schema: Any) -> Any:
    """Follow references. Combinations are used here only to add a text to one."""
    while True:
        if "$ref" in schema:
            schema = document["components"]["schemas"][schema["$ref"].rsplit("/", 1)[-1]]
        elif "allOf" in schema:
            schema = {**schema["allOf"][0], **{k: v for k, v in schema.items() if k != "allOf"}}
        else:
            return schema


def _field(document: Any, name: str, schema: Any, required: bool, text: str = "") -> Field:  # noqa: FBT001
    own = _resolved(document, schema)
    options = own.get("oneOf") or []
    choices = own.get("enum") or [
        value for option in options for value in _resolved(document, option).get("enum", [])
    ]
    kind = "text" if choices else _kind(document, own)
    return Field(
        name=name,
        type=kind,
        required=required,
        help=(text or schema.get("description") or "").split("\n* `")[0].strip().replace("`", ""),
        choices=tuple(str(choice) for choice in choices if choice is not None),
    )


def _kind(document: Any, schema: Any) -> str:
    kind = schema.get("type", "object")
    if kind == "array":
        items = _resolved(document, schema.get("items", {}))
        return f"list of {_kind(document, items)}"
    formats = {
        "date-time": "date and time",
        "uuid": "identifier",
        "uri": "address",
        "binary": "file",
    }
    names = {
        "string": "text",
        "integer": "whole number",
        "number": "number",
        "boolean": "yes or no",
    }
    return formats.get(schema.get("format", "")) or names.get(kind, "object")


def _fields(document: Any, schema: Any, prefix: str = "", depth: int = 0) -> list[Field]:
    """One row for each field, with those of inner objects below theirs."""
    schema = _resolved(document, schema)
    if schema.get("type") == "array":
        return _fields(document, schema["items"], f"{prefix}[].", depth)
    rows = []
    for name, inner in schema.get("properties", {}).items():
        required = name in schema.get("required", ())
        rows.append(_field(document, prefix + name, inner, required))
        own = _resolved(document, inner)
        target = _resolved(document, own["items"]) if own.get("type") == "array" else own
        if depth < _MAX_DEPTH and target.get("properties"):
            mark = "[]" if own.get("type") == "array" else ""
            rows += _fields(document, target, f"{prefix}{name}{mark}.", depth + 1)
    return rows
