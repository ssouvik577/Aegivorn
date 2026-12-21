"""The clients against a stand-in gateway. tests/test_sdk.py in the main project uses a real one."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import inspect
import io
import json
import time
from pathlib import Path
from typing import Any

import httpx
import pytest

import aegivorn
from aegivorn import AegivornClient, AsyncAegivornClient, Decision, _client, verify_webhook

KEY = "aeg_live_abcdefgh" + "x" * 43
URL = "https://gateway.example.com"
DOCUMENT_ID = "0b8f5bd4-9f0c-4b1a-8c64-0b1f5c1f6f11"


def scan(decision: str = "ALLOW", **values: Any) -> dict[str, Any]:
    return {
        "request_id": "req_1",
        "decision": decision,
        "evaluated_decision": decision,
        "risk_score": 10,
        "risk_level": "LOW",
        "findings": [
            {
                "category": "PII",
                "type": "EMAIL_ADDRESS",
                "severity": "LOW",
                "confidence": 1.0,
                "detector": "pii",
                "action": decision,
                "new_field": "ignored",
            }
        ],
        "reasons": [],
        "sanitized_content": None,
        "scan_complete": True,
        "another_new_field": 1,
    } | values


def document(status: str) -> dict[str, Any]:
    return {
        "id": DOCUMENT_ID,
        "status": status,
        "filename": "a.txt",
        "file_type": "txt",
        "size": 1,
        "sha256": "0",
    }


class Gateway:
    """Gives the prepared answers in turn, the last one again and again."""

    def __init__(self, *answers: Any) -> None:
        self.answers = list(answers)
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        request.read()
        self.requests.append(request)
        answer = self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]
        if isinstance(answer, Exception):
            raise answer
        if isinstance(answer, httpx.Response):
            return httpx.Response(
                answer.status_code, headers=answer.headers, content=answer.content
            )
        return httpx.Response(200, json=answer)

    def client(self, **options: Any) -> AegivornClient:
        return AegivornClient(KEY, URL, transport=httpx.MockTransport(self), **options)

    @property
    def sent(self) -> Any:
        return json.loads(self.requests[-1].content)


@pytest.fixture(autouse=True)
def pauses(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    """Remember pauses instead of making them."""
    made: list[float] = []
    monkeypatch.setattr(_client.time, "sleep", made.append)
    return made


# --- Scans -------------------------------------------------------------------


def test_input() -> None:
    gateway = Gateway(scan("SANITIZE", sanitized_content="Mail [EMAIL_1]"))
    result = gateway.client().scan_input(content="Mail anna@example.com")
    assert result.decision is Decision.SANITIZE
    assert result.sanitized_content == "Mail [EMAIL_1]"
    assert result.text_or_raise("Mail anna@example.com") == "Mail [EMAIL_1]"
    assert result.findings[0].type == "EMAIL_ADDRESS"
    assert result.raw["another_new_field"] == 1
    request = gateway.requests[0]
    assert str(request.url) == f"{URL}/api/v1/scan/input/"
    assert request.headers["Authorization"] == f"Bearer {KEY}"
    assert gateway.sent == {"content": "Mail anna@example.com"}
    assert "EMAIL_1" not in repr(result), "content does not belong in logs"


def test_conversation() -> None:
    masked = [{"role": "user", "content": "[EMAIL_1]"}]
    messages = [{"role": "user", "content": "anna@example.com"}]
    gateway = Gateway(scan("SANITIZE", sanitized_messages=masked), scan())
    client = gateway.client()
    assert client.scan_input(messages=messages).messages_or_raise(messages) == masked
    assert client.scan_input(messages=messages).messages_or_raise(messages) == messages


@pytest.mark.parametrize("values", [{}, {"content": "a", "messages": []}])
def test_either_content_or_messages(values: dict[str, Any]) -> None:
    with pytest.raises(ValueError, match="either"):
        Gateway(scan()).client().scan_input(**values)


@pytest.mark.parametrize("decision", ["BLOCK", "QUARANTINE", "REQUIRE_APPROVAL"])
def test_blocked_content_raises(decision: str) -> None:
    result = Gateway(scan(decision)).client().scan_output("x")
    assert not result.usable
    with pytest.raises(aegivorn.ContentBlockedError, match="EMAIL_ADDRESS") as caught:
        result.text_or_raise("x")
    assert caught.value.scan is result


def test_a_missing_sanitized_form_is_not_replaced_by_the_original() -> None:
    result = Gateway(scan("SANITIZE")).client().scan_output("x")
    with pytest.raises(aegivorn.InvalidResponseError):
        result.text_or_raise("x")


def test_context() -> None:
    chunks = [{"id": name, "content": name, "score": 0.5} for name in ("a", "b", "c")]
    results = [
        scan(id="a"),
        scan("BLOCK", id="b"),
        scan("SANITIZE", id="c", sanitized_content="*"),
    ]
    gateway = Gateway({"request_id": "r", "usable_chunk_ids": ["a", "c"], "results": results})
    result = gateway.client().scan_context(chunks)
    assert result.usable_chunks(chunks) == [chunks[0], chunks[2] | {"content": "*"}]
    assert "score" not in str(gateway.sent), "the gateway gets what it knows only"


def test_batch() -> None:
    gateway = Gateway({"results": [scan(id="1"), scan("BLOCK", id="2")]})
    items = [{"id": "1", "scan_type": "USER_INPUT", "content": "x"}]
    assert [item.usable for item in gateway.client().scan_batch(items)] == [True, False]


# --- Tools -------------------------------------------------------------------


def tool(decision: str = "ALLOW", **values: Any) -> dict[str, Any]:
    usable = decision in ("ALLOW", "FLAG", "SANITIZE")
    return scan(decision, tool_name="t", authorized=usable, sanitized_arguments=None) | values


def test_tools() -> None:
    gateway = Gateway(
        tool(),
        tool("SANITIZE", sanitized_arguments={"a": "*"}),
        tool("REQUIRE_APPROVAL"),
        tool(sanitized_content=None),
    )
    client = gateway.client()
    call = client.authorize_tool("t", {"a": 1}, session_id="s", granted_scopes={"y", "x"})
    assert call.arguments_or_raise({"a": 1}) == {"a": 1}
    assert gateway.sent == {
        "tool_name": "t",
        "arguments": {"a": 1},
        "session_id": "s",
        "granted_scopes": ["x", "y"],
    }
    assert client.authorize_tool("t", {"a": 1}).arguments_or_raise({"a": 1}) == {"a": "*"}
    held = client.authorize_tool("t", {})
    assert held.needs_approval
    with pytest.raises(aegivorn.ContentBlockedError):
        held.arguments_or_raise({})
    assert client.scan_tool_response("t", "out").text_or_raise("out") == "out"


def test_a_tool_needs_both_signs_of_permission() -> None:
    result = Gateway(tool("ALLOW", authorized=False)).client().authorize_tool("t", {})
    with pytest.raises(aegivorn.ContentBlockedError):
        result.arguments_or_raise({})
    with pytest.raises(aegivorn.InvalidResponseError):
        Gateway(tool(authorized="false")).client().authorize_tool("t", {})


# --- Documents ---------------------------------------------------------------


def test_upload_variants(tmp_path: Path) -> None:
    path = tmp_path / "a.txt"
    path.write_bytes(b"hello")
    gateway = Gateway(document("QUEUED"))
    client = gateway.client()
    client.upload_document(path)
    client.upload_document(b"hello", filename="a.txt")
    with path.open("rb") as file:
        client.upload_document(file)
    for request in gateway.requests:
        assert b'filename="a.txt"' in request.content
        assert b"hello" in request.content
    for nameless in (b"hello", io.BytesIO(b"hello")):
        with pytest.raises(ValueError, match="filename"):
            client.upload_document(nameless)


def test_waiting(pauses: list[float]) -> None:
    gateway = Gateway(document("QUEUED"), document("SCANNING"), document("APPROVED"))
    result = gateway.client().wait_for_document(DOCUMENT_ID, interval=2)
    assert result.approved
    assert pauses == [2, 2]
    with pytest.raises(aegivorn.DocumentTimeoutError):
        Gateway(document("QUEUED")).client().wait_for_document(DOCUMENT_ID, timeout=0)


def test_report_and_deletion() -> None:
    gateway = Gateway({"status": "APPROVED"})
    assert gateway.client().get_report(DOCUMENT_ID) == {"status": "APPROVED"}
    gateway = Gateway(httpx.Response(204))
    gateway.client().delete_document(DOCUMENT_ID)
    assert gateway.requests[0].method == "DELETE"


def test_identifiers_cannot_change_the_path() -> None:
    gateway = Gateway({})
    with pytest.raises(ValueError, match="UUID"):
        gateway.client().get_report("../../whoami")
    assert gateway.requests == []


# --- Errors and repetition ---------------------------------------------------


@pytest.mark.parametrize(
    ("status", "kind"),
    [
        (400, aegivorn.InvalidRequestError),
        (401, aegivorn.AuthenticationError),
        (403, aegivorn.PermissionDeniedError),
        (404, aegivorn.NotFoundError),
        (409, aegivorn.ConflictError),
        (413, aegivorn.ContentTooLargeError),
        (429, aegivorn.RateLimitError),
        (500, aegivorn.ServiceUnavailableError),
        (302, aegivorn.APIError),
    ],
)
def test_errors(status: int, kind: type[Exception]) -> None:
    body = {"request_id": "req_9", "error": {"code": "c", "message": "m", "fields": {"a": ["b"]}}}
    gateway = Gateway(httpx.Response(status, json=body, headers={"Retry-After": "7"}))
    with pytest.raises(kind) as caught:
        gateway.client().scan_input("x")
    error = caught.value
    assert isinstance(error, aegivorn.APIError)
    assert (error.code, error.request_id, error.retry_after) == ("c", "req_9", 7)
    assert error.fields == {"a": ["b"]}


@pytest.mark.parametrize("content", [b"<html>", b"[]", b'{"error": "text"}', b""])
def test_errors_from_something_in_between(content: bytes) -> None:
    with pytest.raises(aegivorn.ServiceUnavailableError, match="502"):
        Gateway(httpx.Response(502, content=content)).client().scan_input("x")


@pytest.mark.parametrize(
    "answer",
    [
        httpx.Response(200, content=b"<html>"),
        {},
        [],
        None,
        scan("PROBABLY_FINE"),
        scan(findings=None),
    ],
)
def test_an_answer_that_cannot_be_understood(answer: Any) -> None:
    with pytest.raises(aegivorn.InvalidResponseError):
        Gateway(answer).client().scan_input("x")


FAILURES = [
    httpx.Response(503),
    httpx.Response(429),
    httpx.ConnectError("x"),
    httpx.ReadTimeout("x"),
]
IDENTITY = {
    "organization_id": "o",
    "project_id": "p",
    "project_name": "n",
    "key_prefix": "k",
    "scopes": ["scan"],
    "rate_limit_per_minute": 1,
}


@pytest.mark.parametrize("failure", FAILURES)
def test_scans_are_never_repeated(failure: Any, pauses: list[float]) -> None:
    gateway = Gateway(failure, scan())
    with pytest.raises(aegivorn.AegivornError):
        gateway.client().scan_input("x")
    assert len(gateway.requests) == 1
    assert pauses == []


@pytest.mark.parametrize("failure", FAILURES)
def test_reading_is_repeated(failure: Any, pauses: list[float]) -> None:
    gateway = Gateway(failure, failure, IDENTITY)
    assert gateway.client().whoami().scopes == ("scan",)
    assert len(pauses) == 2
    with pytest.raises(aegivorn.AegivornError):
        Gateway(failure, failure, IDENTITY).client(max_retries=1).whoami()


def test_the_wanted_pause_is_kept_if_it_is_short(pauses: list[float]) -> None:
    Gateway(httpx.Response(429, headers={"Retry-After": "7"}), IDENTITY).client().whoami()
    assert pauses == [7]
    with pytest.raises(aegivorn.RateLimitError):
        Gateway(httpx.Response(429, headers={"Retry-After": "999"})).client().whoami()


def test_timeouts_are_told_apart() -> None:
    with pytest.raises(aegivorn.APITimeoutError):
        Gateway(httpx.ReadTimeout("x")).client().scan_input("x")
    with pytest.raises(aegivorn.APIConnectionError) as caught:
        Gateway(httpx.ConnectError("x")).client().scan_input("x")
    assert not isinstance(caught.value, aegivorn.APITimeoutError)


# --- Configuration -----------------------------------------------------------


@pytest.mark.parametrize(
    "url", ["gateway.example.com", "ftp://x/", "http://gateway.example.com", ""]
)
def test_unsuitable_addresses(url: str) -> None:
    with pytest.raises(ValueError, match="http"):
        AegivornClient(KEY, url)


def test_suitable_addresses() -> None:
    for url in ("http://localhost:8000/", "http://127.0.0.1", "https://x.example/prefix/"):
        AegivornClient(KEY, url).close()
    AegivornClient(KEY, "http://web:8000", allow_insecure=True).close()


@pytest.mark.parametrize("key", ["", "a b", "a\nb", "ä"])
def test_malformed_keys(key: str) -> None:
    with pytest.raises(ValueError, match="api_key"):
        AegivornClient(key, URL)


def test_the_key_is_not_shown() -> None:
    with AegivornClient(KEY, URL) as client:
        assert KEY not in repr(client) + str(vars(client))


def test_version() -> None:
    import re

    text = (Path(__file__).parents[1] / "pyproject.toml").read_text("utf-8")
    found = re.search(r'^version = "(.+)"', text, re.M)
    assert found is not None
    assert found[1] == aegivorn.__version__ == _client.VERSION


# --- Asynchronous ------------------------------------------------------------


def test_the_asynchronous_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    gateway = Gateway(
        scan(),
        httpx.Response(503),
        IDENTITY,
        document("QUEUED"),
        document("QUEUED"),
        document("APPROVED"),
    )
    path = tmp_path / "a.txt"
    path.write_bytes(b"hello")
    monkeypatch.setattr(_client.random, "uniform", lambda *_: 0)

    async def run() -> None:
        transport = httpx.MockTransport(gateway)
        async with AsyncAegivornClient(KEY, URL, transport=transport) as client:
            assert (await client.scan_input("x")).usable
            assert (await client.whoami()).project_name == "n"
            uploaded = await client.upload_document(path)
            assert (await client.wait_for_document(uploaded.id, interval=0)).approved

    asyncio.run(run())
    assert len(gateway.requests) == 6


def test_the_asynchronous_client_does_not_repeat_scans() -> None:
    async def run(gateway: Gateway) -> None:
        transport = httpx.MockTransport(gateway)
        async with AsyncAegivornClient(KEY, URL, transport=transport) as client:
            await client.authorize_tool("t", {})

    for failure in (httpx.Response(503), httpx.ConnectError("x")):
        gateway = Gateway(failure, tool())
        with pytest.raises(aegivorn.AegivornError):
            asyncio.run(run(gateway))
        assert len(gateway.requests) == 1


def test_both_clients_have_the_same_methods() -> None:
    def methods(kind: type) -> dict[str, list[str]]:
        return {
            name: list(inspect.signature(member).parameters)
            for name, member in vars(kind).items()
            if inspect.isfunction(member) and not name.startswith("_")
        }

    assert methods(AegivornClient) == methods(AsyncAegivornClient)


# --- Webhooks ----------------------------------------------------------------


def signed(body: bytes, *, secret: str = "s", at: float | None = None) -> str:
    stamp = int(time.time() if at is None else at)
    digest = hmac.new(secret.encode(), f"{stamp}.".encode() + body, hashlib.sha256)
    return f"t={stamp},v1={digest.hexdigest()}"


def test_a_genuine_message() -> None:
    body = b'{"event": "incident.opened"}'
    assert verify_webhook(body, signed(body), "s")["event"] == "incident.opened"


def test_other_messages() -> None:
    body = b"{}"
    for signature in (
        "",
        "v1=abc",
        "t=x,v1=abc",
        "t=1,v1=é",
        signed(body, secret="other"),
        signed(b"{ }"),
        signed(body, at=time.time() - 301),
        signed(body, at=time.time() + 301),
    ):
        with pytest.raises(aegivorn.WebhookSignatureError):
            verify_webhook(body, signature, "s")
