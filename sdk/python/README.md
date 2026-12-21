# aegivorn-sdk

Python client for the [Aegivorn](../../README.md) AI security gateway. Needs Python 3.10 or later and `httpx`.

The package is not on PyPI yet. Every installation of Aegivorn offers it under **Developers**, **Python SDK**. Or install it from this directory:

```
pip install ./sdk/python
```

## Use

```python
from aegivorn import AegivornClient, ContentBlockedError

client = AegivornClient(api_key="aeg_live_…", base_url="http://localhost:8000")

result = client.scan_input(content="My address is anna@example.com")
result.decision  # Decision.SANITIZE
result.sanitized_content  # "My address is [EMAIL_1]"
```

Most code wants "the text to go on with, or an exception":

```python
try:
    prompt = client.scan_input(user_text).text_or_raise(user_text)
except ContentBlockedError as blocked:
    print("Stopped:", blocked.scan.findings)
```

`text_or_raise` returns the sanitized text where there is one. Reading only `decision` and then using the original text is the most common mistake.

| Method | Scope of the key | Purpose |
| --- | --- | --- |
| `scan_input(content)` or `scan_input(messages=…)` | `scan` | What a user wrote |
| `scan_output(content)` | `scan` | What a model answered |
| `scan_context(chunks)` | `scan` | Retrieved chunks; `.usable_chunks(chunks)` gives those to keep |
| `scan_batch(items)` | `scan` | Several texts of different kinds |
| `authorize_tool(name, arguments, session_id=, granted_scopes=)` | `tools:authorize` | Before a tool runs; `.arguments_or_raise(arguments)` |
| `scan_tool_response(name, response)` | `tools:authorize` | After it ran |
| `upload_document(file)`, `wait_for_document(id)`, `get_report(id)`, `delete_document(id)` | `documents:write`, `documents:read` | Files |
| `whoami()` | any | Checks the configuration |

`AsyncAegivornClient` has the same methods, to be awaited.

## Errors

Every exception is an `AegivornError`. After any of them, treat the content as not inspected and do not use it.

| Exception | Meaning |
| --- | --- |
| `ContentBlockedError` | The policy does not let the content pass. Only from the `…_or_raise` helpers |
| `AuthenticationError`, `PermissionDeniedError` | The key is wrong, or lacks a scope |
| `InvalidRequestError`, `ContentTooLargeError` | The request is wrong; see `fields` |
| `RateLimitError` | Too many requests; see `retry_after` |
| `ServiceUnavailableError` | The gateway failed; nothing was inspected |
| `APIConnectionError`, `APITimeoutError` | It could not be reached, or did not answer in time |
| `InvalidResponseError` | The answer cannot be understood |

## Connections, timeouts and repetitions

Create one client and keep it: it reuses connections and can be shared between threads. The default timeout is 30 seconds, 5 to connect. `timeout` takes a number or an `httpx.Timeout`, `limits` an `httpx.Limits`.

Requests that only read are repeated up to `max_retries` times (2) after a connection error or status 429, 502, 503 or 504. **Scans, uploads and tool calls are never repeated automatically**, because each is recorded and tool calls count towards limits. Repeat them yourself if that is fine for you.

Plain `http` is accepted for `localhost` only. Pass `allow_insecure=True` for a gateway inside a network that you trust.

## Webhooks

```python
from aegivorn import WebhookSignatureError, verify_webhook

message = verify_webhook(
    request.body,
    request.headers["X-Aegivorn-Signature"],
    secret="whsec_…",
)
message["event"]  # "incident.opened"
```

More in [docs/integrations.md](../../docs/integrations.md).
