# Integrations

There are two ways to use Aegivorn, and they can be combined:

- **As a gateway:** change the address and key of your model client. Questions and answers are inspected on the way. See [gateway.md](gateway.md).
- **As a service you ask:** send a text, get a decision. Needed for what the gateway does not see: retrieved chunks, tool calls, files, and models it does not reach.

## Python SDK

The SDK comes with every installation. Under **Developers**, **Python SDK** you find the command with the address of yours, for example:

```bash
pip install https://ai.example.com/static/sdk/aegivorn_sdk-0.1.0-py3-none-any.whl
```

From this repository, `pip install ./sdk/python` does the same.

```python
from aegivorn import AegivornClient

client = AegivornClient(api_key="aeg_live_…", base_url="http://localhost:8000")
text = client.scan_input(user_text).text_or_raise(user_text)
```

[sdk/python/README.md](../sdk/python/README.md) lists all methods and errors. The package is not on PyPI.

Two rules matter more than the rest:

1. **Go on with the returned text, not with the original.** If something was masked, they differ.
2. **An error means "not inspected".** Do not fall back to using the text anyway.

## Examples

All of them are in [examples](../examples) and can be started directly.

| You use | Example | How it fits |
|---|---|---|
| OpenAI's Python package | [openai_client.py](../examples/openai_client.py) | `base_url` and `api_key` point to the gateway |
| LangChain | [langchain_rag.py](../examples/langchain_rag.py) | The model through the gateway, a step after the retriever scans documents |
| LlamaIndex | [llamaindex_rag.py](../examples/llamaindex_rag.py) | A node postprocessor scans what was retrieved |
| Your own retrieval | [custom_rag.py](../examples/custom_rag.py) | `scan_context` before the prompt is built |
| An agent with tools | [tool_agent.py](../examples/tool_agent.py) | Asks before each tool, scans each result. See [agent-tools.md](agent-tools.md) |
| FastAPI | [fastapi_app.py](../examples/fastapi_app.py) | The asynchronous client, shared by the service |
| Django | [django_app.py](../examples/django_app.py) | A view that scans, and one that receives webhooks |

Checked on 2026-12-15 against the application with a stand-in for the model provider, using openai 3.69.1, langchain-openai 1.8.10, llama-index-core 0.14.26, llama-index-llms-openai-like 0.9.0 and fastapi 0.168.1. [tests/test_examples.py](../tests/test_examples.py) repeats this. Other versions may behave differently.

With libraries that retry on their own, switch that off for calls through the gateway. Every attempt is inspected, recorded and possibly charged again.

## Webhooks

Aegivorn can tell another system when something happens. Add a webhook on the project's page. It needs an organization administrator.

| Event | When |
|---|---|
| `incident.opened` | A new incident, not its repetitions |
| `incident.closed` | Somebody resolved or dismissed it |
| `document.finished` | A document scan ended, with its status |
| `webhook.test` | Only when you choose **Test** |

```json
{
  "event": "incident.opened",
  "created_at": "2026-12-15T10:30:00+00:00",
  "organization_id": "…",
  "project_id": "…",
  "data": {"incident_id": "…", "category": "PROMPT_INJECTION", "severity": "HIGH", "status": "OPEN", "decision": "BLOCK", "highest_risk": 73, "occurrences": 1, "first_seen_at": "…", "last_seen_at": "…"}
}
```

Messages carry identifiers and kinds, never scanned text, notes or file names.

**Check the signature**, because anyone can send requests to your address. The header `X-Aegivorn-Signature` is `t=<seconds>,v1=<hex>`, where the second part is the HMAC-SHA256 of `<seconds>.<body>` with the secret shown when the webhook was created. In Python, `aegivorn.verify_webhook` does this and refuses messages older than five minutes.

Answer with a 2xx status within 10 seconds. Otherwise the message is repeated after 1 minute, 5 minutes, 30 minutes and 2 hours, and then given up. A message can arrive twice, so remember `X-Aegivorn-Delivery`. **Deliveries** on the project's page shows what happened.

Addresses must use `https` and lead to the public internet. Redirects are not followed. To reach an internal system, the operator lists its host name:

```bash
AEGIVORN_WEBHOOK_PRIVATE_HOSTS=siem.internal,host.docker.internal
```

Hosts on this list may also use plain `http`.

The format is Aegivorn's own. Services that expect another one, such as Slack, need something in between.
