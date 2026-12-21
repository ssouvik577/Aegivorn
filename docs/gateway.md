# Gateway

`POST /v1/chat/completions` accepts requests in the format of the OpenAI API, inspects them, forwards them to a model, and inspects the answer before returning it.

```mermaid
sequenceDiagram
    participant App
    participant Aegivorn
    participant Model as Model provider
    App->>Aegivorn: messages, Aegivorn API key
    Aegivorn->>Aegivorn: key, scope, rate limit, project policy
    Aegivorn->>Aegivorn: inspect input, record outcome
    alt policy stops it
        Aegivorn-->>App: 403 content_blocked
    else passes, possibly masked
        Aegivorn->>Model: messages, provider credential
        Model-->>Aegivorn: complete answer
        Aegivorn->>Aegivorn: inspect output, record outcome
        Aegivorn-->>App: answer, or 403 response_blocked
    end
```

Your application never sees the provider's credential. If inspecting or recording fails, nothing is forwarded or delivered.

## Setting it up

1. Permit the provider's address. The operator lists origins in `.env`, and nobody can add others in the dashboard:

   ```bash
   AEGIVORN_UPSTREAM_ALLOWLIST=https://api.openai.com,http://host.docker.internal:11434
   ```

   Without this line only `https://api.openai.com` is permitted. Restart afterwards.
2. On the project's page, choose **Connect provider** and list the model names it serves.

   | Type | Address | Permit this origin |
   |---|---|---|
   | OpenAI | not needed | `https://api.openai.com` |
   | Ollama on the same computer | `http://host.docker.internal:11434` | the same |
   | OpenAI-compatible service | its base URL, usually ending in `/v1` | its scheme and host |
   | Azure OpenAI | `https://NAME.openai.azure.com/openai/v1`; the model is the name of the deployment | `https://NAME.openai.azure.com` |
   | Anthropic | not needed | `https://api.anthropic.com` |

   OpenAI-compatible services have been used for real, with Groq. The adapters for Azure and Anthropic follow the published formats and are **tested with stand-ins only**.

3. Create an API key with the permission **Call models through the gateway**.

## Calling it

```bash
curl http://localhost:8000/v1/chat/completions \
  -H "Authorization: Bearer $AEGIVORN_API_KEY" -H "Content-Type: application/json" \
  -d '{"model": "llama3", "messages": [{"role": "user", "content": "Hello"}]}'
```

With the OpenAI library for Python, only the key and address change:

```python
from openai import OpenAI

client = OpenAI(api_key="YOUR_AEGIVORN_API_KEY", base_url="http://localhost:8000/v1")
```

The response headers `X-Aegivorn-Input-Decision` and `X-Aegivorn-Output-Decision` tell whether something was masked. `X-Request-ID` leads to the entry under **Security events**.

## What is supported

Text messages with the roles `system`, `developer`, `user` and `assistant`, and the parameters `temperature`, `top_p`, `max_tokens`, `max_completion_tokens`, `n`, `stop`, `seed`, `presence_penalty`, `frequency_penalty`, `response_format` and `user`. Ollama does not support `n` above 1 or `user`. Anthropic supports only `temperature` up to 1, `top_p`, `stop` and the two limits; without a limit, 4096 tokens are requested. Some models refuse `temperature` or `top_p` themselves, which comes back as `upstream_rejected_request`.

**Everything else is refused with an error, never ignored.** In particular:

- **Streaming**, because text would be delivered before it could be inspected
- **Tools.** An agent asks about its tools separately; see [agent-tools.md](agent-tools.md)
- **Images and audio**, which are not inspected

Text in `stop`, `user` and `response_format` is inspected too. If it contains personal data the request is refused, since replacing text there would change its meaning.

The answer is rebuilt from the inspected fields. Anything else the provider sent, such as a reasoning trace, is left out.

## Errors

Errors have the format of the OpenAI API: `{"error": {"message", "type", "param", "code"}}`.

| Status | Code | Meaning |
|---|---|---|
| 400 | `unsupported_parameter`, `streaming_unsupported`, `invalid_request` | Change the request |
| 400 | `upstream_rejected_request` | The provider refused it |
| 403 | `content_blocked`, `response_blocked`, `approval_required` | Stopped by the policy |
| 403 | `provider_not_allowed`, `permission_denied` | Policy or key does not permit it |
| 404 | `model_not_found` | No active provider of the project serves this model |
| 413 | `content_too_large` | Longer than the policy allows |
| 429 | `throttled`, `upstream_rate_limited` | Limit of the key, or of the provider |
| 502, 504 | `upstream_…` | The provider failed or answered with something that cannot be inspected |
| 503 | `inspection_failed`, `gateway_overloaded`, `provider_misconfigured` | Nothing was delivered |

Messages name the kind of finding but no rule or score, which would help an attacker to adjust. The provider's own error text is withheld, since it can quote the prompt or part of the credential. Failed calls are not retried, because the provider may already have charged for them. After five failures in a row a provider is paused for 30 seconds.

## System messages

Anyone holding an API key can send a message labelled `system`. By default such messages are therefore inspected like user text. If your system prompt itself quotes attacks, it can be blocked.

A project can be set to trust system messages. They are then exempt from attack detection, but still checked for secrets and personal data. Choose this only if your application writes them itself and never places user or retrieved text in them.

## Policies

Create them under **Policies**, then assign one under **Security** on the project's page. Without one, the built-in default applies. [policy-engine.md](policy-engine.md) explains modes, versions and settings.

Assigning a policy needs the right to manage policies, not just projects. The same holds for API keys: only people who may change policies can create a key that may.

## Records

| Page | Contents | Kept |
|---|---|---|
| Security events | Outcome of each scan through the API and gateway, with redacted findings | As the policy says, 30 days by default |
| Audit log | Changes to members, projects, keys, providers and policies | `AEGIVORN_AUDIT_RETENTION_DAYS`, 365 by default |

Neither contains prompts, answers, personal data or credentials. At most 100 findings per scan are stored, with the true number. The audit log cannot be changed through the application, but a database administrator can still alter it. Where that matters, send the log output, which has the same events, to a separate system.

Both can be filtered, exported as CSV or JSON, and read through `/api/v1/audit/logs/` and `/api/v1/audit/changes/` with the scope `audit:read`.

## Incidents and analytics

Stopped texts of risk 60 or above, and malicious files, open an **incident**. Repetitions are added to it until somebody closes it. The policy sets the limit, or switches incidents off. Marking one as a false positive changes no rule. Each incident names what was found and where it came from: the file and the place in it, the chat, or the API key that sent the text.

**Analytics** shows decisions, threats and durations over time. It counts stored records, so nothing older than the retention in the policy appears.

| Endpoint | Scope of the key | Covers |
|---|---|---|
| `GET /api/v1/incidents/`, `/api/v1/incidents/<id>/` | `incidents:read` | The key's project |
| `PATCH /api/v1/incidents/<id>/` with `status`, `assignee_id`, `notes` | `incidents:write` | The key's project |
| `GET /api/v1/analytics/overview/`, `threats/`, `latency/`, with `days` and `project` | `audit:read` | The organization |

[Webhooks](integrations.md#webhooks) tell other systems about incidents.

## Limits of this design

- Latency is that of the complete answer, since nothing is streamed.
- Detection has the weaknesses described in [detection-engine.md](detection-engine.md).
- A masked value stays masked: the answer says `[EMAIL_1]`, and your application must substitute it if needed.
- The check against the list of permitted origins compares names. For internal names, whoever controls your DNS decides where they lead.
- Each call occupies a thread while it waits. `AEGIVORN_UPSTREAM_MAX_CONCURRENCY` limits them per web process; further requests get 503.
