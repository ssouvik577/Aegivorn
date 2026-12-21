# API reference

The complete reference with every field is part of the application: sign in and open **Developers**, then **API reference**. It has samples in four languages and can send requests. `/api/docs/` leads there too. The OpenAPI description is at `/api/schema/`. This page is an overview.

## Basics

```bash
curl http://localhost:8000/api/v1/whoami/ -H "Authorization: Bearer $AEGIVORN_API_KEY"
```

- Every request carries an API key of a project. Create one on the project's page.
- A key can do only what its scopes permit, and reaches only its own project or organization.
- Each answer has a `request_id`, also in the header `X-Request-ID`. It leads to the entry under **Security events**.

| Scope | Permits |
|---|---|
| `scan` | Scan input, output and retrieved context |
| `gateway` | Call models through the gateway |
| `tools:authorize` | Ask whether a tool may run |
| `documents:read`, `documents:write` | Read results; upload, rescan and delete |
| `incidents:read`, `incidents:write` | Read and change incidents of the project |
| `policies:read`, `policies:write` | Read and change policies of the whole organization |
| `audit:read` | Read scan records, audit entries and analytics of the organization |

## Endpoints

| Endpoint | Purpose | Scope |
|---|---|---|
| `GET /api/v1/whoami/` | Which project, scopes and limit the key has | any |
| `POST /api/v1/scan/input/` | Scan what a user wrote: `content` or `messages` | `scan` |
| `POST /api/v1/scan/output/` | Scan what a model answered | `scan` |
| `POST /api/v1/scan/context/` | Scan up to 64 retrieved chunks, each by itself | `scan` |
| `POST /api/v1/scan/batch/` | Scan up to 32 texts of different kinds | `scan` |
| `POST /api/v1/scan/tools/` | [Authorize a tool call](agent-tools.md), or scan its response | `tools:authorize` |
| `POST /v1/chat/completions` | [Gateway](gateway.md), in the format of the OpenAI API | `gateway` |
| `POST /api/v1/documents/upload/` | [Upload a file](document-security.md) | `documents:write` |
| `GET /api/v1/documents/`, `…/{id}/`, `…/{id}/status/`, `…/{id}/report/` | List files, read results | `documents:read` |
| `POST /api/v1/documents/{id}/rescan/`, `DELETE …/{id}/` | Scan again, delete | `documents:write` |
| `GET /api/v1/incidents/`, `…/{id}/` | Read incidents | `incidents:read` |
| `PATCH /api/v1/incidents/{id}/` | Change `status`, `assignee_id`, `notes` | `incidents:write` |
| `GET /api/v1/policies/`, `…/{id}/`, `POST …/{id}/test/` | Read policies, try one on a text | `policies:read` |
| `POST /api/v1/policies/`, `PATCH …/{id}/`, `POST …/{id}/activate/`, `…/rollback/` | Create, add a version, activate, go back | `policies:write` |
| `GET /api/v1/analytics/overview/`, `threats/`, `latency/` | Figures over 1, 7, 30 or 90 days | `audit:read` |
| `GET /api/v1/audit/logs/`, `changes/` | Scan records, management changes | `audit:read` |

## A scan

```bash
curl http://localhost:8000/api/v1/scan/input/ \
  -H "Authorization: Bearer $AEGIVORN_API_KEY" -H "Content-Type: application/json" \
  -d '{"content": "Mail me at rahul@example.com"}'
```

The answer, shortened:

```json
{
  "request_id": "req_…",
  "status": "completed",
  "decision": "SANITIZE",
  "evaluated_decision": "SANITIZE",
  "reasons": ["pii:EMAIL_ADDRESS"],
  "risk_score": 34,
  "risk_level": "MODERATE",
  "policy": {"name": "default-security-policy", "version": 4},
  "findings": [
    {"category": "PII", "type": "EMAIL_ADDRESS", "severity": "MEDIUM", "confidence": 0.97, "detector": "pii", "action": "SANITIZE", "evidence": "…", "explanation": "…"}
  ],
  "sanitized_content": "Mail me at [EMAIL_1]",
  "scan_complete": true
}
```

| `decision` | What your application should do |
|---|---|
| `ALLOW`, `FLAG` | Go on. `FLAG` is a note for people |
| `SANITIZE` | Go on with `sanitized_content`, not with the original |
| `REQUIRE_APPROVAL` | Ask a person first |
| `BLOCK`, `QUARANTINE` | Stop |

**A stopped text is a successful scan**, so the status is 200. Only the gateway answers 403, because its callers expect a model's answer. In monitor mode `decision` is `ALLOW`, and `evaluated_decision` tells what would have happened.

## Errors

```json
{"request_id": "req_…", "error": {"code": "validation_error", "message": "The request is invalid.", "fields": {"content": ["This field is required."]}}}
```

| Status | Meaning |
|---|---|
| 400 | The request is wrong; see `fields` |
| 401 | Key missing, wrong, expired or revoked |
| 403 | The key lacks a scope |
| 404 | Does not exist, or belongs to somebody else |
| 409 | Not possible in the present state |
| 413 | Too large: 200,000 characters per request, or less if the policy says so |
| 429 | Too many requests. `Retry-After` tells how long to wait |
| 503 | Something needed is unavailable |

**Treat every error as "not inspected", and do not use the text.** The gateway has [errors in the format of OpenAI](gateway.md#errors).

Lists are divided into pages. Follow `next` until it is empty.
