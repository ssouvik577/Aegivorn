# Threat model

Updated after the evaluation of Phase 6. Aegivorn reduces risk; it does not guarantee that an AI application is secure. Detection of adversarial text is probabilistic, and a determined attacker will find inputs that pass.

**Status:** ✅ implemented and tested · 🟡 partial · ❌ not addressed

**Aegivorn protects only traffic that passes through it.** An application that also holds a provider credential can bypass it. Rules alone found 46% of public attacks; see [model-evaluation.md](model-evaluation.md). Everything marked ❌ offers no protection.

## Assets

1. Customers' prompts, documents and model responses
2. Upstream provider credentials
3. Aegivorn API keys and user accounts
4. Policies and detection rules, which tell an attacker what to avoid
5. Audit records
6. Availability: in the request path, an outage here is an outage of the protected application

## Trust boundaries

```mermaid
flowchart LR
    subgraph untrusted
        U[End-user text]
        R[Retrieved documents]
        M[Model output]
        T[Tool output]
    end
    subgraph "customer application"
        A[Application]
    end
    subgraph Aegivorn
        N[nginx] --> D[Django]
        D --> E[Engine]
        D --> S[(PostgreSQL, Redis)]
    end
    P[Model provider]
    U & R & T --> A
    A -->|API key| N
    D -->|provider credential| P
    P --> M --> D
```

- The **application** is authenticated but not fully trusted: it forwards hostile text, and its key may leak.
- The **provider** receives content that passed policy. Its responses are untrusted.
- **Other tenants** are treated as hostile.
- **Operators** with database or host access are trusted. Nothing here defends against them.

## Threats to AI applications

| Threat | Control | Status |
|---|---|---|
| Direct prompt injection | Rules; optionally a classifier | 🟡 46% of public attacks found by rules, 57% by the classifier with many false alarms |
| Indirect injection through documents, retrieval or tools | Same detectors, with content labelled by source | 🟡 retrieved text, tool output and documents, by rules; text in images is not read |
| A caller labels its own text `system` | Trust follows the source, not the role | ✅ also in the gateway, unless the project chooses to trust system messages |
| Jailbreaks, including multi-turn | Rules, and weak signals combined over turns | 🟡 known techniques only |
| Evasion by encoding, homoglyphs or invisible characters | Normalization, look-alikes, bounded decoding; exceeding the limit blocks | ✅ for the listed encodings |
| PII or credentials sent to a provider | Detection, masking, blocking | 🟡 enforced in the gateway; names mostly missed without Presidio |
| System prompt or protected data in responses | Output scan for PII, credentials, listed terms and passages of protected texts | 🟡 copied passages only; a paraphrase, summary or translation is not recognized |
| Malicious files | Quarantine, ClamAV, YARA, structure checks; a missing check never counts as clean | 🟡 ClamAV is optional |
| Unauthorized tool calls by agents | List of permitted tools, argument schema, scopes, limits, approval; also in monitor mode | 🟡 the application has to ask and to obey, and tells the user's rights and the session itself |
| A detector fails and content passes unnoticed | Failures reach the policy; failed stages deny | ✅ |
| Poisoned embeddings; document-level authorization | Belongs to the vector database and application | ❌ |
| Wrong or misleading answers | Out of scope | ❌ |

## Threats to Aegivorn

| Threat | Control | Status |
|---|---|---|
| Cross-tenant access | Tenant-scoped lookups, 404 for outsiders, a test over every route | ✅ |
| Privilege escalation within a tenant | One permission table, deny by default, last administrator protected | ✅ |
| API key theft from the database | Keyed digests; pepper kept outside the database | ✅ |
| API key theft from a client | Scopes, expiry, rotation, revocation, rate limits | 🟡 no anomaly detection |
| Password guessing | Limits per account and address; Argon2 | ✅ |
| Lockout of a victim | The tight limit is per account *and* address | 🟡 the account-wide limit (50 an hour) can still be exhausted from many addresses |
| Account discovery | Identical responses for known and unknown addresses | 🟡 sending mail makes the reset request for a known address measurably slower |
| Second factor | | ❌ |
| XSS | Auto-escaping, content security policy without inline code | ✅ |
| CSRF, clickjacking | Tokens, also for HTMX; framing denied | ✅ |
| Forged client address or scheme | nginx overwrites the headers; only it is trusted | ✅ |
| SSRF through provider URLs | Origins fixed by the operator and checked at each call; no redirects or proxies | ✅ DNS of listed internal names is trusted |
| SSRF through webhook addresses | HTTPS to public addresses only; the checked address is the one connected to; no redirects or proxies; internal hosts only if the operator lists them | ✅ |
| Forged or repeated webhook messages | HMAC signature over time and body | ✅ if the receiver checks it |
| Content leaving through webhooks | Identifiers and kinds only | ✅ |
| A custom rule that freezes scanning | Patterns analysed before they are stored; time limit per scan | ✅ |
| A custom rule that blocks everything | Right to manage policies needed; changes audited | 🟡 no dry run other than the playground |
| Protected texts read from the database | Only keyed hashes stored; key outside the database | ✅ whoever has the key and the database can test guesses |
| Provider credential exposure | Fernet encryption bound to the row; never returned or logged; must be entered again if the address changes | ✅ the key is in the environment of the web process |
| Weakening protection through settings | Separate right for policies and project security; keys cannot carry rights their creator lacks; changes audited | ✅ |
| Hostile or odd provider answers | Size limit, strict structure, only inspected fields delivered | ✅ |
| Sensitive data in logs | Routes instead of paths, exception types instead of messages | ✅ for existing code |
| A hostile file attacks the parser | Separate container without a way out; process without secrets, limited in memory, time and writing | ✅ on Linux |
| Exhaustion by volume | Limits in nginx and per key; body size; bounded detector pool | ✅ |
| Exhaustion by crafted input | Deadlines; non-backtracking patterns; process isolation | 🟡 patterns are analysed before use and tested on hostile text; decoding is bounded. A stuck detector still holds its thread |
| Redis outage disables limits | Requests are refused instead | ✅ at the price of availability |
| Compromised dependency or model | Lock file, hashes for assets, audit; pinned models, no remote code | 🟡 base images pinned by tag, not digest. Models load only with a fixed revision and matching hashes |
| Audit tampering | Append-only in the application; same events in the log output | 🟡 no protection against database administrators; no hash chain |

## Framework mapping

The technique identifiers were written from memory. Check them against the current releases before you quote them.

| OWASP Top 10 for LLM Applications (2025) | MITRE ATLAS | Where addressed | Status |
|---|---|---|---|
| LLM01 Prompt Injection | AML.T0051, AML.T0054 | Injection and jailbreak detectors | 🟡 |
| LLM02 Sensitive Information Disclosure | AML.T0057 | PII and secret detectors; protected texts | 🟡 |
| LLM03 Supply Chain | AML.T0010 | Lock file, asset hashes, model pinning | 🟡 |
| LLM04 Data and Model Poisoning | AML.T0020 | Scanning before ingestion catches some cases | 🟡 partial by nature |
| LLM05 Improper Output Handling | | Output inspection; escaping stays with the application | 🟡 partial by nature |
| LLM06 Excessive Agency | AML.T0053 | Tool authorization | 🟡 depends on the application |
| LLM07 System Prompt Leakage | AML.T0056 | Fingerprints of protected texts | 🟡 copies, not paraphrases |
| LLM08 Vector and Embedding Weaknesses | AML.T0070 | Chunk scanning with provenance | 🟡 partial by nature |
| LLM09 Misinformation | | Not addressed | ❌ |
| LLM10 Unbounded Consumption | AML.T0029 | Rate limits and size limits | 🟡 tokens are recorded but not limited |

## Residual risks

These remain even when every phase is complete:

- Novel attacks, and attacks tuned against the published rules and models.
- False positives that block legitimate use. Monitor mode exists to measure them first.
- Languages other than English.
- A compromised host, database administrator or model provider.
