# Architecture

This describes code that exists today. What is still open is in the [roadmap](../README.md#roadmap).

## Runtime

```mermaid
flowchart LR
    browser[Dashboard user] --> nginx
    client[API client] --> nginx
    subgraph web network
        nginx["nginx<br>static files, request limits"] --> web["web<br>Gunicorn + Uvicorn, Django"]
        worker[Celery worker]
    end
    docs["document worker<br>reads uploaded files"]
    subgraph "data network (internal)"
        db[(PostgreSQL)]
        redis[("Redis<br>rate limits, cache, queue")]
        beat[Celery beat]
    end
    web --> db
    web --> redis
    worker --> db
    worker --> redis
    docs --> db
    docs --> redis
    beat --> redis
```

Only nginx publishes a port, on localhost by default. Application containers run as a non-root user on a read-only file system without Linux capabilities. `beat` must have exactly one instance.

## The engine

`aegivorn_engine` depends on Pydantic, PyYAML and jsonschema only. `SecurityPipeline.scan(context, policy)` runs these steps:

```mermaid
flowchart TD
    A[Check hard limits] -->|too large| X[raise InputValidationError]
    A --> B[Normalize]
    B --> C[Policy chooses detectors]
    C --> D["Run detectors<br>bounded pool, deadline each"]
    D --> E[Merge overlapping findings]
    E --> F[Score risk]
    F --> G["Policy decides<br>sees findings and failures"]
    G -->|SANITIZE| H[Sanitize]
    G -->|other| I[ScanResult]
    H --> I
    H -->|fails| J[decision becomes BLOCK]
    J --> I
    B & C & F & G -.->|any exception| Y[raise PipelineStageError]
```

Design points worth knowing before changing it:

- **Failures are never silent.** A detector that raises, times out, is missing, or finds no capacity yields a `DetectorRun` with that status. `scan_complete` is then false, and the policy decides what that means.
- **Deadlines abandon, they do not kill.** Python threads cannot be stopped. An overrunning detector keeps its worker until it returns, so admission is capped and excess work is reported as `OVERLOADED`.
- **Spans point into the original text.** `NormalizedText` carries an offset per character so a match on normalized text can be traced back. A normalizer that alters the original is rejected.
- **Agreement does not raise confidence.** Detectors reading the same text are correlated. Merging keeps the strongest finding and lists the others in `corroborated_by`.
- **Trust comes from the source, not the role.** A `system` message supplied by a user is still user content.
- **Error messages are dropped.** Libraries quote input in exceptions, so only the exception type is recorded.

Detectors, rules, scoring and policies are described in [detection-engine.md](detection-engine.md).

To add a detector, subclass `BaseDetector` and call `registry.register("name", factory)`. The pipeline does not change.

Checks that need more than the text, such as examining a file or authorizing a tool, happen before the pipeline. Their results travel in the `ScanContext`, and an ordinary detector reports them. If a result is missing, that detector fails, so a forgotten check cannot pass for a good one.

[gateway.md](gateway.md) describes how requests pass through, [document-security.md](document-security.md) how files are checked, and [agent-tools.md](agent-tools.md) how tool calls are authorized.

## The platform

| App | Contents |
|---|---|
| `core` | Request IDs, JSON logs, rate limiter, health, error format, HTMX view mixins |
| `accounts` | User model, login and reset with attempt limits |
| `organizations` | Tenants, memberships, roles, `OrganizationAccessMixin` |
| `projects` | Projects |
| `api_keys` | Key lifecycle, bearer authentication, scopes, per-key limits |
| `policies` | Stored policies, versions, activation, API |
| `providers` | Provider connections, credential encryption, permitted addresses |
| `audit` | Scan records, audit log, export, retention |
| `documents` | Uploads, encrypted quarantine, background scans, reports |
| `rules` | Custom detection rules, protected texts |
| `incidents` | Grouping stopped scans, assignment, closing, API |
| `webhooks` | Signed messages to other systems, repetition |
| `analytics` | Figures computed from scan records, page and API |
| `gateway` | Engine instance, chat completions, scan and tool API, playground, metrics |
| `developers` | Get started, API reference derived from the OpenAPI description, download of the SDK |
| `dashboard` | Organization chooser, overview, and the page that explains the product |

State changes live in `services.py` modules; views translate between HTTP and services.

### Tenant isolation

Every tenant page is under `/orgs/<slug>/` and inherits `OrganizationAccessMixin`, which:

1. looks the organization up among those the user may enter, and answers 404 otherwise;
2. requires the permission the view declares, and answers 403 otherwise;
3. refuses to serve a view that declares none.

Objects are then looked up within that organization or project, never by identifier alone. `tests/test_access_control.py` runs every tenant route as an outsider and as each role, and fails if a new route is not listed there.

### Roles

| | View | Playground, documents | Projects, API keys | Policies, rules, incidents, project security | Audit log, export | Members, settings, providers, webhooks |
|---|---|---|---|---|---|---|
| Organization administrator | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| Developer | ✓ | ✓ | ✓ | | | |
| Security analyst | ✓ | ✓ | | ✓ | ✓ | |
| Read-only auditor | ✓ | | | | ✓ | |

Deleting a project is reserved for organization administrators, because it also removes its records. The slug has to be typed to confirm, and the audit log keeps the fact.

Platform administrators are Django superusers. They can enter every organization, and only they create new ones.

### API keys

```text
aeg_live_ XXXXXXXX YYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYY
 marker   public   secret: 32 random bytes
          ID
```

The public identifier finds the row and is safe to display. It is extra randomness, so showing it reveals nothing about the 256-bit secret. The database holds `HMAC-SHA256(pepper, key)`. A deliberately slow hash would protect a guessable password; it adds nothing to a 256-bit random value and would cost time on every request.

Rotation issues a successor and can leave the old key valid for a grace period. It never extends the old key's life.

### Rate limiting

A sliding-window counter in one Lua script, using Redis's clock. If Redis is unreachable, logins and API calls are refused with 503, because an attacker who can disturb Redis must not be able to switch limits off.

### Incidents

`gateway/records.py` stores the outcome of a scan and considers an incident in one transaction. An incident opens if the policy would stop the text and either the risk reaches `incidents.min_risk_score` or the category is in `always_for`. Further scans with the same threat in the same project join it while it is open, which a partial unique index guarantees for simultaneous requests. In monitor mode incidents show what would have been stopped.

Closing an incident as a false positive changes no rule. Loosening a rule stays a decision that somebody makes in the policy.

### Webhooks

A message is stored in the transaction of the change it reports, and sent by the general worker afterwards, so an outage of Redis or the receiver loses nothing. Users choose the addresses. Therefore the name is looked up once, every address behind it must be public, and the connection goes to exactly the address that was checked.

### Front end

Django templates, with HTMX for search, pagination and dialogs. The same view returns a page to a browser and a fragment to HTMX, so everything also works without JavaScript. Views simply redirect; `htmx_redirect_middleware` turns that into a full navigation where needed.

The content security policy allows no inline script or style, without exception.

Chart.js draws the analytics page. Every chart also has its numbers in a table.

`scripts/build_assets.py` downloads HTMX, Chart.js, the icons and the Tailwind CLI, checks their hashes, and writes the files that are committed. After changing templates or `assets/app.css`, run `python scripts/build_assets.py css`. After changing the SDK or an example, run `python scripts/build_assets.py sdk`, which packages both for the page **Developers**. Tests fail if either is out of date.
