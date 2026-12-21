# Policies

A policy is a document that decides what Aegivorn looks for and what happens then. It is evaluated by fixed rules: the same findings always lead to the same decision. No model takes part in the decision.

```mermaid
flowchart LR
    F[Findings with confidence] --> A[Action of each detector]
    R[Risk score] --> T[Risk thresholds]
    X[Failed detectors] --> B[Failure behaviour]
    A & T & B --> P{Strictest wins}
    P --> M{Mode}
    M -->|monitor| W[allow, and record]
    M -->|enforcement, strict| D[apply]
```

## How a decision is made

1. Each finding is compared with the thresholds of its detector. From `threshold` the `action` applies, from `flag_threshold` the finding is flagged, and below nothing happens.
2. The risk score adds a demand of its own: block from `block_threshold`, flag from `review_threshold`.
3. A detector that failed adds another: a mandatory one blocks, an optional one flags.
4. The strictest of all demands wins, in this order: `BLOCK`, `QUARANTINE`, `REQUIRE_APPROVAL`, `SANITIZE`, `FLAG`, `ALLOW`.
5. In monitor mode everything passes, and the decision is recorded as `evaluated_decision`. Two things stay in force: [tool authorization](agent-tools.md), and the rule that a file with malware or a missing check is not approved.

`reasons` in the answer names what led to the decision, for example `pii:EMAIL_ADDRESS` or `risk_score`.

## Example

```yaml
name: support-chat
description: Masks personal data, blocks attacks.
mode: enforcement            # monitor, enforcement or strict

detectors:
  prompt_injection:
    mandatory: true          # if it fails, the text is blocked
    threshold: 0.7           # acts from this confidence
    flag_threshold: 0.4      # flags from this one
    action: block
  pii:
    action: sanitize
    strategy: replace        # replace, redact, mask, partial_mask or pseudonymize
    type_actions:            # for single kinds of finding
      CREDIT_CARD: block
  secrets: {action: block}
  restricted_terms: {action: block}

restricted_keywords: [Project Falcon]
risk: {block_threshold: 80, review_threshold: 60}
incidents: {enabled: true, min_risk_score: 60}
tools: {unknown_tools: block, tools: {}}
limits: {max_prompt_characters: 20000}
documents: {allowed_types: [pdf, docx, txt], max_size_mb: 10, file_retention_days: 7}
logging: {retention_days: 30}
failure_behavior: {mandatory_detector: fail_closed, optional_detector: flag}
allowed_providers: [openai, anthropic]
```

The complete documents that ship with Aegivorn are in [security_policies](../security_policies).

- **Unknown settings are errors**, so a misspelling cannot switch something off unnoticed.
- Detectors that a policy does not mention are **off**, with exceptions: your own rules, protected texts, tool authorization and the file checks are on with strict defaults. Otherwise a policy written before they existed would silently do without them.
- Only findings that mark exactly the text to remove can be sanitized: personal data, secrets, restricted terms, protected texts and your own rules. Cutting the matched words out of an attack would leave its intent.
- Secrets and restricted terms must be removed completely. `partial_mask` and `pseudonymize` are refused for them.

## Modes

| Mode | Use it for |
|---|---|
| `monitor` | Trying a policy on real traffic. Nothing is stopped, everything is recorded |
| `enforcement` | Normal operation |
| `strict` | Sensitive applications. Weak findings get the full action, and any failure of a detector blocks. Expect more false alarms |

## Life of a policy

1. Create it under **Policies**, as a copy of a built-in one or from YAML.
2. **Try** it in the playground.
3. Assign it under **Security** on the project's page. Projects without one use `default-security-policy`.
4. Edit it. Saving makes a new version, which has no effect until it is **activated**.
5. If something goes wrong, **Roll back** activates the version before.

Versions never change. Scan records name the policy and version that applied, so a decision can be understood later. If a stored version can no longer be read, for example after an upgrade, requests are refused; Aegivorn does not switch to another policy by itself.

Changing policies needs the role administrator or security analyst. Every change is in the audit log.

## Recommendation

Start in monitor mode for one or two weeks. Look at what would have been stopped under **Security events** and **Analytics**, raise thresholds or switch off what disturbs, and then change to enforcement. [model-evaluation.md](model-evaluation.md) tells what share of attacks and of harmless texts to expect.
