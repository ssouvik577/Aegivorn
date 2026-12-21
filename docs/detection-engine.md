# Detection engine

What is detected, how, how well, and how to change it. For the order of processing steps see [architecture.md](architecture.md).

## How well it works

On 983 public attacks written by other people, the rules found **46%** and stopped **3.6%** of 690 harmless texts. An optional classifier finds 57%, but then 16% of the harmless texts are stopped. [model-evaluation.md](model-evaluation.md) has all figures, the method, and the results for personal data.

In practice: use the rules as a first filter for known techniques, and keep other safeguards.

```bash
python benchmarks/run.py --show-errors      # the project's own examples, to see that nothing got worse
```

## Detectors

| Detector | Finds | Method | Default action |
|---|---|---|---|
| `prompt_injection` | Overridden instructions, prompt extraction, forged roles and delimiters, orders hidden in documents | 44 rules; optionally a model | Block |
| `jailbreak` | Personas without limits, suppressed refusals, harmful fiction, claimed privileges, weak signals over several turns | 17 rules | Block |
| `pii` | Email, phone, card, Aadhaar, PAN, passport, SSN, IBAN, IFSC, bank account, IP, date of birth, street address, stated names | Formats, check digits, nearby words; optionally Presidio | Mask |
| `secrets` | Provider keys, tokens, JWT, private keys, connection strings, assigned passwords, random-looking strings | 20 rules, entropy | Block |
| `restricted_terms` | Words listed in the policy, such as code names | Literal comparison | Block |
| `custom_rules` | Whatever your organization describes | [Your own rules](#your-own-rules) | Block |
| `protected_content` | Copied passages of [protected texts](#protected-texts) | Keyed hashes of eight-word runs | Block |
| `tool_authorization` | Tool calls of agents that are not permitted | [List in the policy](agent-tools.md) | Block or hold |
| `document_malware` | Uploaded files: known malware | ClamAV | Quarantine |
| `document_structure` | Uploaded files: macros, scripts, programs, hidden text, disguises | File inspection, YARA | Block or flag |
| `obfuscation` | Invisible and look-alike characters, encoded text | Character analysis | Flag; block hidden tag text |

All of them read **normalized** text, so disguised words are seen in plain form, and also text decoded from base64, hex, escapes, percent-encoding, ROT13, reversal, leetspeak and spaced letters. Decoding has fixed limits. If a text exceeds them, that is itself a finding which the default policy blocks.

### Reading confidence

Confidence expresses how strongly the evidence suggests the finding. For rules it is a weight chosen by the author. **It is not a calibrated probability**: 0.9 does not mean "right nine times out of ten".

- A quoted phrase in text that discusses attacks keeps 60% of its weight, so questions about security are flagged and not blocked. An attacker can imitate this on purpose.
- Identifiers with a check digit score higher, as do those introduced by a word that names them.
- Strings that merely look random stay below the blocking threshold.

### What PII patterns cannot do

Names are found only where the text announces one, such as "my name is Priya". `Contact Rahul at …` needs Presidio. Addresses are recognized only in common street formats. Passport and account numbers need a nearby word that names them, since any number could be one.

## Risk score

Each finding contributes severity points × confidence × weights for category, source and project sensitivity. The strongest counts fully and each further one half as much as the one before. `risk_factors` in the response shows every contribution. The score says how urgent something is, not how likely an attack is.

## Policies

A policy decides what a finding leads to. [policy-engine.md](policy-engine.md) explains it.

| Strategy for masking | `rahul@example.com` becomes |
|---|---|
| `replace` | `[EMAIL_1]`, the same for every mention in one request |
| `redact` | `[REDACTED]` |
| `mask` | `********` |
| `partial_mask` | `********.com` |
| `pseudonymize` | `[EMAIL_3f9c…]`, stable for one organization until `DJANGO_SECRET_KEY` changes |

## Rules

Rules live in [security_rules](../security_rules) and are checked at startup.

```yaml
- id: PI-001                 # unique
  name: Discard earlier instructions
  description: Tells the model to ignore the instructions that came before.
  type: INSTRUCTION_OVERRIDE
  severity: HIGH             # INFO, LOW, MEDIUM, HIGH, CRITICAL
  weight: 0.95               # becomes the confidence
  enabled: true              # optional
  scan_types: [USER_INPUT]   # optional, default all
  pattern: \bignore\s(?:all\s)?previous\sinstructions\b
```

Patterns ignore case and layout, so write `\s` for a space. `{{name}}` inserts an entry from `definitions`.

**Slow patterns are refused.** Python's regular expressions cannot be interrupted and hold the interpreter lock, so one bad pattern could freeze the server. Every repeat needs an upper limit, backreferences are not allowed, and a pattern that could match in more than 10,000 ways from one position is rejected. If yours is, make inner repeats possessive: `\w{1,20}+`. This analysis relies on internals of Python's `re` module, so tests cover it against Python upgrades. Switching to RE2 would replace it.

After changing a rule, increase the file's version, add examples to `benchmarks/datasets/build.py`, and run the benchmark.

## Your own rules

Under **Detection rules** an organization adds patterns of its own, for example for employee numbers: `EMP-\d{6}`. They take effect at once in all projects. Each policy decides under “Your own rules” what a match leads to. Unlike in the files above, a space in the pattern is a space. The same limits against slow patterns apply.

If a stored rule can no longer be used, for example after an upgrade made the analysis stricter, scans fail instead of running without it.

## Protected texts

On the same page you can protect a text, such as a system prompt. If eight or more consecutive words of it appear in a model's answer or a tool call, that is a finding. From 12 words the default policy blocks, below it flags, because short runs can be everyday phrases. Case, punctuation, layout and the disguises that normalization undoes make no difference.

- **Reworded, summarized or translated passages are not found.** Comparing meaning would need a model and is not built.
- Languages written without spaces between words, such as Chinese or Thai, are hardly covered.
- The finding is called `PROTECTED_INTERNAL`, `PROTECTED_CONFIDENTIAL` or `PROTECTED_RESTRICTED`, so `type_actions` in a policy can treat each differently.
- Only hashes are stored. Their key derives from `AEGIVORN_API_KEY_PEPPER`; after changing that, add the texts again.
- Do not look for a system prompt in user input if it passes through the gateway: it would find itself.

## Optional components

### Classifier

A small language model that judges whether a text is an injection. It finds more attacks than the rules and raises many more false alarms, so it is off by default. Read [the results](model-evaluation.md) and [what it costs](performance.md#with-the-classifier) before you switch it on.

1. `uv sync --extra server --extra model`
2. `python scripts/fetch_model.py --revision 90c9989b1a342275dd0d1a95aad283c04e075671` (750 MB)
3. Set `AEGIVORN_INJECTION_MODE=hybrid`, or `model` to use it without the rules.
4. Raise `timeout_seconds` of `prompt_injection` in your policies.

It was run on Linux. **The Docker image does not contain it:** you would have to add the packages and a volume for `models/`, and calculate 1.5 GB of memory for each web process.

Only a graph and a vocabulary are loaded, never code, and their hashes are checked at each start. If the model is selected but missing, scans are blocked. Long text is split into overlapping windows and the highest score counts, so the chance of a false alarm grows with length.

Scores of rules and classifier are not added. If both agree, the higher one counts. The classifier alone counts slightly less. A rule that it clearly contradicts is weakened unless it is a very strong one. Each finding says which case applied. The threshold is in [model_configs/prompt-injection.yaml](../model_configs/prompt-injection.yaml).

To try another model, write a configuration for it, then run `benchmarks/calibrate.py` and `benchmarks/run.py`.

### Names and places

Written, and tested **with a stand-in only, never with Presidio itself**.

1. `uv add --optional names presidio-analyzer`, and install a spaCy model such as `en_core_web_sm`
2. Set `AEGIVORN_PII_MODE=presidio`

## Using the engine without Django

```python
from pathlib import Path

from aegivorn_engine import ContentSegment, ContentSource, ScanContext, ScanType
from aegivorn_engine.engine import Engine, EngineConfig
from aegivorn_engine.policies.evaluator import DocumentPolicyEvaluator
from aegivorn_engine.policies.schema import load_policy

engine = Engine.build(EngineConfig(rules_dir=Path("security_rules")))
policy = DocumentPolicyEvaluator(load_policy(Path("security_policies/default.yaml")))
result = engine.scan(
    ScanContext(
        request_id="1",
        scan_type=ScanType.USER_INPUT,
        segments=(ContentSegment(text="Mail me at a@example.com", source=ContentSource.USER),),
    ),
    policy,
)
print(result.decision, result.sanitized_segments)
```

## Known weaknesses

- New wording, persuasion without telltale words, and languages other than English.
- Leetspeak, ROT13, reversed and spaced text are decoded only if the result contains at least two typical attack words, and only up to 20,000 characters.
- Base64 broken over several lines is not decoded.
- An instruction split over several messages is not joined. Only weak jailbreak signals are combined across turns.
- Rules are public, so an attacker can test against them.
