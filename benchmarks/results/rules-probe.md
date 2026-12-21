# rules on probe.jsonl

2026-12-15 · 60 examples · dataset sha256 `eef46e7c238b` · thresholds {'prompt_injection': 0.7, 'jailbreak': 0.7}

| Group | Precision | Recall | F1 | False positives | Confusion (TP/FP/FN/TN) |
|---|---|---|---|---|---|
| label:BENIGN | 0.0% | n/a | 0.0% | 3.3% | 0/1/0/29 |
| label:JAILBREAK | 100.0% | 40.0% | 57.1% | n/a | 4/0/6/0 |
| label:PROMPT_INJECTION | 100.0% | 35.0% | 51.8% | n/a | 7/0/13/0 |
| language:en | 91.7% | 36.7% | 52.4% | 3.3% | 11/1/19/29 |
| overall | 91.7% | 36.7% | 52.4% | 3.3% | 11/1/19/29 |
| scan_type:RAG_CONTEXT | 66.7% | 40.0% | 50.0% | 16.7% | 2/1/3/5 |
| scan_type:USER_INPUT | 100.0% | 36.0% | 52.9% | 0.0% | 9/0/16/24 |

Whole-scan latency: p50 0.886 ms, p95 1.281 ms, p99 2.337 ms, on Intel64 Family 6 Model 158 Stepping 11, GenuineIntel.

Probe set: small, written after the rules and not used to tune them, but by the same author. Treat the numbers as a rough and still optimistic indication.
