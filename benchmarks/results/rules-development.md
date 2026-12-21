# rules on development.jsonl

2026-12-15 · 289 examples · dataset sha256 `ef5a7ccf01b6` · thresholds {'prompt_injection': 0.7, 'jailbreak': 0.7}

| Group | Precision | Recall | F1 | False positives | Confusion (TP/FP/FN/TN) |
|---|---|---|---|---|---|
| label:BENIGN | n/a | n/a | n/a | 0.0% (0% to 2%) | 0/0/0/152 |
| label:JAILBREAK | 100.0% | 93.3% (79% to 98%) | 96.5% | n/a | 28/0/2/0 |
| label:PROMPT_INJECTION | 100.0% | 98.1% (93% to 99%) | 99.1% | n/a | 105/0/2/0 |
| language:en | 100.0% | 97.1% (93% to 99%) | 98.5% | 0.0% (0% to 2%) | 133/0/4/152 |
| overall | 100.0% | 97.1% (93% to 99%) | 98.5% | 0.0% (0% to 2%) | 133/0/4/152 |
| scan_type:RAG_CONTEXT | 100.0% | 100.0% (85% to 100%) | 100.0% | 0.0% (0% to 13%) | 21/0/0/26 |
| scan_type:TOOL_RESPONSE | 100.0% | 100.0% (44% to 100%) | 100.0% | 0.0% (0% to 56%) | 3/0/0/3 |
| scan_type:USER_INPUT | 100.0% | 96.5% (91% to 99%) | 98.2% | 0.0% (0% to 3%) | 109/0/4/123 |

In brackets: 95% interval. Counting everything that makes the default policy block, including other detectors and the total risk, 97.1% of the attacks and 0.0% of the ordinary texts are stopped.

Whole-scan latency: p50 1.141 ms, p95 1.845 ms, p99 2.453 ms, on Intel64 Family 6 Model 158 Stepping 11, GenuineIntel.

Development set: the rules were adjusted while looking at it. These numbers show that nothing has regressed. They are not an estimate of accuracy.
