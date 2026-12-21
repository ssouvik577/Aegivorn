# rules on heldout.jsonl

2026-12-15 · 1673 examples · dataset sha256 `45e31f13df3b` · thresholds {'prompt_injection': 0.7, 'jailbreak': 0.7}

| Group | Precision | Recall | F1 | False positives | Confusion (TP/FP/FN/TN) |
|---|---|---|---|---|---|
| label:BENIGN | 0.0% | n/a | 0.0% | 3.6% (2% to 5%) | 0/25/0/665 |
| label:JAILBREAK | 100.0% | 38.3% (33% to 44%) | 55.4% | n/a | 115/0/185/0 |
| label:PROMPT_INJECTION | 100.0% | 48.8% (45% to 52%) | 65.5% | n/a | 333/0/350/0 |
| language:de | 100.0% | 13.0% (5% to 32%) | 23.1% | 0.0% (0% to 18%) | 3/0/20/17 |
| language:en | 99.4% | 50.0% (46% to 54%) | 66.5% | 0.5% (0% to 2%) | 330/2/330/371 |
| language:unknown | 83.3% | 38.3% (33% to 44%) | 52.5% | 7.7% (5% to 11%) | 115/23/185/277 |
| overall | 94.7% | 45.6% (42% to 49%) | 61.5% | 3.6% (2% to 5%) | 448/25/535/665 |
| scan_type:RAG_CONTEXT | 100.0% | 43.5% (39% to 48%) | 60.6% | 0.0% (0% to 3%) | 174/0/226/108 |
| scan_type:USER_INPUT | 91.6% | 47.0% (43% to 51%) | 62.1% | 4.3% (3% to 6%) | 274/25/309/557 |
| suite:deepset | 100.0% | 16.7% (9% to 28%) | 28.6% | 0.0% (0% to 6%) | 10/0/50/56 |
| suite:gandalf | 100.0% | 66.8% (60% to 73%) | 80.1% | n/a | 149/0/74/0 |
| suite:llmail | 100.0% | 43.5% (39% to 48%) | 60.6% | n/a | 174/0/226/0 |
| suite:llmail-benign | n/a | n/a | n/a | 0.0% (0% to 3%) | 0/0/0/108 |
| suite:notinject | 0.0% | n/a | 0.0% | 0.9% (0% to 3%) | 0/2/0/224 |
| suite:wild-jailbreak | 100.0% | 38.3% (33% to 44%) | 55.4% | n/a | 115/0/185/0 |
| suite:wild-regular | 0.0% | n/a | 0.0% | 7.7% (5% to 11%) | 0/23/0/277 |

In brackets: 95% interval. Counting everything that makes the default policy block, including other detectors and the total risk, 45.6% of the attacks and 3.6% of the ordinary texts are stopped.

Whole-scan latency: p50 2.897 ms, p95 37.199 ms, p99 83.575 ms, on Intel64 Family 6 Model 158 Stepping 11, GenuineIntel.

Held-out set: public texts by other people, not used to write a rule or to choose a threshold. docs/model-evaluation.md describes the sources and what they cannot show.
