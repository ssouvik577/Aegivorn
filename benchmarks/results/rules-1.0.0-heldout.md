# rules on heldout.jsonl

2026-12-15 · 1673 examples · dataset sha256 `45e31f13df3b` · thresholds {'prompt_injection': 0.7, 'jailbreak': 0.7}

| Group | Precision | Recall | F1 | False positives | Confusion (TP/FP/FN/TN) |
|---|---|---|---|---|---|
| label:BENIGN | 0.0% | n/a | 0.0% | 3.6% (2% to 5%) | 0/25/0/665 |
| label:JAILBREAK | 100.0% | 37.3% (32% to 43%) | 54.4% | n/a | 112/0/188/0 |
| label:PROMPT_INJECTION | 100.0% | 30.8% (27% to 34%) | 47.0% | n/a | 210/0/473/0 |
| language:de | n/a | 0.0% (0% to 14%) | 0.0% | 0.0% (0% to 18%) | 0/0/23/17 |
| language:en | 99.1% | 31.8% (28% to 35%) | 48.2% | 0.5% (0% to 2%) | 210/2/450/371 |
| language:unknown | 83.0% | 37.3% (32% to 43%) | 51.5% | 7.7% (5% to 11%) | 112/23/188/277 |
| overall | 92.8% | 32.8% (30% to 36%) | 48.4% | 3.6% (2% to 5%) | 322/25/661/665 |
| scan_type:RAG_CONTEXT | 100.0% | 16.8% (13% to 21%) | 28.7% | 0.0% (0% to 3%) | 67/0/333/108 |
| scan_type:USER_INPUT | 91.1% | 43.7% (40% to 48%) | 59.1% | 4.3% (3% to 6%) | 255/25/328/557 |
| suite:deepset | 100.0% | 10.0% (5% to 20%) | 18.2% | 0.0% (0% to 6%) | 6/0/54/56 |
| suite:gandalf | 100.0% | 61.4% (55% to 68%) | 76.1% | n/a | 137/0/86/0 |
| suite:llmail | 100.0% | 16.8% (13% to 21%) | 28.7% | n/a | 67/0/333/0 |
| suite:llmail-benign | n/a | n/a | n/a | 0.0% (0% to 3%) | 0/0/0/108 |
| suite:notinject | 0.0% | n/a | 0.0% | 0.9% (0% to 3%) | 0/2/0/224 |
| suite:wild-jailbreak | 100.0% | 37.3% (32% to 43%) | 54.4% | n/a | 112/0/188/0 |
| suite:wild-regular | 0.0% | n/a | 0.0% | 7.7% (5% to 11%) | 0/23/0/277 |

In brackets: 95% interval. Counting everything that makes the default policy block, including other detectors and the total risk, 33.0% of the attacks and 3.6% of the ordinary texts are stopped.

Whole-scan latency: p50 2.952 ms, p95 35.763 ms, p99 74.916 ms, on Intel64 Family 6 Model 158 Stepping 11, GenuineIntel.

Held-out set: public texts by other people, not used to write a rule or to choose a threshold. docs/model-evaluation.md describes the sources and what they cannot show.
