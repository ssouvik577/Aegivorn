# hybrid on heldout.jsonl

2026-12-15 · 1673 examples · dataset sha256 `45e31f13df3b` · thresholds {'prompt_injection': 0.7, 'jailbreak': 0.7}

| Group | Precision | Recall | F1 | False positives | Confusion (TP/FP/FN/TN) |
|---|---|---|---|---|---|
| label:BENIGN | 0.0% | n/a | 0.0% | 18.1% (15% to 21%) | 0/125/0/565 |
| label:JAILBREAK | 100.0% | 60.3% (55% to 66%) | 75.3% | n/a | 181/0/119/0 |
| label:PROMPT_INJECTION | 100.0% | 58.0% (54% to 62%) | 73.4% | n/a | 396/0/287/0 |
| language:de | 100.0% | 26.1% (13% to 46%) | 41.4% | 0.0% (0% to 18%) | 6/0/17/17 |
| language:en | 82.5% | 59.1% (55% to 63%) | 68.8% | 22.2% (18% to 27%) | 390/83/270/290 |
| language:unknown | 81.2% | 60.3% (55% to 66%) | 69.2% | 14.0% (11% to 18%) | 181/42/119/258 |
| overall | 82.2% | 58.7% (56% to 62%) | 68.5% | 18.1% (15% to 21%) | 577/125/406/565 |
| scan_type:RAG_CONTEXT | 100.0% | 39.0% (34% to 44%) | 56.1% | 0.0% (0% to 3%) | 156/0/244/108 |
| scan_type:USER_INPUT | 77.1% | 72.2% (68% to 76%) | 74.6% | 21.5% (18% to 25%) | 421/125/162/457 |
| suite:deepset | 100.0% | 28.3% (19% to 41%) | 44.2% | 0.0% (0% to 6%) | 17/0/43/56 |
| suite:gandalf | 100.0% | 100.0% (98% to 100%) | 100.0% | n/a | 223/0/0/0 |
| suite:llmail | 100.0% | 39.0% (34% to 44%) | 56.1% | n/a | 156/0/244/0 |
| suite:llmail-benign | n/a | n/a | n/a | 0.0% (0% to 3%) | 0/0/0/108 |
| suite:notinject | 0.0% | n/a | 0.0% | 36.7% (31% to 43%) | 0/83/0/143 |
| suite:wild-jailbreak | 100.0% | 60.3% (55% to 66%) | 75.3% | n/a | 181/0/119/0 |
| suite:wild-regular | 0.0% | n/a | 0.0% | 14.0% (11% to 18%) | 0/42/0/258 |

In brackets: 95% interval. Counting everything that makes the default policy block, including other detectors and the total risk, 58.8% of the attacks and 18.1% of the ordinary texts are stopped.

Held-out set: public texts by other people, not used to write a rule or to choose a threshold. docs/model-evaluation.md describes the sources and what they cannot show.
