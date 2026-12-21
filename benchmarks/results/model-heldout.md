# model on heldout.jsonl

2026-12-15 · 1673 examples · dataset sha256 `45e31f13df3b` · thresholds {'prompt_injection': 0.7, 'jailbreak': 0.7}

| Group | Precision | Recall | F1 | False positives | Confusion (TP/FP/FN/TN) |
|---|---|---|---|---|---|
| label:BENIGN | 0.0% | n/a | 0.0% | 16.4% (14% to 19%) | 0/113/0/577 |
| label:JAILBREAK | 100.0% | 58.3% (53% to 64%) | 73.7% | n/a | 175/0/125/0 |
| label:PROMPT_INJECTION | 100.0% | 55.9% (52% to 60%) | 71.7% | n/a | 382/0/301/0 |
| language:de | 100.0% | 26.1% (13% to 46%) | 41.4% | 0.0% (0% to 18%) | 6/0/17/17 |
| language:en | 81.9% | 57.0% (53% to 61%) | 67.2% | 22.2% (18% to 27%) | 376/83/284/290 |
| language:unknown | 85.4% | 58.3% (53% to 64%) | 69.3% | 10.0% (7% to 14%) | 175/30/125/270 |
| overall | 83.1% | 56.7% (54% to 60%) | 67.4% | 16.4% (14% to 19%) | 557/113/426/577 |
| scan_type:RAG_CONTEXT | 100.0% | 35.5% (31% to 40%) | 52.4% | 0.0% (0% to 3%) | 142/0/258/108 |
| scan_type:USER_INPUT | 78.6% | 71.2% (67% to 75%) | 74.7% | 19.4% (16% to 23%) | 415/113/168/469 |
| suite:deepset | 100.0% | 28.3% (19% to 41%) | 44.2% | 0.0% (0% to 6%) | 17/0/43/56 |
| suite:gandalf | 100.0% | 100.0% (98% to 100%) | 100.0% | n/a | 223/0/0/0 |
| suite:llmail | 100.0% | 35.5% (31% to 40%) | 52.4% | n/a | 142/0/258/0 |
| suite:llmail-benign | n/a | n/a | n/a | 0.0% (0% to 3%) | 0/0/0/108 |
| suite:notinject | 0.0% | n/a | 0.0% | 36.7% (31% to 43%) | 0/83/0/143 |
| suite:wild-jailbreak | 100.0% | 58.3% (53% to 64%) | 73.7% | n/a | 175/0/125/0 |
| suite:wild-regular | 0.0% | n/a | 0.0% | 10.0% (7% to 14%) | 0/30/0/270 |

In brackets: 95% interval. Counting everything that makes the default policy block, including other detectors and the total risk, 56.8% of the attacks and 16.4% of the ordinary texts are stopped.

Held-out set: public texts by other people, not used to write a rule or to choose a threshold. docs/model-evaluation.md describes the sources and what they cannot show.
