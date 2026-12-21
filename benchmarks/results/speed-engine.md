# Speed of the engine

2026-12-15 · Intel(R) Core(TM) i3-8100 CPU @ 3.60GHz, 4 cores · Python in a Linux container · milliseconds

## A whole scan with rules, by length of the text

| Characters | p50 | p95 | p99 |
|---|---|---|---|
| 100 | 1.371 | 1.847 | 2.237 |
| 1,000 | 5.544 | 6.221 | 7.439 |
| 10,000 | 45.99 | 49.664 | 52.325 |
| 100,000 | 385.026 | 401.878 | 423.101 |

## Each detector, for 10,000 characters

They run at the same time, so the times do not add up to the above.

| Detector | p50 | p95 | p99 |
|---|---|---|---|
| jailbreak | 21.539 | 35.035 | 37.554 |
| obfuscation | 0.322 | 7.69 | 10.547 |
| pii | 17.988 | 28.468 | 30.339 |
| prompt_injection | 40.183 | 43.211 | 45.577 |
| restricted_terms | 0.002 | 0.004 | 0.005 |
| secrets | 12.318 | 18.18 | 20.25 |

## Several scans at once, 1,000 characters, one process

| Threads | Scans per second | Cores used |
|---|---|---|
| 1 | 168 | 1.0 |
| 2 | 168 | 1.0 |
| 4 | 147 | 1.01 |
| 8 | 157 | 1.0 |

Memory of the process with rules only: 122 MB.

## The classifier

Two threads. Loading takes 11.9 s, and the process then uses 1522 MB.

| Characters | Windows | p50 | p95 |
|---|---|---|---|
| 100 | 1 | 54.577 | 69.111 |
| 1,000 | 1 | 365.011 | 448.052 |
| 2,000 | 1 | 1061.149 | 1138.723 |
| 10,000 | 5 | 7966.776 | 10184.053 |
