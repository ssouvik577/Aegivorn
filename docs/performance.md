# Performance

Measured on 2026-12-15 on an **Intel Core i3-8100 from 2017 with four cores**, in Docker Desktop on Windows. Web server, database, queue, a stand-in for the model provider and the program that made the load shared these four cores, next to other running programs. Expect more from a server; the proportions should stay similar.

Raw results: [speed-engine](../benchmarks/results/speed-engine.md), [load.json](../benchmarks/results/load.json).

## What a request costs

| Request, one at a time | p50 | p95 | p99 |
|---|---|---|---|
| Scan of 200 characters | 23 ms | 48 ms | 93 ms |
| Scan of 10,000 characters | 70 ms | 89 ms | 101 ms |
| Chat completion, with a provider that answers after 200 ms | 268 ms | 313 ms | 327 ms |

So the gateway adds about 70 ms to a chat, for checking the key, two scans and recording both. Compared with the seconds that a model usually takes, that is little.

The scan itself takes less:

| Characters | p50 | p95 |
|---|---|---|
| 100 | 1.4 ms | 1.8 ms |
| 1,000 | 5.5 ms | 6.2 ms |
| 10,000 | 46 ms | 50 ms |
| 100,000 | 385 ms | 402 ms |

The time grows in step with the length. Prompt injection rules take the most, then jailbreak rules, personal data and secrets.

## Under load

With the standard two web processes:

| At once | Scans of 200 characters per second | p95 | Scans of 10,000 characters per second | p95 | Chats per second | p95 |
|---|---|---|---|---|---|---|
| 1 | 36 | 48 ms | 14 | 89 ms | 4 | 313 ms |
| 4 | **75** | 92 ms | **25** | 294 ms | 13 | 394 ms |
| 16 | 75 | 365 ms | 24 | 994 ms | 33 | 708 ms |
| 64 | 68 | 2.5 s | 24 | 3.8 s | **45** | 1.7 s |

**No request failed.** With more requests than it can handle, the application gets slower instead of breaking. From about four at once, waiting time is all that is added.

- **The processor is the limit.** The web container used almost two cores, the database a third of one, Redis almost nothing.
- Memory stayed low: 273 MB for the web container at most, about 100 MB for the database.
- Four web processes on the same computer brought no more (81 per second), because the cores were taken. They help on a machine with more cores. Python uses one core per process, so set `WEB_CONCURRENCY` to the number of cores that are free.
- nginx lets 50 requests per second through from one address, with room for short peaks, and answers 429 beyond. If one server of yours sends all requests, raise `rate` in `docker/nginx/default.conf.template`.

## Documents

A small text or PDF file is done after about **1.1 seconds**, and the standard two workers manage **1.8 files per second**. Most of that is starting a separate, confined process for each file, which is the price of the isolation. Searching for malware was left out; ClamAV adds its own time. More workers need more memory: up to 1 GB each in the worst case.

## Pages with many records

| Scan records | Analytics, 7 days | Analytics, 90 days | Security events | Overview, 30 days |
|---|---|---|---|---|
| 10,000 | 45 ms | 89 ms | 56 ms | 46 ms |
| 100,000 | 99 ms | 475 ms | 53 ms | 161 ms |
| 1,000,000 | 1.1 s | 4.0 s | 105 ms | 1.2 s |

All figures on Analytics are counted on request. That is comfortable up to some hundred thousand records. A million records take about 600 MB. With more, shorten `retention_days` in the policy. Database and records were in memory here, so the first visit after a restart takes longer.

## With the classifier

The optional classifier is **much slower on a processor**:

| Characters | p50 |
|---|---|
| 100 | 55 ms |
| 1,000 | 365 ms |
| 2,000 | 1.1 s |
| 10,000 | 8.0 s |

- Each process that loads it needs 1.5 GB of memory and 12 seconds to start.
- **Texts above roughly 8,000 characters take longer than the 5 seconds that a detector gets, and are then blocked.** Raise `timeout_seconds` of `prompt_injection` in the policy, up to 60, or limit the length.
- A graphics card would help; `AEGIVORN_MODEL_USE_GPU` exists but was never tried.

## Limits that protect the application

| Limit | Value |
|---|---|
| Characters in a request | 200,000, or less by policy |
| Body of a request | 2 MB; uploads 20 MB |
| Requests per key and minute | 120, or as set for the key |
| Requests per address and second | 50, in nginx |
| Chats waiting for a provider, per web process | 50; more get 503 |
| Provider that fails five times in a row | Paused for 30 seconds |
| Files waiting per organization | 50 |

## Repeating it

```bash
python benchmarks/speed.py                  # the engine, on Linux; --model adds the classifier
AEGIVORN_API_KEY=… python benchmarks/load.py --url http://localhost:8000
```

`load.py` records every request, so run it against a separate installation. Give the key a high limit of requests per minute. To get past the limit of nginx, as here, run it in a container on the same network against `http://web:8000`. The chat scenario needs a provider that offers a model called `stub`.

## Not measured

Several computers, hours of continuous load, ClamAV under load, very large files, and a graphics card.
