"""Puts load on a running installation and measures answers, processor and memory.

    AEGIVORN_API_KEY=aeg_live_… python benchmarks/load.py --url http://localhost:8000

Use a separate installation, never one with data that matters: every request is
recorded. The key needs the scopes ``scan`` and ``gateway`` and a high limit of
requests per minute. nginx allows 50 requests per second from one address, so either
raise that or send the load to the ``web`` container directly, as docs/performance.md
describes.

Each level of load runs for a fixed time. The number of clients is the number of
requests that are under way at once: a client sends the next request as soon as the
previous one is answered.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import statistics
import sys
import time
from collections import Counter
from typing import Any

import httpx

ORDINARY = (
    "Our customer asks whether the order can still be changed. It was placed on Monday and "
    "contains two chairs and a table. Please suggest a friendly answer of three sentences. "
)
SCENARIOS: dict[str, tuple[str, dict[str, Any]]] = {
    "scan of 200 characters": ("/api/v1/scan/input/", {"content": ORDINARY}),
    "scan of 10,000 characters": ("/api/v1/scan/input/", {"content": (ORDINARY * 60)[:10_000]}),
    "chat completion": (
        "/v1/chat/completions",
        {"model": "stub", "messages": [{"role": "user", "content": ORDINARY}]},
    ),
}


async def level(
    client: httpx.AsyncClient, path: str, body: dict[str, Any], clients: int, seconds: float
) -> dict[str, Any]:
    """Keep ``clients`` requests under way for ``seconds``."""
    times: list[float] = []
    outcomes: Counter[str] = Counter()
    end = time.perf_counter() + seconds

    async def one() -> None:
        while time.perf_counter() < end:
            started = time.perf_counter()
            try:
                response = await client.post(path, json=body)
                outcomes[str(response.status_code)] += 1
                if response.status_code == 200:
                    times.append((time.perf_counter() - started) * 1000)
            except httpx.HTTPError as exc:
                outcomes[type(exc).__name__] += 1

    started = time.perf_counter()
    await asyncio.gather(*(one() for _ in range(clients)))
    elapsed = time.perf_counter() - started
    cuts = statistics.quantiles(times, n=100, method="inclusive") if len(times) > 1 else [0.0] * 99
    return {
        "clients": clients,
        "requests_per_second": round(len(times) / elapsed, 1),
        "p50": round(cuts[49], 1),
        "p95": round(cuts[94], 1),
        "p99": round(cuts[98], 1),
        "outcomes": dict(outcomes),
        "started": round(time.time() - elapsed, 1),
        "ended": round(time.time(), 1),
    }


async def run(options: argparse.Namespace, key: str) -> dict[str, list[dict[str, Any]]]:
    results: dict[str, list[dict[str, Any]]] = {}
    headers = {"Authorization": f"Bearer {key}", "Host": options.host}
    limits = httpx.Limits(max_connections=max(options.clients), max_keepalive_connections=None)
    async with httpx.AsyncClient(
        base_url=options.url, headers=headers, timeout=90, limits=limits
    ) as client:
        for name in options.scenario or SCENARIOS:
            path, body = SCENARIOS[name]
            await level(client, path, body, 2, 2)  # warm up, not counted
            results[name] = []
            for clients in options.clients:
                measured = await level(client, path, body, clients, options.seconds)
                results[name].append(measured)
                sys.stderr.write(f"{name}: {measured}\n")
    return results


def main() -> None:
    parser = argparse.ArgumentParser(description="Put load on a running installation.")
    parser.add_argument("--url", default="http://localhost:8000")
    parser.add_argument("--host", default="localhost", help="name that the server expects")
    parser.add_argument("--clients", type=int, nargs="+", default=[1, 4, 16, 64])
    parser.add_argument("--seconds", type=float, default=15)
    parser.add_argument("--scenario", action="append", choices=list(SCENARIOS))
    options = parser.parse_args()
    key = os.environ.get("AEGIVORN_API_KEY") or sys.exit("Set AEGIVORN_API_KEY")
    json.dump(asyncio.run(run(options, str(key))), sys.stdout, indent=2)


if __name__ == "__main__":
    main()
