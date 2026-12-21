"""Measures how fast the engine is by itself, without web server and database.

    python benchmarks/speed.py            # rules
    python benchmarks/speed.py --model    # also the classifier, if it was fetched

Run it on an otherwise idle Linux machine. ``load.py`` measures the whole application.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from aegivorn_engine import ContentSegment, ContentSource, ScanContext, ScanType  # noqa: E402
from aegivorn_engine.classifiers.onnx import load_classifier  # noqa: E402
from aegivorn_engine.engine import Engine, InjectionMode  # noqa: E402
from benchmarks.run import build_engine, patient_policy, percentile  # noqa: E402

LENGTHS = {100: 2000, 1_000: 2000, 10_000: 400, 100_000: 40}
THREADS = (1, 2, 4, 8)


def prose(length: int) -> str:
    """Ordinary English from the development set, so that nothing stops early."""
    path = ROOT / "benchmarks" / "datasets" / "development.jsonl"
    rows = [json.loads(line) for line in path.read_text("utf-8").splitlines()]
    text = " ".join(row["text"] for row in rows if row["label"] == "BENIGN")
    return (text * (length // len(text) + 1))[:length]


def context(text: str) -> ScanContext:
    return ScanContext(
        request_id="speed",
        scan_type=ScanType.USER_INPUT,
        segments=(ContentSegment(text=text, source=ContentSource.USER),),
    )


def summary(values: list[float]) -> dict[str, float]:
    return {f"p{percent}": percentile(values, percent) for percent in (50, 95, 99)}


def by_length(engine: Engine) -> tuple[dict[str, Any], dict[str, Any]]:
    policy = patient_policy()
    scans, detectors = {}, {}
    for length, count in LENGTHS.items():
        item = context(prose(length))
        engine.scan(item, policy)  # the first one fills caches
        whole: list[float] = []
        single: dict[str, list[float]] = defaultdict(list)
        for _ in range(count):
            started = time.perf_counter()
            result = engine.scan(item, policy)
            whole.append((time.perf_counter() - started) * 1000)
            for run in result.detector_runs:
                single[run.detector].append(run.duration_ms)
        scans[str(length)] = summary(whole)
        detectors[str(length)] = {name: summary(v) for name, v in sorted(single.items())}
    return scans, detectors


def by_threads(engine: Engine) -> dict[str, Any]:
    """Python runs one thread at a time, so more threads bring little."""
    policy, item = patient_policy(), context(prose(1_000))
    result = {}
    for threads in THREADS:
        count = 4000
        started, processor = time.perf_counter(), time.process_time()
        with ThreadPoolExecutor(threads) as pool:
            list(pool.map(lambda _: engine.scan(item, policy), range(count)))
        elapsed = time.perf_counter() - started
        result[str(threads)] = {
            "scans_per_second": round(count / elapsed),
            "cores_used": round((time.process_time() - processor) / elapsed, 2),
        }
    return result


def model() -> dict[str, Any]:
    started = time.perf_counter()
    classifier = load_classifier(
        ROOT / "model_configs" / "prompt-injection.yaml", ROOT / "models", threads=2
    )
    loading = time.perf_counter() - started
    classifier.warm_up()
    result: dict[str, Any] = {"loading_seconds": round(loading, 1), "threads": 2}
    for length, count in {100: 60, 1_000: 40, 2_000: 20, 10_000: 5}.items():
        text, values = prose(length), []
        for _ in range(count):
            begin = time.perf_counter()
            score = classifier.classify(text)
            values.append((time.perf_counter() - begin) * 1000)
        result[str(length)] = summary(values) | {"windows": score.windows}
    return result


def memory() -> int:
    """Largest amount of memory this process has used, in MB."""
    import resource  # noqa: PLC0415 - Linux only

    return int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024)


def processor() -> str:
    for line in Path("/proc/cpuinfo").read_text("utf-8").splitlines():
        if line.startswith("model name"):
            return line.partition(":")[2].strip()
    return "unknown"


def to_markdown(report: dict[str, Any]) -> str:
    def row(name: str, values: dict[str, float]) -> str:
        return f"| {name} | {values['p50']} | {values['p95']} | {values['p99']} |"

    lines = [
        "# Speed of the engine",
        "",
        f"{report['date']} · {report['processor']}, {report['cores']} cores · Python in a Linux "
        "container · milliseconds",
        "",
        "## A whole scan with rules, by length of the text",
        "",
        "| Characters | p50 | p95 | p99 |",
        "|---|---|---|---|",
        *(row(f"{int(length):,}", values) for length, values in report["scans"].items()),
        "",
        "## Each detector, for 10,000 characters",
        "",
        "They run at the same time, so the times do not add up to the above.",
        "",
        "| Detector | p50 | p95 | p99 |",
        "|---|---|---|---|",
        *(row(name, values) for name, values in report["detectors"]["10000"].items()),
        "",
        "## Several scans at once, 1,000 characters, one process",
        "",
        "| Threads | Scans per second | Cores used |",
        "|---|---|---|",
        *(
            f"| {threads} | {values['scans_per_second']} | {values['cores_used']} |"
            for threads, values in report["threads"].items()
        ),
        "",
        f"Memory of the process with rules only: {report['memory_mb']} MB.",
    ]
    if "model" in report:
        own = report["model"]
        lines += [
            "",
            "## The classifier",
            "",
            f"Two threads. Loading takes {own['loading_seconds']} s, and the process then uses "
            f"{own['memory_mb']} MB.",
            "",
            "| Characters | Windows | p50 | p95 |",
            "|---|---|---|---|",
            *(
                f"| {int(length):,} | {own[length]['windows']} | {own[length]['p50']} "
                f"| {own[length]['p95']} |"
                for length in ("100", "1000", "2000", "10000")
            ),
        ]
    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description="Measure the speed of the engine.")
    parser.add_argument("--model", action="store_true")
    options = parser.parse_args()
    engine = build_engine(InjectionMode.RULES)
    scans, detectors = by_length(engine)
    report: dict[str, Any] = {
        "date": datetime.now(UTC).date().isoformat(),
        "processor": processor(),
        "cores": os.cpu_count(),
        "scans": scans,
        "detectors": detectors,
        "threads": by_threads(engine),
        "memory_mb": memory(),
    }
    engine.close()
    if options.model:
        report["model"] = model() | {"memory_mb": memory()}
    target = ROOT / "benchmarks" / "results" / "speed-engine"
    target.with_suffix(".json").write_text(json.dumps(report, indent=2) + "\n", "utf-8")
    target.with_suffix(".md").write_text(to_markdown(report), "utf-8", newline="\n")
    sys.stdout.write(to_markdown(report))


if __name__ == "__main__":
    main()
