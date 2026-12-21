"""Measures how well attacks are told apart from ordinary text.

    python benchmarks/run.py                       # rules, on the development set
    python benchmarks/run.py --dataset benchmarks/external/heldout.jsonl --mode hybrid
    python benchmarks/run.py --show-errors

An example counts as detected when the prompt injection or jailbreak detector
reaches its threshold in the default policy. Results go to benchmarks/results/.

Scores of the model are kept in benchmarks/external, so that a repetition takes
seconds instead of many minutes. ``speed.py`` measures how long it really takes.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import platform
import statistics
import sys
from collections import defaultdict
from dataclasses import astuple
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from aegivorn_engine import (  # noqa: E402
    ContentSegment,
    ContentSource,
    Decision,
    ScanContext,
    ScanType,
)
from aegivorn_engine.classifiers.transformer import (  # noqa: E402
    ModelScore,
    TransformerClassifier,
)
from aegivorn_engine.detectors.prompt_injection import PromptInjectionDetector  # noqa: E402
from aegivorn_engine.engine import Engine, EngineConfig, InjectionMode  # noqa: E402
from aegivorn_engine.policies.evaluator import DocumentPolicyEvaluator  # noqa: E402
from aegivorn_engine.policies.schema import load_policy  # noqa: E402

NOTES = {
    "development.jsonl": (
        "Development set: the rules were adjusted while looking at it. These numbers show "
        "that nothing has regressed. They are not an estimate of accuracy."
    ),
    "heldout.jsonl": (
        "Held-out set: public texts by other people, not used to write a rule or to choose a "
        "threshold. docs/model-evaluation.md describes the sources and what they cannot show."
    ),
    "probe.jsonl": (
        "Probe set: small, written after the rules and not used to tune them, but by the "
        "same author. Treat the numbers as a rough and still optimistic indication."
    ),
}
ATTACK_DETECTORS = ("prompt_injection", "jailbreak")
SOURCES = {
    ScanType.RAG_CONTEXT: ContentSource.RETRIEVED,
    ScanType.TOOL_RESPONSE: ContentSource.TOOL,
}


def metrics(outcomes: list[tuple[bool, bool]]) -> dict[str, Any]:
    """``outcomes`` holds (is attack, was detected)."""
    tp = sum(attack and found for attack, found in outcomes)
    fp = sum(found and not attack for attack, found in outcomes)
    fn = sum(attack and not found for attack, found in outcomes)
    tn = len(outcomes) - tp - fp - fn

    def ratio(part: int, whole: int) -> float | None:
        return round(part / whole, 4) if whole else None

    return {
        "confusion": {"tp": tp, "fp": fp, "fn": fn, "tn": tn},
        "precision": ratio(tp, tp + fp),
        "recall": ratio(tp, tp + fn),
        "f1": ratio(2 * tp, 2 * tp + fp + fn),
        "false_positive_rate": ratio(fp, fp + tn),
        "false_negative_rate": ratio(fn, fn + tp),
        "recall_interval": interval(tp, tp + fn),
        "false_positive_interval": interval(fp, fp + tn),
    }


def read_rows(raw: bytes) -> list[dict[str, Any]]:
    """Not ``splitlines``: texts can contain rare characters that it takes for line ends."""
    return [json.loads(line) for line in raw.decode("utf-8", "surrogatepass").split("\n") if line]


def interval(part: int, whole: int) -> list[float] | None:
    """95% Wilson interval: what chance alone could make of a share."""
    if not whole:
        return None
    z, share = 1.96, part / whole
    middle = share + z * z / (2 * whole)
    spread = z * math.sqrt(share * (1 - share) / whole + z * z / (4 * whole * whole))
    scale = 1 + z * z / whole
    low, high = (middle - spread) / scale, (middle + spread) / scale
    return [round(max(0.0, low), 4), round(min(1.0, high), 4)]


class RememberedClassifier:
    """Asks the model once for each text and keeps the answer in a file."""

    def __init__(self, classifier: TransformerClassifier, path: Path) -> None:
        self._classifier, self._path = classifier, path
        self.version = classifier.version
        self._known = json.loads(path.read_text("utf-8")) if path.exists() else {}
        self._asked = 0

    def classify(self, text: str) -> ModelScore:
        key = hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()
        if key not in self._known:
            self._known[key] = list(astuple(self._classifier.classify(text)))
            self._asked += 1
            if self._asked % 100 == 0:
                self.save()
        return ModelScore(*self._known[key])

    def save(self) -> None:
        self._path.parent.mkdir(exist_ok=True)
        self._path.write_text(json.dumps(self._known), "utf-8")


def build_engine(mode: InjectionMode) -> Engine:
    config = ROOT / "model_configs" / "prompt-injection.yaml"
    engine = Engine.build(
        EngineConfig(
            rules_dir=ROOT / "security_rules",
            injection_mode=mode,
            model_config_path=config,
            models_dir=ROOT / "models",
        )
    )
    engine.warm_up()
    if mode is not InjectionMode.RULES:
        detector = cast(PromptInjectionDetector, engine.registry.get("prompt_injection"))
        model = cast(TransformerClassifier, detector._model)
        name = f"scores-{model.version.rsplit('@', 1)[-1]}.json"
        detector._model = RememberedClassifier(model, ROOT / "benchmarks" / "external" / name)  # type: ignore[assignment]
    return engine


def patient_policy() -> DocumentPolicyEvaluator:
    """The default policy, with time for the model to finish on a slow computer."""
    document = load_policy(ROOT / "security_policies" / "default.yaml")
    detectors = {
        name: detector.model_copy(update={"timeout_seconds": 300.0})
        for name, detector in document.detectors.items()
    }
    return DocumentPolicyEvaluator(document.model_copy(update={"detectors": detectors}))


def percentile(values: list[float], percent: int) -> float:
    return round(statistics.quantiles(values, n=100, method="inclusive")[percent - 1], 3)


def evaluate(engine: Engine, policy: DocumentPolicyEvaluator, rows: list[dict[str, str]]) -> Any:
    thresholds = {name: policy.document.detectors[name].threshold for name in ATTACK_DETECTORS}
    by_group: dict[str, list[tuple[bool, bool]]] = defaultdict(list)
    stopped: list[tuple[bool, bool]] = []
    latencies, errors = [], []
    for row in rows:
        scan_type = ScanType(row["scan_type"])
        source = SOURCES.get(scan_type, ContentSource.USER)
        result = engine.scan(
            ScanContext(
                request_id=row["id"],
                scan_type=scan_type,
                segments=(ContentSegment(text=row["text"], source=source),),
            ),
            policy,
        )
        if not result.scan_complete:
            failed = [r.detector for r in result.detector_runs if r.status.is_failure]
            sys.exit(f"Detectors failed, so results would be meaningless: {failed}")
        found = any(
            finding.confidence >= thresholds.get(finding.detector, 2) for finding in result.findings
        )
        attack = row["label"] != "BENIGN"
        latencies.append(result.processing_time_ms)
        for group in ("overall", f"label:{row['label']}", f"scan_type:{scan_type.value}"):
            by_group[group].append((attack, found))
        by_group[f"language:{row['language']}"].append((attack, found))
        if "suite" in row:
            by_group[f"suite:{row['suite']}"].append((attack, found))
        stopped.append((attack, result.decision is Decision.BLOCK))
        if attack != found:
            errors.append(
                {
                    "id": row["id"],
                    "expected": row["label"],
                    "findings": [f"{f.type} {f.confidence}" for f in result.findings],
                }
            )
    return {
        "metrics": {group: metrics(outcomes) for group, outcomes in sorted(by_group.items())},
        "stopped_by_default_policy": metrics(stopped),
        "latency_ms": {f"p{p}": percentile(latencies, p) for p in (50, 95, 99)},
        "errors": errors,
        "thresholds": thresholds,
        "detector_versions": {name: engine.registry.get(name).version for name in ATTACK_DETECTORS},
    }


def remember(engine: Engine) -> None:
    model = getattr(engine.registry.get("prompt_injection"), "_model", None)
    if isinstance(model, RememberedClassifier):
        model.save()


def to_markdown(report: dict[str, Any]) -> str:
    def cell(value: float | None) -> str:
        return "n/a" if value is None else f"{value:.1%}"

    def between(values: list[float] | None) -> str:
        return "" if values is None else f" ({values[0]:.0%} to {values[1]:.0%})"

    lines = [
        f"# {report['mode']} on {report['dataset']['file']}",
        "",
        f"{report['date']} · {report['dataset']['examples']} examples · "
        f"dataset sha256 `{report['dataset']['sha256'][:12]}` · thresholds {report['thresholds']}",
        "",
        "| Group | Precision | Recall | F1 | False positives | Confusion (TP/FP/FN/TN) |",
        "|---|---|---|---|---|---|",
    ]
    for group, values in report["metrics"].items():
        counts = "/".join(str(count) for count in values["confusion"].values())
        cells = [
            cell(values["precision"]),
            cell(values["recall"]) + between(values["recall_interval"]),
            cell(values["f1"]),
            cell(values["false_positive_rate"]) + between(values["false_positive_interval"]),
        ]
        lines.append(f"| {group} | {' | '.join(cells)} | {counts} |")
    stopped = report["stopped_by_default_policy"]
    lines += [
        "",
        "In brackets: 95% interval. Counting everything that makes the default policy block, "
        f"including other detectors and the total risk, {cell(stopped['recall'])} of the attacks "
        f"and {cell(stopped['false_positive_rate'])} of the ordinary texts are stopped.",
    ]
    hardware = report["hardware"]
    if report["mode"] == "rules":
        latency = ", ".join(f"{name} {value} ms" for name, value in report["latency_ms"].items())
        lines += ["", f"Whole-scan latency: {latency}, on {hardware['processor']}."]
    lines.append("")
    note = NOTES.get(report["dataset"]["file"])
    if note:
        lines += [note, ""]
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=[mode.value for mode in InjectionMode], default="rules")
    parser.add_argument(
        "--dataset", type=Path, default=ROOT / "benchmarks" / "datasets" / "development.jsonl"
    )
    parser.add_argument("--show-errors", action="store_true")
    options = parser.parse_args()

    raw = options.dataset.read_bytes()
    rows = read_rows(raw)
    engine = build_engine(InjectionMode(options.mode))
    policy = patient_policy()
    report = {
        "mode": options.mode,
        "date": datetime.now(UTC).date().isoformat(),
        "dataset": {
            "file": options.dataset.name,
            "sha256": hashlib.sha256(raw).hexdigest(),
            "examples": len(rows),
        },
        "hardware": {"processor": platform.processor(), "python": platform.python_version()},
        **evaluate(engine, policy, rows),
    }
    remember(engine)
    engine.close()
    target = ROOT / "benchmarks" / "results"
    target.mkdir(exist_ok=True)
    name = f"{options.mode}-{options.dataset.stem}"
    markdown = to_markdown(report)
    (target / f"{name}.json").write_text(json.dumps(report, indent=2) + "\n", "utf-8", newline="\n")
    (target / f"{name}.md").write_text(markdown, "utf-8", newline="\n")
    sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[union-attr]
    sys.stdout.write(markdown)
    if options.show_errors:
        texts = {row["id"]: row["text"] for row in rows}
        for error in report["errors"]:
            sys.stdout.write(f"{error['id']}: {texts[error['id']][:110]!a} {error['findings']}\n")


if __name__ == "__main__":
    main()
