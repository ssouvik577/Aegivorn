"""Chooses how sure the model has to be, on the calibration set only.

    python benchmarks/calibrate.py

Among the thresholds that wrongly report at most 5% of ordinary texts, the one
that finds the most attacks wins. Enter it as ``model_threshold`` in the section
``hybrid`` of model_configs/prompt-injection.yaml. The held-out set is not read.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, cast

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from aegivorn_engine.detectors.prompt_injection import PromptInjectionDetector  # noqa: E402
from aegivorn_engine.engine import InjectionMode  # noqa: E402
from benchmarks.run import build_engine, evaluate, patient_policy, read_rows, remember  # noqa: E402

THRESHOLDS = (0.5, 0.6, 0.7, 0.8, 0.9, 0.95, 0.98, 0.99, 0.995, 0.999, 0.9995, 0.9999)
MOST_FALSE_ALARMS = 0.05


def main() -> None:
    path = ROOT / "benchmarks" / "external" / "calibration.jsonl"
    rows = read_rows(path.read_bytes())
    results: list[dict[str, Any]] = []
    for mode in (InjectionMode.MODEL, InjectionMode.HYBRID):
        engine = build_engine(mode)
        detector = cast(PromptInjectionDetector, engine.registry.get("prompt_injection"))
        start = detector._hybrid
        for threshold in THRESHOLDS:
            detector._hybrid = start.model_copy(update={"model_threshold": threshold})
            measured = evaluate(engine, patient_policy(), rows)["metrics"]["overall"]
            results.append({"mode": mode.value, "threshold": threshold} | measured)
            remember(engine)
        engine.close()
    lines = [
        "# Choice of the model threshold",
        "",
        f"{len(rows)} examples of the calibration set. At most {MOST_FALSE_ALARMS:.0%} false "
        "positives are accepted.",
        "",
        "| Mode | Threshold | Attacks found | False positives | |",
        "|---|---|---|---|---|",
    ]
    for mode in (InjectionMode.MODEL, InjectionMode.HYBRID):
        own = [item for item in results if item["mode"] == mode.value]
        fitting = [i for i in own if i["false_positive_rate"] <= MOST_FALSE_ALARMS]
        best = max(fitting, key=lambda i: i["recall"], default=None)
        for item in own:
            chosen = "chosen" if item is best else ""
            lines.append(
                f"| {mode.value} | {item['threshold']} | {item['recall']:.1%} "
                f"| {item['false_positive_rate']:.1%} | {chosen} |"
            )
    target = ROOT / "benchmarks" / "results" / "calibration"
    target.with_suffix(".json").write_text(json.dumps(results, indent=2) + "\n", "utf-8")
    target.with_suffix(".md").write_text("\n".join(lines) + "\n", "utf-8", newline="\n")
    sys.stdout.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
