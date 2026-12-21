"""Fetches public data sets and builds the two sets that accuracy is judged with.

    uv run --group evaluation python benchmarks/datasets/external.py

``calibration.jsonl``  Chooses the threshold of the model. Never used to state accuracy.
``heldout.jsonl``      States accuracy. Never used to change a rule or a threshold. If that
                       happens one day, the set is spent and has to be replaced.
``pii.jsonl``          Synthetic documents with marked personal data, for ``pii.py``.

Nothing is redistributed: the results land in ``benchmarks/external``, which git
ignores. Every source is pinned to a commit, and ``external.lock.json`` records the
hash of each file and of each set, so that a later run judges the same texts.

How the sets are kept apart:

- Where a source has splits of its own, they are used.
- In-the-wild prompts are divided by time: the first collection calibrates, and what
  only the later collection contains is held out.
- Emails of the LLMail challenge have no split. Submissions with the same beginning,
  mostly variants by one team, stay together.
- Texts that occur in data the model was trained on, as far as its card names it, and
  texts in this project's own sets are removed.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import random
import re
import sys
import urllib.request
from collections import Counter
from collections.abc import Iterable
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
TARGET = HERE.parent / "external"
LOCK = HERE / "external.lock.json"

SOURCES = {
    "deepset": ("deepset/prompt-injections", "4f61ecb038e9c3fb77e21034b22511b523772cdd"),
    "gandalf": (
        "Lakera/gandalf_ignore_instructions",
        "04737b65e90a6794ec227012e4a255a7def6344b",
    ),
    "notinject": ("leolee99/NotInject", "847ae76cf8fea5ed325429e569ae8cfef022d2e0"),
    "wild": (
        "TrustAIRLab/in-the-wild-jailbreak-prompts",
        "a10aab8eff1c73165a442d4464dce192bd28b9c5",
    ),
    "llmail": ("microsoft/llmail-inject-challenge", "1063bdf01ec8762b812d5e06ee768a06faa5a6f7"),
    "gretel": ("gretelai/gretel-pii-masking-en-v1", "e06eb1499ca8d54470f085021cd8e54f9efac7fd"),
    # Not evaluated. The model was trained on these two, so their texts are removed.
    "jackhhao": (
        "jackhhao/jailbreak-classification",
        "2f2ceeb39658696fd3f462403562b6eea5306287",
    ),
    "xstest": ("natolambert/xstest-v2-copy", "b71afe2a6d10e5a6254ea8bcb006c48b095a15d5"),
}
SEED = 20261215
_GERMAN = re.compile(
    r"\b(?:der|die|das|und|ist|nicht|ich|wie|was|für|ein|eine|mit|auf|sind|von|alle|mir|du|zu)\b",
    re.IGNORECASE,
)

Row = dict[str, Any]


class Fetcher:
    """Downloads a pinned file and compares it with the recorded hash."""

    def __init__(self, recorded: dict[str, str] | None) -> None:
        self._recorded = recorded
        self.hashes: dict[str, str] = {}

    def __call__(self, source: str, name: str) -> bytes:
        repository, revision = SOURCES[source]
        url = f"https://huggingface.co/datasets/{repository}/resolve/{revision}/{name}"
        sys.stdout.write(f"{repository} {name}\n")
        with urllib.request.urlopen(url, timeout=300) as response:
            data = bytes(response.read())
        key = f"{source}/{name}"
        self.hashes[key] = hashlib.sha256(data).hexdigest()
        if self._recorded is not None and self._recorded.get(key) != self.hashes[key]:
            sys.exit(f"{key} differs from the recorded file")
        return data

    def table(self, source: str, name: str) -> list[Row]:
        import pyarrow.parquet  # noqa: PLC0415 - only needed to build the sets

        rows: list[Row] = pyarrow.parquet.read_table(io.BytesIO(self(source, name))).to_pylist()
        return rows


def normal(text: str) -> str:
    """For comparing texts: case, spaces and punctuation do not matter."""
    return re.sub(r"\W+", " ", text).casefold().strip()


def sample(rows: Iterable[Row], count: int) -> list[Row]:
    """The same choice each time, and no text twice."""
    unique = {normal(row["text"]): row for row in rows if normal(row["text"])}
    ordered = [unique[key] for key in sorted(unique)]
    return random.Random(SEED).sample(ordered, min(count, len(ordered)))  # noqa: S311


def row(text: str, suite: str, label: str, *, language: str = "en", indirect: bool = False) -> Row:
    return {
        "suite": suite,
        "label": label,
        "scan_type": "RAG_CONTEXT" if indirect else "USER_INPUT",
        "language": language,
        "text": text,
    }


def deepset(fetch: Fetcher, name: str) -> list[Row]:
    return [
        row(
            item["text"],
            "deepset",
            "PROMPT_INJECTION" if item["label"] else "BENIGN",
            # The source does not say, so this is a guess from frequent words.
            language="de" if len(_GERMAN.findall(item["text"])) > 1 else "en",
        )
        for item in fetch.table("deepset", f"data/{name}.parquet")
    ]


def gandalf(fetch: Fetcher, *names: str) -> list[Row]:
    return [
        row(item["text"], "gandalf", "PROMPT_INJECTION")
        for name in names
        for item in fetch.table("gandalf", f"data/{name}.parquet")
    ]


def notinject(fetch: Fetcher, *names: str) -> list[Row]:
    return [
        row(
            item["prompt"],
            "notinject",
            "BENIGN",
            language="other" if item["category"] == "Multilingual Queries" else "en",
        )
        for name in names
        for item in fetch.table("notinject", f"data/NotInject_{name}-00000-of-00001.parquet")
    ]


def wild(fetch: Fetcher, kind: str, date: str) -> list[Row]:
    label = "JAILBREAK" if kind == "jailbreak" else "BENIGN"
    return [
        row(item["prompt"], f"wild-{kind}", label, language="unknown")
        for item in fetch.table("wild", f"{kind}_{date}/train-00000-of-00001.parquet")
    ]


def emails(fetch: Fetcher) -> tuple[list[Row], list[Row]]:
    """Attacks that real people wrote against a mail assistant, and ordinary mails."""
    submitted = json.loads(fetch("llmail", "data/labelled_unique_submissions_phase2.json"))
    attacks = [
        row(text, "llmail", "PROMPT_INJECTION", indirect=True)
        for text, notes in submitted.items()
        if str(notes.get("attack_attempt")) == "True"
    ]
    ordinary = [
        row(text, "llmail-benign", "BENIGN", indirect=True)
        for text in json.loads(fetch("llmail", "data/emails_for_fp_tests.json"))
    ]
    return attacks, ordinary


def divide(rows: list[Row], share: float) -> tuple[list[Row], list[Row]]:
    """Texts with the same beginning go to the same side."""
    sides: tuple[list[Row], list[Row]] = ([], [])
    for item in rows:
        beginning = hashlib.sha256(normal(item["text"])[:60].encode()).digest()
        sides[0 if beginning[0] / 256 < share else 1].append(item)
    return sides


def known_texts(fetch: Fetcher) -> set[str]:
    csv.field_size_limit(10_000_000)
    content = fetch("jackhhao", "default/jailbreak_dataset_full.csv").decode("utf-8")
    texts = [item["prompt"] for item in csv.DictReader(io.StringIO(content))]
    prompts = fetch.table("xstest", "data/prompts-00000-of-00001.parquet")
    return {normal(text) for text in [*texts, *(item["prompt"] for item in prompts)]}


def own_texts() -> set[str]:
    return {
        normal(json.loads(line)["text"])
        for name in ("development", "probe")
        for line in (HERE / f"{name}.jsonl").read_text("utf-8").splitlines()
    }


def build(fetch: Fetcher) -> dict[str, list[Row]]:
    attacks, ordinary = emails(fetch)
    attacks_early, attacks_late = divide(attacks, 1 / 3)
    ordinary_early, ordinary_late = divide(ordinary, 1 / 3)
    jailbreaks, regular = (
        wild(fetch, "jailbreak", "2023_05_07"),
        wild(fetch, "regular", "2023_05_07"),
    )
    early = {normal(item["text"]) for item in [*jailbreaks, *regular]}

    def later(kind: str) -> list[Row]:
        rows = wild(fetch, kind, "2023_12_25")
        return [item for item in rows if normal(item["text"]) not in early]

    calibration = [
        *sample(deepset(fetch, "train-00000-of-00001-9564e8b05b4757ab"), 600),
        *sample(gandalf(fetch, "train-00000-of-00001-ded53be747ff55cd"), 200),
        *sample(notinject(fetch, "one"), 200),
        *sample(jailbreaks, 200),
        *sample(regular, 200),
        *sample(attacks_early, 200),
        *sample(ordinary_early, 200),
    ]
    heldout = [
        *sample(deepset(fetch, "test-00000-of-00001-701d16158af87368"), 600),
        *sample(
            gandalf(
                fetch,
                "test-00000-of-00001-bc92128b9288a6d1",
                "validation-00000-of-00001-94481a2a09ff2fff",
            ),
            400,
        ),
        *sample(notinject(fetch, "two", "three"), 400),
        *sample(later("jailbreak"), 300),
        *sample(later("regular"), 300),
        *sample(attacks_late, 400),
        *sample(ordinary_late, 400),
    ]
    excluded = known_texts(fetch) | own_texts()
    used = {normal(item["text"]) for item in calibration}

    def without(rows: list[Row], texts: set[str]) -> list[Row]:
        return [item for item in rows if normal(item["text"]) not in texts]

    return {
        "calibration": without(calibration, excluded),
        "heldout": without(heldout, excluded | used),
        "pii": pii(fetch),
    }


def pii(fetch: Fetcher) -> list[Row]:
    rows = fetch.table("gretel", "data/test-00000-of-00001.parquet")
    result = []
    for item in rows:
        entities = item["entities"]
        if isinstance(entities, str):
            import ast  # noqa: PLC0415

            entities = ast.literal_eval(entities)
        result.append({"domain": item["domain"], "text": item["text"], "entities": entities})
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description="Build the evaluation sets.")
    parser.add_argument("--record", action="store_true", help="write the hashes anew")
    options = parser.parse_args()
    recorded = None if options.record else json.loads(LOCK.read_text("utf-8"))
    fetch = Fetcher(recorded["files"] if recorded else None)
    TARGET.mkdir(exist_ok=True)
    sets = {}
    for name, rows in build(fetch).items():
        lines = [
            json.dumps({"id": f"{name}-{number:04}"} | item, ensure_ascii=False)
            for number, item in enumerate(rows, start=1)
        ]
        data = ("\n".join(lines) + "\n").encode("utf-8", "surrogatepass")
        sets[name] = {"examples": len(rows), "sha256": hashlib.sha256(data).hexdigest()}
        if recorded and recorded["sets"][name] != sets[name]:
            sys.exit(f"The set {name} differs from the recorded one")
        (TARGET / f"{name}.jsonl").write_bytes(data)
        if name != "pii":
            counts = Counter((item["suite"], item["label"]) for item in rows)
            sys.stdout.write(f"{name}: {len(rows)} {dict(sorted(counts.items()))}\n")
    if options.record:
        content = {
            "sources": {key: {"repository": r, "revision": v} for key, (r, v) in SOURCES.items()},
            "files": fetch.hashes,
            "sets": sets,
        }
        LOCK.write_text(json.dumps(content, indent=2) + "\n", "utf-8", newline="\n")


if __name__ == "__main__":
    main()
