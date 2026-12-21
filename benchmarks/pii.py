"""Measures how much marked personal data is found, on synthetic documents by others.

    python benchmarks/pii.py

A marked value counts as found if findings that the default policy acts on cover all
of it, everywhere it occurs. One visible digit is a miss. Findings that touch no mark
are counted too. Some of them are right, because the marks are not complete.
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
from collections import Counter, defaultdict
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from aegivorn_engine import ContentSegment, ContentSource, ScanContext, ScanType  # noqa: E402
from aegivorn_engine.detectors.checksums import luhn  # noqa: E402
from aegivorn_engine.engine import InjectionMode  # noqa: E402
from benchmarks.run import build_engine, interval, patient_policy, read_rows  # noqa: E402

# Kinds in the documents that a detector claims to find. The others are listed as well,
# because their absence from this table is itself a result.
COVERED = {
    "email",
    "phone_number",
    "credit card, valid check digit",
    "US social security number",
    "ipv4",
    "ipv6",
    "date_of_birth",
    "street_address",
    "address",
    "account_number",
    "api_key",
    "password",
}


def precise(kind: str, value: str) -> str:
    """Two kinds in the source mix what a detector can and cannot recognize."""
    if kind == "credit_card_number":
        return f"credit card, {'valid' if luhn(value) else 'invalid'} check digit"
    if kind == "ssn":
        american = re.fullmatch(r"\d{3}-\d{2}-\d{4}", value) is not None
        return "US social security number" if american else "ssn of another country"
    return kind


def occurrences(text: str, value: str) -> list[tuple[int, int]]:
    """Whole values only: "Ann" does not occur in "Annex"."""
    pattern = rf"(?<!\w){re.escape(value)}(?!\w)"
    return [match.span() for match in re.finditer(pattern, text)]


def main() -> None:
    path = ROOT / "benchmarks" / "external" / "pii.jsonl"
    raw = path.read_bytes()
    rows = read_rows(raw)
    engine, policy = build_engine(InjectionMode.RULES), patient_policy()
    thresholds = {name: policy.document.detectors[name].threshold for name in ("pii", "secrets")}
    found: dict[str, list[bool]] = defaultdict(list)
    touching: Counter[str] = Counter()
    unmarked: Counter[str] = Counter()
    for row in rows:
        text = row["text"]
        result = engine.scan(
            ScanContext(
                request_id=row["id"],
                scan_type=ScanType.USER_INPUT,
                segments=(ContentSegment(text=text, source=ContentSource.USER),),
            ),
            policy,
        )
        findings = [
            (finding.span.start, finding.span.end, finding.type)
            for finding in result.findings
            if finding.span and finding.confidence >= thresholds.get(finding.detector, 2)
        ]
        covered = {index for start, end, _ in findings for index in range(start, end)}
        marked: set[int] = set()
        for entity in row["entities"]:
            places = occurrences(text, entity["entity"])
            if not places:
                continue  # marked differently from how it is written
            marked.update(index for start, end in places for index in range(start, end))
            hit = all(covered.issuperset(range(start, end)) for start, end in places)
            for kind in entity["types"]:
                found[precise(kind, entity["entity"])].append(hit)
        for start, end, kind in findings:
            (unmarked if marked.isdisjoint(range(start, end)) else touching)[kind] += 1
    engine.close()

    def table(kinds: list[str]) -> list[str]:
        lines = ["| Kind | Marked | Found completely | 95% interval |", "|---|---|---|---|"]
        for kind in kinds:
            hits, total = sum(found[kind]), len(found[kind])
            low, high = interval(hits, total) or (0, 0)
            lines.append(f"| {kind} | {total} | {hits / total:.1%} | {low:.0%} to {high:.0%} |")
        return lines

    by_share = sorted(found, key=lambda kind: -sum(found[kind]) / len(found[kind]))
    own = [kind for kind in by_share if kind in COVERED]
    others = [kind for kind in by_share if kind not in COVERED and len(found[kind]) >= 20]
    right, loose = sum(touching.values()), sum(unmarked.values())
    lines = [
        "# Personal data in synthetic documents",
        "",
        f"{datetime.now(UTC).date().isoformat()} · {len(rows)} documents · dataset sha256 "
        f"`{hashlib.sha256(raw).hexdigest()[:12]}` · patterns only, default policy",
        "",
        "## Kinds that a detector looks for",
        "",
        *table(own),
        "",
        "## Kinds without a detector",
        "",
        "They stay visible. Where the share is above zero, another detector happened to match.",
        "",
        *table(others),
        "",
        "## Findings",
        "",
        f"{right} of {right + loose} findings ({right / (right + loose):.1%}) touch a marked "
        "value. The others are wrong, or right but not marked:",
        "",
        "| Finding | Touches a mark | Touches none |",
        "|---|---|---|",
        *(
            f"| {kind} | {touching[kind]} | {unmarked[kind]} |"
            for kind in sorted(touching | unmarked, key=lambda k: -touching[k] - unmarked[k])
        ),
    ]
    target = ROOT / "benchmarks" / "results" / "pii"
    report = {
        "kinds": {kind: {"marked": len(v), "found": sum(v)} for kind, v in sorted(found.items())},
        "findings": {"touching": dict(touching), "unmarked": dict(unmarked)},
    }
    target.with_suffix(".json").write_text(json.dumps(report, indent=2) + "\n", "utf-8")
    target.with_suffix(".md").write_text("\n".join(lines) + "\n", "utf-8", newline="\n")
    sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[union-attr]
    sys.stdout.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
