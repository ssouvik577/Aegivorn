"""Matches YARA rules against the raw bytes of a file."""

from __future__ import annotations

from pathlib import Path

import yara

from aegivorn_engine.core.schemas import Severity
from aegivorn_engine.scanners.facts import StructureFinding

_TIMEOUT_SECONDS = 15
_CONFIDENCE = {"block": 0.95, "flag": 0.6}


def compile_rules(directory: Path) -> yara.Rules:
    """Compile every ``.yar`` file. Raises if one is invalid or none exists."""
    files = {path.stem: str(path) for path in sorted(directory.glob("*.yar"))}
    if not files:
        raise FileNotFoundError("no YARA rules")
    return yara.compile(filepaths=files, includes=False)


def match_rules(data: bytes, directory: Path) -> tuple[StructureFinding, ...]:
    """Each rule's ``meta`` sets ``severity`` and ``response`` (block or flag)."""
    matches = compile_rules(directory).match(data=data, timeout=_TIMEOUT_SECONDS)
    return tuple(
        StructureFinding(
            type=f"YARA_{match.rule}".upper()[:60],
            severity=Severity(str(match.meta.get("severity", "HIGH"))),
            confidence=_CONFIDENCE[str(match.meta.get("response", "block"))],
            detail=str(match.meta.get("description", "Matches a YARA rule."))[:300],
        )
        for match in matches
    )
