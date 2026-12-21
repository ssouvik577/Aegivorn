"""Entry point of the isolated process that reads one file.

Run by ``sandbox`` as ``python -I worker.py <type> <file> <yara directory>``. It
limits itself, reads the file, and prints one JSON object. It gets no environment
variables, so there is no secret it could reveal, and it is not given a network.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

MEMORY_BYTES = 768 * 1024 * 1024
CPU_SECONDS = 40


def limit_resources() -> None:
    """Linux only. Elsewhere the parent's time limit is the only one."""
    try:
        import resource  # noqa: PLC0415
    except ImportError:
        return
    for limit, value in (
        (resource.RLIMIT_AS, MEMORY_BYTES),  # type: ignore[attr-defined, unused-ignore]
        (resource.RLIMIT_CPU, CPU_SECONDS),  # type: ignore[attr-defined, unused-ignore]
        (resource.RLIMIT_FSIZE, 0),  # type: ignore[attr-defined, unused-ignore]
        (resource.RLIMIT_CORE, 0),  # type: ignore[attr-defined, unused-ignore]
        (resource.RLIMIT_NOFILE, 64),  # type: ignore[attr-defined, unused-ignore]
    ):
        resource.setrlimit(limit, (value, value))  # type: ignore[attr-defined, unused-ignore]


def _answer(text: str) -> None:
    """As bytes, because the console encoding of some systems lacks most characters."""
    sys.stdout.buffer.write(text.encode("utf-8"))


def main() -> None:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    file_type, path, rules = sys.argv[1], Path(sys.argv[2]), Path(sys.argv[3])
    # Import before limiting: libraries map more memory than they use.
    from aegivorn_engine.core.schemas import Severity  # noqa: PLC0415
    from aegivorn_engine.scanners import extraction, html, office, pdf  # noqa: F401, PLC0415
    from aegivorn_engine.scanners.archive import ArchiveError  # noqa: PLC0415
    from aegivorn_engine.scanners.facts import Extraction, StructureFinding  # noqa: PLC0415
    from aegivorn_engine.scanners.file_types import FileType  # noqa: PLC0415
    from aegivorn_engine.scanners.yara_rules import match_rules  # noqa: PLC0415

    data = path.read_bytes()
    limit_resources()
    try:
        matches = match_rules(data, rules)
        result = extraction.extract(FileType(file_type), data)
    except (ArchiveError, office.UnsafeXMLError) as exc:
        unsafe = StructureFinding(
            type="UNSAFE_CONTAINER",
            severity=Severity.HIGH,
            confidence=extraction.ACTS,
            detail=f"The file is built in a way that harms programs reading it ({exc}).",
        )
        matches, result = (), Extraction(sections=(), findings=(unsafe,))
    except BaseException as exc:  # noqa: BLE001 - including MemoryError and RecursionError
        # The type only: messages of parsers quote the file.
        _answer(json.dumps({"error": type(exc).__name__}))
        return
    combined = result.model_copy(update={"findings": (*result.findings, *matches)})
    _answer(combined.model_dump_json())


if __name__ == "__main__":
    main()
