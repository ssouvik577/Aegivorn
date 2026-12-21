"""Runs the file reader in a separate, limited process."""

from __future__ import annotations

import json
import os
import subprocess  # nosec B404
import sys
from pathlib import Path

from pydantic import ValidationError

from aegivorn_engine.core.exceptions import EngineError
from aegivorn_engine.scanners.facts import Extraction
from aegivorn_engine.scanners.file_types import FileType

_WORKER = Path(__file__).with_name("worker.py")
# Larger than any result within the limits of ``extraction``, JSON escapes included.
_MAX_OUTPUT_BYTES = 8 * 1024 * 1024


class ExtractionError(EngineError):
    """The file could not be read completely, so nothing is known about it."""

    code = "extraction_failed"


class Sandbox:
    """A parser may be exploited or sent into an endless loop by a crafted file.

    The child process has no secrets in its environment, cannot write files, and
    has limited memory and time. These limits need Linux; on other systems only
    the time limit applies. Cutting off the network is the container's job: the
    document worker in docker-compose.yml is attached to an internal network only.
    """

    def __init__(self, yara_dir: Path, *, timeout_seconds: float = 60) -> None:
        self._yara_dir = yara_dir.resolve()
        self._timeout = timeout_seconds

    def extract(self, path: Path, file_type: FileType) -> Extraction:
        command = [
            sys.executable,
            "-I",  # ignores the environment and the current directory
            str(_WORKER),
            file_type.value,
            str(path),
            str(self._yara_dir),
        ]
        # Windows cannot start Python without this variable.
        environment = {key: os.environ[key] for key in ("SYSTEMROOT",) if key in os.environ}
        try:
            completed = subprocess.run(  # noqa: S603  # nosec B603 - no shell, fixed program
                command,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                env=environment,
                cwd=path.parent,
                timeout=self._timeout,
                check=False,
            )
        except subprocess.TimeoutExpired:
            raise ExtractionError("reading the file took too long") from None
        if completed.returncode != 0 or len(completed.stdout) > _MAX_OUTPUT_BYTES:
            raise ExtractionError("the file reader stopped unexpectedly")
        try:
            data = json.loads(completed.stdout)
            if "error" in data:
                raise ExtractionError(f"the file cannot be read ({str(data['error'])[:60]})")
            return Extraction.model_validate(data)
        except (ValueError, TypeError, ValidationError):
            raise ExtractionError("the file reader gave no usable result") from None
