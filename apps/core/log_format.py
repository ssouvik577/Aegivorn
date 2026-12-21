"""Structured JSON logging with request correlation."""

from __future__ import annotations

import json
import logging
import traceback
from contextvars import ContextVar
from datetime import UTC, datetime
from typing import Any

request_id_var: ContextVar[str | None] = ContextVar("aegivorn_request_id", default=None)

_STANDARD_ATTRIBUTES = frozenset(vars(logging.makeLogRecord({}))) | {"message", "asctime"}
# Attached by Django to some records; serializing them would log whole requests.
_EXCLUDED_ATTRIBUTES = frozenset({"request", "response", "params", "sql"})


class JSONFormatter(logging.Formatter):
    """One JSON object per line.

    Exception *messages* are left out by default because libraries tend to quote
    their input in them, and here that input may be a prompt, a key or PII. The
    type and stack locations are always included.
    """

    def __init__(self, *args: Any, include_exception_message: bool = False, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._include_exception_message = include_exception_message

    def format(self, record: logging.LogRecord) -> str:
        entry: dict[str, Any] = {
            "timestamp": datetime.fromtimestamp(record.created, UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
            "request_id": request_id_var.get(),
        }
        for key, value in vars(record).items():
            if key not in _STANDARD_ATTRIBUTES and key not in _EXCLUDED_ATTRIBUTES:
                entry.setdefault(key, value)
        if record.exc_info and record.exc_info[1] is not None:
            error = record.exc_info[1]
            entry["exception"] = {
                "type": type(error).__name__,
                "stack": [
                    f"{frame.filename}:{frame.lineno} {frame.name}"
                    for frame in traceback.extract_tb(error.__traceback__)
                ],
            }
            if self._include_exception_message:
                entry["exception"]["message"] = str(error)
        return json.dumps(entry, default=str)
