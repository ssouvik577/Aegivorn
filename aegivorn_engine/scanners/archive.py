"""Reads ZIP containers without falling for decompression bombs."""

from __future__ import annotations

import io
import zipfile

from aegivorn_engine.core.exceptions import EngineError

MAX_ENTRIES = 5000
MAX_TOTAL_BYTES = 100 * 1024 * 1024
MAX_ENTRY_BYTES = 50 * 1024 * 1024
MAX_RATIO = 200
# Small parts of office files, such as empty styles, compress extremely well.
_RATIO_APPLIES_FROM = 1024 * 1024


class ArchiveError(EngineError):
    code = "unsafe_archive"


class SafeArchive:
    """Nothing is written to disk, so names with ".." or absolute paths do no harm.

    Declared sizes can lie, so ``read`` also counts what it really unpacks.
    """

    def __init__(self, data: bytes) -> None:
        try:
            self._zip = zipfile.ZipFile(io.BytesIO(data))
        except (zipfile.BadZipFile, ValueError, NotImplementedError) as exc:
            raise ArchiveError("not a readable archive") from exc
        entries = self._zip.infolist()
        if len(entries) > MAX_ENTRIES:
            raise ArchiveError("too many entries")
        total = 0
        for entry in entries:
            total += entry.file_size
            if entry.flag_bits & 0x1:
                raise ArchiveError("encrypted entry")
            if entry.file_size > MAX_ENTRY_BYTES or total > MAX_TOTAL_BYTES:
                raise ArchiveError("unpacks to too much data")
            if entry.file_size > _RATIO_APPLIES_FROM and entry.file_size > MAX_RATIO * max(
                entry.compress_size, 1
            ):
                raise ArchiveError("suspicious compression ratio")
        self.names: tuple[str, ...] = tuple(entry.filename for entry in entries)
        if len(set(self.names)) != len(self.names):
            # Readers disagree on which of two equal names counts.
            raise ArchiveError("duplicate entry")
        self._unpacked = 0

    def read(self, name: str) -> bytes:
        try:
            with self._zip.open(name) as file:
                data = file.read(MAX_ENTRY_BYTES + 1)
        except (KeyError, zipfile.BadZipFile, NotImplementedError, RuntimeError, OSError) as exc:
            raise ArchiveError("entry cannot be read") from exc
        except Exception as exc:  # zlib.error and others raised by decompressors
            raise ArchiveError("entry is damaged") from exc
        self._unpacked += len(data)
        if len(data) > MAX_ENTRY_BYTES or self._unpacked > MAX_TOTAL_BYTES:
            raise ArchiveError("unpacks to too much data")
        return data
