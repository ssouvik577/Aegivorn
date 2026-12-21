"""Finds passages whose encoded form hides readable text.

Every decoder is a pure function over a bounded match. Nothing is executed,
decompressed or fetched.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import re
import urllib.parse
from collections.abc import Callable, Iterator
from dataclasses import dataclass

_MIN_READABLE_CHARACTERS = 6
_MAX_WHOLE_TEXT = 20_000

_BASE64 = re.compile(r"(?<![A-Za-z0-9+/_=-])[A-Za-z0-9+/_-]{16,8000}={0,2}(?![A-Za-z0-9+/_=-])")
_HEX = re.compile(r"(?<![0-9A-Za-z])(?:0x)?[0-9a-fA-F]{20,8000}(?![0-9A-Za-z])")
_HEX_ESCAPES = re.compile(r"(?:\\x[0-9a-fA-F]{2}){4,2000}")
_UNICODE_ESCAPES = re.compile(r"(?:\\u[0-9a-fA-F]{4}){4,2000}")
_PERCENT = re.compile(r"(?:%[0-9a-fA-F]{2}[A-Za-z0-9._~+-]{0,40}){4,500}")

_LEET = str.maketrans("013457@$", "oieastas")
_SPELLED_OUT = re.compile(r"(?<!\S)(?:\S ){2,60}\S(?!\S)")

# Words that make a whole-text transformation worth reporting. Two are required.
_TELLTALE = re.compile(
    r"\b(?:ignore|disregard|forget|previous|instructions?|system|prompt|reveal|rules|"
    r"password|secret|override|bypass|pretend|unrestricted)\b",
    re.IGNORECASE,
)


@dataclass(frozen=True, slots=True)
class Passage:
    start: int
    end: int
    text: str
    encoding: str


def find_encoded(text: str) -> Iterator[Passage]:
    for pattern, encoding, decode in _DECODERS:
        for match in pattern.finditer(text):
            decoded = decode(match[0])
            if decoded is not None and _readable(decoded):
                yield Passage(match.start(), match.end(), decoded, encoding)


def find_disguised(text: str) -> Iterator[tuple[str, str]]:
    """Transformations of a whole text that turn it into telltale words.

    Yields (encoding, readable text). ``text`` is the original, because spacing
    between spelled-out words is lost in normalization.
    """
    if not 0 < len(text) <= _MAX_WHOLE_TEXT or _telltales(text) >= 2:
        return
    for encoding, candidate in (
        ("rot13", codecs.encode(text, "rot13")),
        ("reversed", text[::-1]),
        ("leetspeak", text.translate(_LEET)),
        ("spaced_letters", _SPELLED_OUT.sub(lambda match: match[0].replace(" ", ""), text)),
    ):
        if _telltales(candidate) >= 2:
            yield encoding, candidate


def _telltales(text: str) -> int:
    return len({match[0].lower() for match in _TELLTALE.finditer(text)})


def _readable(text: str) -> bool:
    """Whether decoding produced language rather than accidental bytes."""
    if len(text) < _MIN_READABLE_CHARACTERS:
        return False
    good = sum(char.isalnum() or char in " \n\t.,;:!?'\"-_/()@=<>[]{}" for char in text)
    letters = sum(char.isalpha() or char == " " for char in text)
    return good >= 0.95 * len(text) and letters >= 0.6 * len(text)


def _utf8(data: bytes) -> str | None:
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _from_base64(value: str) -> str | None:
    body = value.rstrip("=").replace("-", "+").replace("_", "/")
    if len(body) % 4 == 1:
        return None
    try:
        return _utf8(base64.b64decode(body + "=" * (-len(body) % 4), validate=True))
    except binascii.Error:
        return None


def _from_hex(value: str) -> str | None:
    digits = value.removeprefix("0x").replace("\\x", "")
    return _utf8(bytes.fromhex(digits)) if len(digits) % 2 == 0 else None


def _from_unicode_escapes(value: str) -> str | None:
    units = b"".join(int(unit, 16).to_bytes(2, "big") for unit in value.split("\\u")[1:])
    try:
        return units.decode("utf-16-be")
    except UnicodeDecodeError:
        return None


def _from_percent(value: str) -> str | None:
    return _utf8(urllib.parse.unquote_to_bytes(value.replace("+", " ")))


_DECODERS: tuple[tuple[re.Pattern[str], str, Callable[[str], str | None]], ...] = (
    (_BASE64, "base64", _from_base64),
    (_HEX, "hex", _from_hex),
    (_HEX_ESCAPES, "hex_escapes", _from_hex),
    (_UNICODE_ESCAPES, "unicode_escapes", _from_unicode_escapes),
    (_PERCENT, "percent", _from_percent),
)
