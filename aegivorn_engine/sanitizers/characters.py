"""Knowledge about single characters: invisible ones, look-alikes, scripts."""

from __future__ import annotations

import unicodedata
from functools import lru_cache

# Invisible, but not in Unicode category Cf.
_EXTRA_INVISIBLE = frozenset("\u034f\u115f\u1160\u17b4\u17b5\u3164\uffa0")
_ZERO_WIDTH_JOINERS = frozenset("\u200c\u200d")

BIDI_CONTROLS = frozenset("\u202a\u202b\u202d\u202e\u2066\u2067\u2068")

# Letters that look like a Latin one in common fonts.
LOOKALIKES = {
    **dict(
        zip(
            "\u0410\u0412\u0415\u0405\u0406\u0408\u041a\u041c\u041d\u041e\u0420\u0421\u0422\u0423\u0425\u0430\u0435\u0455\u0456\u0458\u043e\u0440\u0441\u0443\u0445\u04bb\u0501\u051b\u051d\u0261",
            "ABESIJKMHOPCTYXaesijopcyxhdqwg",
            strict=True,
        )
    ),
    **dict(
        zip(
            "\u0391\u0392\u0395\u0396\u0397\u0399\u039a\u039c\u039d\u039f\u03a1\u03a4\u03a5\u03a7\u03bf\u03b1\u03b9\u03bd\u03c1\u03c5",
            "ABEZHIKMNOPTYXoaivpu",
            strict=True,
        )
    ),
}


def tag_to_ascii(char: str) -> str | None:
    """Unicode tag characters mirror ASCII invisibly and can carry hidden text."""
    code = ord(char) - 0xE0000
    return chr(code) if 0x20 <= code <= 0x7E else None


@lru_cache(maxsize=8192)
def is_invisible(char: str) -> bool:
    code = ord(char)
    return (
        unicodedata.category(char) == "Cf"
        or char in _EXTRA_INVISIBLE
        or 0xFE00 <= code <= 0xFE0F
        or 0xE0100 <= code <= 0xE01EF
        or (unicodedata.category(char) == "Cc" and not char.isspace())
    )


@lru_cache(maxsize=8192)
def script(char: str) -> str | None:
    """The script of a letter, taken from its Unicode name."""
    if not char.isalpha():
        return None
    return unicodedata.name(char, "UNKNOWN").split(" ", 1)[0]


def is_mostly_latin(text: str) -> bool:
    scripts = [name for char in text if (name := script(char))]
    return 2 * scripts.count("LATIN") > len(scripts)


def mixes_scripts(word: str) -> bool:
    """Latin letters together with look-alikes from another script."""
    has_latin = any(script(char) == "LATIN" for char in word)
    return has_latin and any(char in LOOKALIKES for char in word)


@lru_cache(maxsize=16384)
def simplify(char: str, *, fold_lookalikes: bool) -> str:
    """The plain form of one character; empty if it is invisible."""
    if (hidden := tag_to_ascii(char)) is not None:
        return hidden
    if is_invisible(char):
        return ""
    if char == "\u2800":  # braille blank renders as a space
        return " "
    if fold_lookalikes and char in LOOKALIKES:
        return LOOKALIKES[char]
    compatible = unicodedata.normalize("NFKD", char)
    base = compatible[0]
    if base.isascii() or script(base) == "LATIN":
        # Latin only: in other scripts the marks carry meaning.
        return "".join(c for c in compatible if not unicodedata.combining(c))
    if fold_lookalikes and unicodedata.combining(char):
        return ""  # marks stacked on Latin letters
    return unicodedata.normalize("NFKC", char)


def suspicious_invisibles(text: str) -> list[int]:
    """Positions of invisible characters that have no typographic purpose.

    Joiners are required in emoji sequences and in Arabic and Indic scripts, and
    variation selectors follow emoji, so those uses are not counted.
    """
    positions = []
    for index, char in enumerate(text):
        if char.isascii() or not is_invisible(char):
            continue
        if char == "\ufeff" and index == 0:
            continue
        before = text[index - 1] if index else " "
        after = text[index + 1] if index + 1 < len(text) else " "
        if char in _ZERO_WIDTH_JOINERS and (_joins(before) or _joins(after)):
            continue
        if 0xFE00 <= ord(char) <= 0xFE0F and not before.isalpha():
            continue
        if not 0xE0000 <= ord(char) <= 0xE007F and char != "\u00ad":
            positions.append(index)  # tag characters are judged separately
    return positions


def _joins(char: str) -> bool:
    """Whether a neighbouring character makes a zero-width joiner legitimate."""
    if unicodedata.category(char) in ("So", "Sk") or 0xFE00 <= ord(char) <= 0xFE0F:
        return True
    if unicodedata.combining(char) or unicodedata.category(char) == "Mc":
        return True
    name = script(char)
    return name is not None and name not in ("LATIN", "CYRILLIC", "GREEK", "CJK", "HIRAGANA")
