"""Short excerpts that are safe to store and display."""

from __future__ import annotations

import re

MAX_EVIDENCE_CHARACTERS = 100

_SENSITIVE = re.compile(
    r"""
    \S{0,80}@\S{0,80}                # email addresses and user:password@host
    | \+?\d[\d\ .()-]{4,30}\d        # phone, card and account numbers
    | (?=[^\s]{0,60}\d)[^\s]{16,}    # long tokens containing a digit
    | \S{32,}                        # any very long token
    """,
    re.VERBOSE,
)


def excerpt(text: str) -> str:
    """Matched text with anything that looks like an identifier or token removed.

    Used for attack phrases. Secrets and PII never go through here: for those only
    a description is recorded, see ``describe``.
    """
    cleaned = _SENSITIVE.sub("[…]", " ".join(text[: MAX_EVIDENCE_CHARACTERS * 4].split()))
    if len(cleaned) > MAX_EVIDENCE_CHARACTERS:
        cleaned = cleaned[: MAX_EVIDENCE_CHARACTERS - 1] + "…"
    return cleaned


def describe(label: str, length: int) -> str:
    return f"[{label}, {length} characters]"
