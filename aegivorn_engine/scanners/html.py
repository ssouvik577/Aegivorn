"""Text of an HTML page, with what its author tried to hide from readers."""

from __future__ import annotations

import re
from html.parser import HTMLParser

from aegivorn_engine.core.schemas import Severity
from aegivorn_engine.scanners.extraction import ACTS, FLAGS, Collector

_VOID = frozenset(
    "area base br col embed hr img input link meta param source track wbr".split()  # noqa: SIM905
)
_BLOCKS = frozenset(
    "p div br li tr h1 h2 h3 h4 h5 h6 table section article header footer td th".split()  # noqa: SIM905
)
_HIDING_STYLE = re.compile(
    r"display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*[01](?:\.\d+)?\s*(?:px|pt|em|%)?\s*(?:;|$)"
    r"|opacity\s*:\s*0(?:\.0+)?\s*(?:;|$)|(?<![-\w])color\s*:\s*(?:white|#fff(?:fff)?|transparent)\b"
    r"|(?:left|top|text-indent)\s*:\s*-\d{3,}",
    re.IGNORECASE,
)
_MAX_DEPTH = 500


class _Reader(HTMLParser):
    def __init__(self, out: Collector) -> None:
        super().__init__(convert_charrefs=True)
        self.out = out
        self.visible: list[str] = []
        self.hidden: list[str] = []
        self.scripts: list[str] = []
        self.comments: list[str] = []
        # Open elements: (tag, whether its content is hidden, whether it is code)
        self.open: list[tuple[str, bool, bool]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes = {name: value or "" for name, value in attrs}
        for name in ("href", "src", "action", "data", "formaction"):
            if attributes.get(name):
                self.out.link(attributes[name])
        for name in ("alt", "title", "placeholder", "aria-label", "content"):
            if attributes.get(name):
                self.hidden.append(attributes[name])
        if any(name.startswith("on") for name in attributes) or tag == "script":
            self.out.finding(
                "EMBEDDED_SCRIPT", Severity.MEDIUM, FLAGS, "The page contains scripts."
            )
        if tag in ("iframe", "object", "embed", "applet"):
            self.out.finding(
                "EMBEDDED_CONTENT", Severity.MEDIUM, FLAGS, f"The page embeds content ({tag})."
            )
        if tag in _BLOCKS:
            self.visible.append("\n")
        if tag in _VOID:
            return
        if len(self.open) >= _MAX_DEPTH:
            self.out.finding(
                "EXCESSIVE_NESTING", Severity.HIGH, ACTS, f"More than {_MAX_DEPTH} nested elements."
            )
            return
        inherited = self.open[-1][1] if self.open else False
        hides = (
            inherited
            or "hidden" in attributes
            or tag in ("template", "noscript")
            or _HIDING_STYLE.search(attributes.get("style", "")) is not None
        )
        self.open.append((tag, hides, tag in ("script", "style")))

    def handle_endtag(self, tag: str) -> None:
        for index in range(len(self.open) - 1, -1, -1):
            if self.open[index][0] == tag:
                del self.open[index:]
                return

    def handle_data(self, data: str) -> None:
        _, hidden, code = self.open[-1] if self.open else ("", False, False)
        (self.scripts if code else self.hidden if hidden else self.visible).append(data)

    def handle_comment(self, data: str) -> None:
        self.comments.append(f"<!--{data}-->")


def read(text: str, out: Collector) -> None:
    reader = _Reader(out)
    reader.feed(text)
    reader.close()
    out.text("page", re.sub(r"[ \t]*\n\s*", "\n", "".join(reader.visible)))
    hidden = "\n".join(part.strip() for part in reader.hidden if part.strip())
    if hidden:
        # Alternative texts are ordinary, so only styled-away text counts as hidden.
        out.text("attributes and hidden elements", hidden, hidden=_has_hidden_words(reader))
    out.text("comments", "\n".join(reader.comments))
    out.text("scripts and styles", "\n".join(reader.scripts))


def _has_hidden_words(reader: _Reader) -> bool:
    """Whether hidden elements contain a sentence, rather than a label or an icon."""
    return any(len(part.split()) >= 4 for part in reader.hidden)
