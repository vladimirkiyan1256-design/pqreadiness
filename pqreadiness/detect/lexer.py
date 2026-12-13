"""Locate comments and string literals so a rule hit inside prose is not a finding.

A regex rule cannot tell ``let secret_key = k256::SecretKey::random(&mut rng);``
inside a comment from live code. This module gives the scanner the spans to reject:
comments never count, string literals count only for rules written to look inside
them (import paths such as ``"crypto/rsa"``), which are the patterns that contain
a quote themselves.
"""

from __future__ import annotations

import re
from bisect import bisect_right

C_LIKE = frozenset({
    "c", "h", "cc", "cpp", "cxx", "hh", "hpp", "hxx", "m", "mm",
    "java", "js", "jsx", "mjs", "cjs", "ts", "tsx", "go", "rs", "cs",
    "sol", "swift", "kt", "kts", "scala", "dart", "php",
})

HASH_COMMENT = frozenset({
    "py", "rb", "pl", "pm", "sh", "bash", "zsh", "toml", "yaml", "yml",
    "ini", "cfg", "conf", "r", "jl", "nim", "ex", "exs",
})

_C_LIKE_TOKENS = re.compile(
    r'r#*"(?s:.*?)"#*'          # Rust raw string
    r'|"(?:\\.|[^"\\\n])*"'     # "string"
    r"|'(?:\\.|[^'\\\n])*'"     # 'c' char literal
    r"|`[^`]*`"                 # Go raw string, JS template literal
    r"|//[^\n]*"                # line comment
    r"|/\*(?s:.*?)\*/"          # block comment
    r"|#\[[^\]\n]*\]",          # Rust attribute: not prose, keep as code
    re.S,
)

_HASH_TOKENS = re.compile(
    r'"""(?s:.*?)"""'
    r"|'''(?s:.*?)'''"
    r'|"(?:\\.|[^"\\\n])*"'
    r"|'(?:\\.|[^'\\\n])*'"
    r"|//[^\n]*"
    r"|#[^\n]*",
    re.S,
)


class Text:
    """Spans of comments and string literals in one file, queryable by offset."""

    __slots__ = ("_source", "_starts", "_spans")

    def __init__(self, source: str, extension: str) -> None:
        ext = extension.lower().lstrip(".")
        pattern = (_C_LIKE_TOKENS if ext in C_LIKE
                   else _HASH_TOKENS if ext in HASH_COMMENT
                   else None)
        spans: list[tuple[int, int, str]] = []
        if pattern is not None:
            for match in pattern.finditer(source):
                token = match.group(0)
                if token.startswith("#[") and ext == "rs":
                    continue
                kind = "comment" if token.startswith(("//", "/*", "#")) else "string"
                spans.append((match.start(), match.end(), kind))
        self._source = source
        self._spans = spans
        self._starts = [start for start, _, _ in spans]

    def _span(self, offset: int) -> tuple[int, int, str] | None:
        index = bisect_right(self._starts, offset) - 1
        if index < 0:
            return None
        start, end, kind = self._spans[index]
        return (start, end, kind) if offset < end else None

    def kind(self, offset: int) -> str:
        """'' for code, 'comment' or 'string' for a masked region."""
        span = self._span(offset)
        return span[2] if span else ""

    def region(self, offset: int) -> str:
        """The comment or literal the offset sits in."""
        span = self._span(offset)
        return self._source[span[0]:span[1]] if span else ""

    def literal_start(self, offset: int) -> int | None:
        """Offset of the opening quote of the literal the offset sits in."""
        span = self._span(offset)
        return span[0] if span else None


def allows_strings(pattern: re.Pattern[str]) -> bool:
    """Rules that quote a literal match inside strings on purpose (imports, alg names)."""
    text = pattern.pattern
    return '"' in text or "'" in text or "`" in text


def is_provenance(comment: str) -> bool:
    """A header comment citing the upstream source is evidence, not prose."""
    return "http://" in comment or "https://" in comment


def blank_comments(source: str, extension: str) -> str:
    """Replace comment spans with spaces, keeping every offset and line number."""
    text = Text(source, extension)
    if not text._spans:
        return source
    chars = list(source)
    for start, end, kind in text._spans:
        if kind != "comment":
            continue
        for index in range(start, end):
            if chars[index] != "\n":
                chars[index] = " "
    return "".join(chars)
