"""Version comparison against the ranges written in CVE descriptions.

CVE prose is not a machine format: "before 1.1.1k", "0.9.6d and earlier",
"through 2.3.1". This module reads the common phrasings and answers one
question: is the version we ship inside the affected range? When the text says
nothing it returns None, and the caller reports the record as background
instead of claiming a hit.
"""
from __future__ import annotations

import re

VERSION_RE = r"\d+(?:\.\d+)*(?:[-_.]?[a-z]+\d*)?"
_TOKEN = re.compile(rf"({VERSION_RE})", re.IGNORECASE)
_RANGE = re.compile(
    rf"\b(?:from|between)\s+v?({VERSION_RE})\s+(?:to|and|through|-)\s+(?:before\s+)?v?({VERSION_RE})",
    re.IGNORECASE)
_LINE_BEFORE = re.compile(
    rf"\b({VERSION_RE})\s+before\s+v?({VERSION_RE})", re.IGNORECASE)
_BEFORE = re.compile(
    rf"\b(?:before|prior to|earlier than|up to(?: but not including)?)\s+v?({VERSION_RE})",
    re.IGNORECASE)
_THROUGH = re.compile(
    rf"\b(?:through|up to and including|including)\s+v?({VERSION_RE})"
    rf"|v?({VERSION_RE})\s+(?:and earlier|or earlier)",
    re.IGNORECASE)
_AT_LEAST = re.compile(
    rf"v?({VERSION_RE})\s+(?:and later|or later|and above)", re.IGNORECASE)


_PRE = re.compile(r"[-_.]?(dev|alpha|beta|pre|rc)(\d*)$", re.IGNORECASE)
# Предрелизные стадии: отрицательные, чтобы rc/alpha были ниже релиза.
_PRE_STAGE = {"dev": -6, "alpha": -5, "beta": -4, "pre": -3, "rc": -2}


def parse_version(text: str) -> tuple[int, ...] | None:
    """1.1.1k -> (1, 1, 1, 11); a letter suffix sorts after the release itself,
    while -rc/-alpha/-beta sort before it."""
    match = re.match(rf"^v?({VERSION_RE})$", str(text).strip(), re.IGNORECASE)
    if not match:
        return None
    parts: list[int] = []
    for chunk in re.split(r"[.]", match.group(1)):
        digits = re.match(r"(\d+)", chunk)
        if digits:
            parts.append(int(digits.group(1)))
        early = _PRE.search(chunk)
        if early:
            parts.append(_PRE_STAGE[early.group(1).lower()])
            parts.append(int(early.group(2) or 0))
            continue
        suffix = re.search(r"([a-z]+)(\d*)$", chunk, re.IGNORECASE)
        if suffix:
            # letters are a base-26 stage code: z < za < zb, as OpenSSL orders them
            stage = 0
            for char in suffix.group(1).lower():
                stage = stage * 26 + (ord(char) - ord("a") + 1)
            parts.append(stage)
            parts.append(int(suffix.group(2) or 0))
    return tuple(parts)


def _cmp(left: tuple[int, ...], right: tuple[int, ...]) -> int:
    width = max(len(left), len(right))
    a = left + (0,) * (width - len(left))
    b = right + (0,) * (width - len(right))
    return (a > b) - (a < b)


def affected(description: str, version: str) -> bool | None:
    """True when the version is inside a stated range, False outside, None unknown."""
    own = parse_version(version)
    if own is None or not description:
        return None
    verdicts: list[bool] = []
    range_spans = [match.span() for match in _RANGE.finditer(description)]
    for match in _RANGE.finditer(description):
        low = parse_version(match.group(1))
        high = parse_version(match.group(2))
        if low and high:
            verdicts.append(_cmp(own, low) >= 0 and _cmp(own, high) < 0)
    line_spans = [match.span() for match in _LINE_BEFORE.finditer(description)]
    for match in _LINE_BEFORE.finditer(description):
        if any(start <= match.start() < end for start, end in range_spans):
            continue
        line = parse_version(match.group(1))
        bound = parse_version(match.group(2))
        if line and bound:
            # "0.9.7 before 0.9.7l" constrains that release line, nothing below it
            same_line = own[:len(line)] == line
            verdicts.append(same_line and _cmp(own, bound) < 0)
    for match in _BEFORE.finditer(description):
        if any(start <= match.start() < end
               for start, end in line_spans + range_spans):
            continue
        bound = parse_version(match.group(1))
        if bound:
            verdicts.append(_cmp(own, bound) < 0)
    for match in _THROUGH.finditer(description):
        if any(start <= match.start() < end for start, end in range_spans):
            continue
        bound = parse_version(match.group(1) or match.group(2))
        if bound:
            verdicts.append(_cmp(own, bound) <= 0)
    for match in _AT_LEAST.finditer(description):
        bound = parse_version(match.group(1))
        if bound:
            verdicts.append(_cmp(own, bound) >= 0)
    if not verdicts:
        return None
    return any(verdicts)


def has_range(description: str) -> bool:
    """True when the text states at least one machine-readable range."""
    return affected(description, "0") is not None


def in_bounds(version: str, bounds) -> bool | None:
    """True when the version sits inside any published CPE bound.

    NVD states the affected span as versionStartIncluding / versionEndExcluding
    pairs; unlike prose this is exact, so it answers without guessing. None when
    the version cannot be parsed or no bound is usable.
    """
    own = parse_version(version)
    if own is None:
        return None
    verdicts: list[bool] = []
    for bound in bounds or ():
        if not isinstance(bound, dict):
            continue
        checks: list[bool] = []
        low = parse_version(bound.get("si") or "")
        if low is not None:
            checks.append(_cmp(own, low) >= 0)
        low = parse_version(bound.get("se") or "")
        if low is not None:
            checks.append(_cmp(own, low) > 0)
        high = parse_version(bound.get("ei") or "")
        if high is not None:
            checks.append(_cmp(own, high) <= 0)
        high = parse_version(bound.get("ee") or "")
        if high is not None:
            checks.append(_cmp(own, high) < 0)
        if checks:
            verdicts.append(all(checks))
    if not verdicts:
        return None
    return any(verdicts)


def mentions(description: str, version: str) -> bool:
    """The exact version string appears in the text (weak but honest evidence)."""
    if not description or not version:
        return False
    return re.search(rf"(?<![\w.]){re.escape(version)}(?![\w.])", description) is not None
