"""Stable finding identity.

A finding must keep its identifier when files are walked in a different order,
when a line is inserted above it, or when it moves between report formats.  The
line number is therefore *not* part of the identity; the surface, the path, the
algorithm, its parameter and a normalised snippet of the call site are.

Two different uses of the same algorithm in the same file stay distinct because
the snippet differs; the same use after an edit above it keeps its id because
the snippet does not carry line numbers.
"""
from __future__ import annotations

import hashlib
import re

_WHITESPACE = re.compile(r"\s+")
_LINE_NO = re.compile(r"^(?:\d+[:|]\s*)+")


def _snippet(evidence: str, limit: int = 60) -> str:
    text = _LINE_NO.sub("", (evidence or "").strip())
    return _WHITESPACE.sub(" ", text)[:limit]


def finding_id(*, surface: str, location: str, algorithm: str,
               parameter: str = "", evidence: str = "", extra: str = "") -> str:
    payload = "\x1f".join(
        [surface or "", (location or "").replace("\\", "/"), algorithm or "",
         parameter or "", _snippet(evidence), extra or ""])
    return "PQ-" + hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


def unique_ids(ids) -> list[str]:
    """Number repeated fingerprints in order: the second one becomes ``<id>-2``.

    Two byte-identical call sites in one file share a fingerprint, because the
    line is deliberately not part of it.  Every format must apply the same
    numbering to the same ordered list of findings, so it lives here and not
    in one exporter.
    """
    seen: dict[str, int] = {}
    out: list[str] = []
    for base in ids:
        seen[base] = seen.get(base, 0) + 1
        out.append(base if seen[base] == 1 else f"{base}-{seen[base]}")
    return out
