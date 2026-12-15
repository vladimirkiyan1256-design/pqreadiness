"""The unified finding model (master specification §2.2).

Every analyzer feeds the same record: the asset scanners, the misuse bug
classes, the dependency advisories and, later, the cross-module engine.  The
record is derived from ``CryptoAsset`` rather than kept beside it, so a scanner
cannot report a finding that the canonical document then lacks.

Fields the analyses have not produced yet (``related_locations``,
``attack_preconditions``, ``references``) are present and empty: a later
module fills them, and an empty list says "not computed" instead of inventing
a value.  ``validation`` carries the §7.5 generated tests once they ran, and
``verification_status`` is derived from them by :mod:`pqreadiness.verify`.
"""
from __future__ import annotations

from typing import Any

from . import verify
from .context import category, risk_text
from .registry import BUG_KEYS

FIELDS = (
    "id", "rule_id", "title", "category", "algorithm", "surface", "language",
    "file", "line_start", "line_end", "evidence", "related_locations",
    "data_flow", "attack_preconditions", "impact", "severity", "exploitability",
    "confidence", "verification_status", "detection_method", "references",
    "remediation", "validation", "tests",
)

CONFIG_SURFACES = frozenset(
    {"config", "tls", "endpoint", "cloud", "certificate"})

LANGUAGES = {
    ".py": "python", ".pyi": "python",
    ".go": "go", ".rs": "rust",
    ".c": "c", ".h": "c", ".cc": "c++", ".cpp": "c++", ".cxx": "c++",
    ".hpp": "c++", ".hh": "c++", ".hxx": "c++",
    ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript",
    ".jsx": "javascript", ".ts": "typescript", ".tsx": "typescript",
    ".java": "java", ".kt": "kotlin", ".kts": "kotlin",
    ".cs": "csharp", ".scala": "scala", ".rb": "ruby", ".php": "php",
    ".sol": "solidity", ".swift": "swift", ".m": "objective-c",
    ".sh": "shell", ".sql": "sql", ".tf": "terraform",
}


def language_of(location: str) -> str:
    """Language of a finding, or "" for manifests and config files."""
    name = (location or "").rsplit("/", 1)[-1]
    suffix = ""
    if "." in name:
        suffix = "." + name.rsplit(".", 1)[-1].lower()
    return LANGUAGES.get(suffix, "")


def detection_method(asset) -> str:
    """How the finding was produced, named the way §2.2 expects it."""
    key = asset.algorithm.key
    surface = (asset.surface or "").lower()
    if key in BUG_KEYS:
        return "misuse"
    if surface in ("dependency", "sbom", "lock"):
        return "manifest"
    if language_of(asset.location) == "python":
        return "ast"
    if language_of(asset.location):
        return "pattern"
    if surface in CONFIG_SURFACES:
        return "config"
    return "pattern"


def confidence(asset, method: str) -> str:
    """How sure the detector is that the finding exists.

    A parsed call site (AST) or a misuse class that matched a call is high; a
    textual pattern can fire on a declaration or an unrelated call and is
    medium; a configuration value read from a file is high because nothing
    about the call site is inferred.
    """
    if method in ("ast", "misuse", "config", "manifest"):
        return "high"
    return "medium"


def exploitability(asset) -> str:
    """How realistic exploitation is, from the C-reachability analysis only.

    Reachable *and* tainted means attacker-controlled data reaches the call;
    reachable alone means the call can run but the inputs are unknown.
    """
    reach = (asset.reachability or "").lower()
    if reach == "reachable" and asset.tainted:
        return "likely"
    if reach == "reachable":
        return "possible"
    if reach == "unreachable":
        return "unlikely"
    return "unknown"


def data_flow(asset) -> dict[str, Any]:
    reach = (asset.reachability or "").lower()
    paths = list(getattr(asset, "data_flow_paths", ()) or ())
    return {
        "tainted": bool(asset.tainted),
        "entry": asset.reach_entry or "",
        "targets": list(asset.reach_targets or []),
        "reachability": reach or "unknown",
        "unknown_reason": asset.reach_unknown_reason or "",
        "paths": paths,
        # Only the C analyzer walks across functions; elsewhere the flow stops
        # at the call site, and the record says so rather than implying a path.
        "complete": bool(paths and all(item.get("status") == "confirmed"
                                       for item in paths))
        or reach in ("reachable", "unreachable"),
    }


def related_locations(asset) -> list[dict[str, Any]]:
    """Every site the §7.3 paths pass through, named as a location record."""
    found: list[dict[str, Any]] = []
    for path in getattr(asset, "data_flow_paths", ()) or ():
        for step in path.get("steps", ()):
            entry = {"file": step["file"], "line": step["line"],
                     "function": step["function"], "channel": step["channel"],
                     "role": "sink" if step["channel"] == "sink" else "flow"}
            if entry not in found:
                found.append(entry)
    return found


def finding(asset) -> dict[str, Any]:
    """One asset as a §2.2 record, in the documented field order."""
    info = asset.algorithm
    method = detection_method(asset)
    line = asset.line
    # `context.category` only calls a finding an implementation bug when the
    # asset carries a `bug` flag, which no scanner sets: a matched misuse class
    # is known here by its rule key, so the record names the class it belongs to.
    problem = "implementation_bug" if info.key in BUG_KEYS else category(asset)
    return {
        "id": asset.id,
        "rule_id": info.key,
        "title": info.label,
        "category": problem,
        "algorithm": info.label,
        "surface": asset.surface,
        "language": language_of(asset.location),
        "file": asset.location,
        "line_start": line,
        "line_end": line,
        "evidence": asset.evidence,
        "related_locations": related_locations(asset),
        "data_flow": data_flow(asset),
        "attack_preconditions": [],
        "impact": risk_text(asset),
        "severity": info.severity,
        "exploitability": exploitability(asset),
        "confidence": confidence(asset, method),
        "verification_status": verify.status(getattr(asset, "validation", ())),
        "detection_method": method,
        "references": [],
        "remediation": info.replacement,
        "validation": "",
        "tests": list(getattr(asset, "validation", ()) or ()),
    }
