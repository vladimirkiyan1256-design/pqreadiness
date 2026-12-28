"""Testing modes and analysis levels of the cross-module engine (§7.10).

Modes gate code execution; levels say what granularity an analyzer can see.
Everything defaults to ``static-only`` — nothing is imported or run unless a
caller asks for a mode that executes.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from .graph import Graph

MODES = {
    "static-only": {"execute": False, "iterations": 1},
    "test-assisted": {"execute": True, "iterations": 1},
    "generated-tests": {"execute": True, "iterations": 1},
    "deep-testing": {"execute": True, "iterations": 3},
}

LEVELS = ("function", "class", "module", "package", "service", "protocol")

_CLASS = re.compile(r"(?m)^[ \t]*(?:public[ \t]+|export[ \t]+|abstract[ \t]+|final[ \t]+)*"
                    r"class[ \t]+[A-Za-z_]\w*")
_PROTOCOL = re.compile(
    r"\b(?:tls\.Config|ssl\.Context|SSLContext|https\.Server|IPsec|NOISE_|Noise_"
    r"|SecureChannel|SSLSocket)\b")


def mode_config(mode: str) -> dict[str, Any]:
    if mode not in MODES:
        raise ValueError(f"unknown testing mode {mode!r}; expected one of "
                         f"{', '.join(MODES)}")
    return dict(MODES[mode])


def detected_levels(graph: Graph, root: str = "") -> list[str]:
    """Levels present in the scanned tree; absent levels are not claimed."""
    present = set()
    base = Path(root or graph.root)
    for relative, facts in graph.files.items():
        if facts.functions:
            present.add("function")
        if facts.package:
            present.add("package")
        if facts.services:
            present.add("service")
        present.add("module")
        text = ""
        try:
            path = base / relative
            if path.is_file():
                text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            text = ""
        if facts.classes or _CLASS.search(text):
            present.add("class")
        if facts.protocols or _PROTOCOL.search(text):
            present.add("protocol")
    return [level for level in LEVELS if level in present]


def level_details(graph: Graph, root: str = "") -> list[dict[str, Any]]:
    """Every level with ``available``/``unavailable`` and its graph evidence."""
    levels = set(detected_levels(graph, root))
    evidence: dict[str, list[str]] = {}
    for edge in graph.edges:
        if edge.kind == "uses-protocol":
            evidence.setdefault("protocol", []).append(edge.detail)
        elif edge.kind == "service-call":
            evidence.setdefault("service", []).append(edge.detail)
    for node in graph.nodes.values():
        if node.kind == "class":
            evidence.setdefault("class", []).append(str(node.path))
    return [{
        "level": level,
        "status": "available" if level in levels else "unavailable",
        "evidence": sorted(set(evidence.get(level, ()))),
        "evidence_kind": "regex-heuristic" if level in ("protocol", "class")
        else "graph-fact",
        "understands_protocol": False if level == "protocol" else None,
    } for level in LEVELS]
