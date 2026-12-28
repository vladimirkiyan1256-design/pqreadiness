"""Cross-module analysis (master specification §7).

§7.2 — the dependency, call and interaction graph; later modules add
cross-module data flow (§7.3), state and sequence checks (§7.4), integration
tests and fuzzing (§7.5-7.7) and attack paths (§7.8).  Nothing here parses a
source a second time: function bodies come from the reachability analyzers and
the Python AST walker that already run during a scan.
"""
from __future__ import annotations

from .graph import (GRAPH_SCHEMA, Edge, FileFacts, Graph, Node, build,
                    interaction, load, merge)

__all__ = [
    "GRAPH_SCHEMA", "Edge", "FileFacts", "Graph", "Node",
    "build", "interaction", "load", "merge",
]
