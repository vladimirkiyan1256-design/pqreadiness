"""Conflict analysis across research knowledge (master specification §8.2/§8.3).

Two trusted sources can disagree about the same vulnerability class and
algorithm.  The analyzer reports every disagreement with each position, its
source trust status and rank, and marks the conflict for human review; it
never resolves a conflict or silently prefers one source.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any, Iterable, Mapping

FIELDS = ("attack_model", "mitigations", "known_safe_patterns",
          "required_security_properties")


def _values(value: Any) -> tuple[str, ...]:
    if isinstance(value, (list, tuple, set)):
        return tuple(sorted({str(item).strip() for item in value if str(item).strip()}))
    text = str(value or "").strip()
    return (text,) if text else ()


def _norm(value: tuple[str, ...]) -> str:
    return "\x1f".join(value)


def detect(knowledge_items: Iterable[Mapping[str, Any]],
           sources: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    trust = {
        str(source.get("source_id")): {
            "trust_status": source.get("trust_status"),
            "trust_rank": source.get("trust_rank"),
            "source_type": source.get("source_type"),
            "publisher": source.get("publisher"),
        }
        for source in sources
    }
    groups: dict[tuple[str, tuple[str, ...]], list[Mapping[str, Any]]] = {}
    for item in knowledge_items:
        algorithms = tuple(sorted({str(algo).strip().lower()
                                   for algo in item.get("affected_algorithms") or ()
                                   if str(algo).strip()}))
        key = (str(item.get("vulnerability_class") or "").strip().lower(), algorithms)
        groups.setdefault(key, []).append(item)

    conflicts: list[dict[str, Any]] = []
    for (vuln_class, algorithms), items in sorted(groups.items()):
        if len(items) < 2:
            continue
        for field in FIELDS:
            positions = []
            distinct = set()
            for item in items:
                values = _values(item.get(field))
                if not values:
                    continue
                source_id = str(item.get("source_id"))
                info = trust.get(source_id, {})
                position = {
                    "source_id": source_id,
                    "knowledge_id": item.get("knowledge_id"),
                    "values": list(values),
                    "trust_status": info.get("trust_status"),
                    "trust_rank": info.get("trust_rank"),
                }
                positions.append(position)
                distinct.add(_norm(values))
            if len(distinct) < 2:
                continue
            ranks = [p["trust_rank"] for p in positions
                     if isinstance(p.get("trust_rank"), int)]
            higher: list[str] = []
            if ranks and max(ranks) > min(ranks):
                higher = sorted({p["source_id"] for p in positions
                                 if p.get("trust_rank") == max(ranks)})
            seed = json.dumps({"class": vuln_class, "algorithms": list(algorithms),
                               "field": field,
                               "sources": sorted(p["source_id"] for p in positions)},
                              sort_keys=True, ensure_ascii=False)
            conflict_id = "conf-" + hashlib.sha256(seed.encode("utf-8")).hexdigest()[:16]
            conflicts.append({
                "conflict_id": conflict_id,
                "vulnerability_class": vuln_class,
                "affected_algorithms": list(algorithms),
                "field": field,
                "positions": positions,
                "higher_trust_sources": higher,
                "severity": "conflict",
                "resolution": "human-review",
            })
    return {"schema": "pqreadiness-research-conflicts/1",
            "conflicts": conflicts, "count": len(conflicts)}
