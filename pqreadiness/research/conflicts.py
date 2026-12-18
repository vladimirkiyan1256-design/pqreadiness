"""Conflict analysis across research knowledge (master specification §8.2/§8.3).

Two trusted sources can disagree about the same vulnerability class and
algorithm.  The analyzer reports every disagreement with each position, its
source trust status and rank, publisher, URL and provenance, and marks the
conflict for human review; it never resolves a conflict, never silently
prefers one source, and never changes a rule or raises risk on its own.

Conflicts are classified by the trust of the disagreeing sides so a conflict
between an unverified site and an official document is never presented as a
disagreement of two authoritative sources (§Remediation P1):

* ``authoritative_vs_authoritative`` — two authoritative/verified sources
  give different claims;
* ``authoritative_vs_unverified`` — an official document against an
  unverified source;
* ``verified_vs_unverified`` — a trusted non-authoritative source (curated,
  peer-reviewed, secondary) against an unverified one;
* ``unverified_vs_unverified`` — only unverified sources disagree.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any, Iterable, Mapping

FIELDS = ("attack_model", "mitigations", "known_safe_patterns",
          "required_security_properties")
AUTHORITATIVE_STATUSES = {"authoritative"}


def _values(value: Any) -> tuple[str, ...]:
    if isinstance(value, (list, tuple, set)):
        return tuple(sorted({str(item).strip() for item in value if str(item).strip()}))
    text = str(value or "").strip()
    return (text,) if text else ()


def _norm(value: tuple[str, ...]) -> str:
    return "\x1f".join(value)


def _is_authoritative(position: Mapping[str, Any]) -> bool:
    return (position.get("trust_status") in AUTHORITATIVE_STATUSES
            and isinstance(position.get("trust_rank"), int)
            and position["trust_rank"] >= 5)


def _is_verified(position: Mapping[str, Any]) -> bool:
    return (isinstance(position.get("trust_rank"), int)
            and position["trust_rank"] >= 2
            and position.get("trust_status") not in (None, "", "unverified"))


def classify(positions: list[Mapping[str, Any]]) -> tuple[str, list[str], list[str]]:
    """Classify a disagreement by the trust of both sides."""
    authoritative = [p["source_id"] for p in positions if _is_authoritative(p)]
    verified = [p["source_id"] for p in positions
                if _is_verified(p) and not _is_authoritative(p)]
    unverified = [p["source_id"] for p in positions if not _is_verified(p)]
    values_by_side: dict[str, set[str]] = {}
    for position in positions:
        values_by_side.setdefault(position["_norm"], set()).add(position["source_id"])
    if len(authoritative) >= 2 and len(values_by_side) >= 2:
        # Authoritative sides disagree only when their claims differ.
        auth_values = {p["_norm"] for p in positions if _is_authoritative(p)}
        if len(auth_values) >= 2:
            return "authoritative_vs_authoritative", authoritative, unverified
        return "authoritative_vs_unverified", authoritative, unverified
    if authoritative and unverified:
        return "authoritative_vs_unverified", authoritative, unverified
    if verified and unverified:
        return "verified_vs_unverified", authoritative + verified, unverified
    if authoritative:
        return "authoritative_vs_authoritative", authoritative, unverified
    if verified:
        return "verified_vs_unverified", verified, unverified
    return "unverified_vs_unverified", [], unverified


def detect(knowledge_items: Iterable[Mapping[str, Any]],
           sources: Iterable[Mapping[str, Any]],
           *, timestamp: str | None = None) -> dict[str, Any]:
    moment = timestamp or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    trust = {
        str(source.get("source_id")): {
            "trust_status": source.get("trust_status"),
            "trust_rank": source.get("trust_rank"),
            "source_type": source.get("source_type"),
            "verified_source_type": source.get("verified_source_type"),
            "publisher": source.get("publisher"),
            "url": source.get("url"),
            "published_at": source.get("published_at"),
            "updated_at": source.get("updated_at"),
            "retrieved_at": source.get("retrieved_at"),
            "checksum": source.get("checksum"),
            "independence_group": source.get("independence_group"),
            "provenance": source.get("provenance"),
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
                normalized = _norm(values)
                position = {
                    "source_id": source_id,
                    "knowledge_id": item.get("knowledge_id"),
                    "values": list(values),
                    "claim": {"field": field, "values": list(values)},
                    "trust_status": info.get("trust_status"),
                    "trust_rank": info.get("trust_rank"),
                    "source_type": info.get("source_type"),
                    "verified_source_type": info.get("verified_source_type"),
                    "publisher": info.get("publisher"),
                    "url": info.get("url"),
                    "published_at": info.get("published_at"),
                    "updated_at": info.get("updated_at"),
                    "retrieved_at": info.get("retrieved_at"),
                    "checksum": info.get("checksum"),
                    "independence_group": info.get("independence_group"),
                    "provenance": info.get("provenance"),
                    "_norm": normalized,
                }
                positions.append(position)
                distinct.add(normalized)
            if len(distinct) < 2:
                continue
            conflict_type, trusted_side, untrusted_side = classify(positions)
            authoritative_ids = [p["source_id"] for p in positions if _is_authoritative(p)]
            verified_ids = [p["source_id"] for p in positions if _is_verified(p)]
            untrusted_ids = [p["source_id"] for p in positions if not _is_verified(p)]
            ranks = [p["trust_rank"] for p in positions
                     if isinstance(p.get("trust_rank"), int)]
            higher: list[str] = []
            if ranks and max(ranks) > min(ranks):
                higher = sorted({p["source_id"] for p in positions
                                 if p.get("trust_rank") == max(ranks)})
            seed = json.dumps({"class": vuln_class, "algorithms": list(algorithms),
                               "field": field, "type": conflict_type,
                               "sources": sorted(p["source_id"] for p in positions)},
                              sort_keys=True, ensure_ascii=False)
            conflict_id = "conf-" + hashlib.sha256(seed.encode("utf-8")).hexdigest()[:16]
            for position in positions:
                position.pop("_norm", None)
            conflicts.append({
                "conflict_id": conflict_id,
                "conflict_type": "semantic-conflict",
                "category": conflict_type,
                "vulnerability_class": vuln_class,
                "affected_algorithms": list(algorithms),
                "field": field,
                "positions": positions,
                "trusted_sources": trusted_side,
                "untrusted_sources": untrusted_side,
                "authoritative_sources": authoritative_ids,
                "verified_sources": verified_ids,
                "unverified_sources": untrusted_ids,
                "higher_trust_sources": higher,
                "severity": ("conflict" if conflict_type in (
                    "authoritative_vs_authoritative", "authoritative_vs_unverified")
                    else "unverified-disagreement"),
                "resolution": "human-review",
                "resolution_status": "open",
                "reviewer": None,
                "decision_reason": None,
                "timestamp": moment,
            })
    return {"schema": "pqreadiness-research-conflicts/1",
            "conflicts": conflicts, "count": len(conflicts),
            "blocking_count": sum(1 for c in conflicts
                                  if c["category"] in (
                                      "authoritative_vs_authoritative",
                                      "authoritative_vs_unverified")),
            "generated_at": moment,
            "note": "конфликт не меняет правило и не повышает риск без human review gate"}


def record_resolution(report: dict[str, Any], conflict_id: str, *,
                      reviewer: str, decision: str, reason: str) -> dict[str, Any]:
    """Append a human decision to a conflict; neither status nor history is
    overwritten, and automated reviewers are refused."""
    name = str(reviewer or "").strip()
    if not name or name.lower() in ("system", "auto", "automated"):
        raise ValueError("a named human reviewer is required")
    if not str(reason or "").strip():
        raise ValueError("a decision reason is required")
    if decision not in ("accept-a", "accept-b", "needs-evidence", "superseded"):
        raise ValueError("unknown decision")
    for conflict in report.get("conflicts") or ():
        if conflict.get("conflict_id") == conflict_id:
            history = conflict.setdefault("resolution_history", [])
            history.append({
                "reviewer": name,
                "decision": decision,
                "reason": str(reason).strip(),
                "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            })
            conflict["resolution"] = decision
            conflict["resolution_status"] = "reviewed"
            conflict["reviewer"] = name
            conflict["decision_reason"] = str(reason).strip()
            return conflict
    raise ValueError(f"unknown conflict: {conflict_id}")


def unresolved_critical(report: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Open conflicts that must block an approved rule pack."""
    return [conflict for conflict in report.get("conflicts") or ()
            if conflict.get("resolution_status", "open") == "open"
            and conflict.get("category") in ("authoritative_vs_authoritative",
                                             "authoritative_vs_unverified")]
