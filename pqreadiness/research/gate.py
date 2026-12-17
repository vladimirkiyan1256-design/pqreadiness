"""Human review gate (master specification §8.5).

Research → Candidate → Technical Review → Benchmark → Regression Tests →
Approved Rule Pack.  A candidate moves one stage at a time, every move needs
a named human reviewer and a note, benchmark and regression stages additionally
need a passing result.  Only candidates that reached ``approved_rule_pack``
are exported; the gate never approves anything by itself.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Mapping

from .candidates import REQUIRED, validate_candidate

STAGES = (
    "research", "candidate", "technical_review", "benchmark",
    "regression_tests", "approved_rule_pack",
)
SCHEMA = "pqreadiness-research-db/1"


def empty_db() -> dict[str, Any]:
    return {"schema": SCHEMA, "sources": [], "knowledge": [], "candidates": [],
            "gate": {}, "duplicates": [], "revisions": [], "conflicts": [],
            "knowledge_conflicts": []}


def load(path: str | Path) -> dict[str, Any]:
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(payload, dict) or payload.get("schema") != SCHEMA:
        raise ValueError("not a pqreadiness research database")
    for key, default in empty_db().items():
        payload.setdefault(key, default)
    return payload


def save(path: str | Path, db: Mapping[str, Any]) -> None:
    Path(path).write_text(json.dumps(db, indent=2, ensure_ascii=False) + "\n",
                          encoding="utf-8")


def add_candidate(db: dict[str, Any], candidate: Mapping[str, Any]) -> dict[str, Any]:
    problems = validate_candidate(candidate)
    if problems:
        raise ValueError("invalid candidate: " + "; ".join(problems))
    candidate_id = str(candidate["candidate_id"])
    if any(item.get("candidate_id") == candidate_id for item in db["candidates"]):
        raise ValueError(f"candidate already exists: {candidate_id}")
    stored = dict(candidate)
    stored["review_stage"] = "candidate"
    db["candidates"].append(stored)
    db["gate"][candidate_id] = {
        "stage": "candidate",
        "history": [{"stage": "candidate", "reviewer": "system",
                     "note": "candidate generated from research", "evidence": {}}],
    }
    return stored


def advance(db: dict[str, Any], candidate_id: str, stage: str, *,
            reviewer: str, note: str,
            evidence: Mapping[str, Any] | None = None) -> dict[str, Any]:
    if candidate_id not in db["gate"]:
        raise ValueError(f"unknown candidate: {candidate_id}")
    if not str(reviewer).strip() or not str(note).strip():
        raise ValueError("a named reviewer and a note are required")
    if str(reviewer).strip().lower() in ("system", "auto", "automated"):
        raise ValueError("an automated process cannot pass the human review gate")
    entry = db["gate"][candidate_id]
    current = entry["stage"]
    expected = STAGES[STAGES.index(current) + 1] if current != STAGES[-1] else None
    if stage != expected:
        raise ValueError(f"cannot move from {current!r} to {stage!r}; "
                         f"expected {expected!r}")
    evidence = dict(evidence or {}) if isinstance(evidence, Mapping) else None
    if stage in ("benchmark", "regression_tests"):
        if evidence is None:
            raise ValueError("evidence must be a mapping with a 'passed' key")
        if evidence.get("passed") is not True:
            raise ValueError(f"{stage} transition requires evidence "
                             f"passed is exactly True")
    elif evidence is None:
        evidence = {}
    entry["stage"] = stage
    entry["history"].append({"stage": stage, "reviewer": str(reviewer),
                             "note": str(note), "evidence": evidence})
    for item in db["candidates"]:
        if item.get("candidate_id") == candidate_id:
            item["review_stage"] = stage
    return entry


def export_rule_pack(db: Mapping[str, Any]) -> dict[str, Any]:
    """Only approved candidates leave the gate; everything else is withheld."""
    approved = []
    withheld = 0
    source_index = {
        str(source.get("source_id")): {
            "source_id": source.get("source_id"),
            "title": source.get("title"),
            "url": source.get("url"),
            "publisher": source.get("publisher"),
            "source_type": source.get("source_type"),
            "version": source.get("version"),
            "published_at": source.get("published_at"),
            "updated_at": source.get("updated_at"),
            "retrieved_at": source.get("retrieved_at"),
            "checksum": source.get("checksum"),
            "trust_status": source.get("trust_status"),
            "trust_rank": source.get("trust_rank"),
        }
        for source in db.get("sources") or ()
    }
    for candidate in db.get("candidates") or ():
        candidate_id = str(candidate.get("candidate_id"))
        entry = (db.get("gate") or {}).get(candidate_id) or {}
        if entry.get("stage") == "approved_rule_pack":
            approved.append({
                "candidate_id": candidate_id,
                "kind": candidate.get("kind"),
                "title": candidate.get("title"),
                "sources": candidate.get("sources"),
                "technical_description": candidate.get("technical_description"),
                "detection_conditions": candidate.get("detection_conditions"),
                "positive_tests": candidate.get("positive_tests"),
                "negative_tests": candidate.get("negative_tests"),
                "expected_limitations": candidate.get("expected_limitations"),
                "likely_false_positives": candidate.get("likely_false_positives"),
                "source_provenance": [
                    source_index[sid] for sid in candidate.get("sources") or ()
                    if sid in source_index],
                "approved_review": entry.get("history", [])[-1],
            })
        else:
            withheld += 1
    return {"schema": "pqreadiness-rulepack-approved/1",
            "approved": approved, "withheld": withheld,
            "note": "только кандидаты, прошедшие human review gate (§8.5)"}
