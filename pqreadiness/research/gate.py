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
STAGE_STATUSES = STAGES
SCHEMA = "pqreadiness-research-db/1"

# Required evidence keys for stages that claim a passing result.  passed=True
# alone is never enough.
EVIDENCE_SCHEMA: dict[str, dict[str, Any]] = {
    "benchmark": {
        "required": ("benchmark_id", "cases_total", "cases_passed",
                     "false_positives", "false_negatives"),
    },
    "regression_tests": {
        "required": ("suite", "tests_total", "tests_passed", "tests_failed"),
    },
}


def empty_db() -> dict[str, Any]:
    return {"schema": SCHEMA, "sources": [], "knowledge": [], "candidates": [],
            "gate": {}, "duplicates": [], "revisions": [], "conflicts": [],
            "knowledge_conflicts": [], "audit": []}


def _audit(db: dict[str, Any], action: str, **details: Any) -> None:
    db.setdefault("audit", []).append({"action": action, **details})


def _validate_evidence(stage: str, evidence: Any) -> dict[str, Any]:
    if not isinstance(evidence, Mapping):
        raise ValueError("evidence must be a mapping with a 'passed' key")
    data = dict(evidence)
    if data.get("passed") is not True:
        raise ValueError(f"{stage} transition requires evidence passed is exactly True")
    required = EVIDENCE_SCHEMA[stage]["required"]
    missing = [key for key in required if key not in data or data.get(key) in (None, "")]
    if missing:
        raise ValueError(f"{stage} transition requires evidence fields: "
                         + ", ".join(missing))
    if stage == "benchmark":
        for key in ("cases_total", "cases_passed", "false_positives", "false_negatives"):
            value = data.get(key)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValueError(f"benchmark evidence {key} must be a non-negative integer")
        total = data["cases_total"]
        if total <= 0 or data["cases_passed"] > total:
            raise ValueError("benchmark cases_passed must be within 1..cases_total")
        if not str(data.get("benchmark_id") or "").strip():
            raise ValueError("benchmark evidence needs a benchmark_id")
        if data["cases_passed"] != total:
            raise ValueError("benchmark passed=True requires cases_passed == cases_total")
    elif stage == "regression_tests":
        for key in ("tests_total", "tests_passed", "tests_failed"):
            value = data.get(key)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValueError(f"regression evidence {key} must be a non-negative integer")
        total = data["tests_total"]
        if total <= 0 or data["tests_passed"] > total:
            raise ValueError("regression tests_passed must be within 1..tests_total")
        if not str(data.get("suite") or "").strip():
            raise ValueError("regression evidence needs a suite name")
        if data["tests_failed"] != 0 or data["tests_passed"] != total:
            raise ValueError("regression passed=True requires tests_failed == 0 "
                             "and tests_passed == tests_total")
    return data


def _unresolved_blocking_conflicts(db: Mapping[str, Any]) -> list[dict[str, Any]]:
    blocking: list[dict[str, Any]] = []
    for conflict in db.get("knowledge_conflicts") or ():
        if not isinstance(conflict, Mapping):
            continue
        status = conflict.get("resolution_status", "open")
        category = conflict.get("category") or conflict.get("conflict_type") or ""
        if status == "open" and category in (
                "authoritative_vs_authoritative", "authoritative_vs_unverified",
                "semantic-conflict"):
            blocking.append(dict(conflict))
    for conflict in db.get("conflicts") or ():
        if not isinstance(conflict, Mapping):
            continue
        status = conflict.get("resolution_status", conflict.get("resolution", "open"))
        if status in ("open", "human-review"):
            blocking.append(dict(conflict))
    return blocking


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
    stored["review_status"] = "candidate"
    db["candidates"].append(stored)
    db.setdefault("gate", {})[candidate_id] = {
        "stage": "candidate",
        "status": "candidate",
        "history": [{"stage": "candidate", "reviewer": "system",
                     "note": "candidate generated from research", "evidence": {}}],
    }
    _audit(db, "candidate_added", candidate_id=candidate_id)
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
    current = entry.get("stage")
    if current not in STAGES:
        raise ValueError(f"candidate {candidate_id} has an unknown stage {current!r}")
    if stage not in STAGES:
        raise ValueError(f"unknown stage {stage!r}")
    if entry.get("status", current) != current:
        raise ValueError("gate entry status and stage disagree; refusing to advance")
    expected = STAGES[STAGES.index(current) + 1] if current != STAGES[-1] else None
    if stage != expected:
        raise ValueError(f"cannot move from {current!r} to {stage!r}; "
                         f"expected {expected!r}")
    if stage in ("benchmark", "regression_tests"):
        evidence = _validate_evidence(stage, evidence)
    else:
        if evidence is None:
            evidence = {}
        elif not isinstance(evidence, Mapping):
            raise ValueError("evidence must be a mapping")
        else:
            evidence = dict(evidence)
    if stage == "approved_rule_pack":
        blocking = _unresolved_blocking_conflicts(db)
        if blocking:
            raise ValueError(
                "cannot approve a rule pack while unresolved conflicts remain: "
                + ", ".join(str(item.get("conflict_id") or item.get("url") or "conflict")
                            for item in blocking))
    entry["stage"] = stage
    entry["status"] = stage
    entry["history"].append({"stage": stage, "reviewer": str(reviewer),
                             "note": str(note), "evidence": evidence})
    for item in db["candidates"]:
        if item.get("candidate_id") == candidate_id:
            item["review_stage"] = stage
            item["review_status"] = stage
    _audit(db, "stage_advanced", candidate_id=candidate_id, stage=stage,
           reviewer=str(reviewer), note=str(note), evidence=evidence)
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
    blocking = _unresolved_blocking_conflicts(db)
    if blocking:
        approved = []
        withheld = len(db.get("candidates") or ())
    _audit(db, "rule_pack_exported", approved=len(approved), withheld=withheld,
           blocking_conflicts=len(blocking))
    return {"schema": "pqreadiness-rulepack-approved/1",
            "approved": approved, "withheld": withheld,
            "blocked_by_conflicts": len(blocking),
            "note": "только кандидаты, прошедшие human review gate (§8.5)"}
