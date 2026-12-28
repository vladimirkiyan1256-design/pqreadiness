"""Rule candidate generation (master specification §8.4).

A candidate is only a proposal for review.  It names its kind, the source
knowledge it comes from, the technical description, detection conditions,
positive and negative tests, expected limitations and likely false positives.
Nothing here writes into the production rule pack (§8.5).
"""
from __future__ import annotations

from typing import Any, Iterable, Mapping

KINDS = (
    "pattern-based", "ast", "data-flow", "protocol-invariant",
    "library-specific", "configuration", "test-case",
)

REQUIRED = (
    "candidate_id", "kind", "title", "justification", "sources",
    "technical_description", "detection_conditions", "positive_tests",
    "negative_tests", "expected_limitations", "likely_false_positives",
    "status",
)


def validate_candidate(candidate: Mapping[str, Any]) -> list[str]:
    problems = []
    if candidate.get("kind") not in KINDS:
        problems.append(f"unknown candidate kind: {candidate.get('kind')!r}")
    for field in REQUIRED:
        value = candidate.get(field)
        if value in (None, "", []):
            problems.append(f"missing {field}")
    if candidate.get("status") != "candidate":
        problems.append("candidates must start as unapproved proposals")
    return problems


def build(knowledge: Mapping[str, Any], *, kind: str = "pattern-based",
          title: str = "") -> dict[str, Any]:
    if kind not in KINDS:
        raise ValueError(f"unknown candidate kind: {kind!r}")
    vulnerable = list(knowledge.get("known_vulnerable_patterns") or [])
    safe = list(knowledge.get("known_safe_patterns") or [])
    mitigations = list(knowledge.get("mitigations") or [])
    description = "; ".join(str(item) for item in (
        knowledge.get("vulnerability_class"),
        knowledge.get("attack_model"),
        ", ".join(knowledge.get("required_security_properties") or []),
    ) if item)
    evidence = [item for item in knowledge.get("evidence") or []
                if isinstance(item, Mapping)]
    candidate = {
        "candidate_id": f"rc-{knowledge.get('source_id')}-{kind}-"
                        f"{knowledge.get('knowledge_id')}",
        "kind": kind,
        "title": title or f"Candidate rule for {knowledge.get('vulnerability_class')}",
        "justification": (f"Source {knowledge.get('source_id')} describes "
                          f"{knowledge.get('vulnerability_class')}"
                          + (f"; mitigation: {'; '.join(mitigations)}" if mitigations else "")),
        "sources": [knowledge.get("source_id")],
        "evidence": evidence,
        "technical_description": description or str(knowledge.get("vulnerability_class")),
        "detection_conditions": {
            "pattern": vulnerable[0] if vulnerable else "",
            "algorithms": list(knowledge.get("affected_algorithms") or []),
            "libraries": list(knowledge.get("affected_libraries") or []),
            "versions": list(knowledge.get("affected_versions") or []),
            "preconditions": list(knowledge.get("preconditions") or []),
        },
        "positive_tests": [{"snippet": pattern, "expect": "match"} for pattern in vulnerable],
        "negative_tests": [{"snippet": pattern, "expect": "no match"} for pattern in safe],
        "expected_limitations": [
            "кандидат не проверен на реальном benchmark (§8.5)",
            "покрытие ограничено языками и библиотеками из источника",
        ],
        "likely_false_positives": [
            "совпадение имени/паттерна без проверки контекста вызова",
            "обёртка или тестовая заглушка с похожим кодом",
        ],
        "status": "candidate",
        "review_stage": "candidate",
    }
    return candidate


def generate(knowledge_items: Iterable[Mapping[str, Any]], *,
             kind: str = "pattern-based") -> dict[str, Any]:
    candidates = []
    skipped = []
    for knowledge in knowledge_items:
        candidate = build(knowledge, kind=kind)
        problems = validate_candidate(candidate)
        if problems:
            skipped.append({"knowledge_id": knowledge.get("knowledge_id"),
                            "problems": problems})
            continue
        candidates.append(candidate)
    return {"schema": "pqreadiness-research-candidates/1",
            "candidates": candidates, "skipped": skipped}
