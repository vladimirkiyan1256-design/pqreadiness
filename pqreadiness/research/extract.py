"""Knowledge extraction grounded in sources (master specification §8.3).

Extraction may be proposed by a model or written by hand, but every item is
accepted only when it names an ingested ``source_id`` and carries at least one
quote that occurs verbatim in that source's stored content.  An ungrounded
item is refused, not silently kept.
"""
from __future__ import annotations

from typing import Any, Iterable, Mapping

KNOWLEDGE_FIELDS = (
    "vulnerability_class", "affected_algorithms", "affected_libraries",
    "affected_versions", "preconditions", "attack_model",
    "required_security_properties", "known_vulnerable_patterns",
    "known_safe_patterns", "mitigations", "references", "evidence",
)

LIST_FIELDS = (
    "affected_algorithms", "affected_libraries", "affected_versions",
    "preconditions", "required_security_properties",
    "known_vulnerable_patterns", "known_safe_patterns", "mitigations",
    "references", "evidence",
)


def _content(source: Mapping[str, Any]) -> str:
    for key in ("content_text", "content"):
        value = source.get(key)
        if isinstance(value, str):
            return value
        if isinstance(value, bytes):
            return value.decode("utf-8", errors="replace")
    return ""


def extract(source: Mapping[str, Any], proposal: Mapping[str, Any]) -> dict[str, Any]:
    source_id = str(source.get("source_id") or "")
    if str(proposal.get("source_id") or source_id) != source_id:
        raise ValueError("proposal source_id does not match source")
    evidence = []
    content = _content(source)
    for item in proposal.get("evidence") or ():
        quote = str(item.get("quote") if isinstance(item, Mapping) else item)
        if not quote.strip():
            raise ValueError(f"{source_id}: empty evidence quote")
        if quote not in content:
            raise ValueError(f"{source_id}: quote not found in source: {quote[:60]!r}")
        evidence.append({"source_id": source_id, "quote": quote})
    if not evidence:
        raise ValueError(f"{source_id}: extraction has no evidence tied to the source")
    record: dict[str, Any] = {
        "knowledge_id": str(proposal.get("knowledge_id") or
                            f"k-{source_id}-{str(proposal.get('vulnerability_class') or 'item')}"),
        "source_id": source_id,
        "vulnerability_class": str(proposal.get("vulnerability_class") or ""),
    }
    if not record["vulnerability_class"]:
        raise ValueError(f"{source_id}: vulnerability_class is required")
    for field in LIST_FIELDS:
        value = proposal.get(field) or []
        record[field] = [str(item) for item in value] if isinstance(value, (list, tuple)) else [str(value)]
    record["evidence"] = evidence
    record["attack_model"] = str(proposal.get("attack_model") or "")
    return record


def extract_all(sources: Iterable[Mapping[str, Any]],
                proposals: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    by_id = {str(source.get("source_id")): source for source in sources}
    items: list[dict[str, Any]] = []
    refused: list[dict[str, str]] = []
    for proposal in proposals:
        source_id = str(proposal.get("source_id") or "")
        source = by_id.get(source_id)
        if source is None:
            refused.append({"source_id": source_id, "reason": "source is not ingested"})
            continue
        try:
            items.append(extract(source, proposal))
        except ValueError as exc:
            refused.append({"source_id": source_id, "reason": str(exc)})
    return {"schema": "pqreadiness-research/2", "knowledge": items, "refused": refused}
