"""Crypto research source ingestion (master specification §8.2).

Every document keeps its identity and provenance: source id, title, URL,
publisher, type, publication and update dates, version, retrieval date,
checksum, trust status, related algorithms and vulnerability classes.
Sources are not equally authoritative: an RFC or NIST publication outranks a
library note, and an unknown type is explicitly ``unverified``.
"""
from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import Any, Iterable, Mapping

REQUIRED_FIELDS = (
    "source_id", "title", "url", "publisher", "source_type", "published_at",
    "updated_at", "version", "retrieved_at", "checksum", "trust_status",
    "related_algorithms", "related_vulnerability_classes",
)

# (trust_status, rank): higher rank is more authoritative (§8.2).
SOURCE_TRUST = {
    "rfc": ("authoritative", 5),
    "nist": ("authoritative", 5),
    "ietf": ("authoritative", 5),
    "cisa": ("curated", 4),
    "cve": ("curated", 4),
    "ghsa": ("curated", 4),
    "advisory": ("curated", 3),
    "eprint": ("peer-reviewed", 4),
    "publication": ("peer-reviewed", 4),
    "library-doc": ("secondary", 3),
}
UNKNOWN_TRUST = ("unverified", 1)


def trust_for(source_type: str, publisher: str = "") -> dict[str, Any]:
    status, rank = SOURCE_TRUST.get(str(source_type).strip().lower(), UNKNOWN_TRUST)
    return {"trust_status": status, "trust_rank": rank, "publisher": publisher}


def checksum(content: bytes) -> str:
    return "sha256:" + hashlib.sha256(content).hexdigest()


def ingest(records: Iterable[Mapping[str, Any]], *, now: str | None = None,
           deduplicate: bool = True) -> dict[str, Any]:
    """Validate raw source records; content bytes are hashed when provided.

    Identical content under another source id is listed in ``duplicates`` and
    kept once, keeping a single content/checksum but the provenance of every
    independent source (publisher, type, trust, URL and dates) in the kept
    record's ``provenance`` list; a duplicate from a different URL counts as
    an independent confirmation.  The same URL with changed content is kept as
    a new revision and flagged in ``conflicts`` for human review (§8.2).
    """
    moment = now or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    provenance_fields = ("source_id", "title", "url", "publisher", "source_type",
                         "version", "published_at", "updated_at", "retrieved_at")
    sources: list[dict[str, Any]] = []
    duplicates: list[dict[str, Any]] = []
    revisions: list[dict[str, Any]] = []
    conflicts: list[dict[str, Any]] = []
    seen: set[str] = set()
    by_checksum: dict[str, str] = {}
    by_url: dict[str, tuple[str, str]] = {}
    for raw in records:
        item = dict(raw)
        source_id = str(item.get("source_id") or "").strip()
        if not source_id:
            raise ValueError("source_id is required")
        if source_id in seen:
            raise ValueError(f"duplicate source_id: {source_id}")
        seen.add(source_id)
        content = item.pop("content", None)
        if content is None and item.get("content_text") is not None:
            content = item.pop("content_text")
        if content is None:
            raise ValueError(f"{source_id}: content is required to compute the checksum")
        data = content if isinstance(content, bytes) else str(content).encode("utf-8")
        item = {key: value for key, value in item.items() if key != "content_text"}
        item["content_text"] = data.decode("utf-8", errors="replace")
        computed = checksum(data)
        declared = str(item.get("checksum") or "")
        if declared and declared != computed:
            raise ValueError(f"{source_id}: checksum does not match content")
        item["checksum"] = computed
        trust = trust_for(str(item.get("source_type") or ""), str(item.get("publisher") or ""))
        item["trust_status"] = trust["trust_status"]
        item["trust_rank"] = trust["trust_rank"]
        item.setdefault("retrieved_at", item.get("retrieved_at") or moment)
        for field in ("related_algorithms", "related_vulnerability_classes"):
            value = item.get(field)
            item[field] = list(value) if isinstance(value, (list, tuple)) else []
        missing = [field for field in REQUIRED_FIELDS if field not in item]
        if missing:
            raise ValueError(f"{source_id}: missing fields: {', '.join(missing)}")
        if deduplicate and computed in by_checksum:
            kept = sources[by_checksum[computed]]
            prov = {field: item.get(field) for field in provenance_fields}
            prov["trust_status"] = trust["trust_status"]
            prov["trust_rank"] = trust["trust_rank"]
            kept.setdefault("provenance", [{
                field: kept.get(field) for field in provenance_fields
            } | {
                "trust_status": kept.get("trust_status"),
                "trust_rank": kept.get("trust_rank"),
            }])
            url_now = str(item.get("url") or "").strip()
            publisher_now = str(item.get("publisher") or "").strip().lower()
            publishers = {str(p.get("publisher") or "").strip().lower()
                          for p in kept["provenance"] if p.get("publisher")}
            independent = bool(publisher_now and publisher_now not in publishers)
            kept["provenance"].append(prov)
            if url_now and url_now not in by_url:
                by_url[url_now] = (source_id, computed)
            if independent:
                kept["independent_confirmations"] = int(
                    kept.get("independent_confirmations") or 0) + 1
            duplicates.append({
                "source_id": source_id,
                "duplicate_of": by_checksum[computed],
                "checksum": computed,
                "url": str(item.get("url") or ""),
                "independent": independent,
            })
            continue
        item["provenance"] = [{
            field: item.get(field) for field in provenance_fields
        } | {"trust_status": trust["trust_status"], "trust_rank": trust["trust_rank"]}]
        item["independent_confirmations"] = 0
        by_checksum[computed] = len(sources)
        url = str(item.get("url") or "").strip()
        if url and url in by_url:
            previous_id, previous_checksum = by_url[url]
            if previous_checksum != computed:
                revisions.append({
                    "source_id": source_id,
                    "supersedes": previous_id,
                    "url": url,
                    "previous_checksum": previous_checksum,
                    "checksum": computed,
                })
                conflicts.append({
                    "kind": "source-revision-or-conflict",
                    "url": url,
                    "source_ids": [previous_id, source_id],
                    "checksums": [previous_checksum, computed],
                    "resolution": "human-review",
                })
            by_url[url] = (source_id, computed)
        elif url:
            by_url[url] = (source_id, computed)
        sources.append(item)
    return {"schema": "pqreadiness-research/1", "sources": sources,
            "duplicates": duplicates, "revisions": revisions,
            "conflicts": conflicts}
