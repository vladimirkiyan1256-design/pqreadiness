"""The evidence dossier every confirmed finding carries (§6.5).

Nine fields are always present.  A field the analyzer cannot fill is written
as an explicit gap, never invented: the dossier is the record of what was
actually proved and what was not.

The engine builds a dossier only for a promoted finding.  An admitted
evidence record by itself — a static check, or an advisory worker
observation that left the hypothesis in needs-manual-review — does not
produce one.
"""
from __future__ import annotations

from typing import Any, Mapping

FIELDS = (
    "code", "related", "invariant", "preconditions", "result",
    "method", "limitations", "requirement_source", "remediation",
)

NOT_STATED = "не указано"


def _text(value: Any, fallback: str = NOT_STATED) -> str:
    text = str(value or "").strip()
    return text or fallback


def _code(hypothesis: Mapping[str, Any]) -> dict:
    evidence = hypothesis.get("evidence") or []
    first = evidence[0] if evidence else {}
    locations = hypothesis.get("affected_locations") or []
    loc = first or (locations[0] if locations else {})
    return {"file": str(loc.get("file", "")), "line": loc.get("line"),
            "snippet": str(first.get("snippet", ""))}


def build(hypothesis: Mapping[str, Any], record: Mapping[str, Any] | None = None,
          finding: Mapping[str, Any] | None = None, *,
          limitations: str = "") -> dict:
    """The nine §6.5 fields as one machine-readable record."""
    record = dict(record or {})
    finding = dict(finding or {})
    related = []
    for item in hypothesis.get("affected_locations") or []:
        if isinstance(item, Mapping):
            related.append({"file": str(item.get("file", "")), "line": item.get("line")})
    references = hypothesis.get("recommended_references") or []
    source = "; ".join(
        f"{item.get('title', '')} ({item.get('source', '')})".strip()
        for item in references if isinstance(item, Mapping)
    )
    untrusted = (record.get("advisory") is True
                 or record.get("observations_integrity") == "untrusted-worker"
                 or record.get("observations_trusted") is False)
    limits = [str(item) for item in hypothesis.get("limitations") or () if str(item)]
    if limitations:
        limits.append(limitations)
    if record.get("limits"):
        limits.append(f"harness limits: {record['limits']}")
    if untrusted:
        limits.append("наблюдения получены в процессе worker, разделённом с проверяемым "
                      "кодом (observations_integrity=untrusted-worker, "
                      "observations_trusted=false, advisory=true); они носят "
                      "вспомогательный характер и не доказывают ни наличие уязвимости, "
                      "ни безопасность")
    if not limits:
        limits.append("доказательство получено без исполнения кода в изолированном "
                      "harness; статическая проверка не доказывает эксплуатируемость")
    result = {"outcome": record.get("outcome", "not-run"),
              "detail": str(record.get("detail", ""))}
    for key in ("observations_integrity", "observations_trusted", "advisory",
                "observations_verdict"):
        if key in record:
            result[key] = record[key]
    return {
        "code": _code(hypothesis),
        "related": related,
        "invariant": _text(hypothesis.get("missing_security_invariant")),
        "preconditions": [str(item) for item in
                          (hypothesis.get("attack_preconditions") or ())],
        "result": result,
        "method": _text(record.get("method"), NOT_STATED),
        "limitations": limits,
        "requirement_source": _text(source),
        "remediation": _text(finding.get("remediation")),
    }
