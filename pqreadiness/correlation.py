"""Finding correlation engine (§9).

Correlates several individual observations into one stronger hypothesis when
the evidence really supports the connection.  Correlations are built **only**
over the proven links of the attack-path engine (data-flow, call graph, state
transition, operation sequence): a shared source file or a shared word in a
message never correlates two findings by itself — such heuristic groups stay
in ``related`` and are not hypotheses.

§9.2 guarantees:

* every original finding stays visible: each hypothesis lists its member
  finding IDs and each member keeps its own evidence and location, nothing
  is merged away or hidden;
* duplicate hypotheses (the same member set) are suppressed, and every
  suppressed duplicate is recorded, not silently dropped;
* the correlation graph keeps the related finding IDs, the root cause, the
  attack path and the combined impact as separate fields.
"""
from __future__ import annotations

import hashlib
from typing import Any, Mapping

SCHEMA = "pqreadiness-correlation/1"

# Classes that plausibly cause the rest of the chain, most fundamental first
# (§9.1 examples: weak RNG behind ECDSA signing with a reused nonce state).
_ROOT_CAUSE_ORDER = (
    "weak_rng", "key_reuse", "weak_kdf", "certificate_validation",
    "static_iv", "nonce_reuse", "weak_primitive",
)


def _member_view(finding: Mapping[str, Any], finding_id: str) -> dict[str, Any]:
    """The original finding as it must remain openable after correlation."""
    file = str(finding.get("file") or finding.get("path") or "")
    line = finding.get("line_start") or finding.get("line")
    snippet = str(finding.get("snippet") or finding.get("evidence") or "")
    return {
        "finding_id": finding_id,
        "rule": str(finding.get("rule") or finding.get("rule_id") or ""),
        "severity": str(finding.get("severity") or ""),
        "location": {"file": file, "line": line if isinstance(line, int) else None},
        "evidence": snippet.strip().splitlines()[0][:120] if snippet.strip() else "",
    }


def _undefined_root_cause(members: list[tuple[str, Mapping[str, Any]]]) -> dict[str, Any]:
    return {
        "finding_id": None,
        "defect_class": "unknown",
        "violated_property": "",
        "determined": False,
        "explanation": "доказанная линейная последовательность звеньев "
                       "отсутствует, причинный корень не определяется",
    }


def _root_cause(members: list[tuple[str, Mapping[str, Any]]],
                ordered: list[str]) -> dict[str, Any]:
    from . import risk

    by_id = dict(members)
    candidates = [fid for fid in ordered
                  if risk.defect_class(by_id[fid]) in _ROOT_CAUSE_ORDER]
    if not candidates:
        candidates = list(ordered)
    root_id = candidates[0]
    klass = risk.defect_class(by_id[root_id])
    rubric = risk.rubric_for(klass)
    return {
        "finding_id": root_id,
        "defect_class": klass,
        "violated_property": rubric["violated_property"],
        "determined": True,
        "explanation": "первое в доказанной последовательности звено, класс "
                       "дефекта которого обычно порождает остальные",
    }


def discover(findings: list[Mapping[str, Any]],
             attack_paths: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Build correlation hypotheses over proven links from the attack paths."""
    attack_paths = attack_paths or {}
    chains = list(attack_paths.get("chains") or [])
    findings = list(findings)

    def _fid(finding: Mapping[str, Any], index: int) -> str:
        known = str(finding.get("id") or "")
        return known or f"F-{index + 1}"

    by_id = {_fid(finding, index): finding for index, finding in enumerate(findings)}

    graph_edges: list[dict[str, Any]] = []
    hypotheses: list[dict[str, Any]] = []
    suppressed: list[dict[str, Any]] = []
    seen_members: dict[str, str] = {}
    members_all = [(_fid(finding, index), finding)
                   for index, finding in enumerate(findings)]

    for chain in chains:
        member_ids = [fid for fid in chain.get("finding_ids") or []
                      if fid in by_id]
        if len(member_ids) < 2:
            continue
        members = [(fid, by_id[fid]) for fid in member_ids]
        status = str(chain.get("sequence_status") or "unknown")
        raw_sequence = [step.get("finding_id")
                        for step in chain.get("finding_sequence") or []
                        if isinstance(step, Mapping)]
        ordered = [fid for fid in raw_sequence if fid in by_id]
        cyclic = status == "cyclic" or chain.get("cyclic") is True
        fingerprint = hashlib.sha256("|".join(sorted(member_ids)).encode("utf-8")).hexdigest()[:12]
        if fingerprint in seen_members:
            suppressed.append({
                "duplicate_of": seen_members[fingerprint],
                "fingerprint": fingerprint,
                "member_ids": sorted(member_ids),
            })
            continue
        seen_members[fingerprint] = "COR-" + fingerprint
        complete = (status == "linear"
                    and len(raw_sequence) == len(member_ids)
                    and len(ordered) == len(raw_sequence)
                    and len(set(ordered)) == len(ordered)
                    and set(ordered) == set(member_ids)
                    and len(ordered) >= 2)
        root = (_undefined_root_cause(members) if cyclic or not complete
                else _root_cause(members, ordered))
        from . import risk

        properties: list[str] = []
        for _, finding in members:
            violated = risk.rubric_for(risk.defect_class(finding))["violated_property"]
            if violated not in properties:
                properties.append(violated)
        member_views = [_member_view(by_id[fid], fid) for fid in sorted(member_ids)]
        hypotheses.append({
            "id": "COR-" + fingerprint,
            "attack_path_id": chain.get("id"),
            "member_ids": sorted(member_ids),
            "members": member_views,
            "root_cause": root,
            "combined_impact": {
                "attack_path_impact": chain.get("impact") or "",
                "violated_properties": properties,
                "note": "совместное воздействие описывается нарушенными свойствами "
                        "участников; общего межклассового score нет (§10.2)",
            },
            "attack_path": {
                "sequence_status": status,
                "sequence": ordered,
                "links": chain.get("links") or [],
                "evidence_strength": chain.get("evidence_strength"),
                "evidence_strength_kind": chain.get("evidence_strength_kind", "heuristic"),
            },
            "aggregated_evidence": [view["evidence"] for view in member_views
                                    if view["evidence"]],
            "severity": chain.get("severity") or "",
            "verification_status": chain.get("verification_status") or "candidate",
        })
        for link in chain.get("links") or []:
            graph_edges.append({
                "from": link.get("from"), "to": link.get("to"),
                "kind": (link.get("reason") or link.get("kind") or "unknown"),
                "correlation_id": "COR-" + fingerprint,
            })

    linked = {edge["from"] for edge in graph_edges} | {edge["to"] for edge in graph_edges}
    all_ids = [fid for fid, _ in members_all]
    return {        "schema": SCHEMA,
        "section": "correlation",
        "graph": {
            "nodes": sorted(fid for fid in by_id if fid in linked),
            "edges": graph_edges,
            "isolated_members": sorted(fid for fid in by_id if fid not in linked),
        },
        "hypotheses": hypotheses,
        "duplicates_suppressed": suppressed,
        "originals_preserved": len(members_all),
        "finding_ids": all_ids,
        "note": "корреляция строится только по доказанным связям путей атаки; "
                "каждая исходная находка остаётся открытой со своими "
                "доказательствами (§9.2); эвристические совпадения гипотезами "
                "не становятся",
    }


def report_section(payload: Mapping[str, Any]) -> str:
    lines = ["## Корреляция находок", ""]
    hypotheses = payload.get("hypotheses") or []
    if not hypotheses:
        lines.append("Корреляционных гипотез не найдено.")
    else:
        for item in hypotheses:
            root = item["root_cause"]
            root_label = root["finding_id"] if root.get("finding_id") else "не определён"
            lines.append(
                f"- {item['id']} ({item['severity']}): корень {root_label} "
                f"[{root['defect_class']}] — {', '.join(item['member_ids'])}; "
                f"путь {item['attack_path']['sequence_status']} "
                f"[{item['verification_status']}]")
    if payload.get("duplicates_suppressed"):
        lines.append("")
        lines.append(f"Дубликатов гипотез подавлено: "
                     f"{len(payload['duplicates_suppressed'])}.")
    return "\n".join(lines)
