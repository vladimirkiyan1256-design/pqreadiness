"""Attack path discovery (§7.8).

An attack path joins two or more findings only through concrete evidence:
a data-flow transition, a call-graph edge, a recorded state transition or an
explicit operation sequence.  Sharing a file or a category is not evidence of
a causal link and never forms a path; such pairs are reported separately as
heuristic *related findings*.

A chain is a *hypothesis*: it goes through the §6 Verification Engine (static
evidence only, §7.9) and its status comes from there.  Input findings are not
modified, the chain is kept in its own section and its severity is never
raised above the most severe participating finding without proven combined
impact.  Preconditions are copied only from findings that state them.
"""
from __future__ import annotations

import hashlib
import re
from typing import Any, Iterable, Mapping

from ..verification import VerificationEngine

SCHEMA = "pqreadiness-attack-paths/1"

_CATEGORIES = (
    ("weak_nonce", re.compile(r"(?i)\b(?:nonce|iv|static.?iv|ecb|fixed.?(?:iv|nonce)|reuse.?nonce)\b")),
    ("key_reuse", re.compile(r"(?i)\b(?:key.?reuse|same.?key|reused.?key|static.?key)\b")),
    ("error_handling", re.compile(r"(?i)\b(?:error|exception|swallow|ignored|fail.?open)\b")),
)
_CATEGORY_TEXT = {
    "weak_nonce": "повторное или предсказуемое значение nonce/IV",
    "key_reuse": "повторное использование ключа между операциями",
    "error_handling": "ошибка шифрования или проверки подавляется и не прерывает операцию",
}
_SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
_PROVEN_REASONS = ("data-flow", "call-graph", "state-transition", "operation-sequence")


def _finding_file(finding: Mapping[str, Any]) -> str:
    location = finding.get("location")
    if isinstance(location, Mapping):
        return str(location.get("file") or "")
    if isinstance(location, str):
        return location
    return str(finding.get("file") or "")


def _finding_line(finding: Mapping[str, Any]) -> int | None:
    location = finding.get("location")
    if isinstance(location, Mapping):
        value = location.get("line") or location.get("line_start")
    else:
        value = finding.get("line") or finding.get("line_start")
    return int(value) if isinstance(value, (int, float)) and value >= 1 else None


def _finding_text(finding: Mapping[str, Any]) -> str:
    inner = finding.get("finding") if isinstance(finding.get("finding"), Mapping) else {}
    pieces = [
        str(finding.get("rule_id") or inner.get("rule_id") or ""),
        str(finding.get("title") or inner.get("title") or ""),
        str(finding.get("category") or inner.get("category") or ""),
        str(finding.get("algorithm") or inner.get("algorithm") or ""),
        str(finding.get("risk") or finding.get("impact") or inner.get("impact") or ""),
        str(finding.get("description") or ""),
    ]
    return " ".join(piece for piece in pieces if piece)


def _categories(finding: Mapping[str, Any]) -> set[str]:
    text = _finding_text(finding)
    return {name for name, pattern in _CATEGORIES if pattern.search(text)}


def _finding_id(finding: Mapping[str, Any], index: int) -> str:
    return str(finding.get("id") or f"finding-{index}")


def _severity(finding: Mapping[str, Any]) -> str:
    value = str(finding.get("severity") or "").lower()
    return value if value in _SEVERITY_ORDER else "low"


def _locations(finding: Mapping[str, Any]) -> set[tuple[str, int]]:
    out: set[tuple[str, int]] = set()
    file = _finding_file(finding)
    line = _finding_line(finding)
    if file and line:
        out.add((file, line))
    location = finding.get("location")
    if isinstance(location, Mapping) and file and line:
        out.add((str(location.get("file") or file), int(line)))
    return out


def _data_flow_paths(finding: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    inner = finding.get("finding") if isinstance(finding.get("finding"), Mapping) else {}
    flow = finding.get("data_flow") or inner.get("data_flow") or {}
    if not isinstance(flow, Mapping):
        return []
    paths = flow.get("paths") or []
    if not paths and flow.get("source") and flow.get("sink"):
        paths = [flow]
    return [path for path in paths if isinstance(path, Mapping)]


def _point(item: Any) -> tuple[str, int, str] | None:
    if not isinstance(item, Mapping):
        return None
    file = str(item.get("file") or "")
    line = item.get("line") or item.get("line_start")
    name = str(item.get("name") or item.get("function") or "")
    if not file or not isinstance(line, (int, float)) or line < 1:
        return None
    return file, int(line), name


def _path_points(path: Mapping[str, Any]) -> list[tuple[str, int, str]]:
    points = []
    for key in ("source", "sink"):
        point = _point(path.get(key))
        if point:
            points.append(point)
    for step in path.get("steps") or ():
        point = _point(step)
        if point:
            points.append(point)
    return points


def _explicit_refs(finding: Mapping[str, Any], field: str) -> list[Mapping[str, Any]]:
    inner = finding.get("finding") if isinstance(finding.get("finding"), Mapping) else {}
    raw = finding.get(field) or inner.get(field) or []
    if isinstance(raw, Mapping):
        raw = [raw]
    return [item for item in raw if isinstance(item, Mapping)]


def _link_evidence(left_id: str, right_id: str, left: Mapping[str, Any],
                   right: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Concrete links from ``left`` to ``right``; same file/category is ignored."""
    links: list[dict[str, Any]] = []
    my_locations = _locations(left)
    other_locations = _locations(right)

    # data-flow: a path of one finding ends at (or passes through) the other.
    for path in _data_flow_paths(left):
        points = _path_points(path)
        sink = _point(path.get("sink"))
        source = _point(path.get("source"))
        for point in points:
            if (point[0], point[1]) in other_locations:
                links.append({
                    "from": left_id, "to": right_id, "reason": "data-flow",
                    "evidence": {"kind": "data-flow-location",
                                 "source": source, "sink": sink,
                                 "target": {"file": point[0], "line": point[1]}},
                    "confidence": 1.0, "confidence_kind": "static-proof",
                })
                break
    for path in _data_flow_paths(right):
        points = _path_points(path)
        for point in points:
            if (point[0], point[1]) in my_locations:
                links.append({
                    "from": left_id, "to": right_id, "reason": "data-flow",
                    "evidence": {"kind": "data-flow-location",
                                 "source": _point(path.get("source")),
                                 "sink": _point(path.get("sink")),
                                 "target": {"file": point[0], "line": point[1]}},
                    "confidence": 1.0, "confidence_kind": "static-proof",
                })
                break

    # data-flow: the same source value reaches both findings (one material branch).
    left_sources = {_point(path.get("source")) for path in _data_flow_paths(left)}
    right_sources = {_point(path.get("source")) for path in _data_flow_paths(right)}
    shared = {point for point in left_sources & right_sources if point}
    if shared:
        point = sorted(shared)[0]
        links.append({
            "from": left_id, "to": right_id, "reason": "data-flow",
            "evidence": {"kind": "shared-data-flow-source",
                         "source": {"file": point[0], "line": point[1], "name": point[2]}},
            "confidence": 0.8, "confidence_kind": "static-proof",
        })

    # call graph: an explicit call path of one finding contains the other location.
    for field in ("call_path", "call_chain", "call_graph", "callers", "calls"):
        for item in _explicit_refs(left, field):
            point = _point(item)
            if point and (point[0], point[1]) in other_locations:
                links.append({
                    "from": left_id, "to": right_id, "reason": "call-graph",
                    "evidence": {"kind": "call-edge", "call": item},
                    "confidence": 0.9, "confidence_kind": "static-proof",
                })

    # state transition: an explicit transition records the other finding's site.
    for field in ("state_transition", "transitions", "state_machine"):
        for item in _explicit_refs(left, field):
            point = _point(item)
            target_id = str(item.get("finding_id") or item.get("target_id") or "")
            if target_id == right_id or (point and (point[0], point[1]) in other_locations):
                links.append({
                    "from": left_id, "to": right_id, "reason": "state-transition",
                    "evidence": {"kind": "state-transition", "transition": item},
                    "confidence": 0.9, "confidence_kind": "static-proof",
                })

    # operation sequence: both findings occur in one explicit ordered sequence.
    for holder_name, holder in (("left", left), ("right", right)):
        for field in ("operation_sequence", "operations", "sequence"):
            sequence = _explicit_refs(holder, field)
            if not sequence:
                continue
            positions: dict[str, int] = {}
            for index, item in enumerate(sequence):
                point = _point(item)
                ref = str(item.get("finding_id") or item.get("id") or "")
                if ref in (left_id, right_id):
                    positions[ref] = index
                if point and (point[0], point[1]) in my_locations:
                    positions.setdefault(left_id, index)
                    if (point[0], point[1]) in other_locations:
                        positions.setdefault(right_id, index)
            if left_id in positions and right_id in positions:
                ordered = sorted([(positions[left_id], left_id),
                                  (positions[right_id], right_id)])
                if ordered[0][1] == left_id:
                    links.append({
                        "from": left_id, "to": right_id,
                        "reason": "operation-sequence",
                        "evidence": {"kind": "operation-sequence", "by": holder_name,
                                     "positions": dict(ordered)},
                        "confidence": 0.9, "confidence_kind": "static-proof",
                    })
    # De-duplicate identical (from, to, reason) links, keeping the strongest.
    unique: dict[tuple[str, str, str], dict[str, Any]] = {}
    for link in links:
        key = (link["from"], link["to"], link["reason"])
        if key not in unique or link["confidence"] > unique[key]["confidence"]:
            unique[key] = link
    return list(unique.values())


def _proven_links(items: list[Mapping[str, Any]], ids: list[str]) -> list[dict[str, Any]]:
    links: list[dict[str, Any]] = []
    for left in range(len(items)):
        for right in range(len(items)):
            if left == right:
                continue
            links += _link_evidence(ids[left], ids[right], items[left], items[right])
    return links


def _related_findings(items: list[Mapping[str, Any]], ids: list[str],
                      used: set[int]) -> list[dict[str, Any]]:
    """Heuristic grouping kept apart from attack paths, never a causal claim."""
    groups: dict[tuple[str, str], list[int]] = {}
    for index, finding in enumerate(items):
        if index in used:
            continue
        file = _finding_file(finding)
        if file:
            groups.setdefault(("file", file), []).append(index)
        for category in sorted(_categories(finding)):
            groups.setdefault((f"category:{category}", file), []).append(index)
    related: list[dict[str, Any]] = []
    seen: set[tuple[int, ...]] = set()
    for (kind, file), members in sorted(groups.items()):
        if len(members) < 2:
            continue
        key = tuple(sorted(members))
        if key in seen:
            continue
        seen.add(key)
        basis = ["same-category"] if kind.startswith("category:") else ["same-file"]
        if kind.startswith("category:") and file:
            basis.insert(0, "same-file")
        related.append({
            "finding_ids": sorted(ids[index] for index in members),
            "basis": basis,
            "category": kind.split(":", 1)[1] if kind.startswith("category:") else None,
            "heuristic": True,
            "note": "эвристическая группа, не доказанная причинная связь; "
                    "в пути атаки не входит",
        })
    return related


def _chain(component: list[int], items: list[Mapping[str, Any]], ids: list[str],
           links: list[dict[str, Any]], root: str) -> dict[str, Any]:
    categories = sorted({cat for index in component for cat in _categories(items[index])})
    locations = []
    evidence = []
    preconditions: list[str] = []
    severities = []
    for index in component:
        finding = items[index]
        file = _finding_file(finding)
        line = _finding_line(finding)
        severities.append(_severity(finding))
        locations.append({"file": file, "line": line})
        snippet = str(finding.get("snippet") or finding.get("evidence") or "")
        if file and isinstance(line, int) and line >= 1:
            first_line = snippet.splitlines()[0].strip()[:120] if snippet.strip() else ""
            evidence.append({"file": file, "line": line, "snippet": first_line})
        inner = finding.get("finding") if isinstance(finding.get("finding"), Mapping) else {}
        for item in (finding.get("attack_preconditions") or inner.get("attack_preconditions") or ()):
            if str(item) not in preconditions:
                preconditions.append(str(item))
    # Severity is the strongest participating finding; no conditional sum.
    severity = max(severities, key=lambda value: _SEVERITY_ORDER.get(value, 0))
    score = _SEVERITY_ORDER.get(severity, 1)
    member_ids = {ids[index] for index in component}
    chain_links = [link for link in links
                   if link["from"] in member_ids and link["to"] in member_ids]
    ordered_ids = _order_chain(member_ids, chain_links)
    sequence = []
    for finding_id in ordered_ids:
        index = ids.index(finding_id)
        finding = items[index]
        sequence.append({
            "finding_id": finding_id,
            "file": _finding_file(finding),
            "line": _finding_line(finding),
            "categories": sorted(_categories(finding)),
        })
    chain_id = "AP-" + hashlib.sha256(
        ("|".join(sorted(member_ids)) + ":" + ",".join(categories)).encode("utf-8")
    ).hexdigest()[:12]
    impact_parts = [_CATEGORY_TEXT[cat] for cat in categories if cat in _CATEGORY_TEXT]
    description = "Цепочка по доказанным связям: " + (
        "; ".join(impact_parts) if impact_parts else "связанные находки")
    hypothesis = {
        "hypothesis_id": chain_id,
        "title": "Attack path: " + (", ".join(categories) or "linked findings"),
        "vulnerability_class": "attack-path",
        "description": description,
        "affected_locations": locations,
        "evidence": evidence,
        "missing_security_invariant": "составная цепочка не должна позволять достичь "
                                      "цели атаки через несколько слабых мест",
        "attack_preconditions": preconditions,
        "potential_impact": " -> ".join(impact_parts) if impact_parts else severity,
        "verification_plan": ["запуск сценария цепочки в изолированном harness §6.4"],
        "confidence_rationale": "связи подтверждены статическими переходами; "
                                "исполнение не выполнялось",
    }
    return {
        "id": chain_id,
        "severity": severity,
        "score": score,
        "categories": categories,
        "finding_ids": sorted(member_ids),
        "finding_sequence": sequence,
        "links": chain_links,
        "confidence": round(min((link["confidence"] for link in chain_links), default=0.0), 2),
        "confidence_kind": "static-proof",
        "data_path": locations,
        "impact": hypothesis["potential_impact"],
        "preconditions": preconditions,
        "hypothesis": hypothesis,
    }


def _order_chain(member_ids: set[str], links: list[dict[str, Any]]) -> list[str]:
    outgoing: dict[str, list[str]] = {item: [] for item in member_ids}
    indegree = {item: 0 for item in member_ids}
    for link in links:
        if link["to"] not in outgoing[link["from"]]:
            outgoing[link["from"]].append(link["to"])
            indegree[link["to"]] += 1
    ready = sorted(item for item in member_ids if indegree[item] == 0)
    ordered: list[str] = []
    while ready:
        current = ready.pop(0)
        ordered.append(current)
        for target in outgoing[current]:
            indegree[target] -= 1
            if indegree[target] == 0:
                ready.append(target)
                ready.sort()
    ordered += sorted(member_ids - set(ordered))
    return ordered


def discover(findings: Iterable[Mapping[str, Any]], *, root: str = ".",
             verification_records: Mapping[str, list[Mapping[str, Any]]] | None = None
             ) -> dict[str, Any]:
    items = [dict(finding) for finding in findings]
    ids = [_finding_id(finding, index) for index, finding in enumerate(items)]
    links = _proven_links(items, ids)
    adjacency: dict[int, set[int]] = {index: set() for index in range(len(items))}
    for link in links:
        left, right = ids.index(link["from"]), ids.index(link["to"])
        adjacency[left].add(right)
        adjacency[right].add(left)
    seen_nodes: set[int] = set()
    components: list[list[int]] = []
    for index in range(len(items)):
        if index in seen_nodes or not adjacency[index]:
            continue
        stack = [index]
        component = []
        while stack:
            current = stack.pop()
            if current in seen_nodes:
                continue
            seen_nodes.add(current)
            component.append(current)
            stack.extend(adjacency[current] - seen_nodes)
        if len(component) >= 2:
            components.append(sorted(component))
    chains = [_chain(component, items, ids, links, root) for component in components]
    used = {index for component in components for index in component}
    related = _related_findings(items, ids, used)
    hypotheses = [chain.pop("hypothesis") for chain in chains]
    records = verification_records or {}
    executed = []
    for hypothesis in hypotheses:
        verified = VerificationEngine(root, execute=False).verify(
            hypothesis, records=records.get(hypothesis["hypothesis_id"], ()))
        executed.append((hypothesis["hypothesis_id"], verified))
    by_id = dict(executed)
    for chain in chains:
        verified = by_id.get(chain["id"], {})
        chain["verification_status"] = verified.get("status", "candidate")
        chain["verification"] = {
            "status": verified.get("status", "candidate"),
            "records": verified.get("records", []),
            "refused_records": verified.get("refused_records", []),
            "finding": verified.get("finding"),
            "dossier": verified.get("dossier"),
        }
    return {
        "schema": SCHEMA,
        "section": "attack-paths",
        "chains": chains,
        "related": related,
        "note": "в пути атаки попадают только связи с доказательным основанием "
                "(data-flow, call graph, state transition, operation sequence); "
                "эвристические группы вынесены в related; находки не изменялись",
    }


def report_section(payload: Mapping[str, Any]) -> str:
    lines = ["## Пути атаки", ""]
    chains = payload.get("chains") or []
    if not chains:
        lines.append("Составных путей атаки не найдено.")
    else:
        for chain in chains:
            lines.append(f"- {chain['id']} ({chain['severity']}): "
                         f"{', '.join(chain['finding_ids'])} — {chain['impact']} "
                         f"[{chain['verification_status']}]")
    related = payload.get("related") or []
    if related:
        lines += ["", "### Related Findings (эвристика, не пути атаки)", ""]
        for group in related:
            lines.append(f"- {', '.join(group['finding_ids'])}: "
                         f"{', '.join(group.get('basis') or ())}")
    return "\n".join(lines)
