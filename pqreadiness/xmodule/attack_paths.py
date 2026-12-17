"""Attack path discovery (§7.8).

Combines confirmed or suspected findings inside one component into chains:
a weak nonce/IV together with key reuse, or with an error path that hides a
failure, is a more serious condition than either finding alone.  The chain
severity is computed from the combined impact factors, never copied from the
most severe participant.

A chain is a *hypothesis*: it goes through the §6 Verification Engine (static
evidence only, §7.9) and its status comes from there.  Input findings are not
modified and the chain is kept in its own section, separate from findings.
"""
from __future__ import annotations

import hashlib
import re
from typing import Any, Iterable, Mapping

from ..verification import run_verification

SCHEMA = "pqreadiness-attack-paths/1"

_CATEGORIES = (
    ("weak_nonce", re.compile(r"(?i)\b(?:nonce|iv|static.?iv|ecb|fixed.?(?:iv|nonce)|reuse.?nonce)\b")),
    ("key_reuse", re.compile(r"(?i)\b(?:key.?reuse|same.?key|reused.?key|static.?key)\b")),
    ("error_handling", re.compile(r"(?i)\b(?:error|exception|swallow|ignored|fail.?open)\b")),
)

_CATEGORY_IMPACT = {
    "weak_nonce": 2,
    "key_reuse": 3,
    "error_handling": 3,
}
_CATEGORY_TEXT = {
    "weak_nonce": "повторное или предсказуемое значение nonce/IV",
    "key_reuse": "повторное использование ключа между операциями",
    "error_handling": "ошибка шифрования или проверки подавляется и не прерывает операцию",
}


def _finding_file(finding: Mapping[str, Any]) -> str:
    location = finding.get("location")
    if isinstance(location, Mapping):
        return str(location.get("file") or "")
    if isinstance(location, str):
        return location
    return str(finding.get("file") or "")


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


def _severity(score: int) -> str:
    if score >= 10:
        return "critical"
    if score >= 7:
        return "high"
    if score >= 4:
        return "medium"
    return "low"


def _components(findings: list[Mapping[str, Any]]) -> list[list[int]]:
    """Group findings that share a file or are linked through a data-flow path."""
    parent = list(range(len(findings)))

    def find(item: int) -> int:
        while parent[item] != item:
            parent[item] = parent[parent[item]]
            item = parent[item]
        return item

    def union(left: int, right: int) -> None:
        a, b = find(left), find(right)
        if a != b:
            parent[b] = a

    key_owner: dict[str, int] = {}
    for index, finding in enumerate(findings):
        keys = {_finding_file(finding)}
        inner = finding.get("finding") if isinstance(finding.get("finding"), Mapping) else {}
        flow = inner.get("data_flow") or finding.get("data_flow") or {}
        for path in flow.get("paths") or ():
            if isinstance(path, Mapping):
                keys.add(str(path.get("file") or ""))
            elif isinstance(path, str):
                keys.add(path.split(":")[0])
        for target in flow.get("targets") or ():
            if isinstance(target, str):
                keys.add(target.split(":")[0])
        for key in keys - {""}:
            if key in key_owner:
                union(index, key_owner[key])
            else:
                key_owner[key] = index
    groups: dict[int, list[int]] = {}
    for index in range(len(findings)):
        groups.setdefault(find(index), []).append(index)
    return list(groups.values())


def _chain(component: list[Mapping[str, Any]], ids: list[str], categories: list[str],
           root: str) -> dict[str, Any]:
    locations = []
    evidence = []
    preconditions: list[str] = []
    for finding in component:
        file = _finding_file(finding)
        line = finding.get("line") or finding.get("line_start")
        locations.append({"file": file, "line": line})
        snippet = str(finding.get("snippet") or finding.get("evidence") or "")
        if file and isinstance(line, int) and line >= 1:
            evidence.append({"file": file, "line": line,
                             "snippet": snippet.splitlines()[0].strip()[:120]})
        inner = finding.get("finding") if isinstance(finding.get("finding"), Mapping) else {}
        for item in (finding.get("attack_preconditions") or inner.get("attack_preconditions") or ()):
            if str(item) not in preconditions:
                preconditions.append(str(item))
    score = min(10, sum(_CATEGORY_IMPACT[category] for category in categories))
    severity = _severity(score)
    ordered = sorted(component, key=lambda item: (
        str(_finding_file(item)), int(item.get("line") or item.get("line_start") or 0)))
    sequence = [{
        "finding_id": _finding_id(item, component.index(item)),
        "file": _finding_file(item),
        "line": item.get("line") or item.get("line_start"),
        "categories": sorted(_categories(item)),
    } for item in ordered]
    links = []
    for left, right in zip(sequence, sequence[1:]):
        same_file = bool(left["file"]) and left["file"] == right["file"]
        shared = set(left["categories"]) & set(right["categories"])
        if same_file:
            reason, confidence = "same-file-component", 0.6
        elif shared:
            reason, confidence = "shared-category", 0.5
        else:
            reason, confidence = "data-flow", 0.8
        links.append({"from": left["finding_id"], "to": right["finding_id"],
                      "reason": reason, "confidence": confidence})
    chain_id = "AP-" + hashlib.sha256(
        ("|".join(sorted(ids)) + ":" + ",".join(sorted(categories))).encode("utf-8")
    ).hexdigest()[:12]
    hypothesis = {
        "hypothesis_id": chain_id,
        "title": "Attack path: " + ", ".join(categories),
        "vulnerability_class": "attack-path",
        "description": "Цепочка: " + "; ".join(_CATEGORY_TEXT[c] for c in categories),
        "affected_locations": locations,
        "evidence": evidence,
        "missing_security_invariant": "составная цепочка не должна позволять достичь "
                                      "цели атаки через несколько слабых мест",
        "attack_preconditions": preconditions or ["атакующий управляет входными данными "
                                                  "и наблюдает результат"],
        "potential_impact": " -> ".join(_CATEGORY_TEXT[c] for c in categories),
        "verification_plan": ["запуск сценария цепочки в изолированном harness §6.4"],
        "confidence_rationale": "структурная композиция находок, без исполнения",
    }
    return {
        "id": chain_id,
        "severity": severity,
        "score": score,
        "categories": categories,
        "finding_ids": sorted(ids),
        "finding_sequence": sequence,
        "links": links,
        "confidence": round(min((link["confidence"] for link in links), default=0.5), 2),
        "data_path": locations,
        "impact": hypothesis["potential_impact"],
        "preconditions": hypothesis["attack_preconditions"],
        "hypothesis": hypothesis,
    }


def discover(findings: Iterable[Mapping[str, Any]], *, root: str = ".",
             verification_records: Mapping[str, list[Mapping[str, Any]]] | None = None
             ) -> dict[str, Any]:
    items = [dict(finding) for finding in findings]
    ids = [_finding_id(finding, index) for index, finding in enumerate(items)]
    chains: list[dict[str, Any]] = []
    seen: set[tuple[str, ...]] = set()
    for group in _components(items):
        members = [index for index in group]
        tagged = []
        for index in members:
            cats = _categories(items[index])
            if cats:
                tagged.append((index, cats))
        if len(tagged) < 2:
            continue
        covered: set[str] = set()
        for index, cats in tagged:
            covered |= cats
        for category in sorted(covered):
            if category not in _CATEGORY_IMPACT:
                continue
            related = [ids[index] for index, cats in tagged if category in cats]
            if len(related) < 1:
                continue
            key = tuple(sorted(related))
            if key in seen:
                continue
            seen.add(key)
            chosen = [item for position, item in enumerate(items)
                      if _finding_id(item, position) in related]
            chain = _chain(chosen, related, [category], root)
            chains.append(chain)
        all_ids = [ids[index] for index, _ in tagged]
        key = tuple(sorted(all_ids))
        if len(covered) >= 2 and key not in seen:
            seen.add(key)
            chain = _chain([items[index] for index, _ in tagged], all_ids,
                           sorted(covered), root)
            chains.append(chain)
    hypotheses = [chain.pop("hypothesis") for chain in chains]
    records = verification_records or {}
    executed = []
    for hypothesis in hypotheses:
        from ..verification import VerificationEngine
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
        "note": "цепочки хранятся отдельно от findings; статус назначен "
                "Verification Engine, находки не изменялись",
    }


def report_section(payload: Mapping[str, Any]) -> str:
    lines = ["## Пути атаки", ""]
    chains = payload.get("chains") or []
    if not chains:
        lines.append("Составных путей атаки не найдено.")
        return "\n".join(lines)
    for chain in chains:
        lines.append(f"- {chain['id']} ({chain['severity']}): "
                     f"{', '.join(chain['finding_ids'])} — {chain['impact']} "
                     f"[{chain['verification_status']}]")
    return "\n".join(lines)
