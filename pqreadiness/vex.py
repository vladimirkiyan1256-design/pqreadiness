"""OpenVEX statements derived from a scan.

A VEX document answers one question per product and vulnerability: affected,
not affected, fixed or under investigation.  Emitting it from the same
canonical scan keeps the answer consistent with the report: quantum exposures
of critical or high severity become ``affected``, everything else is
``under_investigation`` until someone decides.

Suppressed findings are listed separately from the waiver record: a policy
waiver carries a reason that may name an OpenVEX justification, otherwise the
statement stays ``under_investigation`` with a status note and claims neither
``not_affected`` nor a technical justification it has no evidence for.
"""
from __future__ import annotations

import hashlib
import json
import re

from . import timestamps

VEX_CONTEXT = "https://openvex.dev/ns/v0.2.0"

AFFECTED = "affected"
NOT_AFFECTED = "not_affected"
UNDER_INVESTIGATION = "under_investigation"

JUSTIFICATIONS = (
    "component_not_present",
    "vulnerable_code_not_present",
    "vulnerable_code_not_in_execute_path",
    "vulnerable_code_cannot_be_controlled_by_adversary",
    "inline_mitigations_already_exist",
)

_FUTURE_MARKER = re.compile(
    r"(?:\b(?:plan(?:ned|ning)?|will|would|should|future|todo|tbd|later|upcoming|"
    r"scheduled|pending|proposed|intended|eventually)\b|"
    r"планир|будет|позже|в будущем|предполаг|в дальнейшем)"
)

_NEGATION_MARKER = re.compile(
    r"(?:\b(?:not|no|never|none|without|nor|neither|isn't|aren't|wasn't|weren't|"
    r"hasn't|haven't|don't|doesn't|didn't|cannot|can't|unmitigated|inactive|"
    r"disabled|missing|failed)\b|(?<!\w)не(?!\w)|(?<!\w)нет(?!\w))"
)

_CLAUSE_BOUNDARY = re.compile(
    r"[,;:.!?()\[\]\n]|"
    r"\b(?:but|however|although|though|whereas|while|and|or|"
    r"но|однако|хотя|а|и|или)\b"
)

_BENIGN_NEGATION = re.compile(
    r"\b(?:not (?:affected|vulnerable|impacted|exploitable|applicable|"
    r"a risk|an issue)|no (?:impact|risk|issue|vulnerability)|"
    r"non[- ]vulnerable)\b|"
    r"не (?:затронут\w*|уязвим\w*|подвержен\w*|применим\w*|является уязвимым)"
)

_AMBIGUITY_MARKER = re.compile(
    r"(?:\b(?:maybe|possibly|perhaps|likely|probably|might|could|uncertain|"
    r"unclear|unconfirmed|potentially|apparently|seems?|may|"
    r"not (?:really|actually|exactly|necessarily))\b|"
    r"возможно|вероятно|неясно|предположительно|может быть|якобы|"
    r"не совсем|[?])"
)

_JUSTIFICATION_PATTERNS = (
    ("component_not_present", (
        re.compile(r"\bcomponent (?:is )?not present\b"),
        re.compile(r"\bpackage (?:is )?not installed\b"),
        re.compile(r"\bdependency (?:is )?not (?:present|installed)\b"),
        re.compile(r"компонент отсутств"),
        re.compile(r"пакет не установлен"),
    )),
    ("vulnerable_code_not_present", (
        re.compile(r"\bnot present\b"),
        re.compile(r"\babsent\b"),
        re.compile(r"\bremoved\b"),
        re.compile(r"\bdeleted\b"),
        re.compile(r"\bnot used\b"),
        re.compile(r"\bnot (?:in use|referenced|called|invoked)\b"),
        re.compile(r"отсутств"),
        re.compile(r"удал[её]н"),
        re.compile(r"не используется"),
    )),
    ("vulnerable_code_not_in_execute_path", (
        re.compile(r"\bnot in (?:the )?execute path\b"),
        re.compile(r"\bnot reachable\b"),
        re.compile(r"\bunreachable\b"),
        re.compile(r"\bdead code\b"),
        re.compile(r"недостиж"),
        re.compile(r"не в пути исполнения"),
        re.compile(r"мёртвый код|мертвый код"),
    )),
    ("vulnerable_code_cannot_be_controlled_by_adversary", (
        re.compile(r"\bcannot be controlled\b"),
        re.compile(r"\bnot (?:attacker[- ])?controllable\b"),
        re.compile(r"\bnot attacker[- ]controlled\b"),
        re.compile(r"не контролируется"),
        re.compile(r"недоступно злоумышленнику"),
    )),
    ("inline_mitigations_already_exist", (
        re.compile(r"\balready mitigated\b"),
        re.compile(r"\bmitigated (?:by|with|via|through)\b"),
        re.compile(r"\bmitigation(?:s)? (?:is|are) (?:in place|deployed|enforced|"
                   r"active|applied|present|implemented|effective)\b"),
        re.compile(r"\b(?:in place|deployed|enforced) mitigation\b"),
        re.compile(r"\bcompensat(?:ing|ed) (?:control|by|with)\b"),
        re.compile(r"\bprotected by (?:a |the )?(?:waf|guard|filter)\b"),
        re.compile(r"\bwaf (?:is )?(?:in place|deployed|enforced|active)\b"),
        re.compile(r"защита уже (?:действует|включена|применена)"),
        re.compile(r"компенсир"),
        re.compile(r"смягчен[оа]|уже смягч"),
        re.compile(r"блокируется waf"),
    )),
)

_OPPOSITE_PATTERNS = {
    "component_not_present": (
        re.compile(r"\b(?:component|package|dependency)\s+(?:is|are|was|were)?\s*"
                   r"(?:still\s+)?(?:present|installed|included|available)\b"),
        re.compile(r"\b(?:present|installed)\s+in\s+(?:the\s+)?"
                   r"(?:build|runtime|production|image)\b"),
        re.compile(r"компонент\s+(?:присутств|установлен|есть)"),
        re.compile(r"пакет\s+(?:присутств|установлен|есть)"),
    ),
    "vulnerable_code_not_present": (
        re.compile(r"\b(?:code|function|module|library|method|class|snippet)\s+"
                   r"(?:is|are|was|were)?\s*(?:still\s+)?"
                   r"(?:present|used|called|invoked|referenced|reachable|executed|in use)\b"),
        re.compile(r"\b(?:still|actively)\s+"
                   r"(?:present|used|called|invoked|referenced|in use)\b"),
        re.compile(r"\bin use\b"),
        re.compile(r"(?:код|функция|библиотека|модуль)\s+"
                   r"(?:присутств|используется|вызывается|исполняется)"),
        re.compile(r"(?:всё ещё|все еще|по-прежнему)\s+"
                   r"(?:используется|вызывается|присутствует)"),
    ),
    "vulnerable_code_not_in_execute_path": (
        re.compile(r"\b(?:code|function|path|it)\s+(?:is|are|was|were)?\s*(?:still\s+)?"
                   r"(?:reachable|executed|invoked|in (?:the )?execute path)\b"),
        re.compile(r"\b(?:still|actually)\s+(?:reachable|executed|invoked)\b"),
        re.compile(r"(?:код|функция)\s+(?:достижим|исполняется|вызывается)"),
        re.compile(r"(?:всё ещё|все еще|по-прежнему)\s+"
                   r"(?:достижим|исполняется|вызывается)"),
    ),
    "vulnerable_code_cannot_be_controlled_by_adversary": (
        re.compile(r"\b(?:attacker|adversary)[- ](?:controlled|controllable)\b"),
        re.compile(r"\b(?:controlled|controllable)\s+by\s+"
                   r"(?:an?\s+)?(?:attacker|adversary)\b"),
        re.compile(r"(?:контролируется|доступно|подконтрольно)\s+злоумышленнику"),
    ),
    "inline_mitigations_already_exist": (
        re.compile(r"\bnot mitigated\b|\bno mitigation\b"),
        re.compile(r"\b(?:mitigation|waf)\s+(?:is|are)?\s*not\s+"
                   r"(?:in place|deployed|enforced|active|applied|present|"
                   r"implemented|effective)\b"),
        re.compile(r"не\s+(?:смягчено|компенсир|блокируется)"),
    ),
}


def _statement_id(scan_target: str, finding_id: str) -> str:
    digest = hashlib.sha256(f"{scan_target}|{finding_id}".encode("utf-8")).hexdigest()
    return f"urn:uuid:{digest[:8]}-{digest[8:12]}-{digest[12:16]}-{digest[16:20]}-{digest[20:32]}"


def _status(finding: dict) -> str:
    if finding.get("quantum_vulnerable") and finding.get("severity") in ("critical", "high"):
        return AFFECTED
    if finding.get("severity") == "critical":
        return AFFECTED
    return UNDER_INVESTIGATION


def _dependency_statements(scan: dict, target: str) -> list[dict]:
    """Advisory matches from ``scan.json`` as ``under_investigation`` statements.

    A version match is a range match, not a verdict on this project: the scan does
    not test reachability of the vulnerable package code, so the statement claims
    neither ``affected`` nor ``not_affected`` and carries no justification.
    """
    statements = []
    for dependency in scan.get("dependencies", []):
        if not isinstance(dependency, dict):
            continue
        finding_id = str(dependency.get("id") or "").strip()
        advisory = str(dependency.get("advisory") or "").strip()
        if not finding_id or not advisory or dependency.get("source") == "git":
            continue
        name = str(dependency.get("dependency") or "").strip()
        version = str(dependency.get("version") or "").strip()
        ecosystem = str(dependency.get("ecosystem") or "").strip()
        purl = (f"pkg:{ecosystem}/{name}@{version}" if ecosystem and name and version
                else f"pkg:generic/{target}")
        notes = (f"version {name} {version} matches the advisory range; "
                 "applicability of the vulnerable code to this project is not established")
        fixed = str(dependency.get("fixed") or "").strip()
        if fixed:
            notes += f"; fixed in {fixed}"
        product = {"@id": purl, "identifiers": {"purl": purl}}
        statements.append({
            "@id": _statement_id(target, finding_id),
            "vulnerability": {"name": advisory, "@id": finding_id},
            "products": [product],
            "status": UNDER_INVESTIGATION,
            "status_notes": notes,
        })
    return statements


def build_vex(scan: dict, *, timestamp: str | None = None) -> dict:
    target = scan.get("target") or "unknown"
    manifest = scan.get("manifest") or {}
    statements = []
    for finding in scan.get("findings", []):
        status = _status(finding)
        statements.append({
            "@id": _statement_id(target, finding["id"]),
            "vulnerability": {"name": finding["algorithm"], "@id": finding["id"]},
            "products": [{"@id": target, "identifiers": {"purl": f"pkg:generic/{target}"}}],
            "status": status,
        })
    statements.extend(_dependency_statements(scan, target))
    return {
        "@context": VEX_CONTEXT,
        "@id": _statement_id(target, "document"),
        "author": "pqreadiness",
        "timestamp": timestamps.iso(timestamp),
        "version": 1,
        "tooling": {"name": "pqreadiness",
                    "version": manifest.get("scanner_version", "")},
        "statements": statements,
    }


def _clause_prefix(reason: str, position: int) -> str:
    start = 0
    for boundary in _CLAUSE_BOUNDARY.finditer(reason, 0, position):
        start = boundary.end()
    return reason[start:position]


def _match_is_asserted(reason: str, match: re.Match) -> bool:
    prefix = _BENIGN_NEGATION.sub(" ", _clause_prefix(reason, match.start()))
    return not _NEGATION_MARKER.search(prefix)


def _justification(record: dict) -> str:
    if str(record.get("reachability") or "").strip().lower() == "unreachable":
        return "vulnerable_code_not_in_execute_path"
    reason = re.sub(r"\s+", " ", str(record.get("reason") or "").strip().lower())
    if not reason or _FUTURE_MARKER.search(reason) or _AMBIGUITY_MARKER.search(reason):
        return ""
    for name, patterns in _JUSTIFICATION_PATTERNS:
        matches = [
            match
            for pattern in patterns
            for match in pattern.finditer(reason)
        ]
        if not matches:
            continue
        if not all(_match_is_asserted(reason, match) for match in matches):
            return ""
        if name == "inline_mitigations_already_exist" and _NEGATION_MARKER.search(reason):
            return ""
        if any(
            _match_is_asserted(reason, match)
            for pattern in _OPPOSITE_PATTERNS.get(name, ())
            for match in pattern.finditer(reason)
        ):
            return ""
        return name
    return ""


def statements_for_suppressed(scan: dict, suppressed_ids, records=None) -> list[dict]:
    """Suppressed findings become not_affected only with a matching justification.

    A waiver is a decision, not technical proof: when the reason does not name
    a justification and the scan has no reachability evidence, the statement
    carries an impact statement instead of a false justification.
    """
    target = scan.get("target") or "unknown"
    by_fingerprint = {
        str(item.get("fingerprint", "")): item
        for item in (records or [])
        if isinstance(item, dict)
    }
    statements = []
    for finding_id in suppressed_ids:
        record = by_fingerprint.get(str(finding_id), {})
        justification = _justification(record)
        reason = str(record.get("reason") or "").strip()
        source = str(record.get("source") or "").strip()
        if source == "baseline":
            impact = "suppressed by the scan baseline (waiver, not a technical reachability verdict)"
            if justification and str(record.get("reachability") or "").lower() == "unreachable":
                impact += "; scan evidence reports the code as unreachable"
        elif source == "policy":
            impact = f"waived by policy: {reason}" if reason else "waived by policy"
        else:
            impact = reason or "suppressed"
        vulnerability_name = str(record.get("asset_id") or finding_id)
        statement = {
            "@id": _statement_id(target, finding_id),
            "vulnerability": {"name": vulnerability_name, "@id": finding_id},
            "products": [{"@id": target}],
            "status": NOT_AFFECTED if justification else UNDER_INVESTIGATION,
        }
        if justification:
            statement["justification"] = justification
            statement["impact_statement"] = impact
        else:
            statement["status_notes"] = impact
        statements.append(statement)
    return statements


def to_json(vex: dict) -> str:
    return json.dumps(vex, indent=2, ensure_ascii=False)
