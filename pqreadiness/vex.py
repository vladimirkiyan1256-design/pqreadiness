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


def _statement_id(scan_target: str, finding_id: str) -> str:
    digest = hashlib.sha256(f"{scan_target}|{finding_id}".encode("utf-8")).hexdigest()
    return f"urn:uuid:{digest[:8]}-{digest[8:12]}-{digest[12:16]}-{digest[16:20]}-{digest[20:32]}"


def _status(finding: dict) -> str:
    if finding.get("quantum_vulnerable") and finding.get("severity") in ("critical", "high"):
        return AFFECTED
    if finding.get("severity") == "critical":
        return AFFECTED
    return UNDER_INVESTIGATION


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


def _justification(record: dict) -> str:
    if str(record.get("reachability") or "").strip().lower() == "unreachable":
        return "vulnerable_code_not_in_execute_path"
    reason = re.sub(r"\s+", " ", str(record.get("reason") or "").strip().lower())
    if not reason or _FUTURE_MARKER.search(reason):
        return ""
    for name, patterns in _JUSTIFICATION_PATTERNS:
        if not any(pattern.search(reason) for pattern in patterns):
            continue
        if name == "inline_mitigations_already_exist" and _NEGATION_MARKER.search(reason):
            continue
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
