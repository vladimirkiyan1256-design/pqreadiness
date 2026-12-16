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

_JUSTIFICATION_KEYWORDS = (
    ("component_not_present", ("component not present", "package not installed",
                               "компонент отсутств", "пакет не установлен")),
    ("vulnerable_code_not_present", ("not present", "absent", "removed", "not used",
                                     "отсутств", "удалён", "удален", "не используется")),
    ("vulnerable_code_not_in_execute_path", (
        "not in execute path", "not reachable", "unreachable", "dead code",
        "недостиж", "не в пути исполнения", "мёртвый код", "мертвый код")),
    ("vulnerable_code_cannot_be_controlled_by_adversary", (
        "cannot be controlled", "not attacker", "не контролируется",
        "недоступно злоумышленнику")),
    ("inline_mitigations_already_exist", (
        "mitigat", "waf", "guard", "компенсир", "фильтр", "защита уже")),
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
    reason = str(record.get("reason") or "").strip().lower()
    if not reason:
        return ""
    for name, keywords in _JUSTIFICATION_KEYWORDS:
        if any(keyword in reason for keyword in keywords):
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
