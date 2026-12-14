"""OpenVEX statements derived from a scan.

A VEX document answers one question per product and vulnerability: affected,
not affected, fixed or under investigation.  Emitting it from the same
canonical scan keeps the answer consistent with the report: suppressed findings
become ``not_affected`` (with the suppression as the justification), quantum
exposures of critical or high severity become ``affected``, everything else is
``under_investigation`` until someone decides.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone

VEX_CONTEXT = "https://openvex.dev/ns/v0.2.0"

AFFECTED = "affected"
NOT_AFFECTED = "not_affected"
UNDER_INVESTIGATION = "under_investigation"


def _statement_id(scan_target: str, finding_id: str) -> str:
    digest = hashlib.sha256(f"{scan_target}|{finding_id}".encode("utf-8")).hexdigest()
    return f"urn:uuid:{digest[:8]}-{digest[8:12]}-{digest[12:16]}-{digest[16:20]}-{digest[20:32]}"


def _status(finding: dict) -> str:
    if finding.get("quantum_vulnerable") and finding.get("severity") in ("critical", "high"):
        return AFFECTED
    if finding.get("severity") == "critical":
        return AFFECTED
    return UNDER_INVESTIGATION


def build_vex(scan: dict) -> dict:
    target = scan.get("target") or "unknown"
    manifest = scan.get("manifest") or {}
    statements = []
    for finding in scan.get("findings", []):
        status = _status(finding)
        statement = {
            "@id": _statement_id(target, finding["id"]),
            "vulnerability": {"name": finding["algorithm"], "@id": finding["id"]},
            "products": [{"@id": target, "identifiers": {"purl": f"pkg:generic/{target}"}}],
            "status": status,
        }
        if status == NOT_AFFECTED:
            statement["justification"] = "vulnerable_code_not_in_execute_path"
        statements.append(statement)
    return {
        "@context": VEX_CONTEXT,
        "@id": _statement_id(target, "document"),
        "author": "pqreadiness",
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "version": 1,
        "tooling": {"name": "pqreadiness",
                    "version": manifest.get("scanner_version", "")},
        "statements": statements,
    }


def statements_for_suppressed(scan: dict, suppressed_ids) -> list[dict]:
    """Suppressed findings are declared not affected, with the waiver as the reason."""
    target = scan.get("target") or "unknown"
    return [{
        "@id": _statement_id(target, finding_id),
        "vulnerability": {"name": finding_id, "@id": finding_id},
        "products": [{"@id": target}],
        "status": NOT_AFFECTED,
        "justification": "vulnerable_code_not_in_execute_path",
        "impact_statement": "suppressed by the scan baseline",
    } for finding_id in suppressed_ids]


def to_json(vex: dict) -> str:
    return json.dumps(vex, indent=2, ensure_ascii=False)
