from __future__ import annotations

from . import __version__
from .models import ScanResult
from .registry import severity_rank

LEVELS = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}


def _dependency_id(finding) -> str:
    from .canonical import finding_id_for_dependency

    return finding_id_for_dependency(finding)


def build_sarif(result: ScanResult, *, target: str, dependency_findings=None) -> dict:
    from .identity import unique_ids

    rules: dict[str, dict] = {}
    results = []
    # Same numbering as canonical.scan.json: over result.findings, in order,
    # so a repeated fingerprint is "<id>-2" in both and SARIF never carries
    # two results with one partialFingerprints value.
    records = result.findings
    numbered = list(zip(records, unique_ids([record.id for record in records])))
    for record, finding_id in numbered:
        asset = getattr(record, "legacy_asset", None)
        if asset is None:
            severity = record.severity
            rule_id = f"PQ-{record.rule_id.replace(' ', '-').upper()}"
            if rule_id not in rules:
                rules[rule_id] = {
                    "id": rule_id,
                    "name": record.title,
                    "shortDescription": {"text": record.title},
                    "fullDescription": {"text": record.impact or record.title},
                    "help": {"text": record.remediation, "markdown": ""},
                    "defaultConfiguration": {"level": LEVELS.get(severity, "note")},
                    "properties": {
                        "severity": severity,
                        "quantumVulnerable": False,
                        "deprecated": False,
                    },
                }
            physical_location: dict = {"artifactLocation": {"uri": record.file}}
            if record.line_start:
                physical_location["region"] = {"startLine": record.line_start}
            results.append({
                "ruleId": rule_id,
                "level": LEVELS.get(severity, "note"),
                "message": {"text": f"{record.title} on {record.surface} surface: "
                                    f"{record.evidence or record.file}"},
                "locations": [{"physicalLocation": physical_location}],
                "partialFingerprints": {"pqreadinessFinding": finding_id},
                "properties": {"finding_id": finding_id,
                               "surface": record.surface,
                               "replacement": record.remediation,
                               "severity": severity,
                               "reachability": record.reachability,
                               "reach_entry": record.data_flow.entry,
                               "tainted": record.data_flow.tainted},
            })
            continue
        info = asset.algorithm
        rule_id = f"PQ-{info.key.replace(' ', '-').upper()}"
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": info.label,
                "shortDescription": {"text": f"{info.label} ({info.family})"},
                "fullDescription": {"text": info.note or f"Replace with {info.replacement}"},
                "help": {"text": f"Recommended replacement: {info.replacement}", "markdown": ""},
                "defaultConfiguration": {"level": LEVELS.get(info.severity, "note")},
                "properties": {
                    "severity": info.severity,
                    "quantumVulnerable": info.quantum_vulnerable,
                    "deprecated": info.deprecated,
                },
            }
        physical_location: dict = {"artifactLocation": {"uri": asset.location}}
        if asset.line:
            physical_location["region"] = {"startLine": asset.line}
        results.append({
            "ruleId": rule_id,
            "level": LEVELS.get(info.severity, "note"),
            "message": {"text": f"{info.label} on {asset.surface} surface: {asset.evidence or asset.location}"},
            "locations": [{"physicalLocation": physical_location}],
            "partialFingerprints": {"pqreadinessFinding": finding_id},
            "properties": {"finding_id": finding_id,
                           "surface": asset.surface, "replacement": info.replacement,
                           "severity": info.severity,
                           "reachability": getattr(asset, "reachability", ""),
                           "reach_entry": getattr(asset, "reach_entry", ""),
                           "tainted": getattr(asset, "tainted", False)},
        })

    dependency_findings = list(dependency_findings or [])
    dependency_ids = unique_ids([_dependency_id(finding) for finding in dependency_findings])
    for finding, dependency_id in zip(dependency_findings, dependency_ids):
        rule_id = f"PQ-DEP-{finding.ref_id}"
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": finding.ref_id,
                "shortDescription": {
                    "text": f"{finding.dependency} {finding.version} is in range for {finding.ref_id}"},
                "fullDescription": {"text": finding.title or finding.ref_id},
                "help": {"text": f"Upgrade or pin {finding.dependency}. {finding.url}",
                         "markdown": ""},
                "defaultConfiguration": {"level": finding.level},
                "properties": {
                    "severity": finding.severity,
                    "cvss": finding.cvss,
                    "kev": finding.kev,
                    "tags": ["dependency", "cryptography"],
                },
            }
        where: dict = {"artifactLocation": {"uri": finding.location}}
        if finding.line:
            where["region"] = {"startLine": finding.line}
        message = (f"{finding.label} is affected by {finding.ref_id}"
                   + (f" (CVSS {finding.cvss:g})" if finding.cvss else "")
                   + (": " + finding.title if finding.title else ""))
        results.append({
            "ruleId": rule_id,
            "level": finding.level,
            "message": {"text": message},
            "locations": [{"physicalLocation": where}],
            "properties": {"dependency": finding.dependency, "version": finding.version,
                           "ecosystem": finding.ecosystem, "cvss": finding.cvss,
                           "kev": finding.kev, "url": finding.url,
                           "scope": getattr(finding, "scope", "runtime"),
                           "security-severity": f"{finding.cvss:g}" if finding.cvss else ""},
            "partialFingerprints": {"pqreadinessDependency": dependency_id},
        })

    run: dict = {
        "tool": {"driver": {
            "name": "pqreadiness",
            "version": __version__,
            "informationUri": "https://github.com/pqreadiness/pqreadiness",
            "rules": sorted(rules.values(), key=lambda rule: rule["id"]),
        }},
        "automationDetails": {"id": f"pqreadiness/{target}"},
        "results": results,
    }
    if result.manifest:
        run["properties"] = {"pqreadiness": result.manifest}
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [run],
    }


def sarif_has_errors(sarif: dict) -> bool:
    return any(result["level"] == "error" for result in sarif["runs"][0]["results"])


def sorted_assets(result: ScanResult):
    return sorted(
        result.assets,
        key=lambda asset: (-severity_rank(asset.algorithm.severity),
                           asset.surface, asset.location, asset.line or 0),
    )
