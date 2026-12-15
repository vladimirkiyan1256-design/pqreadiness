"""The canonical machine-readable scan document.

``scan.json`` is the one document every other format is derived from: the
Markdown and HTML reports, SARIF and CBOM are presentations of the same
findings.  Its shape is versioned (``SCAN_SCHEMA``) and its counters are the
authority a consistency test compares the other formats against.
"""
from __future__ import annotations

import re
from typing import Any

from .models import ScanResult
from .context import category, risk_text, usage_context
from .finding import finding as finding_record

SCAN_SCHEMA = "pqreadiness-scan/1"


def _asset(asset, record=None) -> dict:
    info = asset.algorithm
    if record is None:
        record = finding_record(asset)
    elif hasattr(record, "to_dict"):
        record = record.to_dict()
    return {
        "id": asset.id,
        "asset_id": asset.asset_id,
        "algorithm": info.label,
        "family": info.family,
        "primitive": info.primitive,
        "parameter": info.parameter or "",
        "surface": asset.surface,
        "location": asset.location,
        "line": asset.line,
        "category": category(asset),
        "usage_context": usage_context(asset),
        "risk": risk_text(asset),
        "severity": info.severity,
        "quantum_vulnerable": info.quantum_vulnerable,
        "deprecated": info.deprecated,
        "redesign": info.redesign,
        "replacement": info.replacement,
        "vendored": asset.vendored,
        "reachability": asset.reachability,
        "reach_entry": asset.reach_entry,
        "tainted": asset.tainted,
        "snippet": asset.evidence.splitlines()[0][:120] if asset.evidence else "",
        # The §2.2 record, kept whole so a consumer reads one model and not
        # this presentation of it; the keys around it stay for compatibility.
        "finding": record,
    }


def _dependency(finding) -> dict:
    if isinstance(finding, str):
        return {"id": finding_id_for_dependency(finding), "dependency": finding,
                "version": "", "ecosystem": "", "advisory": "", "severity": "info",
                "cvss": None, "kev": False, "scope": "", "exact": False, "fixed": "",
                "source": "", "location": "", "line": None, "url": ""}
    return {
        "id": finding_id_for_dependency(finding),
        "dependency": finding.dependency,
        "version": finding.version,
        "ecosystem": finding.ecosystem,
        "advisory": finding.ref_id,
        "severity": finding.severity,
        "cvss": finding.cvss,
        "kev": finding.kev,
        "scope": finding.scope,
        "exact": finding.exact,
        "fixed": finding.fixed,
        "source": finding.source,
        "location": finding.location,
        "line": finding.line,
        "url": finding.url,
        "pinned": _pinned(finding),
    }


def _pinned(finding) -> bool:
    """A git dependency pinned to a full commit cannot silently change under us."""
    if isinstance(finding, str):
        return False
    url = getattr(finding, "url", "") or ""
    version = getattr(finding, "version", "") or ""
    if "rev=" in url or "#" in url:
        tail = url.rsplit("#", 1)[-1] if "#" in url else ""
        candidate = version or tail
        return bool(PINNED.fullmatch(candidate or ""))
    return False


PINNED = re.compile(r"[0-9a-f]{40}")


def finding_id_for_dependency(finding) -> str:
    from .identity import finding_id

    if isinstance(finding, str):
        return finding_id(surface="dependency", location=finding, algorithm=finding)
    return finding_id(
        surface="dependency",
        location=finding.location or finding.dependency,
        algorithm=finding.ref_id,
        parameter=f"{finding.dependency}@{finding.version}",
    )


def _unique(entries: list[dict]) -> list[dict]:
    """Two identical call sites share a fingerprint; the report keeps both distinct."""
    seen: dict[str, int] = {}
    for entry in entries:
        base = entry["id"]
        seen[base] = seen.get(base, 0) + 1
        if seen[base] > 1:
            entry["id"] = f"{base}-{seen[base]}"
            entry["duplicate_of"] = base
    return entries


def _scope(result: ScanResult, report) -> dict:
    from . import freshness

    return freshness.for_report(result, report)


def canonical_scan(result: ScanResult, report, *, target: str = "",
                   dependency_findings=None) -> dict[str, Any]:
    findings = _unique([
        _asset(asset, record)
        for asset, record in zip(result.assets, result.findings)
    ])
    deps = _unique([_dependency(finding) for finding in (dependency_findings or [])])
    return {
        "schema": SCAN_SCHEMA,
        "target": target,
        "manifest": result.manifest,
        "summary": {
            "score": report.score,
            "grade": report.grade,
            "grade_cap": report.grade_cap,
            "grade_cap_reason": report.grade_cap_reason,
            "pq_score": report.pq_score,
            "pq_grade": report.pq_grade,
            "counts": dict(report.counts),
            "by_surface": dict(report.by_surface),
            "quantum_vulnerable": report.quantum_vulnerable,
            "deprecated": report.deprecated,
            "vendored": report.vendored,
            "findings": len(findings),
            "dependencies": len(deps),
            "dependency_counts": dict(report.dependency_counts),
            "suppressed": result.suppressed,
            "duplicates": result.duplicates,
            "scanned_files": result.scanned_files,
            "scanned_endpoints": result.scanned_endpoints,
            "excluded": result.excluded,
            "errors": len(result.errors),
            "warnings": len(result.warnings),
        },
        "findings": findings,
        "dependencies": deps,
        "scope": _scope(result, report),
        "advisories": {
            "unique": len({dep["advisory"] for dep in deps if dep["advisory"]}),
            "occurrences": sum(1 for dep in deps if dep["advisory"]),
            "packages": len({dep["dependency"] for dep in deps}),
        },
        "errors": list(result.errors),
        "warnings": list(result.warnings),
    }


def summary_lines(scan: dict) -> dict[str, int]:
    """The counters that must agree across report.md, report.html, SARIF and CBOM."""
    summary = scan["summary"]
    return {
        "findings": summary["findings"],
        "critical": summary["counts"].get("critical", 0),
        "high": summary["counts"].get("high", 0),
        "quantum_vulnerable": summary["quantum_vulnerable"],
        "dependencies": summary["dependencies"],
        "suppressed": summary["suppressed"],
        "errors": summary["errors"],
    }
