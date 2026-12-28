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
from .context import risk_text, usage_context

SCAN_SCHEMA = "pqreadiness-scan/1"


def _asset(record) -> dict:
    """Present one Finding; the legacy keys come from the record itself."""
    if hasattr(record, "to_dict"):
        data = record.to_dict()
    else:
        data = dict(record)
        record = None
    asset = getattr(record, "legacy_asset", None) if record is not None else None
    if asset is not None:
        info = asset.algorithm
        extras = {
            "asset_id": asset.asset_id,
            "family": info.family,
            "primitive": info.primitive,
            "parameter": info.parameter or "",
            "quantum_vulnerable": info.quantum_vulnerable,
            "deprecated": info.deprecated,
            "redesign": info.redesign,
            "replacement": info.replacement,
            "vendored": bool(asset.vendored),
            "usage_context": usage_context(asset),
            "risk": risk_text(asset),
        }
    else:
        extras = {
            "asset_id": data["id"],
            "family": "",
            "primitive": "",
            "parameter": "",
            "quantum_vulnerable": False,
            "deprecated": False,
            "redesign": False,
            "replacement": data["remediation"],
            "vendored": False,
            "usage_context": "",
            "risk": data["impact"],
        }
    flow = data["data_flow"]
    return {
        "id": data["id"],
        "asset_id": extras["asset_id"],
        "algorithm": data["algorithm"],
        "family": extras["family"],
        "primitive": extras["primitive"],
        "parameter": extras["parameter"],
        "surface": data["surface"],
        "location": data["file"],
        "line": data["line_start"],
        "category": data["category"],
        "usage_context": extras["usage_context"],
        "risk": extras["risk"],
        "severity": data["severity"],
        "quantum_vulnerable": extras["quantum_vulnerable"],
        "deprecated": extras["deprecated"],
        "redesign": extras["redesign"],
        "replacement": extras["replacement"],
        "vendored": extras["vendored"],
        "reachability": data["reachability"],
        "reach_entry": flow["entry"],
        "tainted": flow["tainted"],
        "snippet": data["evidence"].splitlines()[0][:120] if data["evidence"] else "",
        # The §2.2 record, kept whole so a consumer reads one model and not
        # this presentation of it; the keys around it stay for compatibility.
        "finding": data,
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
    """Two identical call sites share a fingerprint; the report keeps both distinct.

    The numbered id is written to the nested §2.2 record as well, so
    ``entry["id"] == entry["finding"]["id"]`` holds for every entry.
    """
    from .identity import unique_ids

    for entry, uid in zip(entries, unique_ids([entry["id"] for entry in entries])):
        if uid == entry["id"]:
            continue
        entry["duplicate_of"] = entry["id"]
        entry["id"] = uid
        record = entry.get("finding")
        if isinstance(record, dict) and "id" in record:
            record["id"] = uid
    return entries


def risk_dimension_scores(report) -> dict[str, dict]:
    """The three risk questions as separate numbers, from the existing penalties.

    Not a second scoring system: each value is ``100 - penalty`` for one axis of
    ``ScoreReport``.  ``report.score`` stays 100 minus the implementation and
    dependency penalties together; ``pq_score`` never includes dependencies.
    """
    from .score import grade_for

    implementation = round(max(0.0, 100.0 - report.risk_penalties), 1)
    dependency = round(max(0.0, 100.0 - report.dependency_penalties), 1)
    return {
        "implementation_security": {
            "score": implementation,
            "grade": grade_for(implementation),
            "penalty": report.risk_penalties,
        },
        "dependency_security": {
            "score": dependency,
            "grade": grade_for(dependency),
            "penalty": report.dependency_penalties,
        },
        "pq_readiness": {
            "score": report.pq_score,
            "grade": report.pq_grade,
            "penalty": report.pq_penalties,
        },
    }


def _risk_dimensions(report, findings: list[dict], deps: list[dict]) -> dict[str, dict]:
    values = risk_dimension_scores(report)
    implementation_findings = sum(
        1 for finding in findings
        if not finding.get("vendored")
        and (finding.get("deprecated") or not finding.get("quantum_vulnerable"))
    )
    values["implementation_security"].update({
        "findings": implementation_findings,
        "limitations": "только находки в собственном коде; уязвимости зависимостей и "
                       "постквантовая готовность считаются отдельно",
    })
    values["dependency_security"].update({
        "findings": report.dependency_total,
        "rows": len(deps),
        "by_severity": dict(report.dependency_counts),
        "kev": report.dependency_kev,
        "dev": report.dependency_dev,
        "git_unverified": report.dependency_unverified,
        "limitations": "только совпадение версии с диапазоном базы уязвимостей; "
                       "достижимость уязвимого кода и эксплуатируемость не проверялись; "
                       "git-форки не сравниваются",
    })
    values["pq_readiness"].update({
        "findings": report.quantum_vulnerable,
        "limitations": "постквантовая готовность собственного кода; уязвимости "
                       "зависимостей на эту оценку не влияют",
    })
    return values


def _scope(result: ScanResult, report) -> dict:
    from . import freshness

    return freshness.for_report(result, report)


def canonical_scan(result: ScanResult, report, *, target: str = "",
                   dependency_findings=None, cards=None,
                   sections=None) -> dict[str, Any]:
    findings = _unique([_asset(record) for record in result.findings])
    deps = _unique([_dependency(finding) for finding in (dependency_findings or [])])
    document = {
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
            "dimensions": _risk_dimensions(report, findings, deps),
        },
        "findings": findings,
        "semantic": dict(getattr(result, "semantic", {}) or {}),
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
    if cards is not None:
        from . import reporting

        document["reporting_schema"] = reporting.SCHEMA
        document["vulnerability_cards"] = reporting.export_cards(cards)
        document["report_sections"] = list(sections or ())
    return document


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
