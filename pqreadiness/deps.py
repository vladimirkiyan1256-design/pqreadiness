"""Version findings: a dependency version inside a CVE or advisory range.

The report already showed these in prose; SARIF and the CI gate need them as
findings with a rule id, a CVSS score and a file/line the code host can point at.

Two bases answer the question. NVD/CVE ranges (dataset or the offline snapshot)
cover C libraries; the OSV extract covers package ecosystems, where NVD has
almost nothing.
"""
from __future__ import annotations

from dataclasses import dataclass, field

LEVELS = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}


@dataclass(frozen=True)
class VersionFinding:
    ref_id: str
    dependency: str
    version: str
    ecosystem: str
    location: str
    line: int | None
    severity: str
    cvss: float | None
    kev: bool
    title: str
    url: str
    exact: bool = True
    fixed: str = ""
    source: str = ""
    scope: str = "runtime"

    @property
    def scope_label(self) -> str:
        return {"dev": "dev", "build": "build", "lock": "lock"}.get(self.scope, "")

    @property
    def level(self) -> str:
        return LEVELS.get(self.severity, "warning")

    @property
    def label(self) -> str:
        bound = "" if self.exact else "≥ "
        return f"{self.dependency} {bound}{self.version}"


@dataclass
class DependencyCheck:
    findings: list[VersionFinding] = field(default_factory=list)
    checked: bool = False
    source: str = "none"
    base: dict = field(default_factory=dict)


def collect(result, dataset=None, *, offline: bool = True,
            snapshot_path=None) -> DependencyCheck:
    """Every dependency whose version falls inside a stated range.

    With a dataset, C-library ranges come from it; without one, from the
    snapshot shipped in the package. Package ecosystems are matched against the
    shipped OSV extract. ``checked`` says whether a comparison actually
    happened, and ``base`` says which slice of which base it was.
    """
    from . import ecosystems, snapshot
    from .bankdata import BankDataset, match_versions

    dependencies = getattr(result, "dependencies", []) or []
    if not dependencies:
        return DependencyCheck(source="none")

    pairs: list[tuple] = []
    source = "none"
    checked = False
    if dataset:
        pairs = BankDataset.open(dataset).version_findings(dependencies)
        source, checked = "dataset", True
    elif offline and snapshot.available(snapshot_path):
        pairs = match_versions(snapshot.load(snapshot_path), dependencies)
        source, checked = "snapshot", True

    findings = [_finding(dep, ref) for dep, ref in pairs]

    base = ecosystems.describe() if offline else {}
    compares = [dep for dep in dependencies if ecosystems.available(dep.ecosystem)]
    if compares:
        checked = True
        source = "osv" if source == "none" else f"{source}+osv"
        findings += [_advisory_finding(dep, advisory)
                     for dep, advisory in ecosystems.findings(dependencies)]

    seen: set[tuple] = set()
    unique: list[VersionFinding] = []
    for finding in findings:
        key = (finding.ref_id, finding.dependency, finding.version, finding.location)
        if key in seen:
            continue
        seen.add(key)
        unique.append(finding)
    unique.sort(key=lambda item: (item.location, -(item.cvss or 0), item.ref_id))
    return DependencyCheck(findings=unique, checked=checked, source=source, base=base)


def describe_base(check: DependencyCheck | None) -> str:
    """Name the bases and their slice, so "no vulnerable versions" is readable.

    A zero against one shipped slice means "not in this base"; the label makes
    that explicit in the summary instead of leaving it ambiguous.
    """
    if check is None or not check.checked:
        return ""
    parts = []
    if check.source.startswith("dataset"):
        parts.append("датасет CVE")
    elif "snapshot" in check.source:
        from . import snapshot

        count = snapshot.describe().get("count", 0)
        parts.append(f"снимок CVE: {count} записей")
    if check.base:
        from . import ecosystems

        records = sum(meta.get("count", 0) for meta in check.base.values())
        parts.append(f"OSV, срез {ecosystems.slice_date() or 'без даты'}: "
                     f"{len(check.base)} экосистем, {records} записей")
    return "; ".join(parts)


def _finding(dep, ref) -> VersionFinding:
    return VersionFinding(
        ref_id=ref.id,
        dependency=dep.name,
        version=dep.version,
        ecosystem=dep.ecosystem,
        location=dep.location,
        line=dep.line,
        severity=ref.severity or "medium",
        cvss=ref.score,
        kev=ref.kev,
        title=ref.title,
        url=ref.url,
        exact=getattr(dep, "exact", True),
        source="cve",
        scope=getattr(dep, "scope", "runtime"),
    )


def _advisory_finding(dep, advisory) -> VersionFinding:
    return VersionFinding(
        ref_id=advisory.id,
        dependency=dep.name,
        version=dep.version,
        ecosystem=dep.ecosystem,
        location=dep.location,
        line=dep.line,
        severity=advisory.severity or "medium",
        cvss=advisory.cvss,
        kev=False,
        title=advisory.summary,
        url=advisory.url,
        exact=getattr(dep, "exact", True),
        fixed=advisory.fix_for(dep.version),
        source="osv",
        scope=getattr(dep, "scope", "runtime"),
    )
