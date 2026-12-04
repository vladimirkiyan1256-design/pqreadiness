"""Version findings: a dependency version inside a CVE range, as a first-class finding.

The report already showed these in prose; SARIF and the CI gate need them as
findings with a rule id, a CVSS score and a file/line the code host can point at.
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


def collect(result, dataset=None, *, offline: bool = True) -> DependencyCheck:
    """Every dependency whose version falls inside a stated range.

    With a dataset, ranges come from it; without one, from the snapshot shipped
    in the package, so the CI gate matches versions with no network and no
    dataset checkout. ``checked`` says whether a comparison actually happened.
    """
    from . import snapshot
    from .bankdata import BankDataset, match_versions

    dependencies = getattr(result, "dependencies", []) or []
    if not dependencies:
        return DependencyCheck(source="none")
    if dataset:
        pairs = BankDataset.open(dataset).version_findings(dependencies)
        source = "dataset"
    elif offline and snapshot.available():
        pairs = match_versions(snapshot.load(), dependencies)
        source = "snapshot"
    else:
        return DependencyCheck(checked=False, source="none")

    findings: list[VersionFinding] = []
    for dep, ref in pairs:
        findings.append(VersionFinding(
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
        ))
    return DependencyCheck(findings=findings, checked=True, source=source)
