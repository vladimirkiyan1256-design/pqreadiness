"""Version findings: a dependency version inside a CVE range, as a first-class finding.

The report already showed these in prose; SARIF and the CI gate need them as
findings with a rule id, a CVSS score and a file/line the code host can point at.
"""
from __future__ import annotations

from dataclasses import dataclass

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


def collect(result, dataset) -> list[VersionFinding]:
    """Every dependency whose version falls inside a stated range in the dataset."""
    from .bankdata import BankDataset

    dependencies = getattr(result, "dependencies", []) or []
    if not dataset or not dependencies:
        return []
    bank = BankDataset.open(dataset)
    findings: list[VersionFinding] = []
    for dep, ref in bank.version_findings(dependencies):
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
    return findings
