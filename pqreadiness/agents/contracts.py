from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class ScanPlan:
    paths: tuple[str, ...]
    endpoints: tuple[tuple[str, int], ...]
    notes: tuple[str, ...] = ()
    profile: str = "enterprise"


@dataclass(frozen=True)
class Finding:
    algorithm: str
    severity: str
    surface: str
    location: str
    line: int | None
    replacement: str
    quantum_vulnerable: bool
    deprecated: bool
    evidence: str = ""

    @property
    def key(self) -> str:
        return f"{self.algorithm}|{self.location}|{self.line}|{self.surface}"


@dataclass(frozen=True)
class FindingSet:
    findings: tuple[Finding, ...]
    scanned_files: int
    scanned_endpoints: int
    errors: tuple[str, ...] = ()


@dataclass(frozen=True)
class RiskAssessment:
    score: float
    grade: str
    counts: dict[str, int]
    quantum_vulnerable: int
    deprecated: int
    top: tuple[Finding, ...]
    pq_score: float = 100.0
    pq_grade: str = "A"


@dataclass(frozen=True)
class MigrationStepRecord:
    wave: int
    title: str
    rationale: str
    actions: tuple[str, ...]


@dataclass(frozen=True)
class MigrationPlan:
    steps: tuple[MigrationStepRecord, ...]


@dataclass(frozen=True)
class Review:
    issues: tuple[str, ...]

    @property
    def ok(self) -> bool:
        return not self.issues


@dataclass(frozen=True)
class Verification:
    passed: bool
    checks: tuple[tuple[str, bool, str], ...]


@dataclass
class TraceEvent:
    agent: str
    action: str
    status: str
    detail: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {"agent": self.agent, "action": self.action, "status": self.status, "detail": self.detail}


@dataclass
class PipelineResult:
    plan: ScanPlan
    findings: FindingSet
    risk: RiskAssessment
    migration: MigrationPlan
    review: Review
    verification: Verification
    artifacts: dict[str, str] = field(default_factory=dict)
    trace: list[TraceEvent] = field(default_factory=list)
    explanation_errors: tuple[str, ...] = ()
    recall: Any = None
    history: dict[str, tuple[str, ...]] = field(default_factory=dict)
