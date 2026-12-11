"""Что изменилось с прошлого скана: новые находки, исправленные, оценки.

Снимок (`snapshot.json`) пишется рядом с отчётом; следующий запуск с
`--compare <каталог прошлого скана>` показывает разницу и может валить сборку,
если появилась новая находка заданной серьёзности.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from .waivers import fingerprint

SNAPSHOT_VERSION = 1
SNAPSHOT_NAME = "snapshot.json"
SEVERITY_ORDER = ("critical", "high", "medium", "low")
GRADE_ORDER = "FDCBA"  # индекс: чем больше, тем лучше


def _rank(severity: str) -> int:
    try:
        return SEVERITY_ORDER.index(severity)
    except ValueError:
        return len(SEVERITY_ORDER)


def dependency_key(finding) -> str:
    """A fix that bumps the version is a different finding on purpose."""
    return f"{finding.ref_id}|{finding.dependency}|{finding.version}"


@dataclass
class Snapshot:
    findings: dict[str, dict] = field(default_factory=dict)
    dependencies: dict[str, dict] = field(default_factory=dict)
    grade: str = ""
    score: float = 0.0
    pq_grade: str = ""
    pq_score: float = 0.0
    profile: str = ""
    # None = the profile does not ask the question; the key is left out of the snapshot.
    zk_pq_grade: str | None = None
    zk_pq_score: float | None = None
    zk_curve_count: int = 0
    migration_score: float | None = None
    created: str = ""
    target: str = ""

    def to_json(self) -> dict:
        payload = {
            "version": SNAPSHOT_VERSION,
            "created": self.created,
            "target": self.target,
            "grade": self.grade,
            "score": self.score,
            "pq_grade": self.pq_grade,
            "pq_score": self.pq_score,
            "profile": self.profile,
            "zk_curve_count": self.zk_curve_count,
            "findings": self.findings,
            "dependencies": self.dependencies,
        }
        for key in ("zk_pq_grade", "zk_pq_score", "migration_score"):
            value = getattr(self, key)
            if value is not None:
                payload[key] = value
        return payload

    @classmethod
    def from_json(cls, payload: dict) -> "Snapshot":
        if payload.get("version") != SNAPSHOT_VERSION:
            raise ValueError(f"unsupported snapshot version: {payload.get('version')}")
        zk_score = payload.get("zk_pq_score")
        migration = payload.get("migration_score")
        return cls(
            findings=dict(payload.get("findings") or {}),
            dependencies=dict(payload.get("dependencies") or {}),
            grade=payload.get("grade", ""),
            score=float(payload.get("score") or 0.0),
            pq_grade=payload.get("pq_grade", ""),
            pq_score=float(payload.get("pq_score") or 0.0),
            profile=payload.get("profile", ""),
            zk_pq_grade=payload.get("zk_pq_grade"),
            zk_pq_score=None if zk_score is None else float(zk_score),
            zk_curve_count=int(payload.get("zk_curve_count") or 0),
            migration_score=None if migration is None else float(migration),
            created=payload.get("created", ""),
            target=payload.get("target", ""),
        )

    def write(self, path: Path) -> Path:
        path.write_text(json.dumps(self.to_json(), indent=2, ensure_ascii=False),
                        encoding="utf-8")
        return path


def snapshot_path(path: str | Path) -> Path:
    """Accept either the artifact itself or the directory it lives in."""
    candidate = Path(path)
    if candidate.is_dir():
        return candidate / SNAPSHOT_NAME
    return candidate


def load(path: str | Path) -> Snapshot:
    payload = json.loads(snapshot_path(path).read_text(encoding="utf-8"))
    return Snapshot.from_json(payload)


def build(result, report, dep_findings=(), *, created: str = "", target: str = "") -> Snapshot:
    # fingerprint() is coarse on purpose (waivers survive line shifts); a diff
    # needs each occurrence, so identical algorithm+file pairs get an index.
    grouped: dict[str, list] = {}
    for asset in result.assets:
        grouped.setdefault(fingerprint(asset), []).append(asset)
    findings = {}
    for base, assets in grouped.items():
        assets.sort(key=lambda a: (a.line or 0, a.evidence or ""))
        for index, asset in enumerate(assets):
            key = f"{base}#{index}"
            findings[key] = {
                "algorithm": asset.algorithm.label,
                "surface": asset.surface,
                "location": asset.location,
                "line": asset.line,
                "severity": asset.algorithm.severity,
            }
    dependencies = {}
    for finding in dep_findings:
        dependencies[dependency_key(finding)] = {
            "id": finding.ref_id,
            "package": finding.dependency,
            "version": finding.version,
            "severity": finding.severity,
            "cvss": finding.cvss,
            "kev": finding.kev,
            "location": finding.location,
        }
    return Snapshot(findings=findings, dependencies=dependencies,
                    grade=report.grade, score=report.score,
                    pq_grade=report.pq_grade, pq_score=report.pq_score,
                    profile=report.profile, zk_pq_grade=report.zk_pq_grade,
                    zk_pq_score=report.zk_pq_score, zk_curve_count=report.zk_curve_count,
                    migration_score=report.migration_score,
                    created=created, target=target)


@dataclass
class Changes:
    created_before: str = ""
    new: list[dict] = field(default_factory=list)
    fixed: list[dict] = field(default_factory=list)
    new_dependencies: list[dict] = field(default_factory=list)
    fixed_dependencies: list[dict] = field(default_factory=list)
    grade_before: str = ""
    grade_after: str = ""
    score_before: float = 0.0
    score_after: float = 0.0
    pq_grade_before: str = ""
    pq_grade_after: str = ""

    @property
    def worst_new(self) -> str | None:
        """Самая серьёзная новая находка, включая уязвимые зависимости."""
        levels = [item.get("severity", "") for item in self.new]
        levels += [item.get("severity", "") for item in self.new_dependencies]
        levels = [level for level in levels if level]
        return min(levels, key=_rank) if levels else None

    @property
    def count(self) -> int:
        return len(self.new) + len(self.new_dependencies)

    @property
    def empty(self) -> bool:
        return not (self.new or self.fixed or self.new_dependencies or self.fixed_dependencies)

    @property
    def grade_moved(self) -> bool:
        return bool(self.grade_before and self.grade_after
                    and (self.grade_before != self.grade_after
                         or self.score_before != self.score_after))

    def severity_counts(self, items) -> dict[str, int]:
        counts: dict[str, int] = {}
        for item in items:
            severity = item.get("severity") or "?"
            counts[severity] = counts.get(severity, 0) + 1
        return counts

    def to_json(self) -> dict:
        return {
            "previous": self.created_before,
            "new": self.new,
            "fixed": self.fixed,
            "new_dependencies": self.new_dependencies,
            "fixed_dependencies": self.fixed_dependencies,
            "grade_before": self.grade_before,
            "grade_after": self.grade_after,
            "score_before": self.score_before,
            "score_after": self.score_after,
            "pq_grade_before": self.pq_grade_before,
            "pq_grade_after": self.pq_grade_after,
        }


def compare(previous: Snapshot, current: Snapshot) -> Changes:
    new = [dict(meta, id=key) for key, meta in current.findings.items()
           if key not in previous.findings]
    fixed = [dict(meta, id=key) for key, meta in previous.findings.items()
             if key not in current.findings]
    new_deps = [dict(meta, id=key) for key, meta in current.dependencies.items()
                if key not in previous.dependencies]
    fixed_deps = [dict(meta, id=key) for key, meta in previous.dependencies.items()
                  if key not in current.dependencies]
    new.sort(key=lambda item: (_rank(item.get("severity", "")), item.get("location") or ""))
    new_deps.sort(key=lambda item: (_rank(item.get("severity", "")), item.get("package") or ""))
    return Changes(
        created_before=previous.created,
        new=new,
        fixed=fixed,
        new_dependencies=new_deps,
        fixed_dependencies=fixed_deps,
        grade_before=previous.grade,
        grade_after=current.grade,
        score_before=previous.score,
        score_after=current.score,
        pq_grade_before=previous.pq_grade,
        pq_grade_after=current.pq_grade,
    )
