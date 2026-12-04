from __future__ import annotations

from dataclasses import dataclass, field

from .models import CryptoAsset, ScanResult
from .registry import severity_rank

SEVERITY_PENALTY = {"critical": 22.0, "high": 12.0, "medium": 6.0, "low": 2.0, "info": 0.0}
SURFACE_WEIGHT = {"source": 1.0, "config": 1.1, "tls": 1.3, "certificate": 1.2}
MAX_ASSET_PENALTY = 30.0
REPEAT_FACTORS = (1.0, 0.5, 0.25)
REPEAT_FLOOR = 0.1
AXIS_CAP = {"risk": 85.0, "pq": 75.0}


@dataclass
class ScoreReport:
    score: float
    grade: str
    pq_score: float = 100.0
    pq_grade: str = "A"
    counts: dict[str, int] = field(default_factory=dict)
    by_surface: dict[str, int] = field(default_factory=dict)
    quantum_vulnerable: int = 0
    deprecated: int = 0
    risk_penalties: float = 0.0
    pq_penalties: float = 0.0
    penalties: list[tuple[str, float]] = field(default_factory=list)

    @property
    def grade_order(self) -> int:
        return "FDCBA".index(self.grade)


def grade_for(score: float) -> str:
    if score >= 85:
        return "A"
    if score >= 70:
        return "B"
    if score >= 55:
        return "C"
    if score >= 40:
        return "D"
    return "F"


def axis_for(asset: CryptoAsset) -> str:
    """Разделяет «сломано уже сегодня» и «квантово-уязвимо, но пока рабочее».

    Устаревший алгоритм считается риском текущего дня, даже когда он же квантово-уязвим:
    DSA или SHA-1 в подписи несут потери вне зависимости от появления квантового компьютера.
    """
    info = asset.algorithm
    if info.deprecated or not info.quantum_vulnerable:
        return "risk"
    return "pq"


def damped_total(penalties: list[float]) -> float:
    """Первая находка алгоритма стоит полного штрафа, следующие — 50%, 25%, дальше 10%.

    Линейная сумма упиралась в потолок на пяти находках: репозиторий с шестью и с тремястами
    слабыми местами получал один и тот же ноль и переставал отличаться от катастрофы.
    """
    ordered = sorted(penalties, reverse=True)
    total = 0.0
    for index, value in enumerate(ordered):
        factor = REPEAT_FACTORS[index] if index < len(REPEAT_FACTORS) else REPEAT_FLOOR
        total += value * factor
    return total


def score(result: ScanResult) -> ScoreReport:
    counts: dict[str, int] = {key: 0 for key in ("critical", "high", "medium", "low", "info")}
    by_surface: dict[str, int] = {}
    penalties: list[tuple[str, float]] = []
    per_algorithm: dict[tuple[str, str], list[float]] = {}
    axis_counts: dict[str, dict[str, int]] = {"risk": {}, "pq": {}}
    quantum = 0
    deprecated = 0

    for asset in result.assets:
        info = asset.algorithm
        axis = axis_for(asset)
        counts[info.severity] = counts.get(info.severity, 0) + 1
        by_surface[asset.surface] = by_surface.get(asset.surface, 0) + 1
        if info.quantum_vulnerable:
            quantum += 1
        if info.deprecated:
            deprecated += 1
        penalty = SEVERITY_PENALTY.get(info.severity, 0.0) * SURFACE_WEIGHT.get(asset.surface, 1.0)
        if info.quantum_vulnerable and asset.surface in {"tls", "certificate"}:
            penalty *= 1.4
        penalty = min(penalty, MAX_ASSET_PENALTY)
        if not penalty:
            continue
        axis_counts[axis][info.severity] = axis_counts[axis].get(info.severity, 0) + 1
        per_algorithm.setdefault((axis, info.key), []).append(penalty)
        penalties.append((f"{info.label} at {asset.location}", round(penalty, 1)))

    totals = {"risk": 0.0, "pq": 0.0}
    for (axis, _key), values in per_algorithm.items():
        totals[axis] += damped_total(values)
    for axis in totals:
        totals[axis] = min(totals[axis], AXIS_CAP[axis])

    final = round(max(0.0, 100.0 - totals["risk"]), 1)
    pq_final = round(max(0.0, 100.0 - totals["pq"]), 1)

    grade = grade_for(final)
    risk_counts = axis_counts["risk"]
    if risk_counts.get("critical") and "FDCBA".index(grade) > "FDCBA".index("D"):
        grade = "D"
    elif risk_counts.get("high") and "FDCBA".index(grade) > "FDCBA".index("B"):
        grade = "B"

    return ScoreReport(
        score=final,
        grade=grade,
        pq_score=pq_final,
        pq_grade=grade_for(pq_final),
        counts=counts,
        by_surface=by_surface,
        quantum_vulnerable=quantum,
        deprecated=deprecated,
        risk_penalties=round(totals["risk"], 1),
        pq_penalties=round(totals["pq"], 1),
        penalties=sorted(penalties, key=lambda item: -item[1])[:10],
    )


def top_findings(result: ScanResult, limit: int = 10) -> list[CryptoAsset]:
    ranked = sorted(
        result.assets,
        key=lambda asset: (-severity_rank(asset.algorithm.severity),
                           asset.algorithm.quantum_vulnerable,
                           asset.location),
    )
    return [asset for asset in ranked if asset.algorithm.severity != "info"][:limit]
