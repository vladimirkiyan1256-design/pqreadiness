from __future__ import annotations

from dataclasses import dataclass, field

from . import profiles
from .models import CryptoAsset, ScanResult
from .registry import BUG_KEYS, severity_rank

SEVERITY_PENALTY = {"critical": 22.0, "high": 12.0, "medium": 6.0, "low": 2.0, "info": 0.0}
DEP_PENALTY = {"critical": 9.0, "high": 6.0, "medium": 3.0, "low": 1.0, "info": 0.0}
DEP_CAP = 24.0
SURFACE_WEIGHT = {"source": 1.0, "config": 1.1, "tls": 1.3, "certificate": 1.2}
MAX_ASSET_PENALTY = 30.0
REPEAT_FACTORS = (1.0, 0.5, 0.25)
REPEAT_FLOOR = 0.1
AXIS_CAP = {"risk": 85.0, "pq": 75.0}
QUANTUM_EXPOSED_SURFACES = {"tls", "certificate"}


@dataclass
class ScoreReport:
    score: float
    grade: str
    # Set when the letter is lower than the score alone would give ("D" at 76.0), with the
    # reason in words: a report that shows both without saying why reads as a bug.
    grade_cap: str = ""
    grade_cap_reason: str = ""
    pq_score: float = 100.0
    pq_grade: str = "A"
    profile: str = "enterprise"
    zk_curve_count: int = 0
    zk_curve_penalties: float = 0.0
    # None = the profile does not ask the question, so there is no number to report.
    zk_pq_score: float | None = None
    zk_pq_grade: str | None = None
    migration_score: float | None = None
    migration_swap: int = 0
    migration_redesign: int = 0
    migration_redesign_labels: list[str] = field(default_factory=list)
    counts: dict[str, int] = field(default_factory=dict)
    by_surface: dict[str, int] = field(default_factory=dict)
    quantum_vulnerable: int = 0
    deprecated: int = 0
    vendored: int = 0
    risk_penalties: float = 0.0
    pq_penalties: float = 0.0
    dependency_penalties: float = 0.0
    dependency_counts: dict[str, int] = field(default_factory=dict)
    dependency_total: int = 0
    dependency_kev: int = 0
    dependency_dev: int = 0
    dependency_dev_penalties: float = 0.0
    dependency_unverified: int = 0
    dependency_count: int = 0
    manifest_count: int = 0
    dependencies_checked: bool = False
    dependency_base: str = ""
    penalties: list[tuple[str, float]] = field(default_factory=list)
    # Bounty profile only: implementation bugs in the target's own crypto code.
    bug_findings: int = 0
    bug_critical: int = 0
    bug_high: int = 0
    bug_penalties: float = 0.0
    bug_score: float | None = None
    bug_grade: str | None = None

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


RISK_MEANING = {
    "A": "сломанной криптографии не найдено",
    "B": "единичные слабые места, не критичные",
    "C": "заметные слабости: устаревшие режимы, короткие ключи",
    "D": "много устаревших алгоритмов или слабая подпись/сертификаты",
    "F": "MD5/SHA-1 в подписи, TLS 1.0/1.1, RSA/ECC в защите — ломается сегодня",
}


def axis_for(asset: CryptoAsset) -> str:
    """Разделяет «сломано уже сегодня» и «квантово-уязвимо, но пока рабочее».

    Устаревший алгоритм считается риском текущего дня, даже когда он же квантово-уязвим:
    DSA или SHA-1 в подписи несут потери вне зависимости от появления квантового компьютера.
    """
    info = asset.algorithm
    if info.deprecated or not info.quantum_vulnerable:
        return "risk"
    return "pq"


def _component(asset: CryptoAsset) -> str:
    """Where the finding sits: surface plus the file's folder.

    Repeat damping has to stop at a component boundary. Three services that each
    keep an MD5 are three findings; folded into one repository-wide group the
    second and third cost 50% and 25%, and a second vulnerable component looked
    cheaper than it is.
    """
    location = (asset.location or "").replace("\\", "/")
    folder = location.rsplit("/", 1)[0] if "/" in location else "."
    return f"{asset.surface}:{folder or '.'}"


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


def score(result: ScanResult, dependency_findings=None, *,
          dependencies_checked: bool = False, dependency_base: str = "",
          profile: str = "enterprise") -> ScoreReport:
    prof = profiles.resolve(profile)
    counts: dict[str, int] = {key: 0 for key in ("critical", "high", "medium", "low", "info")}
    by_surface: dict[str, int] = {}
    penalties: list[tuple[str, float]] = []
    per_algorithm: dict[tuple[str, str, str], list[float]] = {}
    axis_counts: dict[str, dict[str, int]] = {"risk": {}, "pq": {}}
    quantum = 0
    deprecated = 0
    zk_curves = 0
    zk_curve_penalties: list[float] = []
    bug_penalties: list[float] = []
    bug_findings = bug_critical = bug_high = 0
    migration_swap = 0
    migration_redesign = 0
    redesign_labels: set[str] = set()

    vendored = 0
    for asset in result.assets:
        info = asset.algorithm
        axis = axis_for(asset)
        by_surface[asset.surface] = by_surface.get(asset.surface, 0) + 1
        if asset.vendored:
            vendored += 1
            continue
        counts[info.severity] = counts.get(info.severity, 0) + 1
        if info.quantum_vulnerable:
            quantum += 1
            if prof.migration:
                if info.redesign:
                    migration_redesign += 1
                    redesign_labels.add(info.label)
                else:
                    migration_swap += 1
        if info.deprecated:
            deprecated += 1
        base = SEVERITY_PENALTY.get(info.severity, 0.0) * SURFACE_WEIGHT.get(asset.surface, 1.0)
        legacy = base * 1.4 if info.quantum_vulnerable and asset.surface in QUANTUM_EXPOSED_SURFACES \
            else base
        if prof.surface_weights:
            # Exposure weights describe the migration question only. What is broken today is
            # broken in every deployment: choosing the PQC profile must not move this axis.
            weighted = base * prof.surface_weights.get(asset.surface, 1.0)
        else:
            weighted = legacy
        penalty = min(legacy if axis == "risk" else weighted, MAX_ASSET_PENALTY)
        if not penalty:
            continue
        if prof.bugs and info.key in BUG_KEYS:
            bug_penalties.append(penalty)
            bug_findings += 1
            bug_critical += int(info.severity == "critical")
            bug_high += int(info.severity == "high")
        if prof.exclude_zk_curves and info.primitive == "pairing":
            # BN254 and BLS12-381 are the arithmetic the proof system is built on, not a
            # replaceable signature: counting them in the PQ axis scored every zkVM 25/100
            # no matter what else it did. They keep their own metric instead.
            zk_curves += 1
            zk_curve_penalties.append(min(weighted, MAX_ASSET_PENALTY))
            penalties.append((f"{info.label} at {asset.location}", round(penalty, 1)))
            continue
        axis_counts[axis][info.severity] = axis_counts[axis].get(info.severity, 0) + 1
        per_algorithm.setdefault((axis, _component(asset), info.key), []).append(penalty)
        penalties.append((f"{info.label} at {asset.location}", round(penalty, 1)))

    dep_counts: dict[str, int] = {}
    dep_penalties: list[float] = []
    dep_total = 0
    dep_kev = 0
    dep_dev = 0
    dep_unverified = 0
    dep_dev_penalty = 0.0
    seen_refs: set[tuple[str, str]] = set()
    for finding in dependency_findings or []:
        if getattr(finding, "source", "") == "git":
            # A fork's version string says nothing about the upstream crate: it is
            # reported, but never counted as a vulnerable or a safe version.
            dep_unverified += 1
            continue
        key = (finding.label, finding.ref_id)
        if key in seen_refs:
            continue
        seen_refs.add(key)
        dep_total += 1
        dep_kev += int(finding.kev)
        dep_counts[finding.severity] = dep_counts.get(finding.severity, 0) + 1
        penalty = DEP_PENALTY.get(finding.severity, 0.0)
        if finding.kev:
            penalty *= 1.5
        if getattr(finding, "scope", "runtime") == "dev":
            dep_dev += 1
            dep_dev_penalty += penalty
        if penalty:
            dep_penalties.append(penalty)
            penalties.append((f"{finding.label} · {finding.ref_id}", round(penalty, 1)))
    dep_total_penalty = min(damped_total(dep_penalties) * prof.dependency_scale,
                            DEP_CAP * prof.dependency_scale) if dep_penalties else 0.0

    totals = {"risk": 0.0, "pq": 0.0}
    for (axis, _place, _key), values in per_algorithm.items():
        totals[axis] += damped_total(values)
    for axis in totals:
        totals[axis] = min(totals[axis], AXIS_CAP[axis])

    final = round(max(0.0, 100.0 - totals["risk"] - dep_total_penalty), 1)
    pq_final = round(max(0.0, 100.0 - totals["pq"]), 1)
    zk_penalty_total = round(min(damped_total(zk_curve_penalties), AXIS_CAP["pq"]), 1) \
        if zk_curve_penalties else 0.0
    zk_pq_final = round(max(0.0, 100.0 - zk_penalty_total), 1)
    migration_total = migration_swap + migration_redesign
    migration_final = None
    if prof.migration:
        migration_final = round(100.0 * migration_swap / migration_total, 1) \
            if migration_total else 100.0
    bug_penalty_total = round(min(damped_total(bug_penalties), AXIS_CAP["pq"]), 1) \
        if bug_penalties else 0.0
    bug_final = round(max(0.0, 100.0 - bug_penalty_total), 1) if prof.bugs else None

    grade = grade_for(final)
    risk_counts = axis_counts["risk"]
    cap_reason = ""
    if risk_counts.get("critical") and "FDCBA".index(grade) > "FDCBA".index("D"):
        grade = "D"
        cap_reason = f"критичная находка в коде ({risk_counts['critical']})"
    elif risk_counts.get("high") and "FDCBA".index(grade) > "FDCBA".index("B"):
        grade = "B"
        cap_reason = f"находки высокого риска ({risk_counts['high']})"
    if dep_counts.get("critical") and "FDCBA".index(grade) > "FDCBA".index("D"):
        grade = "D"
        cap_reason = (f"критичные CVE в зависимостях ({dep_counts['critical']}): "
                      "снимаются обновлением пакетов, а не правкой своего кода")

    return ScoreReport(
        score=final,
        grade=grade,
        grade_cap=grade if cap_reason else "",
        grade_cap_reason=cap_reason,
        pq_score=pq_final,
        pq_grade=grade_for(pq_final),
        profile=prof.key,
        zk_curve_count=zk_curves,
        zk_curve_penalties=zk_penalty_total,
        zk_pq_score=zk_pq_final if prof.exclude_zk_curves else None,
        zk_pq_grade=grade_for(zk_pq_final) if prof.exclude_zk_curves else None,
        migration_score=migration_final,
        migration_swap=migration_swap,
        migration_redesign=migration_redesign,
        migration_redesign_labels=sorted(redesign_labels),
        counts=counts,
        by_surface=by_surface,
        quantum_vulnerable=quantum,
        deprecated=deprecated,
        vendored=vendored,
        risk_penalties=round(totals["risk"], 1),
        pq_penalties=round(totals["pq"], 1),
        dependency_penalties=round(dep_total_penalty, 1),
        dependency_counts=dict(dep_counts),
        dependency_total=dep_total,
        dependency_kev=dep_kev,
        dependency_dev=dep_dev,
        dependency_dev_penalties=round(dep_dev_penalty, 1),
        dependency_unverified=dep_unverified,
        dependency_count=len(getattr(result, "dependencies", []) or []),
        manifest_count=len(getattr(result, "manifest_files", []) or []),
        dependencies_checked=dependencies_checked,
        dependency_base=dependency_base,
        penalties=sorted(penalties, key=lambda item: -item[1])[:10],
        bug_findings=bug_findings,
        bug_critical=bug_critical,
        bug_high=bug_high,
        bug_penalties=bug_penalty_total,
        bug_score=bug_final,
        bug_grade=grade_for(bug_final) if bug_final is not None else None,
    )


REACH_RANK = {"reachable": 0, "unknown": 1, "": 1, "unreachable": 2}


def bug_findings(result: ScanResult, limit: int = 10) -> list[CryptoAsset]:
    """Implementation bugs in code that calls the target's crypto libraries,
    highest severity first: what a bug bounty pays for."""
    ranked = sorted(
        (asset for asset in result.assets
         if asset.algorithm.key in BUG_KEYS and asset.algorithm.severity != "info"),
        key=lambda asset: (-severity_rank(asset.algorithm.severity),
                           REACH_RANK.get(getattr(asset, "reachability", ""), 1),
                           asset.location),
    )
    return ranked[:limit]


def top_findings(result: ScanResult, limit: int = 10) -> list[CryptoAsset]:
    """Highest risk first; a place the call graph cannot reach from the public
    API ranks below an equally severe one that is reachable."""
    ranked = sorted(
        result.assets,
        key=lambda asset: (-severity_rank(asset.algorithm.severity),
                           REACH_RANK.get(getattr(asset, "reachability", ""), 1),
                           asset.algorithm.quantum_vulnerable,
                           asset.location),
    )
    return [asset for asset in ranked
            if not asset.vendored and asset.algorithm.severity != "info"][:limit]
