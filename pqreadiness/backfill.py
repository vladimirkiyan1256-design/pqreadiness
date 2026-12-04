"""Восстановление PQ-оценки по артефактам, сохранённым вместе со сканом.

Сканы, записанные до появления второй оси, лежат в истории с пустой PQ-оценкой,
хотя их SARIF и CBOM остались на диске. Пересчёт идёт по SARIF: на каждую
находку там есть поверхность, важность, признак квантовой уязвимости и
устаревания, поэтому score() получает те же входные данные, что и при живом
скане. Пересчёт идёт по текущему реестру, а не по цифрам из старого отчёта:
если важность алгоритма уточнили, история это увидит.
"""

from __future__ import annotations

import json
from pathlib import Path

from . import registry
from .models import AlgorithmInfo, CryptoAsset, ScanResult
from .score import SEVERITY_PENALTY, score
from .store import Store

LEVEL_SEVERITY = {"error": "critical", "warning": "high", "note": "medium", "none": "info"}
SURFACE_FALLBACK = {"protocol": "tls"}


def _severity(result: dict, rule: dict) -> str:
    properties = result.get("properties") or {}
    declared = str(properties.get("severity") or "").strip().lower()
    if declared in SEVERITY_PENALTY:
        return declared
    level = (rule.get("defaultConfiguration") or {}).get("level") or result.get("level") or "note"
    return LEVEL_SEVERITY.get(str(level).strip().lower(), "info")


def _location(result: dict) -> tuple[str, int | None]:
    locations = result.get("locations") or []
    if not locations:
        return "", None
    physical = (locations[0] or {}).get("physicalLocation") or {}
    uri = str((physical.get("artifactLocation") or {}).get("uri") or "")
    region = physical.get("region") or {}
    line = region.get("startLine")
    return uri, int(line) if isinstance(line, int) else None


def _asset(result: dict, rule: dict) -> CryptoAsset | None:
    key = str(result.get("ruleId") or "").strip().upper()
    key = key[3:] if key.startswith("PQ-") else key
    key = key.lower()
    if not key:
        return None
    known = registry.lookup(key)
    rule_properties = rule.get("properties") or {}
    result_properties = result.get("properties") or {}
    quantum = rule_properties.get("quantumVulnerable")
    deprecated = rule_properties.get("deprecated")
    info = AlgorithmInfo(
        key=key,
        label=str(rule.get("name") or result.get("ruleId") or key),
        family=known.family if known else "",
        primitive=known.primitive if known else "",
        quantum_vulnerable=bool(quantum) if quantum is not None
        else bool(known and known.quantum_vulnerable),
        deprecated=bool(deprecated) if deprecated is not None
        else bool(known and known.deprecated),
        severity=_severity(result, rule),
    )
    surface = str(result_properties.get("surface") or "").strip()
    if not surface:
        family = known.family if known else "algorithm"
        surface = SURFACE_FALLBACK.get(family, "source")
    location, line = _location(result)
    return CryptoAsset(algorithm=info, surface=surface, location=location, line=line)


def assets_from_sarif(path: str | Path) -> list[CryptoAsset] | None:
    """Находки из SARIF в том же виде, в каком их видит сканер. None — файла нет или он битый."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    runs = data.get("runs") if isinstance(data, dict) else None
    if not runs or not isinstance(runs[0], dict):
        return None
    run = runs[0]
    driver = (run.get("tool") or {}).get("driver") or {}
    rules = {rule.get("id"): rule for rule in driver.get("rules") or [] if isinstance(rule, dict)}
    assets: list[CryptoAsset] = []
    for result in run.get("results") or []:
        if not isinstance(result, dict):
            continue
        asset = _asset(result, rules.get(result.get("ruleId")) or {})
        if asset is not None:
            assets.append(asset)
    return assets


def recompute_pq(out_dir: str | Path) -> tuple[str, float] | None:
    assets = assets_from_sarif(Path(out_dir) / "sarif.json")
    if not assets:
        return None
    report = score(ScanResult(assets=assets))
    return report.pq_grade, report.pq_score


def backfill_pq(store: Store, limit: int = 1000) -> int:
    """Дописывает PQ-оценку строкам, у которых её нет. Возвращает число обновлённых строк."""
    updated = 0
    for row in store.all(limit=limit):
        if row.pq_grade:
            continue
        result = recompute_pq(row.out_dir)
        if result is None:
            continue
        store.set_pq(row.id, result[0], result[1])
        updated += 1
    return updated
