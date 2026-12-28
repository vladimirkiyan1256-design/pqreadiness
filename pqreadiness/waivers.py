from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

from .models import ScanResult

BASELINE_VERSION = 1


def fingerprint(asset) -> str:
    """Stable identity of a finding: algorithm, surface and location.

    Line numbers are intentionally excluded so that edits above a finding do not
    resurrect a waived issue.
    """
    raw = f"{asset.algorithm.label}|{asset.surface}|{asset.location}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


@dataclass
class Baseline:
    fingerprints: set[str]
    created: str = ""

    def to_json(self) -> dict:
        return {
            "version": BASELINE_VERSION,
            "created": self.created,
            "fingerprints": sorted(self.fingerprints),
        }


def load_baseline(path: str | Path) -> Baseline:
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    if payload.get("version") != BASELINE_VERSION:
        raise ValueError(f"unsupported baseline version: {payload.get('version')}")
    return Baseline(fingerprints=set(payload.get("fingerprints", [])), created=payload.get("created", ""))


def write_baseline(result: ScanResult, path: str | Path, created: str) -> Baseline:
    baseline = Baseline(fingerprints={fingerprint(asset) for asset in result.assets}, created=created)
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(baseline.to_json(), indent=2), encoding="utf-8")
    return baseline


def apply_baseline(result: ScanResult, baseline: Baseline) -> ScanResult:
    kept = []
    suppressed = 0
    suppressed_fingerprints: list[str] = []
    records: list[dict] = []
    for asset in result.assets:
        mark = fingerprint(asset)
        if mark in baseline.fingerprints:
            suppressed += 1
            suppressed_fingerprints.append(mark)
            records.append({
                "fingerprint": mark,
                "source": "baseline",
                "reason": "",
                "rule": "",
                "asset_id": getattr(asset, "id", ""),
                "reachability": getattr(asset, "reachability", "") or "",
            })
            continue
        kept.append(asset)
    result.assets = kept
    result.suppressed = suppressed
    result.suppressed_fingerprints = suppressed_fingerprints
    result.suppression_records = records
    return result
