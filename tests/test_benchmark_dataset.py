"""Постоянный benchmark: закоммиченный датасет и воспроизводимость отчёта."""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "run_benchmark.py"


def _load_runner():
    spec = importlib.util.spec_from_file_location("run_benchmark", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def _deterministic(report: dict) -> dict:
    report = json.loads(json.dumps(report))
    report.pop("dataset_file", None)
    (report.get("metrics") or {}).pop("avg_time_s", None)
    for item in (report.get("by_detector") or {}).values():
        item.pop("avg_time_s", None)
    llm = report.get("llm") or {}
    llm.pop("avg_time_s", None)
    llm.pop("avg_latency_ms", None)
    return report


def test_committed_benchmark_dataset_and_report_are_reproducible():
    dataset = json.loads((ROOT / "benchmarks" / "dataset.json").read_text(
        encoding="utf-8"))
    assert dataset["schema"] == "pqreadiness-benchmark-dataset/1"
    assert dataset["static_targets"]
    assert dataset["llm_eval"]
    runner = _load_runner()
    committed = json.loads((ROOT / "benchmarks" / "report.json").read_text(
        encoding="utf-8"))
    fresh = runner.build_report(ROOT / "benchmarks" / "dataset.json")
    assert _deterministic(committed) == _deterministic(fresh)
    assert committed["dataset"] and committed["methodology"]
    assert committed["metrics"]["precision"] is not None
    assert committed["metrics"]["recall"] is not None
    assert committed["llm"]["cases"] > 0
    assert "avg_latency_ms" in committed["llm"]
    assert "cost_per_case" in committed["llm"]
    assert "cost_per_repo" not in committed["llm"]
    assert all("avg_time_s" in item
               for item in committed["by_detector"].values())
    assert (ROOT / "benchmarks" / "report.md").read_text(
        encoding="utf-8").startswith("# Benchmark report")
