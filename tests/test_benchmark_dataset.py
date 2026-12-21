"""Постоянный benchmark: закоммиченный датасет и воспроизводимость отчёта."""
from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path

from pqreadiness.rulepack import RULE_PACK_VERSION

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
    assert dataset["dataset_version"]
    assert "rule_pack_version" not in dataset
    runner = _load_runner()
    committed = json.loads((ROOT / "benchmarks" / "report.json").read_text(
        encoding="utf-8"))
    fresh = runner.build_report(ROOT / "benchmarks" / "dataset.json")
    assert _deterministic(committed) == _deterministic(fresh)
    assert committed["dataset"] and committed["methodology"]
    assert committed["rule_pack_version"] == RULE_PACK_VERSION
    assert committed["dataset_version"] == dataset["dataset_version"]
    assert committed["rule_pack_version"] != committed["dataset_version"]
    assert f"- Rule pack version: {RULE_PACK_VERSION}" in (
        ROOT / "benchmarks" / "report.md").read_text(encoding="utf-8")
    assert f"- Dataset version: {dataset['dataset_version']}" in (
        ROOT / "benchmarks" / "report.md").read_text(encoding="utf-8")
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
    matrix = committed["matrix"]
    assert matrix["java"]["JCA"]["counts"] == {
        "tp": 6, "fp": 0, "fn": 0, "tn": 1}
    assert matrix["c"]["OpenSSL"]["counts"] == {
        "tp": 6, "fp": 0, "fn": 0, "tn": 1}
    assert matrix["python"]["hashlib"]["counts"] == {
        "tp": 2, "fp": 0, "fn": 0, "tn": 2}
    for language, library in (("c++", "OpenSSL"), ("c++", "mbedTLS"),
                              ("go", "crypto"), ("javascript", "node"),
                              ("python", "pycryptodome"),
                              ("rust", "RustCrypto"),
                              ("typescript", "node")):
        assert matrix[language][library]["counts"]["tp"] > 0
        assert matrix[language][library]["counts"]["tn"] > 0
    assert committed["excluded_cases"] == 1
    assert committed["unsupported"][0]["file"] == "python/cryptography_weak.py"
    assert committed["unsupported"][0]["expected"] is True
    assert committed["limitations"]
    text = (ROOT / "benchmarks" / "report.md").read_text(encoding="utf-8")
    assert "## TP/FP matrix by language and library" in text
    assert "## Detector coverage gaps (excluded from metrics)" in text
    assert "- Limitations: " in text


def test_benchmark_matrix_groups_tp_fp_by_language_and_library():
    from pqreadiness import benchmark

    cases = [
        {"expected": True, "detected": True, "language": "java",
         "library": "JCA"},
        {"expected": True, "detected": False, "language": "java",
         "library": "JCA"},
        {"expected": False, "detected": True, "language": "go",
         "library": "crypto"},
        {"expected": False, "detected": False, "language": "go",
         "library": "crypto"},
        {"expected": True, "detected": True, "language": "python",
         "library": "hashlib"},
        {"expected": False, "detected": False},
    ]
    report = benchmark.evaluate(cases, dataset="matrix-fixture",
                                methodology="fixture")
    matrix = report["matrix"]
    assert matrix["java"]["JCA"]["cases"] == 2
    assert matrix["java"]["JCA"]["counts"] == {
        "tp": 1, "fp": 0, "fn": 1, "tn": 0}
    assert matrix["java"]["JCA"]["precision"] == 1.0
    assert matrix["java"]["JCA"]["recall"] == 0.5
    assert matrix["go"]["crypto"]["cases"] == 2
    assert matrix["go"]["crypto"]["counts"] == {
        "tp": 0, "fp": 1, "fn": 0, "tn": 1}
    assert matrix["go"]["crypto"]["precision"] == 0.0
    assert matrix["go"]["crypto"]["recall"] is None
    assert matrix["python"]["hashlib"]["counts"] == {
        "tp": 1, "fp": 0, "fn": 0, "tn": 0}
    assert "unknown" not in matrix
    markdown = benchmark.render_markdown(report)
    assert "## TP/FP matrix by language and library" in markdown
    assert "| java | JCA | 2 | 1 | 0 | 1 | 0 | 1 | 0.5 |" in markdown
    assert "| go | crypto | 2 | 0 | 1 | 0 | 1 | 0 | n/a |" in markdown


def test_benchmark_unsupported_cases_are_excluded_not_counted_as_tn():
    from pqreadiness import benchmark

    cases = [
        {"id": "gap:weak", "file": "cryptography_weak.py",
         "expected": True, "detected": False, "language": "python",
         "library": "cryptography", "supported": False,
         "reason": "python_ast does not map cryptography hashes"},
        {"id": "gap:safe", "file": "cryptography_safe.py",
         "expected": False, "detected": False, "language": "python",
         "library": "cryptography", "supported": False,
         "reason": "library not modelled"},
        {"id": "go:tp", "expected": True, "detected": True,
         "language": "go", "library": "crypto"},
        {"id": "go:tn", "expected": False, "detected": False,
         "language": "go", "library": "crypto"},
    ]
    report = benchmark.evaluate(cases, dataset="gap-fixture",
                                methodology="fixture",
                                limitations="synthetic fixtures only")
    assert report["cases"] == 4
    assert report["evaluated_cases"] == 2
    assert report["excluded_cases"] == 2
    assert report["counts"] == {"tp": 1, "fp": 0, "fn": 0, "tn": 1}
    assert report["metrics"]["precision"] == 1.0
    assert report["metrics"]["recall"] == 1.0
    assert report["metrics"]["coverage"] == 0.5
    assert "python" not in report["matrix"]
    assert [item["id"] for item in report["unsupported"]] == [
        "gap:weak", "gap:safe"]
    markdown = benchmark.render_markdown(report)
    assert "- Limitations: synthetic fixtures only" in markdown
    assert "- Excluded unsupported cases: 2" in markdown
    assert "## Detector coverage gaps (excluded from metrics)" in markdown
    assert "| cryptography_weak.py | python | cryptography | weak finding | " \
        "python_ast does not map cryptography hashes |" in markdown
    matrix_part = markdown.split("## Detector coverage gaps")[0]
    assert "| python | cryptography |" not in matrix_part


def test_benchmark_report_keeps_static_and_llm_metrics_separate(tmp_path):
    fixture = json.loads((ROOT / "tests" / "fixtures" / "llm_eval" / "cases.json")
                         .read_text(encoding="utf-8"))
    case = json.loads(json.dumps(fixture["cases"][0]))
    case["expected"].append(
        {"file": "crypto.py", "line": 15, "vulnerability_class": "cwe-329"})
    extra = json.loads(json.dumps(case["reply"]["hypotheses"][0]))
    extra.update({
        "hypothesis_id": "H-extra",
        "vulnerability_class": "cwe-208",
        "affected_locations": [{"file": "crypto.py", "line": 15}],
        "evidence": [{"file": "crypto.py", "line": 15,
                      "snippet": "cipher = AES.new(key, AES.MODE_CBC, IV)"}],
    })
    case["reply"]["hypotheses"].append(extra)
    eval_path = tmp_path / "cases.json"
    eval_path.write_text(json.dumps({
        "schema": "pqreadiness-llm-eval/1",
        "project": str(ROOT / "tests" / "fixtures" / "llm_eval" / "project"),
        "cases": [case],
    }), encoding="utf-8")
    dataset_path = tmp_path / "dataset.json"
    dataset_path.write_text(json.dumps({
        "schema": "pqreadiness-benchmark-dataset/1",
        "dataset": "separate-metrics",
        "methodology": "fixture",
        "static_targets": [],
        "llm_eval": str(eval_path),
    }), encoding="utf-8")

    report = _load_runner().build_report(dataset_path)

    assert report["metrics_scope"] == "static-detector"
    assert report["cases"] == 0
    assert report["counts"] == {"tp": 0, "fp": 0, "fn": 0, "tn": 0}
    assert report["metrics"]["precision"] is None
    assert "llm" not in report["by_detector"]
    llm = report["llm"]
    assert llm["counts"] == {"tp": 1, "fp": 1, "fn": 1}
    assert llm["precision"] == 0.5
    assert llm["recall"] == 0.5
    assert llm["f1"] == 0.5


def test_run_benchmark_cli_prints_markdown_without_writing(tmp_path, monkeypatch,
                                                           capsys):
    runner = _load_runner()
    out_json = tmp_path / "report.json"
    out_md = tmp_path / "report.md"
    monkeypatch.setattr(runner, "REPORT_JSON", out_json)
    monkeypatch.setattr(runner, "REPORT_MD", out_md)
    assert runner.main([]) == 0
    stdout = capsys.readouterr().out
    assert stdout.startswith("# Benchmark report")
    assert not out_json.exists()
    assert not out_md.exists()


def test_run_benchmark_cli_write_with_dataset_option(tmp_path, monkeypatch):
    runner = _load_runner()
    out_json = tmp_path / "report.json"
    out_md = tmp_path / "report.md"
    monkeypatch.setattr(runner, "REPORT_JSON", out_json)
    monkeypatch.setattr(runner, "REPORT_MD", out_md)
    dataset = json.loads((ROOT / "benchmarks" / "dataset.json").read_text(
        encoding="utf-8"))
    dataset["dataset"] = "custom-cli-dataset"
    dataset["methodology"] = "custom methodology"
    dataset_path = tmp_path / "dataset.json"
    dataset_path.write_text(json.dumps(dataset), encoding="utf-8")
    assert runner.main(["--dataset", str(dataset_path), "--write"]) == 0
    saved = json.loads(out_json.read_text(encoding="utf-8"))
    assert saved["dataset"] == "custom-cli-dataset"
    assert saved["methodology"] == "custom methodology"
    assert saved["dataset_file"] == str(dataset_path)
    assert saved["rule_pack_version"] == RULE_PACK_VERSION
    assert saved["dataset_version"] == dataset["dataset_version"]
    assert out_md.read_text(encoding="utf-8").startswith("# Benchmark report")


def test_run_benchmark_cli_accepts_relative_dataset_inside_repo(
        tmp_path, monkeypatch):
    runner = _load_runner()
    out_json = tmp_path / "report.json"
    out_md = tmp_path / "report.md"
    monkeypatch.setattr(runner, "REPORT_JSON", out_json)
    monkeypatch.setattr(runner, "REPORT_MD", out_md)
    monkeypatch.chdir(ROOT)
    relative = Path("benchmarks") / "dataset.json"
    assert relative.is_file()
    assert runner.main(["--dataset", str(relative), "--write"]) == 0
    saved = json.loads(out_json.read_text(encoding="utf-8"))
    assert saved["dataset_file"] == "benchmarks/dataset.json"
    assert out_md.read_text(encoding="utf-8").startswith("# Benchmark report")


def test_run_benchmark_cli_rejects_invalid_dataset_without_touching_reports(
        tmp_path):
    committed_json = ROOT / "benchmarks" / "report.json"
    committed_md = ROOT / "benchmarks" / "report.md"
    before = (committed_json.read_bytes(), committed_md.read_bytes())
    missing = tmp_path / "missing.json"
    malformed = tmp_path / "malformed.json"
    malformed.write_text("{not json", encoding="utf-8")
    incomplete = tmp_path / "incomplete.json"
    incomplete.write_text(
        json.dumps({"schema": "pqreadiness-benchmark-dataset/1"}),
        encoding="utf-8")
    mismatched = tmp_path / "mismatched.json"
    mismatched.write_text(
        json.dumps({
            "schema": "pqreadiness-benchmark-dataset/1",
            "dataset": "mismatch",
            "methodology": "fixture",
            "rule_pack_version": "pqreadiness-1",
            "static_targets": [],
        }),
        encoding="utf-8")
    for dataset in (missing, malformed, incomplete, mismatched):
        proc = subprocess.run(
            [sys.executable, str(SCRIPT), "--dataset", str(dataset), "--write"],
            capture_output=True, text=True, cwd=ROOT)
        assert proc.returncode != 0, dataset.name
        assert proc.stderr.strip(), dataset.name
        if dataset is mismatched:
            assert RULE_PACK_VERSION in proc.stderr
    assert (committed_json.read_bytes(), committed_md.read_bytes()) == before


def test_benchmark_rejects_dataset_rule_pack_version_mismatch(tmp_path):
    import pytest

    dataset_path = tmp_path / "dataset.json"
    dataset_path.write_text(json.dumps({
        "schema": "pqreadiness-benchmark-dataset/1",
        "dataset": "mismatch",
        "methodology": "fixture",
        "rule_pack_version": "pqreadiness-1",
        "static_targets": [],
    }), encoding="utf-8")
    with pytest.raises(ValueError, match="rule_pack_version"):
        _load_runner().build_report(dataset_path)


def test_benchmark_accepts_matching_dataset_rule_pack_version_and_stamps_scanner(
        tmp_path):
    dataset_path = tmp_path / "dataset.json"
    dataset_path.write_text(json.dumps({
        "schema": "pqreadiness-benchmark-dataset/1",
        "dataset": "matching",
        "methodology": "fixture",
        "dataset_version": "dataset-label-2",
        "rule_pack_version": RULE_PACK_VERSION,
        "static_targets": [],
    }), encoding="utf-8")
    report = _load_runner().build_report(dataset_path)
    assert report["rule_pack_version"] == RULE_PACK_VERSION
    assert report["dataset_version"] == "dataset-label-2"
