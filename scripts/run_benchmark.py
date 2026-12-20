#!/usr/bin/env python3
"""Постоянный benchmark (§14.3): детектор на golden-корпусе и LLM-replay.

Строит отчёт из ``benchmarks/dataset.json``: реальный ``scan_path`` по
помеченным целям и детерминированный replay-прогон LLM-набора. С флагом
``--write`` обновляет ``benchmarks/report.json`` и ``benchmarks/report.md``;
без флага печатает markdown, ничего не записывая.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from pqreadiness import benchmark  # noqa: E402
from pqreadiness.detect.source import scan_path  # noqa: E402
from pqreadiness.llm.evals import run_eval  # noqa: E402
from pqreadiness.rulepack import RULE_PACK_VERSION  # noqa: E402

DATASET = ROOT / "benchmarks" / "dataset.json"
REPORT_JSON = ROOT / "benchmarks" / "report.json"
REPORT_MD = ROOT / "benchmarks" / "report.md"


_LANGUAGE_BY_SUFFIX = {
    ".py": "python", ".java": "java", ".kt": "kotlin", ".kts": "kotlin",
    ".js": "javascript", ".ts": "typescript", ".go": "go", ".rs": "rust",
    ".c": "c", ".h": "c", ".cc": "c++", ".cpp": "c++", ".cxx": "c++",
    ".hpp": "c++", ".cs": "csharp",
}


def _language_for(name: str) -> str:
    return _LANGUAGE_BY_SUFFIX.get(Path(name).suffix.lower(), "unknown")


def _matrix_meta(target: dict[str, Any], name: str) -> tuple[str, str]:
    per_file = (target.get("files") or {}).get(name) or {}
    language = str(per_file.get("language") or target.get("language")
                   or _language_for(name))
    library = str(per_file.get("library") or target.get("library") or "unknown")
    return language, library


def _scan_file(path: Path) -> tuple[list[Any], float]:
    started = time.perf_counter()
    result = scan_path(str(path))
    return list(result.assets), time.perf_counter() - started


def _static_cases(dataset: dict[str, Any]) -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = []
    for target in dataset.get("static_targets") or []:
        root = ROOT / target["path"]
        labels_path = target.get("labels")
        expected = []
        if labels_path:
            labels = json.loads((ROOT / labels_path).read_text(encoding="utf-8"))
            expected = list(labels.get("findings") or [])
        expected_ids = {row["id"] for row in expected}
        files = [root] if root.is_file() else sorted(
            p for p in root.rglob("*") if p.is_file())
        assets_by_file: dict[str, tuple[list[Any], float]] = {}
        by_id: dict[str, Any] = {}
        for file_path in files:
            relative = (file_path.relative_to(root).as_posix()
                        if root.is_dir() else file_path.name)
            assets, elapsed = _scan_file(file_path)
            assets_by_file[relative] = (assets, elapsed)
            for asset in assets:
                by_id[asset.id] = asset

        for row in expected:
            asset = by_id.get(row["id"])
            elapsed = assets_by_file.get(row["file"], (None, 0.0))[1]
            language, library = _matrix_meta(target, row["file"])
            cases.append({
                "id": f"{target['name']}:{row['id']}",
                "target": root.relative_to(ROOT).as_posix()
                if root.is_relative_to(ROOT) else str(root),
                "file": row["file"],
                "language": language,
                "library": library,
                "expected": True,
                "detected": asset is not None,
                "detector": asset.algorithm.key if asset is not None else "unmatched",
                "time_s": round(elapsed, 6),
            })

        unexpected = [asset for asset in by_id.values()
                      if asset.id not in expected_ids]
        target_time = sum(elapsed for _, elapsed in assets_by_file.values())
        if unexpected:
            for asset in unexpected:
                language, library = _matrix_meta(target, asset.location)
                cases.append({
                    "id": f"{target['name']}:fp:{asset.id}",
                    "target": target["path"],
                    "file": asset.location,
                    "language": language,
                    "library": library,
                    "expected": False,
                    "detected": True,
                    "detector": asset.algorithm.key,
                    "time_s": round(assets_by_file.get(
                        asset.location, (None, 0.0))[1], 6),
                })
        else:
            if len(files) == 1:
                language, library = _matrix_meta(target, files[0].name)
            elif target.get("language") and target.get("library"):
                language, library = (str(target["language"]),
                                     str(target["library"]))
            else:
                language, library = "", ""
            cases.append({
                "id": f"{target['name']}:clean",
                "target": target["path"],
                "language": language,
                "library": library,
                "expected": False,
                "detected": False,
                "detector": "static",
                "time_s": round(target_time, 6),
            })
    return cases


def build_report(dataset_path: Path = DATASET) -> dict[str, Any]:
    dataset = json.loads(Path(dataset_path).read_text(encoding="utf-8"))
    if "rule_pack_version" in dataset:
        declared = str(dataset.get("rule_pack_version") or "")
        if declared != RULE_PACK_VERSION:
            raise ValueError(
                f"dataset {dataset_path}: rule_pack_version {declared!r} does not "
                f"match the scanner rule pack {RULE_PACK_VERSION!r}; store the "
                "dataset's own label in dataset_version instead")
    static_cases = _static_cases(dataset)
    llm_eval_path = dataset.get("llm_eval")
    llm_block = None
    if llm_eval_path:
        eval_report = run_eval(str(ROOT / llm_eval_path))
        llm_block = benchmark.evaluate_llm(eval_report)
    report = benchmark.evaluate(
        static_cases,
        dataset=str(dataset["dataset"]),
        methodology=str(dataset["methodology"]),
        dataset_version=str(dataset.get("dataset_version") or ""),
        corpus_version=str(dataset.get("corpus_version") or ""),
        rule_pack_version=RULE_PACK_VERSION,
    )
    benchmark.require_publication_context(report)
    report["metrics_scope"] = "static-detector"
    if llm_block is not None:
        report["llm"] = llm_block
    resolved_dataset = Path(dataset_path).resolve()
    report["dataset_file"] = resolved_dataset.relative_to(ROOT).as_posix() \
        if resolved_dataset.is_relative_to(ROOT) else str(dataset_path)
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path, default=DATASET)
    parser.add_argument("--write", action="store_true",
                        help="записать benchmarks/report.json и report.md")
    args = parser.parse_args(argv)
    report = build_report(args.dataset)
    if args.write:
        REPORT_JSON.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n",
                               encoding="utf-8")
        REPORT_MD.write_text(benchmark.render_markdown(report), encoding="utf-8")
        return 0
    sys.stdout.write(benchmark.render_markdown(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
