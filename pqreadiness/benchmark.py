"""Benchmark reporting (§14.3).

A benchmark result is published only together with the dataset it ran on and
the methodology that produced the labels: percentages without that context are
refused.  Every ratio with a zero denominator is ``None`` (rendered as
``n/a``), never silently ``0.0``.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Iterable, Mapping

SCHEMA = "pqreadiness-benchmark/1"


def _ratio(numerator: int | float, denominator: int | float) -> float | None:
    if not denominator:
        return None
    return round(float(numerator) / float(denominator), 4)


def _mean(values: list[float]) -> float | None:
    if not values:
        return None
    return round(sum(values) / len(values), 4)


def evaluate(cases: Iterable[Mapping[str, Any]], *, dataset: str = "",
             methodology: str = "", dataset_version: str = "",
             corpus_version: str = "", rule_pack_version: str = "",
             limitations: str = "") -> dict[str, Any]:
    items = [dict(case) for case in cases]
    tp = fp = fn = tn = 0
    excluded = 0
    unsupported: list[dict[str, Any]] = []
    times: list[float] = []
    detected = 0
    verified_cases = 0
    confirmed = 0
    by_detector: dict[str, dict[str, Any]] = {}
    matrix: dict[str, dict[str, dict[str, int]]] = {}
    llm = {"total": 0, "valid": 0, "with_evidence": 0, "unsupported": 0,
           "verified": 0, "tokens": [], "cost": [], "times": []}
    for case in items:
        expected = bool(case.get("expected"))
        marked = case.get("detected")
        if marked is None:
            marked = bool(case.get("findings") or case.get("hypotheses"))
        marked = bool(marked)
        if case.get("supported", True) is False:
            excluded += 1
            unsupported.append({
                "id": str(case.get("id") or ""),
                "file": str(case.get("file") or ""),
                "language": str(case.get("language") or ""),
                "library": str(case.get("library") or ""),
                "expected": expected,
                "reason": str(case.get("reason") or ""),
            })
            continue
        if expected and marked:
            tp += 1
        elif expected and not marked:
            fn += 1
        elif not expected and marked:
            fp += 1
        else:
            tn += 1
        if marked:
            detected += 1
        if case.get("verified") is not None:
            verified_cases += 1
            if case.get("verified"):
                confirmed += 1
        case_time = None
        if case.get("time_s") is not None:
            try:
                case_time = float(case["time_s"])
                times.append(case_time)
            except (TypeError, ValueError):
                pass
        detector = str(case.get("detector") or "static")
        bucket = by_detector.setdefault(
            detector, {"tp": 0, "fp": 0, "fn": 0, "tn": 0, "times": []})
        key = "tp" if expected and marked else "fn" if expected else "fp" if marked else "tn"
        bucket[key] += 1
        language = str(case.get("language") or "").strip()
        library = str(case.get("library") or "").strip()
        if language and library:
            cell = matrix.setdefault(language, {}).setdefault(
                library, {"tp": 0, "fp": 0, "fn": 0, "tn": 0})
            cell[key] += 1
        if case_time is not None:
            bucket["times"].append(case_time)
        if case.get("llm") is not None or detector == "llm":
            info = dict(case.get("llm") or case)
            llm["total"] += 1
            if case_time is not None:
                llm["times"].append(case_time)
            if info.get("valid_hypothesis", marked):
                llm["valid"] += 1
            if info.get("evidence_correct"):
                llm["with_evidence"] += 1
            if info.get("unsupported_claim"):
                llm["unsupported"] += 1
            if info.get("verified"):
                llm["verified"] += 1
            for field, target in (("tokens", "tokens"), ("cost_usd", "cost")):
                value = info.get(field)
                if value is not None:
                    try:
                        llm[target].append(float(value))
                    except (TypeError, ValueError):
                        pass
    total_expected = tp + fn
    evaluated = len(items) - excluded
    return {
        "schema": SCHEMA,
        "dataset": dataset,
        "methodology": methodology,
        "limitations": limitations,
        "dataset_version": dataset_version,
        "corpus_version": corpus_version,
        "rule_pack_version": rule_pack_version,
        "cases": len(items),
        "evaluated_cases": evaluated,
        "excluded_cases": excluded,
        "unsupported": unsupported,
        "counts": {"tp": tp, "fp": fp, "fn": fn, "tn": tn},
        "metrics": {
            "precision": _ratio(tp, tp + fp),
            "recall": _ratio(tp, total_expected),
            "f1": (_ratio(2 * tp, 2 * tp + fp + fn)
                   if 2 * tp + fp + fn else None),
            "coverage": _ratio(detected, evaluated),
            "verification_rate": _ratio(confirmed, verified_cases),
            "avg_time_s": _mean(times),
        },
        "by_detector": {
            name: {"counts": {k: counts[k] for k in ("tp", "fp", "fn", "tn")},
                   "precision": _ratio(counts["tp"], counts["tp"] + counts["fp"]),
                   "recall": _ratio(counts["tp"], counts["tp"] + counts["fn"]),
                   "avg_time_s": _mean(counts["times"])}
            for name, counts in sorted(by_detector.items())
        },
        "matrix": {
            language: {
                library: {
                    "cases": sum(counts[k] for k in ("tp", "fp", "fn", "tn")),
                    "counts": {k: counts[k] for k in ("tp", "fp", "fn", "tn")},
                    "precision": _ratio(counts["tp"],
                                        counts["tp"] + counts["fp"]),
                    "recall": _ratio(counts["tp"],
                                     counts["tp"] + counts["fn"]),
                }
                for library, counts in sorted(libraries.items())
            }
            for language, libraries in sorted(matrix.items())
        },
        "llm": {
            "cases": llm["total"],
            "valid_hypothesis_rate": _ratio(llm["valid"], llm["total"]),
            "evidence_accuracy": _ratio(llm["with_evidence"], llm["total"]),
            "unsupported_claim_rate": _ratio(llm["unsupported"], llm["total"]),
            "verification_success_rate": _ratio(llm["verified"], llm["total"]),
            "avg_tokens": _mean(llm["tokens"]),
            "cost_per_case": _mean(llm["cost"]),
            "avg_time_s": _mean(llm["times"]),
        },
    }


def evaluate_llm(eval_report: Mapping[str, Any]) -> dict[str, Any]:
    """Переводит отчёт llm.evals.run_eval в блок llm отчёта benchmark."""
    metrics = eval_report.get("metrics") or {}
    usage = eval_report.get("usage") or {}
    cases = int(metrics.get("cases_total") or 0)
    avg_tokens = None
    if cases:
        total_tokens = (float(usage.get("prompt_tokens") or 0)
                        + float(usage.get("completion_tokens") or 0))
        if not total_tokens:
            total_tokens = float(usage.get("estimated_tokens") or 0)
        avg_tokens = round(total_tokens / cases, 2)
    latency_ms = metrics.get("latency_ms_avg_per_case")
    return {
        "cases": cases,
        "scope": "llm-eval-hypotheses",
        "counts": {
            "tp": metrics.get("true_positives"),
            "fp": metrics.get("false_positives"),
            "fn": metrics.get("false_negatives"),
        },
        "accuracy": metrics.get("accuracy"),
        "precision": metrics.get("precision"),
        "recall": metrics.get("recall"),
        "f1": metrics.get("f1"),
        "valid_hypothesis_rate": metrics.get("valid_hypothesis_rate"),
        "evidence_accuracy": metrics.get("evidence_location_accuracy"),
        "unsupported_claim_rate": metrics.get("unsupported_claim_rate"),
        "avg_tokens": avg_tokens,
        "cost_per_case": metrics.get("cost_usd_per_case"),
        "avg_time_s": (round(float(latency_ms) / 1000.0, 6)
                       if latency_ms is not None else None),
        "avg_latency_ms": latency_ms,
        "replay": bool((eval_report.get("client") or {}).get("replay")),
        "status": eval_report.get("status"),
    }


def load_cases(path: str | Path) -> dict[str, Any]:
    target = Path(path)
    try:
        payload = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ValueError(f"{target}: cannot read benchmark cases ({exc})") from exc
    if not isinstance(payload, dict) or not isinstance(payload.get("cases"), list):
        raise ValueError(f"{target}: expected an object with a 'cases' list")
    return payload


def require_publication_context(report: Mapping[str, Any]) -> None:
    missing = [key for key in ("dataset", "methodology")
               if not str(report.get(key) or "").strip()]
    if missing:
        raise ValueError("benchmark report cannot be published without "
                         + ", ".join(missing))


def _fmt(value: Any) -> str:
    if value is None:
        return "n/a"
    if isinstance(value, float):
        return f"{value:.4f}".rstrip("0").rstrip(".")
    return str(value)


def render_markdown(report: Mapping[str, Any]) -> str:
    require_publication_context(report)
    lines = [
        "# Benchmark report",
        "",
        f"- Dataset: {report['dataset']}",
        f"- Methodology: {report['methodology']}",
    ]
    for key in ("dataset_version", "corpus_version", "rule_pack_version"):
        if report.get(key):
            lines.append(f"- {key.replace('_', ' ').capitalize()}: {report[key]}")
    if report.get("limitations"):
        lines.append(f"- Limitations: {report['limitations']}")
    if report.get("excluded_cases"):
        lines.append(f"- Excluded unsupported cases: {report['excluded_cases']}")
    scope = report.get("metrics_scope")
    title = "Static detector metrics" if scope == "static-detector" else "Detection quality"
    cases_label = f"Static detector cases: {report.get('cases', 0)}" \
        if scope == "static-detector" else f"Cases: {report.get('cases', 0)}"
    lines += ["", cases_label, "", f"## {title}", "",
              "| Metric | Value |", "| --- | --- |"]
    for name, value in (report.get("metrics") or {}).items():
        lines.append(f"| {name} | {_fmt(value)} |")
    counts = report.get("counts") or {}
    lines += ["", "| TP | FP | FN | TN |", "| --- | --- | --- | --- |",
              f"| {counts.get('tp', 0)} | {counts.get('fp', 0)} | "
              f"{counts.get('fn', 0)} | {counts.get('tn', 0)} |"]
    detectors = report.get("by_detector") or {}
    if detectors:
        lines += ["", "## By detector", "",
                  "| Detector | Precision | Recall | Avg time (s) |",
                  "| --- | --- | --- | --- |"]
        for name, item in detectors.items():
            lines.append(f"| {name} | {_fmt(item.get('precision'))} | "
                         f"{_fmt(item.get('recall'))} | "
                         f"{_fmt(item.get('avg_time_s'))} |")
    matrix = report.get("matrix") or {}
    if matrix:
        lines += ["", "## TP/FP matrix by language and library", "",
                  "| Language | Library | Cases | TP | FP | FN | TN | Precision | Recall |",
                  "| --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
        for language, libraries in matrix.items():
            for library, item in libraries.items():
                counts = item.get("counts") or {}
                lines.append(
                    f"| {language} | {library} | {item.get('cases', 0)} | "
                    f"{counts.get('tp', 0)} | "
                    f"{counts.get('fp', 0)} | {counts.get('fn', 0)} | "
                    f"{counts.get('tn', 0)} | {_fmt(item.get('precision'))} | "
                    f"{_fmt(item.get('recall'))} |")
    unsupported = report.get("unsupported") or []
    if unsupported:
        lines += ["", "## Detector coverage gaps (excluded from metrics)", "",
                  "| File | Language | Library | Expected | Reason |",
                  "| --- | --- | --- | --- | --- |"]
        for item in unsupported:
            kind = "weak finding" if item.get("expected") else "clean file"
            lines.append(
                f"| {item.get('file', '')} | {item.get('language', '')} | "
                f"{item.get('library', '')} | {kind} | {item.get('reason', '')} |")
    llm = report.get("llm") or {}
    if llm.get("cases"):
        lines += ["", f"## LLM metrics ({llm.get('cases')} cases, not combined "
                      "with static detector counts)", "",
                  "| Metric | Value |", "| --- | --- |"]
        for name, value in llm.items():
            if name not in ("cases", "scope", "counts"):
                lines.append(f"| {name} | {_fmt(value)} |")
        llm_counts = llm.get("counts") or {}
        if llm_counts:
            lines += ["", "| TP | FP | FN |", "| --- | --- | --- |",
                      f"| {llm_counts.get('tp') if llm_counts.get('tp') is not None else 'n/a'} | "
                      f"{llm_counts.get('fp') if llm_counts.get('fp') is not None else 'n/a'} | "
                      f"{llm_counts.get('fn') if llm_counts.get('fn') is not None else 'n/a'} |"]
    return "\n".join(lines) + "\n"


def run(path: str | Path) -> dict[str, Any]:
    payload = load_cases(path)
    report = evaluate(payload["cases"], dataset=str(payload.get("dataset") or ""),
                      methodology=str(payload.get("methodology") or ""),
                      corpus_version=str(payload.get("corpus_version") or ""),
                      rule_pack_version=str(payload.get("rule_pack_version") or ""),
                      limitations=str(payload.get("limitations") or ""))
    require_publication_context(report)
    return report
