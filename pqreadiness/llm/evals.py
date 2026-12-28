"""§5.11: a repeatable evaluation set with accuracy, latency and cost metrics.

The set is a JSON file listing cases (file, focus line, mode, expected
hypotheses and, for offline runs, a prerecorded model reply).  Each case
goes through the same ``run_mode`` path the scan uses — context packing,
prompt framing, JSON parsing, hypothesis validation — so the numbers
measure the real pipeline, not a shortcut.

A replay client makes the numbers deterministic in CI: it returns the
recorded reply for a ``(file, line)`` pair and never touches the network.
The same set can be run against a live provider with ``client_from_env``.

Metrics: precision, recall, F1 and case accuracy from one-to-one matching
of validated hypotheses against expected locations and classes;
valid_hypothesis_rate and unsupported_claim_rate separate model errors
from validation errors; latency and cost come from the shared usage
tracker; repeatability compares two runs of the same set.
"""
from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Callable

from .client import LLMClient, LLMError, client_from_env
from .context import build_context
from .discovery import (
    PROMPT_VERSIONS,
    AuditLog,
    Budget,
    UsageTracker,
    run_mode,
)

EVAL_SET_SCHEMA = "pqreadiness-llm-eval/1"
EVAL_REPORT_SCHEMA = "pqreadiness-llm-eval-report/1"

_TARGET_RE = re.compile(r"^Target: (.+)$", re.MULTILINE)
_LINE_RE = re.compile(r"^focus line: (.+)$", re.MULTILINE)


@dataclass
class EvalCase:
    id: str
    file: str
    line: int | None = None
    mode: str = "discovery"
    expected: list[dict] = field(default_factory=list)
    note: str = ""
    reply: str | None = None


@dataclass
class EvalSet:
    path: Path
    description: str
    project: str
    cases: list[EvalCase]


def _reply_text(value) -> str | None:
    if value is None:
        return None
    if isinstance(value, str):
        return value
    return json.dumps(value, ensure_ascii=False)


def load_eval_set(path: str | Path) -> EvalSet:
    set_path = Path(path)
    try:
        data = json.loads(set_path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ValueError(f"cannot read eval set: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise ValueError(f"eval set is not valid JSON: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("cases"), list):
        raise ValueError("eval set must be an object with a `cases` list")
    if data.get("schema") not in (None, EVAL_SET_SCHEMA):
        raise ValueError(f"unsupported eval set schema: {data.get('schema')}")
    cases: list[EvalCase] = []
    seen: set[str] = set()
    for index, raw in enumerate(data["cases"]):
        if not isinstance(raw, dict) or not raw.get("file"):
            raise ValueError(f"case {index}: `file` is required")
        case_id = str(raw.get("id") or f"case-{index + 1}")
        if case_id in seen:
            raise ValueError(f"duplicate case id: {case_id}")
        seen.add(case_id)
        expected = raw.get("expected") or []
        if not isinstance(expected, list):
            raise ValueError(f"case {case_id}: `expected` must be a list")
        line = raw.get("line")
        cases.append(EvalCase(
            id=case_id,
            file=str(raw["file"]),
            line=int(line) if line is not None else None,
            mode=str(raw.get("mode") or "discovery"),
            expected=[dict(item) for item in expected],
            note=str(raw.get("note") or ""),
            reply=_reply_text(raw.get("reply")),
        ))
    if not cases:
        raise ValueError("eval set has no cases")
    return EvalSet(
        path=set_path,
        description=str(data.get("description") or ""),
        project=str(data.get("project") or "project"),
        cases=cases,
    )


def _prompt_key(prompt: str) -> tuple[str | None, int | None]:
    target = _TARGET_RE.search(prompt)
    line = _LINE_RE.search(prompt)
    file = target.group(1).strip() if target else None
    focus: int | None = None
    if line:
        raw = line.group(1).strip()
        if raw.isdigit():
            focus = int(raw)
    return file, focus


class ReplayClient:
    """Deterministic offline client: returns recorded replies per (file, line).

    A key may carry several replies (several cases on the same location);
    they are returned in the recorded order, one per call.
    """

    is_local = True
    structured_output = False

    def __init__(self, replies: dict[tuple[str, int | None], str | list[str]],
                 *, model: str = "replay"):
        self.model = model
        self._recorded: dict[tuple[str, int | None], list[str]] = {}
        for key, value in replies.items():
            self._recorded[key] = [value] if isinstance(value, str) else list(value)
        self.replies: dict[tuple[str, int | None], list[str]] = {}
        self.planned = sum(len(queue) for queue in self._recorded.values())
        self.used = 0
        self.calls = 0
        self.reset()

    def reset(self) -> None:
        """Rewind the queues so a repeated eval run replays the same replies."""
        self.replies = {key: list(queue) for key, queue in self._recorded.items()}
        self.used = 0
        self.calls = 0

    @property
    def unused(self) -> int:
        return self.planned - self.used

    def complete(self, system: str, prompt: str) -> str:
        key = _prompt_key(prompt)
        queue = self.replies.get(key)
        if not queue:
            raise LLMError(f"replay: no recorded reply for {key}", retryable=False)
        self.calls += 1
        self.used += 1
        return queue.pop(0)


def _matching_reply(case: EvalCase) -> tuple[str, int | None]:
    return (Path(case.file).as_posix(), case.line)


def replay_client_for(evalset: EvalSet) -> ReplayClient | None:
    if not all(case.reply is not None for case in evalset.cases):
        return None
    replies: dict[tuple[str, int | None], list[str]] = {}
    for case in evalset.cases:
        replies.setdefault(_matching_reply(case), []).append(case.reply or "")
    return ReplayClient(replies)


def _locations(hypothesis: dict) -> list[tuple[str, int]]:
    result: list[tuple[str, int]] = []
    for item in hypothesis.get("affected_locations") or []:
        loc = item.get("location") if isinstance(item, dict) and "location" in item else item
        if isinstance(loc, dict) and loc.get("file") is not None and loc.get("line") is not None:
            result.append((Path(str(loc["file"])).as_posix(), int(loc["line"])))
    for item in hypothesis.get("evidence") or []:
        if isinstance(item, dict) and item.get("file") is not None \
                and item.get("line") is not None:
            result.append((Path(str(item["file"])).as_posix(), int(item["line"])))
    return result


def _class_matches(expected: dict, hypothesis: dict) -> bool:
    wanted = expected.get("vulnerability_class")
    if not wanted:
        return True
    return str(wanted).strip().lower() == str(hypothesis.get("vulnerability_class", "")).strip().lower()


def _matches(expected: dict, hypothesis: dict) -> bool:
    if not _class_matches(expected, hypothesis):
        return False
    wanted_file = Path(str(expected.get("file", ""))).as_posix()
    wanted_line = expected.get("line")
    for file, line in _locations(hypothesis):
        if file != wanted_file:
            continue
        if wanted_line is None or int(line) == int(wanted_line):
            return True
    return False


def _evidence_hits_expected(expected: dict, hypothesis: dict) -> bool:
    wanted_file = Path(str(expected.get("file", ""))).as_posix()
    wanted_line = expected.get("line")
    for item in hypothesis.get("evidence") or []:
        if not isinstance(item, dict) or item.get("file") is None or item.get("line") is None:
            continue
        if Path(str(item["file"])).as_posix() != wanted_file:
            continue
        if wanted_line is None or int(item["line"]) == int(wanted_line):
            return True
    return False


def _score_case(case: EvalCase, hypotheses: list[dict], rejected: list[dict],
                errors: list[str]) -> dict:
    used: set[int] = set()
    matched_expected: list[bool] = []
    tp = 0
    evidence_hits = 0
    for expected in case.expected:
        hit = None
        for index, hypothesis in enumerate(hypotheses):
            if index in used:
                continue
            if _matches(expected, hypothesis):
                hit = index
                break
        matched_expected.append(hit is not None)
        if hit is not None:
            used.add(hit)
            tp += 1
            if _evidence_hits_expected(expected, hypotheses[hit]):
                evidence_hits += 1
    fp = len(hypotheses) - len(used)
    fn = len(case.expected) - tp
    if errors:
        status = "error"
    elif fp == 0 and fn == 0:
        status = "correct"
    else:
        status = "missed" if fn and not fp else ("false-positive" if fp and not fn else "both")
    return {
        "id": case.id,
        "file": case.file,
        "line": case.line,
        "mode": case.mode,
        "note": case.note,
        "expected": len(case.expected),
        "valid_hypotheses": len(hypotheses),
        "rejected_hypotheses": len(rejected),
        "true_positives": tp,
        "false_positives": fp,
        "false_negatives": fn,
        "evidence_hits": evidence_hits,
        "status": status,
        "errors": list(errors),
        "signature": sorted(
            (Path(str(loc["file"])).as_posix(), int(loc["line"]),
             str(h.get("vulnerability_class", "")).lower())
            for h in hypotheses for loc in (h.get("affected_locations") or [])
            if isinstance(loc, dict) and loc.get("file") is not None and loc.get("line") is not None
        ),
    }


def _run_once(evalset: EvalSet, root: Path, client: LLMClient, *,
              allow_external: bool, budget: Budget, retries: int,
              retry_backoff: float, sleep: Callable[[float], None],
              usage: UsageTracker, audit: AuditLog) -> list[dict]:
    results: list[dict] = []
    for case in evalset.cases:
        errors: list[str] = []
        hypotheses: list[dict] = []
        rejected: list[dict] = []
        try:
            pack = build_context(root, case.file, line=case.line)
            mode_result = run_mode(
                case.mode, pack, client, allow_external=allow_external,
                budget=budget, retries=retries, audit=audit, root=root,
                usage=usage, retry_backoff=retry_backoff, sleep=sleep,
            )
            hypotheses = [h.to_dict() for h in mode_result.hypotheses]
            rejected = list(mode_result.rejected)
            errors = list(mode_result.errors)
        except Exception as exc:  # noqa: BLE001 - one broken case must not stop the set
            errors.append(str(exc))
        results.append(_score_case(case, hypotheses, rejected, errors))
    return results


def _ratio(numerator: float, denominator: float, *, empty: float = 1.0) -> float:
    if denominator == 0:
        return empty
    return round(numerator / denominator, 4)


def _aggregate(case_results: list[dict], usage: UsageTracker) -> dict:
    tp = sum(r["true_positives"] for r in case_results)
    fp = sum(r["false_positives"] for r in case_results)
    fn = sum(r["false_negatives"] for r in case_results)
    valid = sum(r["valid_hypotheses"] for r in case_results)
    rejected = sum(r["rejected_hypotheses"] for r in case_results)
    evidence_hits = sum(r["evidence_hits"] for r in case_results)
    precision = _ratio(tp, tp + fp)
    recall = _ratio(tp, tp + fn)
    f1 = _ratio(2 * precision * recall, precision + recall, empty=0.0) if precision + recall \
        else 0.0
    total_cases = len(case_results)
    errored = sum(1 for r in case_results if r["status"] == "error")
    return {
        "cases_total": total_cases,
        "cases_correct": sum(1 for r in case_results if r["status"] == "correct"),
        "cases_errored": errored,
        "accuracy": _ratio(sum(1 for r in case_results if r["status"] == "correct"), total_cases),
        "true_positives": tp,
        "false_positives": fp,
        "false_negatives": fn,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "valid_hypotheses": valid,
        "rejected_hypotheses": rejected,
        "valid_hypothesis_rate": _ratio(valid, valid + rejected),
        "unsupported_claim_rate": _ratio(rejected, valid + rejected, empty=0.0),
        "evidence_location_accuracy": _ratio(evidence_hits, tp, empty=None),
        "calls": usage.calls,
        "latency_ms_total": usage.latency_ms,
        "latency_ms_avg_per_case": (round(usage.latency_ms / total_cases, 2)
                                    if total_cases else 0.0),
        "prompt_tokens": usage.prompt_tokens,
        "completion_tokens": usage.completion_tokens,
        "estimated_tokens": usage.estimated_tokens,
        "cost_usd": round(usage.cost_usd, 6),
        "cost_usd_per_case": round(usage.cost_usd / total_cases, 6) if total_cases else 0.0,
    }


def run_eval(set_path: str | Path, root: str | Path | None = None, *,
             client: LLMClient | None = None, allow_external: bool = False,
             budget: Budget | None = None, retries: int = 1, repeat: int = 1,
             cost_per_1k_tokens: float | None = None,
             prompt_cost_per_1k: float | None = None,
             completion_cost_per_1k: float | None = None,
             retry_backoff: float = 0.5,
             sleep: Callable[[float], None] = time.sleep) -> dict:
    evalset = load_eval_set(set_path)
    project_root = Path(root) if root is not None else evalset.path.parent / evalset.project
    if not project_root.is_dir():
        raise ValueError(f"eval project directory not found: {project_root}")
    if client is None:
        client = replay_client_for(evalset) or client_from_env()
        if client is None:
            raise ValueError(
                "no client: the eval set has no recorded replies and "
                "PQREADINESS_LLM_API_KEY is not set")
    repeat = max(1, int(repeat))
    settings = budget or Budget(max_calls=max(1, len(evalset.cases) * repeat))
    if cost_per_1k_tokens is not None:
        settings = replace(settings, cost_per_1k_tokens=cost_per_1k_tokens)
    if prompt_cost_per_1k is not None:
        settings = replace(settings, prompt_cost_per_1k=prompt_cost_per_1k)
    if completion_cost_per_1k is not None:
        settings = replace(settings, completion_cost_per_1k=completion_cost_per_1k)
    usage = UsageTracker()
    audit = AuditLog()
    runs: list[list[dict]] = []
    for _ in range(repeat):
        if isinstance(client, ReplayClient):
            client.reset()
        runs.append(_run_once(
            evalset, project_root, client, allow_external=allow_external,
            budget=settings, retries=retries, retry_backoff=retry_backoff,
            sleep=sleep, usage=usage, audit=audit))
    case_results = [item for run in runs for item in run]
    metrics = _aggregate(case_results, usage)
    repeatability = None
    if repeat > 1:
        identical = sum(
            1 for index in range(len(runs[0]))
            if all(run[index]["signature"] == runs[0][index]["signature"]
                   for run in runs[1:])
        )
        repeatability = {
            "runs": repeat,
            "identical_cases": identical,
            "rate": _ratio(identical, len(runs[0])),
        }
    replay = isinstance(client, ReplayClient)
    errored = metrics["cases_errored"]
    run_status = "ok" if errored == 0 else (
        "error" if errored == metrics["cases_total"] else "partial")
    return {
        "schema": EVAL_REPORT_SCHEMA,
        "status": run_status,
        "set": evalset.path.name,
        "description": evalset.description,
        "project": str(project_root),
        "client": {
            "model": str(getattr(client, "model", "unknown")),
            "replay": replay,
            "replays_planned": client.planned if replay else None,
            "replays_used": client.used if replay else None,
            "replays_unused": client.unused if replay else None,
        },
        "prompt_versions": dict(PROMPT_VERSIONS),
        "budget": settings.to_dict(),
        "usage": usage.to_dict(),
        "metrics": metrics,
        "repeatability": repeatability,
        "cases": [
            {key: value for key, value in item.items() if key != "signature"}
            for item in case_results
        ],
        "audit": audit.to_dict(),
        "method": [
            "Each case runs build_context + run_mode (context packing, untrusted-data "
            "framing, JSON parsing, hypothesis validation) as in scan --llm.",
            "Precision, recall and F1 match validated hypotheses one-to-one against "
            "expected (file, line[, vulnerability_class]); a case is correct when it has "
            "no false positives and no false negatives.",
            "valid_hypothesis_rate = valid / (valid + rejected); unsupported_claim_rate "
            "is the rejected share — replies that cite invented files, lines, snippets "
            "or APIs are rejected before scoring.",
            "latency_ms and cost_usd come from the shared usage tracker over all repeats; "
            "metrics cover every repeated case execution, so case counts and usage agree; "
            "cost uses the configured cost_per_1k_tokens and reported or estimated tokens.",
            "A replay client returns prerecorded replies for deterministic CI runs; "
            "the same set can be run against a live provider.",
        ],
        "limitations": [
            "The bundled set is small and synthetic; it checks pipeline correctness and "
            "gives a baseline, not a confidence interval on real repositories.",
            "Replay metrics measure the validator and scoring path, not model quality; "
            "run the set with a live provider for model accuracy.",
            "Latency of a replay client is near zero and reflects local processing only.",
        ],
    }


def report_to_markdown(report: dict) -> str:
    m = report["metrics"]
    lines = [
        "# LLM discovery evaluation",
        "",
        f"- Set: `{report['set']}` — {report.get('description', '')}".rstrip(" —"),
        f"- Project: `{report['project']}`",
        f"- Status: **{report.get('status', 'ok')}**",
        f"- Client: `{report['client']['model']}`"
        + (" (replay, deterministic)" if report["client"]["replay"] else ""),
        f"- Cost basis: prompt ${report['budget']['prompt_cost_per_1k']}/1k, "
        f"completion ${report['budget']['completion_cost_per_1k']}/1k, "
        f"flat ${report['budget']['cost_per_1k_tokens']}/1k; model price table: "
        f"{report['budget']['model_prices'] or 'none'}",
        f"- Prompt versions: {', '.join(f'{k}={v}' for k, v in report['prompt_versions'].items())}",
        "",
        "## Metrics",
        "",
        "| Metric | Value |",
        "|---|---|",
        f"| Cases correct | {m['cases_correct']} / {m['cases_total']} (accuracy {m['accuracy']}) |",
        f"| Precision | {m['precision']} |",
        f"| Recall | {m['recall']} |",
        f"| F1 | {m['f1']} |",
        f"| TP / FP / FN | {m['true_positives']} / {m['false_positives']} / {m['false_negatives']} |",
        f"| Valid hypothesis rate | {m['valid_hypothesis_rate']} "
        f"({m['valid_hypotheses']} valid, {m['rejected_hypotheses']} rejected) |",
        f"| Unsupported claim rate | {m['unsupported_claim_rate']} |",
        f"| Evidence location accuracy | {m['evidence_location_accuracy']} |",
        f"| Model calls | {m['calls']} |",
        f"| Latency | {m['latency_ms_total']} ms total, "
        f"{m['latency_ms_avg_per_case']} ms per case |",
        f"| Tokens (prompt / completion / estimated) | {m['prompt_tokens']} / "
        f"{m['completion_tokens']} / {m['estimated_tokens']} |",
        f"| Cost | ${m['cost_usd']} total, ${m['cost_usd_per_case']} per case |",
    ]
    if report.get("repeatability"):
        rep = report["repeatability"]
        lines.append(
            f"| Repeatability | {rep['identical_cases']} / {m['cases_total']} "
            f"identical across {rep['runs']} runs ({rep['rate']}) |")
    lines += [
        "",
        "## Cases",
        "",
        "| Case | File:line | Expected | Valid | Rejected | TP | FP | FN | Status |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for case in report["cases"]:
        location = f"{case['file']}:{case['line'] if case['line'] is not None else '-'}"
        lines.append(
            f"| {case['id']} | {location} | {case['expected']} | {case['valid_hypotheses']} | "
            f"{case['rejected_hypotheses']} | {case['true_positives']} | "
            f"{case['false_positives']} | {case['false_negatives']} | {case['status']} |")
    lines += ["", "## Method", ""] + [f"- {item}" for item in report["method"]]
    lines += ["", "## Limitations", ""] + [f"- {item}" for item in report["limitations"]]
    return "\n".join(lines) + "\n"
