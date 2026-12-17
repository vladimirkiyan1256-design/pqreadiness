"""§4 Stage 2: semantic analyzers connected to the main scan pipeline.

One pass over the same roots the scan uses runs the existing analyzers —
AST front ends, Python call graph, taint analysis and state analysis — and
reports what they proved, what they could not resolve and whether the
component ran at all.  Every finding goes through ``finding.Finding``.
Nothing here touches the network: the analyzers use only the standard
library, and a component that cannot run is recorded as ``unavailable``
instead of being treated as "clean".

Absence of a finding is never reported as absence of a vulnerability: the
summary carries the limits of each component and the count of unknowns.
"""

from __future__ import annotations

import traceback
from pathlib import Path
from typing import Any

from .. import excludes
from . import ast_frontends, py_callgraph, py_state, py_taint
from .py_callgraph import SKIP_DIRS
from .source import looks_like_test

OFFLINE = True

DEFAULT_EXCLUDE_DIRS = {"node_modules", ".git", ".venv", "venv", "dist", "build",
                        "target", "__pycache__", "pqreadiness-out", "oss-reports"}


def _callgraph(root: Path, files: list[Path] | None, exclude_tests: bool,
               exclude=()):
    return py_callgraph.build(root, files, exclude_tests, exclude=exclude)


def _taint(root: Path, files: list[Path] | None, exclude_tests: bool,
           exclude=()):
    return py_taint.build(root, files, exclude_tests, exclude=exclude)


def _state(root: Path, files: list[Path] | None, exclude_tests: bool,
           exclude=()):
    return py_state.build(root, files, exclude_tests=exclude_tests,
                          exclude=exclude)


def _allowed(root: Path, files: list[Path] | None, exclude_tests: bool,
             exclude) -> list[Path]:
    """The same scope the source scan applies: skip dirs, excludes and tests."""
    if files is None:
        candidates = []
        for path in sorted(root.rglob("*.py")):
            rel = path.relative_to(root)
            if any(part in SKIP_DIRS or part in DEFAULT_EXCLUDE_DIRS
                   for part in rel.parts):
                continue
            candidates.append((path, str(rel)))
    else:
        candidates = []
        for path in files:
            if path.suffix != ".py":
                continue
            try:
                rel = str(path.relative_to(root))
            except ValueError:
                rel = str(path)
            candidates.append((path, rel))
    allowed: list[Path] = []
    for path, rel in candidates:
        if excludes.matches(rel, exclude):
            continue
        if exclude_tests and looks_like_test(rel):
            continue
        allowed.append(path)
    return allowed


def _roots(paths: list[str]) -> list[tuple[Path, list[Path] | None]]:
    grouped: dict[Path, list[Path] | None] = {}
    for raw in paths:
        path = Path(raw)
        if path.is_file():
            base = path.resolve().parent
            files = grouped.setdefault(base, [])
            if files is not None:
                files.append(path.resolve())
        else:
            grouped[path.resolve()] = None
    return list(grouped.items())


def _has_python(root: Path, files: list[Path] | None) -> bool:
    if files is not None:
        return any(f.suffix == ".py" for f in files)
    if root.is_file():
        return root.suffix == ".py"
    for candidate in root.rglob("*.py"):
        rel = candidate.relative_to(root)
        if any(part in DEFAULT_EXCLUDE_DIRS for part in rel.parts):
            continue
        return True
    return False


def _frontend_summary() -> dict[str, Any]:
    return {
        "status": "ok",
        "offline": OFFLINE,
        "frontends": [
            {
                "id": f.id,
                "parser": f.parser,
                "extensions": list(f.extensions),
                "limits": list(f.limits),
            }
            for f in ast_frontends.FRONTENDS
        ],
        "note": "языки вне Python разбираются фронтендами §4.2 для поиска и "
                "reachability; межпроцедурные анализаторы покрывают только Python",
    }


def analyze(paths: list[str], *, exclude_tests: bool = False,
            exclude=()) -> tuple[list[Any], dict]:
    """Run the semantic components and return Finding records plus a status map."""
    from .. import finding as finding_mod

    roots = [(root, _allowed(root, files, exclude_tests, exclude))
             for root, files in _roots(paths)]
    findings: list[Any] = []
    warnings: list[str] = []
    limitations: list[str] = [
        "анализаторы работают только по исходному коду Python и не выполняют его",
        "отсутствие находки не означает отсутствия уязвимости",
    ]
    components: dict[str, Any] = {"ast-frontends": _frontend_summary()}
    has_python = any(_has_python(root, files) for root, files in roots)

    # --- call graph -----------------------------------------------------
    graph_entries = []
    graph_error = ""
    if not has_python:
        callgraph_status = "not_applicable"
    else:
        callgraph_status = "ok"
        graph_failures: list[str] = []
        for root, files in roots:
            try:
                graph = _callgraph(root, files, exclude_tests, exclude)
            except (ImportError, AttributeError) as exc:
                callgraph_status = "unavailable"
                graph_error = f"analyzer unavailable: {type(exc).__name__}: {exc}"
                warnings.append(f"call-graph: {graph_error}")
                graph_failures.append(graph_error)
                continue
            except Exception as exc:
                callgraph_status = "error"
                graph_error = f"internal error: {type(exc).__name__}: {exc}"
                warnings.append(f"call-graph: {graph_error}")
                graph_failures.append(graph_error)
                continue
            graph_entries.append({"root": str(root), "graph": graph})
        if graph_failures and graph_entries:
            callgraph_status = "partial"
            graph_error = "; ".join(graph_failures)

    if callgraph_status == "not_applicable":
        components["call-graph"] = {
            "status": callgraph_status,
            "reason": "Python-файлов в цели сканирования нет",
        }
    elif callgraph_status == "unavailable":
        components["call-graph"] = {"status": callgraph_status, "reason": graph_error}
    elif callgraph_status == "error":
        components["call-graph"] = {"status": "error", "reason": graph_error}
    elif callgraph_status == "partial":
        components["call-graph"] = {"status": "partial", "reason": graph_error}
    else:
        functions = sum(len(entry["graph"].functions) for entry in graph_entries)
        edges = sum(len(entry["graph"].edges) for entry in graph_entries)
        unresolved = [call for entry in graph_entries
                      for call in entry["graph"].unresolved]
        crypto_calls = sum(len(entry["graph"].crypto_calls)
                           for entry in graph_entries)
        components["call-graph"] = {
            "status": "ok",
            "functions": functions,
            "edges": edges,
            "crypto_calls": crypto_calls,
            "unresolved": len(unresolved),
            "limitations": sorted({call.reason for call in unresolved})[:20],
            "note": "неразрешённые вызовы не додумываются: путь через них "
                    "помечается как hypothetical/unknown",
        }
        if unresolved:
            limitations.append(
                f"call-graph: {len(unresolved)} вызовов не разрешено статически")

    # --- taint analysis -------------------------------------------------
    if not has_python:
        components["taint"] = {"status": "not_applicable",
                               "reason": "Python-файлов в цели сканирования нет"}
    else:
        paths_out = []
        failed_roots = 0
        failure_statuses: list[str] = []
        failure_reasons: list[str] = []
        failure_tb = ""
        for root, files in roots:
            try:
                paths_out.extend((root, p) for p in _taint(root, files, exclude_tests, exclude))
            except (ImportError, AttributeError) as exc:
                failed_roots += 1
                failure_statuses.append("unavailable")
                failure_reasons.append(f"analyzer unavailable: {type(exc).__name__}: {exc}")
            except Exception as exc:
                failed_roots += 1
                failure_statuses.append("error")
                failure_reasons.append(f"internal error: {type(exc).__name__}: {exc}")
                failure_tb = traceback.format_exc(limit=4)
        for reason in failure_reasons:
            warnings.append(f"taint: {reason}")
        ok_roots = len(roots) - failed_roots
        taint_status = "ok"
        taint_reason = ""
        if failed_roots:
            if ok_roots == 0:
                status = "error" if "error" in failure_statuses else "unavailable"
                extra = {"traceback": failure_tb} if status == "error" else {}
                components["taint"] = {"status": status,
                                       "reason": "; ".join(failure_reasons), **extra}
                paths_out = []
            else:
                taint_status = "partial"
                taint_reason = "; ".join(failure_reasons)
        if ok_roots or not failed_roots:
            sanitized = sum(1 for _, p in paths_out if p.sanitized)
            validated = sum(1 for _, p in paths_out if p.validated)
            reported = [item for item in paths_out
                        if not item[1].sanitized and not item[1].validated]
            hypothetical = 0
            confirmed = 0
            for root, path in reported:
                configured = all(step.status == "confirmed" for step in path.steps)
                if configured:
                    confirmed += 1
                else:
                    hypothetical += 1
                findings.append(finding_mod.from_taint_path(
                    path, root=str(root),
                    severity="medium" if configured else "low"))
            components["taint"] = {
                "status": taint_status,
                "reason": taint_reason,
                "paths": len(paths_out),
                "reported": len(reported),
                "confirmed": confirmed,
                "hypothetical": hypothetical,
                "sanitized": sanitized,
                "validated": validated,
                "note": "очищенные и провалидированные пути не считаются "
                        "находками; гипотетические пути помечены low confidence",
            }
            if hypothetical:
                limitations.append(
                    f"taint: {hypothetical} путей гипотетические (неразрешённый "
                    "вызов или получатель)")

    # --- state analysis -------------------------------------------------
    if not has_python:
        components["state"] = {"status": "not_applicable",
                               "reason": "Python-файлов в цели сканирования нет"}
    else:
        state_findings = []
        state_failed = 0
        state_statuses: list[str] = []
        state_reasons: list[str] = []
        state_tb = ""
        for root, files in roots:
            try:
                state_findings.extend((root, item) for item in _state(
                    root, files, exclude_tests, exclude))
            except (ImportError, AttributeError) as exc:
                state_failed += 1
                state_statuses.append("unavailable")
                state_reasons.append(f"analyzer unavailable: {type(exc).__name__}: {exc}")
            except Exception as exc:
                state_failed += 1
                state_statuses.append("error")
                state_reasons.append(f"internal error: {type(exc).__name__}: {exc}")
                state_tb = traceback.format_exc(limit=4)
        for reason in state_reasons:
            warnings.append(f"state: {reason}")
        state_ok = len(roots) - state_failed
        if state_failed and state_ok == 0:
            status = "error" if "error" in state_statuses else "unavailable"
            extra = {"traceback": state_tb} if status == "error" else {}
            components["state"] = {"status": status,
                                   "reason": "; ".join(state_reasons), **extra}
        elif state_failed or state_ok:
            rules: dict[str, int] = {}
            for root, item in state_findings:
                rules[item.rule] = rules.get(item.rule, 0) + 1
                findings.append(finding_mod.from_state(item, root=str(root)))
            components["state"] = {
                "status": "partial" if state_failed else "ok",
                "reason": "; ".join(state_reasons),
                "findings": len(state_findings),
                "rules": rules,
                "note": "проверяются только смоделированные сценарии §4.5; "
                        "остальные состояния не анализируются",
            }

    # --- reachability ---------------------------------------------------
    components["reachability"] = {
        "status": "ok",
        "mechanisms": ["ast/reach_lite (источники)", "граф вызовов Python",
                       "taint-анализ Python"],
        "note": "reachability без доказанного пути остаётся unknown; "
                "unknown не считается недостижимостью",
    }

    python_statuses = [components[name]["status"]
                       for name in ("call-graph", "taint", "state")]
    if not has_python:
        overall = "ok"
    elif all(status == "unavailable" for status in python_statuses):
        overall = "unavailable"
    elif any(status in ("unavailable", "error", "partial") for status in python_statuses):
        # An internal error is worse than a missing backend: it means the
        # component ran and did not finish, so coverage is partial at best.
        overall = "partial"
    else:
        overall = "ok"
    summary = {
        "status": overall,
        "offline": OFFLINE,
        "components": components,
        "warnings": warnings,
        "limitations": limitations,
        "unknown": "отсутствие результата не интерпретируется как отсутствие уязвимости",
    }
    return findings, summary


def attach(paths: list[str], result, *, exclude_tests: bool = False,
           exclude=(), enabled: bool = True) -> dict[str, Any]:
    """Run the semantic pass and add its findings to ``result``."""
    if not enabled:
        result.semantic = {
            "status": "disabled",
            "offline": OFFLINE,
            "components": {},
            "warnings": [],
            "limitations": ["семантический анализ отключён вызовом сканера"],
            "unknown": "отсутствие результата не интерпретируется как отсутствие уязвимости",
        }
        return result.semantic
    records, summary = analyze(paths, exclude_tests=exclude_tests, exclude=exclude)
    for record in records:
        result.add_finding(record)
    result.semantic = summary
    return summary
