"""Cross-module boundary fuzzing (§7.6).

Targets are Python functions at a module interface: imported by another file
or called across files in the graph.  Cases are boundary values for the
parameters whose names say key/IV/nonce/secret/data — empty, all-zero and
oversized inputs — run as single calls and as repeated call sequences.

Modes (§7.10): ``static-only`` only plans cases and stores them in the corpus
without executing anything; ``test-assisted``/``generated-tests`` execute each
case once in the bubblewrap OS sandbox; without it probes are refused as
``unsupported`` and never executed; ``deep-testing`` repeats the corpus and adds
longer inputs.  The corpus is deterministic (fixed seed, stable case ids) and
written as JSONL so a failure can be reproduced by its ``case_id``.

Each executed result becomes a hypothesis plus a ``fuzzing`` record that goes
through the §6 Verification Engine; this module never assigns a finding status.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Mapping

from .. import harness
from ..verification import VerificationEngine
from ..verification import evidence as probe_evidence
from ..verification.engine import probe_assessment
from .graph import Graph
from .modes import mode_config

SCHEMA = "pqreadiness-fuzz/1"
CRYPTO_PARAM = re.compile(r"key|secret|iv|nonce|salt", re.IGNORECASE)
DATA_PARAM = re.compile(r"data|msg|message|payload|plain|blob|input|buf|text",
                        re.IGNORECASE)
_IDENT = re.compile(r"[A-Za-z_]\w*")

# Values that a hardened function must reject for a key/IV parameter.
_WEAK_BYTES = (b"", b"\x00" * 16, b"\x00")
_WEAK_STR = ("", "\x00" * 16)


@dataclass
class Case:
    case_id: str
    target_file: str
    function: str
    line: int
    sequence: str            # single | repeat
    args: dict[str, Any] = field(default_factory=dict)
    weak_param: str = ""
    params: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["args"] = {name: _jsonable(value) for name, value in self.args.items()}
        return data


def _jsonable(value: Any) -> Any:
    if isinstance(value, (bytes, bytearray)):
        return {"bytes_hex": bytes(value).hex()}
    return value


def _decode(value: Any) -> Any:
    if isinstance(value, dict) and "bytes_hex" in value:
        return bytes.fromhex(value["bytes_hex"])
    return value


def _kind(name: str) -> str:
    if CRYPTO_PARAM.search(name) or DATA_PARAM.search(name):
        return "bytes"
    if re.match(r"^(n|len|length|size|count|rounds|bits|num\w*|max\w*)$", name, re.I):
        return "int"
    if re.match(r"^(name|text|label|mode|path|alg\w*)$", name, re.I):
        return "str"
    return "bytes"


def _default_value(name: str) -> Any:
    kind = _kind(name)
    if kind == "bytes":
        return b"\x00" * 16 if CRYPTO_PARAM.search(name) else b"pqreadiness"
    if kind == "int":
        return 1
    if kind == "str":
        return "pqreadiness"
    return b"pqreadiness"


def _weak_values(name: str, deep: bool) -> list[Any]:
    if _kind(name) == "bytes":
        values = list(_WEAK_BYTES)
        if deep:
            values += [b"\xff" * 4096, b"\x00" * 65536]
        return values
    if _kind(name) == "str":
        return list(_WEAK_STR)
    return [0, -1]


def _python_files(graph: Graph) -> set[str]:
    return {path for path, facts in graph.files.items()
            if path.endswith(".py") and facts.functions}


def targets(graph: Graph) -> list[tuple[str, str, int, list[str]]]:
    """Python functions at a module interface: (file, name, line, params)."""
    py_files = _python_files(graph)
    imported: set[str] = set()
    called: set[tuple[str, str]] = set()
    for edge in graph.edges:
        if edge.kind == "import" and edge.resolved and edge.target.startswith("file:"):
            target = edge.target.removeprefix("file:")
            if target != edge.source.removeprefix("file:") and target in py_files:
                imported.add(target)
        if edge.kind == "calls" and edge.resolved:
            source = graph.nodes.get(edge.source)
            target = graph.nodes.get(edge.target)
            if (source is not None and target is not None
                    and target.kind == "function" and target.path in py_files
                    and target.path != source.path):
                called.add((target.path, target.id.rsplit(":", 1)[-1]))
    found = []
    for relative in sorted(py_files):
        for function in graph.files[relative].functions:
            name = function["name"]
            if name.startswith("_"):
                continue
            if relative in imported or (relative, name) in called:
                found.append((relative, name, int(function["line"]),
                              list(function.get("params") or ())))
    return found


def unsupported_targets(graph: Graph) -> list[dict[str, Any]]:
    """Non-Python module interfaces that need a real OS-level runner (§8.5)."""
    found = []
    for relative in sorted(graph.files):
        facts = graph.files[relative]
        if relative.endswith(".py") or not facts.functions:
            continue
        for function in facts.functions:
            name = function["name"]
            if name.startswith("_"):
                continue
            found.append({
                "file": relative,
                "language": facts.language,
                "function": name,
                "line": int(function["line"]),
                "status": "unsupported",
                "reason": f"no OS-level runner for {facts.language}; only static graph evidence",
            })
    return found


def plan(graph: Graph, root: str = "", *, mode: str = "static-only",
         max_targets: int = 8) -> list[Case]:
    config = mode_config(mode)
    deep = mode == "deep-testing"
    cases: list[Case] = []
    for relative, name, line, params in targets(graph)[:max_targets]:
        clean = [p for p in params if _IDENT.fullmatch(p) and p not in ("self", "cls")]
        crypto = [p for p in clean if CRYPTO_PARAM.search(p)]
        if not crypto:
            continue
        for param in crypto:
            for value in _weak_values(param, deep):
                for sequence in ("single", "repeat"):
                    args = {other: _default_value(other) for other in clean}
                    args[param] = value
                    digest = hashlib.sha256(
                        json.dumps([relative, name, sequence, param, str(value)],
                                   sort_keys=True).encode("utf-8")).hexdigest()[:12]
                    cases.append(Case(
                        case_id=f"f-{digest}", target_file=relative, function=name,
                        line=line, sequence=sequence, args=args,
                        weak_param=param, params=clean))
    if config["iterations"] > 1:
        cases = cases * config["iterations"]
    return cases


@probe_evidence._trusted_source_result
def probe(case: Case, root: str) -> str:
    target = f"{str(root).rstrip('/')}/{case.target_file}"
    args = {name: _decode(value) for name, value in case.args.items()}
    calls = 2 if case.sequence == "repeat" else 1
    return f'''\
import importlib.util
import sys

TARGET = {json.dumps(target)}
FUNCTION = {json.dumps(case.function)}
ARGS = {args!r}
CALLS = {calls}
WEAK = {json.dumps(case.weak_param)}

spec = importlib.util.spec_from_file_location("pqr_fuzz_target", TARGET)
module = importlib.util.module_from_spec(spec)
sys.modules["pqr_fuzz_target"] = module
try:
    spec.loader.exec_module(module)
except BaseException as exc:
    finish("inconclusive", "import failed: " + type(exc).__name__ + ": " + str(exc)[:200])
    raise SystemExit(0)

fn = getattr(module, FUNCTION, None)
if not callable(fn):
    finish("inconclusive", "target function not found")
    raise SystemExit(0)

for _ in range(CALLS):
    try:
        fn(**ARGS)
    except (ValueError, KeyError, OverflowError) as exc:
        finish_evidence("signature-verification", [{{"inputs": {{"weak_param": WEAK}},
            "observations": {{"expected": "reject", "accepted": "false"}}}}],
            target=FUNCTION, detail="weak value rejected: " + type(exc).__name__)
        raise SystemExit(0)
    except BaseException as exc:
        finish("inconclusive", "call failed: " + type(exc).__name__ + ": " + str(exc)[:160])
        raise SystemExit(0)
finish_evidence("signature-verification", [{{"inputs": {{"weak_param": WEAK}},
    "observations": {{"expected": "reject", "accepted": "true"}}}}],
    target=FUNCTION, detail="weak boundary value accepted for parameter " + WEAK)
'''


def run(graph: Graph, root: str, *, mode: str = "static-only",
        limits: harness.Limits | None = None,
        corpus_dir: str | Path | None = None) -> dict[str, Any]:
    config = mode_config(mode)
    cases = plan(graph, root, mode=mode)
    engine = VerificationEngine(root, limits=limits, execute=config["execute"])
    results = []
    corpus_path = ""
    if corpus_dir:
        directory = Path(corpus_dir)
        directory.mkdir(parents=True, exist_ok=True)
        corpus = directory / "fuzz-corpus.jsonl"
        corpus.write_text("".join(json.dumps(case.to_dict(), ensure_ascii=False) + "\n"
                                  for case in cases), encoding="utf-8")
        corpus_path = str(corpus)
    executed = 0
    for case in cases:
        evidence = [{"file": case.target_file, "line": case.line,
                     "snippet": f"def {case.function}"}]
        hypothesis = {
            "hypothesis_id": f"h-{case.case_id}",
            "title": f"Boundary value accepted at {case.function}",
            "vulnerability_class": "weak-boundary-input",
            "description": f"{case.sequence} call(s) with weak {case.weak_param}",
            "affected_locations": [{"file": case.target_file, "line": case.line}],
            "evidence": evidence,
            "missing_security_invariant": "keys and IVs must be validated at module boundaries",
            "attack_preconditions": ["attacker controls the parameter value"],
            "potential_impact": "operation proceeds with an empty or all-zero key/IV",
            "verification_plan": [f"execute {case.function} with boundary {case.weak_param}"],
            "confidence_rationale": "boundary case from deterministic corpus",
        }
        records = []
        if config["execute"]:
            run_result = harness.run(probe(case, root), root=root, limits=limits)
            executed += 1
            outcome, detail, _assessed = probe_assessment(run_result, "defect")
            raw_result = run_result.result
            records.append({
                "method": "fuzzing",
                "claim": "defect",
                "outcome": outcome,
                "case_id": case.case_id,
                "sequence": case.sequence,
                "detail": detail,
                "limits": run_result.limits.to_dict(),
                "seconds": run_result.seconds,
                "probe_sha256": run_result.probe_sha256,
                "run_id": run_result.run_id,
                "exit_code": run_result.exit_code,
                "probe_result": dict(raw_result) if isinstance(raw_result, Mapping) else None,
                "harness": run_result.provenance(),
            })
        else:
            records.append({
                "method": "fuzzing",
                "claim": "defect",
                "outcome": "not-run",
                "case_id": case.case_id,
                "sequence": case.sequence,
                "detail": "режим static-only: кейс только записан в корпус",
            })
        verified = engine.verify(hypothesis, records=records)
        results.append({
            "case_id": case.case_id,
            "target_file": case.target_file,
            "function": case.function,
            "line": case.line,
            "sequence": case.sequence,
            "weak_param": case.weak_param,
            "status": verified["status"],
            "records": verified["records"],
            "refused_records": verified["refused_records"],
            "finding": verified["finding"],
        })
    return {
        "schema": SCHEMA,
        "mode": mode,
        "seed": 0,
        "corpus": corpus_path,
        "planned": len(cases),
        "executed": executed,
        "results": results,
        "unsupported": unsupported_targets(graph),
    }
