"""Generated integration tests (master specification §7.5).

The §7.3 paths say which value is expected to travel from a source to a crypto
call.  This module turns those paths into tests that *run* the component and
check one concrete hypothesis about the interaction:

* ``nonce-constant`` — the nonce/IV seen at the sink is the same in two
  identical invocations, i.e. the value is static and reused;
* ``reaches-sink`` — the call is executed at all, so the path is not a guess
  about which function calls which.

Each test runs through :mod:`pqreadiness.harness` (§6.4): a separate process
with CPU/memory/time limits, a temporary working directory and a fixed seed.
Execution uses the bubblewrap OS sandbox when available; when it is missing,
the probe is refused as ``unsupported`` instead of running unsandboxed.
Python probes run in the harness; Go, Java, JavaScript, Rust, C, C++ and C#
probes are generated as standalone programs and built and run through the
same sandbox.  Arguments for the enclosing function are synthesised from
parameter names; when the function rejects them the test reports ``error``,
not a pass.

Limits, stated:

* Python, Go, Java, JavaScript, TypeScript, Kotlin, Rust, C, C++ and C# are
  supported when their toolchain is installed; other languages are reported
  as ``unsupported`` with the reason, never as a pass;
* a function that needs an argument the synthesiser cannot guess fails at the
  first call, and the result is ``error`` — the finding keeps its status;
* ``nonce-constant`` compares two calls with the same arguments.  That proves
  reuse for a static IV and never proves freshness for every input: the record
  says "два одинаковых вызова", and a fresh nonce is only evidence for that
  path, not a proof of safety;
* the sink line is matched by file, line and function name from the graph.  A
  file edited after the scan makes the test miss the line; it then reports
  ``not-reached`` instead of a wrong verdict.

The status a test can produce is assigned in :mod:`pqreadiness.verify`, the
§6 entry point, never here: §7.9 forbids cross-module analysis from changing a
finding's status by itself.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any, Iterable

from .. import harness
from ..verify import status_for
from ..verification import evidence as probe_evidence
from . import runners

MAX_TESTS = 25
CALLS = 2

_BYTES = re.compile(r"key|iv|nonce|salt|data|msg|message|payload|plain|blob|token"
                    r"|secret|input|buf|text|cipher|ctx|value", re.IGNORECASE)
_INT = re.compile(r"^(n|len|length|size|count|iterations|rounds|bits|block|width|"
                  r"depth|num\w*|max\w*|min\w*)$", re.IGNORECASE)
_IDENT = re.compile(r"[A-Za-z_]\w*")


@dataclass
class Test:
    """One planned test, tied to the asset and the path it came from."""

    id: str
    kind: str
    claim: str            # defect | reachability
    hypothesis: str
    file: str
    line: int
    function: str
    language: str
    names: list[str] = field(default_factory=list)
    args: dict[str, Any] = field(default_factory=dict)
    asset: Any = None
    reason: str = ""

    def plan_record(self) -> dict:
        return {"id": self.id, "kind": self.kind, "hypothesis": self.hypothesis,
                "file": self.file, "line": self.line, "function": self.function,
                "language": self.language}


def _suffix(path: str) -> str:
    name = path.rsplit(".", 1)
    return "." + name[1].lower() if len(name) == 2 else ""


def _language(path: str) -> str:
    suffix = _suffix(path)
    return {".py": "python", ".go": "go", ".java": "java", ".kt": "kotlin",
            ".rs": "rust", ".c": "c", ".h": "c", ".cpp": "c++", ".cc": "c++",
            ".cxx": "c++", ".cs": "csharp", ".ts": "typescript",
            ".tsx": "typescript", ".js": "javascript", ".mjs": "javascript",
            ".cjs": "javascript", ".jsx": "jsx"}.get(suffix, suffix.lstrip(".") or "unknown")


def _literal(text: str) -> Any:
    """A module-level constant literal: int, str, bytes or None."""
    text = text.strip()
    if re.fullmatch(r"-?\d+", text):
        return int(text)
    if len(text) >= 2 and text[0] == text[-1] and text[0] in "'\"":
        return text[1:-1]
    if len(text) >= 3 and text[0] in "bB" and text[1] == text[-1] and text[1] in "'\"":
        return text[2:-1].encode("utf-8", "replace")
    return None


def _arguments(function: dict, constants: dict[str, Any] | None = None) -> dict[str, Any]:
    """Best-effort values for the parameters: typed by name, seeded by constants.

    A parameter whose name matches a module-level constant literal gets that
    constant; otherwise the guess is by name (bytes-like, int, string).  The
    graph stores parameter names, not real types, so a wrong guess surfaces as
    ``error`` from the harness, never as a finding.
    """
    constants = constants or {}
    values: dict[str, Any] = {}
    for name in function.get("params") or ():
        if name in ("self", "cls") or not _IDENT.fullmatch(name):
            continue
        if name in constants and constants[name] is not None:
            values[name] = constants[name]
        elif _BYTES.search(name):
            values[name] = b"\x00" * 16
        elif _INT.match(name):
            values[name] = 1
        else:
            values[name] = "pqreadiness"
    return values


def _names(path: dict) -> list[str]:
    found = []
    for step in path.get("steps") or ():
        name = step.get("name") or ""
        if _IDENT.fullmatch(name) and name not in found:
            found.append(name)
    sink = (path.get("sink") or {}).get("name") or ""
    if _IDENT.fullmatch(sink) and sink not in found:
        found.append(sink)
    return found[:8]


def _step_key(step: Any) -> dict[str, Any]:
    if not isinstance(step, dict):
        return {"file": "", "line": 0, "function": "", "name": "", "channel": ""}
    try:
        line = int(step.get("line") or 0)
    except (TypeError, ValueError):
        line = 0
    return {"file": str(step.get("file") or ""), "line": line,
            "function": str(step.get("function") or ""),
            "name": str(step.get("name") or ""),
            "channel": str(step.get("channel") or "")}


def _path_identity(asset_id: str, path: dict) -> str:
    """Canonical identity of one data-flow path, independent of dict order."""
    steps = list(path.get("steps") or ())
    source = path.get("source")
    if not isinstance(source, dict):
        source = steps[0] if steps else {}
    sink = path.get("sink") if isinstance(path.get("sink"), dict) else {}
    sink_key = _step_key(sink)
    sink_key.pop("channel", None)
    identity = {
        "asset": str(asset_id or ""),
        "material": str(path.get("material") or ""),
        "source": _step_key(source),
        "sink": sink_key,
        "steps": [_step_key(step) for step in steps],
    }
    return json.dumps(identity, sort_keys=True, ensure_ascii=False,
                      separators=(",", ":"))


def plan(graph, assets: Iterable[Any], root: str) -> list[Test]:
    """One test per unique (asset, §7.3 path).

    Only genuinely identical paths — same asset, material, source, sink
    (file, line, function, name) and ordered steps (each with its channel) —
    are deduplicated.  A ``channel`` key on the sink dict itself is ignored:
    producers do not emit it, and the sink step's channel is already part of
    the ordered steps.  Every distinct path gets its own Test
    record with a stable identifier derived from that identity, so no path
    disappears before its fate is explicit: a path the graph calls
    ``unreachable``, one without a sink location or graph function
    description, and a test beyond MAX_TESTS carry a reason and are recorded
    as ``not-run`` / ``not-verified``.  A language without a registered runner
    is recorded as ``unsupported`` / ``needs-manual-review``.  None of these
    outcomes counts as a passed check.  ``confirmed`` paths are preferred over
    ``hypothetical`` ones, since a hypothetical hop is the one worth checking.
    """
    tests: list[Test] = []
    seen: set[str] = set()
    used_ids: set[str] = set()
    rank = {"confirmed": 0, "hypothetical": 1, "unreachable": 2}
    for asset in assets:
        paths = list(getattr(asset, "data_flow_paths", ()) or ())
        if not paths:
            continue
        paths.sort(key=lambda item: rank.get(item.get("status"), 3))
        for path in paths:
            sink = path.get("sink") or {}
            file = sink.get("file") or ""
            function = sink.get("function") or ""
            try:
                line = int(sink.get("line") or 0)
            except (TypeError, ValueError):
                line = 0
            identity = _path_identity(str(getattr(asset, "asset_id", "") or ""), path)
            if identity in seen:
                continue
            seen.add(identity)
            content_hash = hashlib.sha256(identity.encode("utf-8")).hexdigest()
            size = 12
            identifier = content_hash[:size]
            while identifier in used_ids and size < len(content_hash):
                size += 4
                identifier = content_hash[:size]
            used_ids.add(identifier)
            language = _language(file) if file else "unknown"
            hypothesis = "криптографический вызов достижим при исполнении компонента"
            if path.get("status") == "unreachable":
                tests.append(Test(
                    id=f"t-{identifier}", kind="reaches-sink", claim="reachability",
                    hypothesis=hypothesis, file=file, line=line, function=function,
                    language=language, asset=asset,
                    reason="unreachable: граф помечает путь недостижимым — тест не планируется"))
                continue
            if not file or not function or not line:
                tests.append(Test(
                    id=f"t-{identifier}", kind="reaches-sink", claim="reachability",
                    hypothesis=hypothesis, file=file, line=line, function=function,
                    language=language, asset=asset,
                    reason="missing-sink: в пути нет файла, функции или строки приёмника"))
                continue
            facts = graph.files.get(file)
            info = None
            constants: dict[str, Any] = {}
            if facts is not None:
                info = next((item for item in facts.functions
                             if item.get("name") == function), None)
                constants = {item.get("name", ""): _literal(item.get("value", ""))
                             for item in facts.globals}
            if runners.runner_for(language) is None:
                tests.append(Test(
                    id=f"t-{identifier}", kind="reaches-sink", claim="reachability",
                    hypothesis=hypothesis, file=file, line=line, function=function,
                    language=language, asset=asset,
                    reason=(f"unsupported: для языка {language} нет зарегистрированного "
                            "раннера — тест не запускается и не считается пройденным")))
                continue
            if info is None:
                tests.append(Test(
                    id=f"t-{identifier}", kind="reaches-sink", claim="reachability",
                    hypothesis=hypothesis, file=file, line=line, function=function,
                    language=language, asset=asset,
                    reason="missing-sink: в графе нет описания функции приёмника"))
                continue
            names = _names(path)
            source = next(iter(path.get("steps") or ()), {})
            # A nonce that arrives as a parameter is the same in two identical
            # calls by construction, so comparing the calls would "confirm" a
            # defect that does not exist.  Only a value that originates inside
            # the component (local, global, field) can be shown to be static
            # this way.
            if (path.get("material") == "nonce" and sink.get("name")
                    and source.get("channel") != "param"):
                tests.append(Test(
                    id=f"t-{identifier}", kind="nonce-constant", claim="defect",
                    hypothesis=("значение nonce/IV, попадающее в криптографический вызов, "
                                "одинаково при двух одинаковых вызовах компонента"),
                    file=file, line=line, function=function,
                    language=language, names=[sink["name"]],
                    args=_arguments(info, constants), asset=asset))
            else:
                tests.append(Test(
                    id=f"t-{identifier}", kind="reaches-sink", claim="reachability",
                    hypothesis=hypothesis, file=file, line=line, function=function,
                    language=language, names=names,
                    args=_arguments(info, constants), asset=asset))
    active = 0
    for test in tests:
        if test.reason:
            continue
        active += 1
        if active > MAX_TESTS:
            test.reason = (f"deferred: лимит {MAX_TESTS} проверяющих тестов на граф "
                           "исчерпан — гипотеза записана, но не запускалась")
    return tests


@probe_evidence._trusted_source_result
def probe(test: Test, root: str) -> str:
    """The probe source: import the module, call the function twice, record
    what the tracked variables held on the sink line — as digests, so a key
    never lands in a report."""
    target = f"{str(root).rstrip('/')}/{test.file}"
    return f'''\
import hashlib
import importlib.util
import sys

TARGET = {json.dumps(target)}
FUNCTION = {json.dumps(test.function)}
SINK_LINE = {int(test.line)}
NAMES = {json.dumps(test.names)}
ARGS = {test.args!r}
CALLS = {CALLS}
KIND = {json.dumps(test.kind)}

spec = importlib.util.spec_from_file_location("pqr_target", TARGET)
module = importlib.util.module_from_spec(spec)
sys.modules["pqr_target"] = module
try:
    spec.loader.exec_module(module)
except BaseException as exc:
    finish("error", "import failed: " + type(exc).__name__ + ": " + str(exc)[:200])
    raise SystemExit(0)

def digest(value):
    try:
        raw = repr(value).encode("utf-8", "replace")
    except BaseException:
        return "unrepresentable"
    return hashlib.sha256(raw).hexdigest()

def resolve():
    if hasattr(module, FUNCTION):
        return getattr(module, FUNCTION), ""
    for value in vars(module).values():
        if isinstance(value, type) and hasattr(value, FUNCTION):
            try:
                return getattr(value(), FUNCTION), ""
            except BaseException as exc:
                return None, "cannot instantiate " + value.__name__ + ": " + type(exc).__name__
    return None, "function " + FUNCTION + " is not defined in the module"

function, why = resolve()
if function is None:
    finish("error", why)
    raise SystemExit(0)

calls = []
state = {{"hits": 0}}

def tracer(frame, event, arg):
    if frame.f_code.co_name != FUNCTION:
        return tracer
    if event == "call":
        calls.append([])
    elif event == "line" and frame.f_lineno == SINK_LINE and calls:
        state["hits"] += 1
        for name in NAMES:
            if name in frame.f_locals:
                pair = [name, digest(frame.f_locals[name])]
                if pair not in calls[-1]:
                    calls[-1].append(pair)
    return tracer

error = ""
previous = sys.gettrace()
sys.settrace(tracer)
try:
    for _ in range(CALLS):
        function(**ARGS)
except BaseException as exc:
    error = type(exc).__name__ + ": " + str(exc)[:200]
finally:
    sys.settrace(previous)

payload = {{"reached": state["hits"] > 0, "calls": calls, "error": error}}
if not state["hits"] and error:
    finish("error", error, payload)
elif not state["hits"]:
    finish("not-reached", "", payload)
elif KIND == "nonce-constant" and NAMES:
    evidence_calls = []
    for index, call in enumerate(calls[:CALLS]):
        evidence_calls.append({{
            "inputs": {{"arguments": digest(ARGS), "call": index}},
            "observations": {{str(name): str(value) for name, value in call}}}})
    finish_evidence("nonce-uniqueness", evidence_calls,
                    variable=str(NAMES[0]), target=FUNCTION)
else:
    finish("reached", "", payload)
'''


def _digests(call: list) -> dict[str, str]:
    return {str(name): str(value) for name, value in call}


def evaluate(test: Test, run: harness.Run) -> dict:
    """The test result as it lands in the finding's ``validation``.

    The outcome is derived by the verification engine from the attested
    execution state and the structured observations written by the probe
    (``verification.evidence``); the probe's own outcome/claim fields are
    never trusted.
    """
    from ..verification import engine as verification_engine

    detail = run.detail
    _assessed: dict[str, Any] = {}
    if run.outcome not in ("timeout", "error", "not-run", "unsupported") and not (
            run.isolated and run.sandbox == harness.SANDBOX
            and run.exit_code in (None, 0) and not run.error):
        if run.unsupported:
            outcome, detail = "unsupported", run.unsupported
        elif not run.isolated:
            outcome, detail = "unsupported", detail or "запуск не подтверждён песочницей"
        else:
            outcome = "error"
    else:
        outcome, detail, _assessed = verification_engine.probe_assessment(
            run, test.claim)
    raw_observed = _assessed.get("observations_verdict", "")
    observed = verification_engine.probe_evidence.VERDICT_OUTCOME.get(
        raw_observed, raw_observed)
    reach = observed if observed in ("reached", "not-reached") else outcome
    has_observations = bool(_assessed) and isinstance(run.result, dict)
    if has_observations and test.claim == "reachability" and reach in ("reached", "not-reached"):
        detail = "наблюдение без подтверждения: строка приёмника достигнута" if reach == "reached" else \
            "наблюдение без подтверждения: строка приёмника не достигнута с синтезированными аргументами"
    status = status_for(test.claim, outcome)
    if outcome in ("reproduced", "not-reproduced", "reached", "not-reached"):
        status = "needs-manual-review"
    record = test.plan_record()
    record.update({"outcome": outcome, "status": status,
                   "detail": detail, "seconds": run.seconds,
                   "limits": run.limits.to_dict(),
                   "probe_sha256": run.probe_sha256})
    if has_observations:
        record.update({
            "observations_integrity": "untrusted-worker",
            "observations_trusted": False,
            "advisory": True,
            "observations_verdict": observed,
            "probe_result": dict(run.result),
        })
    record["harness"] = run.provenance()
    return record


def invariants(graph, root: str, assets: Iterable[Any]) -> dict[str, Any]:
    """Cross-module invariants from flow and sequence (§8.4, §8.6).

    Static checks only: they produce evidence records and never move a
    finding's status on their own.
    """
    from . import flow as data_flow, sequence

    assets = list(assets)
    paths = data_flow.analyse(graph, assets)
    key_separation = data_flow.key_separation(paths)
    findings = sequence.scan_graph(graph, root)
    state_invariants = [
        {"rule_id": key, "file": file, "line": line, "snippet": snippet}
        for key, file, line, snippet in findings
    ]
    return {
        "key_separation": key_separation,
        "authentication_before_use": [
            item for item in state_invariants
            if item["rule_id"] in ("decrypt-before-verify",
                                   "verify-error-swallowed")
        ],
        "state_transition_invariants": state_invariants,
    }


def run(graph, root: str, assets: Iterable[Any], *, limits: harness.Limits | None = None,
        execute: bool = True) -> dict:
    """Plan, execute and record tests for one graph; returns the mode summary.

    ``execute=False`` only records the plan (the static-only mode of §7.5);
    nothing is imported and no status moves.
    """
    tests = plan(graph, assets, root)
    executed = unsupported = inconclusive = advisory = 0
    for test in tests:
        if test.reason:
            record = test.plan_record()
            not_run = test.reason.startswith(("deferred:", "unreachable:", "missing-sink:"))
            record.update({
                "outcome": "not-run" if not_run else "unsupported",
                "status": "not-verified" if not_run else "needs-manual-review",
                "detail": test.reason, "seconds": 0.0,
                "limits": (limits or harness.Limits()).to_dict()})
        elif not execute:
            record = test.plan_record()
            record.update({"outcome": "not-run", "status": "not-verified",
                           "detail": "режим static-only: тест только спланирован",
                           "seconds": 0.0,
                           "limits": (limits or harness.Limits()).to_dict()})
        else:
            runner = runners.runner_for(test.language)
            if runner is not None and runner.program is not None:
                from . import languages
                try:
                    program = runner.program(test, root)
                except languages.ToolchainMissing as exc:
                    record = test.plan_record()
                    record.update({
                        "outcome": "unsupported", "status": "needs-manual-review",
                        "detail": str(exc), "seconds": 0.0,
                        "limits": (limits or harness.Limits()).to_dict()})
                    if test.asset is not None:
                        test.asset.validation = list(
                            getattr(test.asset, "validation", ()) or ()) + [record]
                    unsupported += 1
                    continue
                except languages.TargetUnresolved as exc:
                    record = test.plan_record()
                    record.update({
                        "outcome": "inconclusive", "status": "needs-manual-review",
                        "detail": str(exc), "seconds": 0.0,
                        "limits": (limits or harness.Limits()).to_dict()})
                    if test.asset is not None:
                        test.asset.validation = list(
                            getattr(test.asset, "validation", ()) or ()) + [record]
                    inconclusive += 1
                    continue
                result = harness.run_program(
                    program["files"], program["commands"], root=root,
                    limits=limits, env=program.get("env"))
            else:
                result = harness.run(probe(test, root), root=root, limits=limits)
            record = evaluate(test, result)
            executed += 1
            if record.get("advisory") is True:
                advisory += 1
        if record["outcome"] == "unsupported":
            unsupported += 1
        if record["outcome"] == "inconclusive":
            inconclusive += 1
        if test.asset is not None:
            test.asset.validation = list(getattr(test.asset, "validation", ()) or ()) + [record]
    return {"mode": "generated-tests" if execute else "static-only",
            "planned": len(tests), "executed": executed,
            "advisory": advisory,
            "unsupported": unsupported, "inconclusive": inconclusive,
            "invariants": invariants(graph, root, assets)}
