"""Vulnerability Verification Engine (master specification §6).

The engine is the only place a hypothesis becomes a finding.  It accepts
hypotheses from §5 LLM discovery (or any other producer), collects evidence
records, recomputes every record's status through :mod:`pqreadiness.verify`
and decides one lifecycle status (§6.2):

* no evidence at all — ``candidate`` (the hypothesis stays unverified);
* only static checks of the cited code — ``needs-manual-review``: the snippet
  matching today's code gives no proof that the defect is exploitable;
* an executable test run through :mod:`pqreadiness.harness` (§6.4) — its
  outcome is an *observation*, not a confirmation: the worker shares the
  process boundary with the code under test, so the observation stays
  advisory/untrusted (``observations_integrity=untrusted-worker``,
  ``observations_trusted=false``, ``advisory=true``) and the record is kept
  as ``inconclusive`` → ``needs-manual-review``.  A worker-reported
  ``reproduced`` never confirms a finding and ``not-reproduced`` never
  rejects it; ``inconclusive``/``needs-manual-review`` is the expected
  outcome while no trusted oracle is registered
  (:func:`pqreadiness.verification.evidence.verified_observations`);
* a deterministic invariant check recorded as ``cryptographic-invariant``
  may confirm without executing project code only when the engine itself
  produced the check (§6.3); a caller-supplied record with an arbitrary
  ``check`` string is refused;
* promotion happens only through the designed trusted path: a status in
  :data:`PROMOTED_STATUSES` (``confirmed``/``probable``/``under-analysis``)
  backed by trusted evidence, never by a worker observation alone;
  ``candidate``, ``rejected`` and manual-review hypotheses stay out of the
  findings list;
* an evidence dossier (§6.5) is built for a promoted finding only; an
  admitted evidence record by itself (for example the static record) does
  not create one.

The caller-supplied ``status`` on a record, LLM confidence and a record with
a method outside §6.3 are never trusted.  Execution always uses the OS-level
sandboxed harness (bubblewrap: read-only root, private network/PID/IPC/UTS
namespaces, CPU/memory/time limits, temporary working directory); when that
sandbox is unavailable the engine refuses to execute anything.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Iterable, Mapping

from .. import harness, verify
from ..finding import from_hypothesis
from ..llm.hypothesis import Hypothesis
from . import evidence as probe_evidence
from . import dossier, methods

SCHEMA = "pqreadiness-verification/1"
MODES = ("static-only", "test-assisted")
PROMOTED_STATUSES = frozenset({
    verify.CONFIRMED, verify.PROBABLE, verify.UNDER_ANALYSIS,
})
PROBE_LANGUAGE_ALIASES = {
    "go": "go", "golang": "go",
    "java": "java",
    "js": "javascript", "javascript": "javascript", "node": "javascript",
    "ts": "typescript", "typescript": "typescript",
    "rust": "rust",
    "c": "c",
    "c++": "c++", "cpp": "c++", "cxx": "c++",
    "cs": "csharp", "c#": "csharp", "csharp": "csharp",
    "kt": "kotlin", "kotlin": "kotlin",
}
_PROBE_FIELDS = frozenset({"language", "files", "commands", "env", "program"})
_COMMAND_FIELDS = frozenset({"argv", "phase", "memory_mb", "env"})


def program_probe(value: Any) -> tuple[dict[str, Any] | None, str]:
    """Validate a non-Python probe descriptor and normalize it.

    Accepted shape: ``{"language": "go", "files": {"main.go": "..."},
    "commands": [{"argv": ["go", "run", "main.go"], "phase": "run"}]}``.
    ``program`` may wrap ``files``/``commands``/``env`` as returned by
    :mod:`pqreadiness.xmodule.languages`.  The program follows the worker
    protocol: it writes one JSON frame prefixed with
    ``PQR_PROBE_PAYLOAD_V1:`` to fd 3, the trusted relay validates it and
    forwards it on the protocol channel.  Anything outside the shape is refused
    before execution, never treated as a negative test.
    """
    if not isinstance(value, Mapping):
        return None, "probe должен быть строкой Python или объектом программы"
    unknown = sorted(set(value) - _PROBE_FIELDS)
    if unknown:
        return None, f"неизвестные поля probe: {', '.join(map(str, unknown))}"
    body = value
    if "program" in value:
        nested = value["program"]
        if not isinstance(nested, Mapping):
            return None, "поле program должно быть объектом"
        body = dict(nested)
        if "language" in value:
            body["language"] = value["language"]
        unknown = sorted(set(body) - {"language", "files", "commands", "env"})
        if unknown:
            return None, f"неизвестные поля program: {', '.join(map(str, unknown))}"
    language_raw = body.get("language")
    if not isinstance(language_raw, str) or not language_raw.strip():
        return None, "в probe не указан язык"
    language = PROBE_LANGUAGE_ALIASES.get(language_raw.strip().lower())
    if language is None:
        return None, f"язык probe не поддерживается: {language_raw}"
    files = body.get("files")
    if not isinstance(files, Mapping) or not files:
        return None, "в probe нет файлов программы"
    normalized_files: dict[str, str] = {}
    for name, text in files.items():
        if not isinstance(name, str) or not name or "\x00" in name:
            return None, "некорректное имя файла в probe"
        if not isinstance(text, str):
            return None, f"содержимое файла {name} должно быть строкой"
        normalized_files[name] = text
    commands = body.get("commands")
    if not isinstance(commands, list) or not commands:
        return None, "в probe нет команд запуска"
    normalized_commands: list[dict[str, Any]] = []
    for index, command in enumerate(commands, 1):
        if not isinstance(command, Mapping):
            return None, f"команда {index} должна быть объектом"
        unknown = sorted(set(command) - _COMMAND_FIELDS)
        if unknown:
            return None, (f"неизвестные поля команды {index}: "
                          f"{', '.join(map(str, unknown))}")
        argv = command.get("argv")
        if (not isinstance(argv, list) or not argv
                or not all(isinstance(arg, str) and arg for arg in argv)):
            return None, f"команда {index} должна содержать непустой argv"
        item: dict[str, Any] = {"argv": list(argv)}
        if "phase" in command:
            phase = command["phase"]
            if phase not in ("build", "run"):
                return None, f"некорректная фаза команды {index}: {phase!r}"
            item["phase"] = phase
        if "memory_mb" in command:
            memory = command["memory_mb"]
            if isinstance(memory, bool) or not isinstance(memory, int) or memory <= 0:
                return None, f"некорректный memory_mb команды {index}"
            if memory > harness.MAX_COMMAND_MEMORY_MB:
                return None, (f"некорректный memory_mb команды {index}: "
                              f"превышает предел {harness.MAX_COMMAND_MEMORY_MB} MiB")
            item["memory_mb"] = memory
        if "env" in command:
            item["env"] = _string_env(command["env"], f"env команды {index}")
            if isinstance(item["env"], str):
                return None, item["env"]
        normalized_commands.append(item)
    env_raw = body.get("env", {})
    env = _string_env(env_raw, "env probe")
    if isinstance(env, str):
        return None, env
    normalized = {
        "language": language,
        "files": normalized_files,
        "commands": normalized_commands,
        "env": env,
    }
    source = value if probe_evidence.is_generated(value) else None
    if source is None and isinstance(value, Mapping) \
            and probe_evidence.is_generated(value.get("program")):
        source = value.get("program")
    if source is not None:
        normalized = probe_evidence._adopt_program(source, normalized, language)
    return normalized, ""


def _string_env(value: Any, label: str) -> dict[str, str] | str:
    if value is None:
        return {}
    if not isinstance(value, Mapping):
        return f"{label} должно быть объектом строк"
    result: dict[str, str] = {}
    for key, item in value.items():
        if not isinstance(key, str) or not isinstance(item, str):
            return f"{label} должно быть объектом строк"
        result[key] = item
    return result


def probe_problem(value: Any) -> str:
    """Return why a probe value is invalid, or an empty string."""
    if isinstance(value, str) and value.strip():
        return ""
    if isinstance(value, Mapping):
        _, reason = program_probe(value)
        return reason
    if isinstance(value, str):
        return "probe пуст"
    return "probe должен быть строкой Python или объектом программы"


def _as_hypothesis(item: Hypothesis | Mapping[str, Any]) -> Hypothesis:
    import dataclasses

    if isinstance(item, Hypothesis):
        return item
    data = dict(item)
    values: dict[str, Any] = {}
    for field in dataclasses.fields(Hypothesis):
        if field.name in data:
            values[field.name] = data[field.name]
        elif field.default is not dataclasses.MISSING:
            continue
        elif field.default_factory is not dataclasses.MISSING:  # type: ignore[misc]
            values[field.name] = field.default_factory()  # type: ignore[misc]
        else:
            values[field.name] = ""
    return Hypothesis(**values)


def _as_mapping(hypothesis: Hypothesis) -> dict[str, Any]:
    if hasattr(hypothesis, "to_dict"):
        return hypothesis.to_dict()
    return {name: getattr(hypothesis, name)
            for name in Hypothesis.__dataclass_fields__}


def _harness_provenance_problem(record: Mapping[str, Any], outcome: str) -> str:
    """A dynamic outcome is admitted only with the signed harness record."""
    prov = record.get("harness")
    if not isinstance(prov, Mapping):
        return "динамический результат без записи о запуске в изолированном harness"
    if prov.get("engine") != "pqreadiness.harness" or prov.get("isolated") is not True:
        return "динамический результат не подтверждён изолированным запуском harness"
    limits = prov.get("limits")
    if not isinstance(limits, Mapping) or not all(
            key in limits for key in ("timeout", "cpu_seconds", "memory_mb", "file_mb")):
        return "динамический результат без зафиксированных лимитов harness"
    record_limits = dict(limits)
    record_probe = record.get("probe_sha256")
    record_run_id = record.get("run_id")
    # Execution attestation only: the harness signs that the probe ran in the
    # sandbox, with these limits and exit code, and signs the digest of its
    # result.  The record's outcome/detail are set by the engine from the
    # evidence assessment, so they are deliberately not compared here.
    reason = harness.verify_provenance(
        dict(prov),
        expected_outcome=None,
        expected_probe_sha256=record_probe if isinstance(record_probe, str) else prov.get("probe_sha256"),
        expected_exit_code=record.get("exit_code"),
        expected_run_id=record_run_id if isinstance(record_run_id, str) else None,
        expected_limits=record_limits,
        expected_detail=None,
    )
    if reason:
        return f"динамический результат не прошёл проверку подлинности harness: {reason}"
    if outcome in ("reproduced", "not-reproduced"):
        if prov.get("timed_out") is not False:
            return "динамический результат с таймаутом не может подтверждать вывод"
        if not harness._is_sha256_hex(prov.get("probe_sha256")):
            return "динамический результат без хеша выполняемой пробы"
    payload = record.get("probe_result")
    if payload is not None:
        if not isinstance(payload, Mapping):
            return "структурированный результат probe должен быть объектом"
        spelled = prov.get("result_sha256")
        if not spelled or harness._result_digest(dict(payload)) != spelled:
            return ("структурированные наблюдения probe не совпадают с подписанным "
                    "дайджестом результата harness")
    return ""


def probe_assessment(run: Any, claim: str = "defect") -> tuple[str, str, dict[str, Any]]:
    """Derive a probe outcome from execution state and structured evidence.

    Execution failures (timeout, exit code, harness error) decide first; then
    the engine — not the probe's own outcome or claim fields — evaluates the
    observations written by the probe.  Returns ``(outcome, detail, assessment)``.
    """
    outcome = str(getattr(run, "outcome", "") or "")
    result = getattr(run, "result", None)
    detail = str(getattr(run, "detail", "") or "")
    if getattr(run, "timed_out", False):
        return "timeout", detail, {}
    if getattr(run, "error", "") or getattr(run, "exit_code", None) not in (None, 0) \
            or outcome in ("timeout", "error", "not-run", "unsupported"):
        return (outcome if outcome in methods.OUTCOMES else "error"), detail, {}
    if claim == "reachability":
        reached = bool(isinstance(result, Mapping) and result.get("reached"))
        observed = "reached" if reached else "not-reached"
        provenance = run.provenance() if hasattr(run, "provenance") else {}
        assessment = {"verdict": observed, "detail": detail}
        if probe_evidence.verified_observations(provenance, assessment):
            assessment = probe_evidence.trusted_observations(assessment)
            return observed, detail, assessment
        assessment = probe_evidence.untrusted_observations(assessment)
        return "inconclusive", assessment["detail"], assessment
    assessed = probe_evidence.assess(result if isinstance(result, Mapping) else None)
    provenance = run.provenance() if hasattr(run, "provenance") else {}
    if not probe_evidence.verified_observations(provenance, assessed):
        assessed = probe_evidence.untrusted_observations(assessed)
        return "inconclusive", assessed["detail"], assessed
    assessed = probe_evidence.trusted_observations(assessed)
    derived = probe_evidence.outcome(assessed)
    return derived, assessed["detail"] or detail, assessed


def normalize_record(record: Mapping[str, Any], *,
                     default_method: str = "",
                     internal: bool = False) -> tuple[dict[str, Any] | None, str]:
    """Refuse an untrusted record or recompute its status from its outcome.

    A dynamic method (``unit-test``, ``fuzzing``, ``reproduction-harness``, …)
    is admitted only when the record carries the signed ``harness`` provenance
    block written by :mod:`pqreadiness.harness` in this process: an OS-sandboxed
    run, fixed limits and, for ``reproduced``/``not-reproduced``, the probe
    hash and no timeout.  ``cryptographic-invariant`` is admitted only for a
    record produced by the engine's own deterministic check (``internal=True``).
    Returns ``(record, "")`` on success and ``(None, reason)`` when the record
    cannot be admitted.
    """
    method_name = str(record.get("method") or default_method or "").strip()
    trusted = False
    observed = False
    method = methods.get(method_name)
    if method is None:
        return None, f"недопустимый метод подтверждения: {method_name or 'не указан'}"
    outcome = str(record.get("outcome") or "").strip()
    if outcome not in methods.OUTCOMES:
        return None, f"недопустимый результат проверки: {outcome or 'не указан'}"
    claim = str(record.get("claim") or "defect")
    if claim not in methods.CLAIMS:
        return None, f"недопустимая цель проверки: {claim}"
    if method_name == "cryptographic-invariant" and not internal:
        return None, ("подтверждение cryptographic-invariant принимается только из "
                      "внутренней детерминированной проверки движка, не из внешней записи")
    if method.kind == methods.DYNAMIC and outcome not in ("not-run", "unsupported"):
        reason = _harness_provenance_problem(record, outcome)
        if reason:
            return None, reason
        if outcome not in ("timeout", "error", "not-run", "unsupported") and (
                outcome in ("reproduced", "not-reproduced")
                or record.get("probe_result") is not None):
            # The engine decides from the attested observations; a record's own
            # reproduced/confirmed fields never promote it.
            prov = record.get("harness") if isinstance(record.get("harness"), Mapping) else {}
            probe_result = record.get("probe_result")
            observed = isinstance(probe_result, Mapping)
            if claim == "reachability" and isinstance(probe_result, Mapping) \
                    and isinstance(probe_result.get("reached"), bool):
                assessed = {
                    "verdict": "reached" if probe_result["reached"] else "not-reached",
                    "detail": str(record.get("detail") or ""),
                    "property": "",
                    "calls": [],
                    "ignored_claims": [],
                }
            else:
                assessed = probe_evidence.assess(probe_result)
            evidence_block = {"verdict": assessed["verdict"],
                              "property": assessed["property"],
                              "calls": assessed["calls"],
                              "ignored_claims": assessed["ignored_claims"]}
            if probe_evidence.verified_observations(prov, assessed):
                trusted = True
                assessed = probe_evidence.trusted_observations(assessed)
                outcome = probe_evidence.outcome(assessed)
                evidence_block["observations_trusted"] = True
                evidence_block["observations_integrity"] = "verified"
                evidence_block["advisory"] = False
            else:
                assessed = probe_evidence.untrusted_observations(assessed)
                outcome = "inconclusive"
                evidence_block["observations_trusted"] = False
                evidence_block["observations_integrity"] = "untrusted-worker"
                evidence_block["advisory"] = True
            evidence_block["observations_verdict"] = probe_evidence.VERDICT_OUTCOME.get(
                assessed["verdict"], assessed["verdict"])
            record = {**record,
                      "detail": assessed["detail"] or record.get("detail", ""),
                      "evidence": evidence_block}
    status = verify.status_for(claim, outcome)
    normalized = {key: value for key, value in record.items() if key != "status"}
    if method.kind == methods.DYNAMIC and outcome in (
            "timeout", "error", "not-run", "unsupported"):
        for key in ("observations_integrity", "observations_trusted",
                    "advisory", "observations_verdict", "probe_result"):
            normalized.pop(key, None)
    normalized["method"] = method_name
    normalized["kind"] = method.kind
    normalized["claim"] = claim
    normalized["outcome"] = outcome
    normalized["status"] = status
    if method.kind == methods.DYNAMIC:
        if trusted:
            normalized["observations_integrity"] = "verified"
            normalized["observations_trusted"] = True
            normalized["advisory"] = False
        elif observed:
            normalized["observations_integrity"] = "untrusted-worker"
            normalized["observations_trusted"] = False
            normalized["advisory"] = True
            if outcome in ("reproduced", "not-reproduced", "reached", "not-reached"):
                normalized["status"] = verify.MANUAL
        else:
            for key in ("observations_integrity", "observations_trusted", "advisory",
                        "observations_verdict"):
                normalized.pop(key, None)
    return normalized, ""


def _static_evidence(root: Path, hypothesis: Mapping[str, Any]) -> dict[str, Any]:
    evidence = hypothesis.get("evidence") or []
    if not evidence:
        return {"method": "static-evidence", "claim": "reachability",
                "outcome": "not-reached",
                "detail": "гипотеза не содержит цитат кода для статической проверки"}
    for item in evidence:
        if not isinstance(item, Mapping):
            continue
        rel = str(item.get("file") or "")
        line = item.get("line")
        snippet = str(item.get("snippet") or "").strip()
        path = (root / rel).resolve()
        try:
            path.relative_to(root.resolve())
        except ValueError:
            return {"method": "static-evidence", "claim": "reachability",
                    "outcome": "not-reached",
                    "detail": f"цитируемый путь вне корня проекта: {rel}"}
        if not path.is_file():
            return {"method": "static-evidence", "claim": "reachability",
                    "outcome": "not-reached",
                    "detail": f"цитируемый файл отсутствует: {rel}"}
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        if not isinstance(line, int) or not (1 <= line <= len(lines)):
            return {"method": "static-evidence", "claim": "reachability",
                    "outcome": "not-reached",
                    "detail": f"строка {line!r} вне файла {rel}"}
        if snippet and snippet not in lines[line - 1]:
            return {"method": "static-evidence", "claim": "reachability",
                    "outcome": "not-reached",
                    "detail": f"цитата не совпадает со строкой {line} файла {rel}"}
    return {"method": "static-evidence", "claim": "reachability",
            "outcome": "reached",
            "detail": "цитируемый участок совпадает с текущим кодом; исполнения не было"}


class VerificationEngine:
    """Verify hypotheses against a project root (§6)."""

    def __init__(self, root: str | Path, *, limits: harness.Limits | None = None,
                 execute: bool = False):
        self.root = Path(root)
        self.limits = limits or harness.Limits()
        self.execute = execute

    def _probe_record(self, probe: str | Mapping[str, Any] | None) -> dict[str, Any] | None:
        if probe is None:
            return None
        limits = self.limits.to_dict() if hasattr(self.limits, "to_dict") else {
            "timeout": self.limits.timeout,
            "memory_mb": self.limits.memory_mb,
            "cpu_seconds": getattr(self.limits, "cpu_seconds", None),
        }
        program: dict[str, Any] | None = None
        if isinstance(probe, str):
            if not probe.strip():
                return {"method": "reproduction-harness", "claim": "defect",
                        "outcome": "unsupported", "detail": "probe пуст",
                        "limits": limits}
        else:
            program, reason = program_probe(probe)
            if program is None:
                return {"method": "reproduction-harness", "claim": "defect",
                        "outcome": "unsupported",
                        "detail": f"некорректный probe: {reason}",
                        "limits": limits}
        if not self.execute:
            return {"method": "reproduction-harness", "claim": "defect",
                    "outcome": "not-run",
                    "detail": "режим static-only: тест запланирован, но не выполнялся"}
        if not harness.available():
            return {"method": "reproduction-harness", "claim": "defect",
                    "outcome": "unsupported",
                    "detail": "исполнение отклонено: изолированный harness "
                              "недоступен на этой платформе",
                    "limits": limits}
        if program is not None:
            from ..xmodule import runners

            language = program["language"]
            runner = runners.runner_for(language)
            if runner is None or runner.program is None:
                return {"method": "reproduction-harness", "claim": "defect",
                        "outcome": "unsupported",
                        "detail": f"для языка {language} не зарегистрирован раннер",
                        "limits": limits}
            if not runners.supports(language):
                return {"method": "reproduction-harness", "claim": "defect",
                        "outcome": "unsupported",
                        "detail": f"тулчейн для языка {language} недоступен",
                        "limits": limits}
            result = harness.run_program(
                program["files"], program["commands"], root=self.root,
                limits=self.limits, env=program["env"])
        else:
            result = harness.run(probe, root=self.root, limits=self.limits)
        outcome, detail, assessed = probe_assessment(result, "defect")
        raw_result = getattr(result, "result", None)
        record = {"method": "reproduction-harness", "claim": "defect",
                  "outcome": outcome, "detail": detail,
                  "limits": limits,
                  "seconds": round(result.seconds, 4) if hasattr(result, "seconds") else None,
                  "exit_code": getattr(result, "exit_code", None),
                  "probe_sha256": result.probe_sha256,
                  "run_id": result.run_id,
                  "probe_result": dict(raw_result) if isinstance(raw_result, Mapping) else None,
                  "harness": result.provenance()}
        if assessed:
            record["evidence"] = dict(assessed)
        return record

    def verify(self, item: Hypothesis | Mapping[str, Any], *,
               records: Iterable[Mapping[str, Any]] = (),
               probe: str | Mapping[str, Any] | None = None) -> dict[str, Any]:
        hypothesis = _as_hypothesis(item)
        raw = _as_mapping(hypothesis)
        admitted: list[dict[str, Any]] = []
        refused: list[dict[str, Any]] = []
        static = _static_evidence(self.root, raw)
        normalized, reason = normalize_record(static)
        if normalized is not None:
            admitted.append(normalized)
        else:  # pragma: no cover - the static record is built above
            refused.append({"record": static, "reason": reason})
        for record in records:
            normalized, reason = normalize_record(record)
            if normalized is None:
                refused.append({"record": dict(record), "reason": reason})
                continue
            admitted.append(normalized)
        probe_record = self._probe_record(probe)
        if probe_record is not None:
            normalized, reason = normalize_record(probe_record,
                                                  default_method="reproduction-harness")
            if normalized is not None:
                admitted.append(normalized)
            else:  # pragma: no cover
                refused.append({"record": probe_record, "reason": reason})

        status = verify.status(admitted)
        promoted: dict[str, Any] | None = None
        if status in PROMOTED_STATUSES:
            promoted = from_hypothesis(hypothesis, validation=admitted).to_dict()
        primary = admitted[-1] if admitted else None
        return {
            "hypothesis_id": hypothesis.hypothesis_id,
            "status": status,
            "records": admitted,
            "refused_records": refused,
            "promoted": promoted is not None,
            "finding": promoted,
            "counts": {status: 1},
            "dossier": dossier.build(raw, primary, promoted) if promoted else None,
        }

    def run(self, hypotheses: Iterable[Hypothesis | Mapping[str, Any]], *,
            probes: Mapping[str, str | Mapping[str, Any]] | None = None) -> dict[str, Any]:
        probes = dict(probes or {})
        results = []
        findings = []
        counts: dict[str, int] = {}
        for item in hypotheses:
            raw = _as_mapping(_as_hypothesis(item))
            hyp_id = str(raw.get("hypothesis_id") or "")
            result = self.verify(item, probe=probes.get(hyp_id))
            results.append(result)
            counts[result["status"]] = counts.get(result["status"], 0) + 1
            if result["finding"] is not None:
                findings.append(result["finding"])
        available = harness.available()
        refused = bool(self.execute and not available)
        return {
            "schema": SCHEMA,
            "mode": "test-assisted" if self.execute else "static-only",
            "root": str(self.root),
            "promotion": "verification-engine-only",
            "execution": {
                "requested": bool(self.execute),
                "performed": bool(self.execute and available),
                "refusal": (
                    "исполнение отклонено: изолированный harness недоступен "
                    "на этой платформе" if refused else ""),
                "isolation": {
                    "engine": "pqreadiness.harness",
                    "available": available,
                    "network": "blocked",
                    "limits": self.limits.to_dict(),
                },
            },
            "status": "ok",
            "counts": counts,
            "findings": findings,
            "hypotheses": results,
        }


def load_hypotheses(path: str | Path) -> list[dict[str, Any]]:
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(payload, list):
        return payload
    return list(payload.get("hypotheses") or [])


def run_verification(hypotheses: Iterable[Hypothesis | Mapping[str, Any]],
                     root: str | Path, *,
                     probes: Mapping[str, str | Mapping[str, Any]] | None = None,
                     limits: harness.Limits | None = None,
                     execute: bool = False) -> dict[str, Any]:
    engine = VerificationEngine(root, limits=limits, execute=execute)
    return engine.run(hypotheses, probes=probes)
