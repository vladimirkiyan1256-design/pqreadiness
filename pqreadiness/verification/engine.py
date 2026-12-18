"""Vulnerability Verification Engine (master specification §6).

The engine is the only place a hypothesis becomes a finding.  It accepts
hypotheses from §5 LLM discovery (or any other producer), collects evidence
records, recomputes every record's status through :mod:`pqreadiness.verify`
and decides one lifecycle status (§6.2):

* no evidence at all — ``candidate`` (the hypothesis stays unverified);
* only static checks of the cited code — ``needs-manual-review``: the snippet
  matching today's code gives no proof that the defect is exploitable;
* an executable test run through :mod:`pqreadiness.harness` (§6.4) — the
  outcome decides: ``reproduced`` → ``confirmed``, ``not-reproduced`` →
  ``rejected``, everything else (timeout, error, unsupported) → manual review;
* a deterministic invariant check recorded as ``cryptographic-invariant``
  may confirm without executing project code only when the engine itself
  produced the check (§6.3); a caller-supplied record with an arbitrary
  ``check`` string is refused;
* ``confirmed``/``probable``/``under-analysis`` hypotheses are promoted to a
  :class:`pqreadiness.finding.Finding`; ``candidate``, ``rejected`` and
  manual-review ones stay out of the findings list.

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
from . import dossier, methods

SCHEMA = "pqreadiness-verification/1"
MODES = ("static-only", "test-assisted")
PROMOTED_STATUSES = frozenset({
    verify.CONFIRMED, verify.PROBABLE, verify.UNDER_ANALYSIS,
})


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
    record_detail = record.get("detail")
    reason = harness.verify_provenance(
        dict(prov),
        expected_outcome=outcome,
        expected_probe_sha256=record_probe if isinstance(record_probe, str) else prov.get("probe_sha256"),
        expected_exit_code=record.get("exit_code"),
        expected_run_id=record_run_id if isinstance(record_run_id, str) else None,
        expected_limits=record_limits,
        expected_detail=record_detail if isinstance(record_detail, str) else prov.get("detail"),
    )
    if reason:
        return f"динамический результат не прошёл проверку подлинности harness: {reason}"
    if outcome in ("reproduced", "not-reproduced"):
        if prov.get("timed_out") is not False:
            return "динамический результат с таймаутом не может подтверждать вывод"
        if not harness._is_sha256_hex(prov.get("probe_sha256")):
            return "динамический результат без хеша выполняемой пробы"
    return ""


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
    status = verify.status_for(claim, outcome)
    normalized = {key: value for key, value in record.items() if key != "status"}
    normalized["method"] = method_name
    normalized["kind"] = method.kind
    normalized["claim"] = claim
    normalized["outcome"] = outcome
    normalized["status"] = status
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

    def _probe_record(self, probe: str | None) -> dict[str, Any] | None:
        if probe is None:
            return None
        if not self.execute:
            return {"method": "reproduction-harness", "claim": "defect",
                    "outcome": "not-run",
                    "detail": "режим static-only: тест запланирован, но не выполнялся"}
        if not harness.available():
            return {"method": "reproduction-harness", "claim": "defect",
                    "outcome": "unsupported",
                    "detail": "исполнение отклонено: изолированный harness "
                              "недоступен на этой платформе",
                    "limits": self.limits.to_dict()}
        result = harness.run(probe, root=self.root, limits=self.limits)
        return {"method": "reproduction-harness", "claim": "defect",
                "outcome": result.outcome, "detail": result.detail,
                "limits": self.limits.to_dict() if hasattr(self.limits, "to_dict")
                else {"timeout": self.limits.timeout,
                      "memory_mb": self.limits.memory_mb,
                      "cpu_seconds": getattr(self.limits, "cpu_seconds", None)},
                "seconds": round(result.seconds, 4) if hasattr(result, "seconds") else None,
                "exit_code": getattr(result, "exit_code", None),
                "probe_sha256": result.probe_sha256,
                "run_id": result.run_id,
                "harness": result.provenance()}

    def verify(self, item: Hypothesis | Mapping[str, Any], *,
               records: Iterable[Mapping[str, Any]] = (),
               probe: str | None = None) -> dict[str, Any]:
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
            "dossier": dossier.build(raw, primary, promoted) if admitted else None,
        }

    def run(self, hypotheses: Iterable[Hypothesis | Mapping[str, Any]], *,
            probes: Mapping[str, str] | None = None) -> dict[str, Any]:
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
                     root: str | Path, *, probes: Mapping[str, str] | None = None,
                     limits: harness.Limits | None = None,
                     execute: bool = False) -> dict[str, Any]:
    engine = VerificationEngine(root, limits=limits, execute=execute)
    return engine.run(hypotheses, probes=probes)
