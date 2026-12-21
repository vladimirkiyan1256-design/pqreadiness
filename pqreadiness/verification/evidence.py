"""Structured probe evidence for test-assisted verification (protocol v2).

The harness attests *that* a probe ran: sandbox, limits, exit code and a
signed digest of the probe result (execution attestation).  It cannot attest
*what* the probe observed.  This module is the engine's independent check of
the observations: the probe writes typed calls and observations, and the
engine — never the probe's own ``reproduced``/``confirmed``/``vulnerable``
fields — decides whether the declared property is violated.

Payload written by a probe (``outcome`` is the probe's, not the engine's)::

    {
      "protocol": "pqreadiness-probe/2",
      "test_version": "1",
      "property": {"id": "nonce-uniqueness", "variable": "iv"},
      "target": {"function": "seal"},
      "calls": [
        {"inputs": {"call": 0}, "observations": {"iv": "<value>"}},
        {"inputs": {"call": 1}, "observations": {"iv": "<value>"}}
      ]
    }

``assess`` returns a verdict: ``violation`` (observations show the property is
violated), ``holds`` (observations show it holds for the observed calls) or
``insufficient`` (missing, incomplete or malformed observations, or an unknown
property).  Only an engine-validated ``violation`` can become ``reproduced``.
"""
from __future__ import annotations

import json
import math
import re
from typing import Any, Mapping

PROTOCOL = "pqreadiness-probe/2"
TEST_VERSION = "1"
MAX_CALLS = 64
MAX_NAME = 64
MAX_VALUE = 4096
MAX_INPUT = 2048

_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_.\-]{0,63}$")

# property id -> (requirement, fixed observation names, declared variable)
PROPERTIES: dict[str, tuple[str, tuple[str, ...], bool]] = {
    # nonce/IV/salt must differ between calls; violated when it is constant.
    "nonce-uniqueness": ("distinct-across-calls", (), True),
    # same context is stable, different contexts give different outputs.
    "domain-separation": ("distinct-across-inputs", ("output",), False),
    "transcript-consistency": ("distinct-across-inputs", ("output",), False),
    # round-trip returns the original message (and STABLE=false allows
    # repeated identical calls to be checked for equal output instead).
    "round-trip": ("preserves-input", ("input", "output"), False),
    "serialization-roundtrip": ("preserves-input", ("input", "output"), False),
    # validator acceptance matches the expected verdict for each input.
    "signature-verification": ("expected-decision", ("expected", "accepted"), False),
}

VERDICT_OUTCOME = {
    "violation": "reproduced",
    "holds": "not-reproduced",
    "insufficient": "inconclusive",
}

# Fields a probe might use to promote itself; recorded for the audit trail and
# never used in the verdict.
_CLAIM_FIELDS = ("confirmed", "reproduced", "vulnerable", "satisfied", "verified",
                 "promoted", "status", "outcome", "probe_claims")


def _verdict(verdict: str, detail: str, *, property_id: str = "",
             calls: list[dict[str, Any]] | None = None,
             claims: list[str] | None = None) -> dict[str, Any]:
    return {
        "verdict": verdict,
        "detail": detail,
        "property": property_id,
        "calls": calls or [],
        "ignored_claims": claims or [],
    }


def _scalar(value: Any) -> str | None:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if not math.isfinite(value):
            return None
        return repr(value)
    if isinstance(value, str) and len(value) <= MAX_VALUE:
        return value
    return None


def _canonical(value: Any) -> str | None:
    try:
        text = json.dumps(value, sort_keys=True, ensure_ascii=False,
                          separators=(",", ":"), allow_nan=False)
    except (TypeError, ValueError):
        return None
    return text if len(text) <= MAX_INPUT else None


def _claims(payload: Mapping[str, Any]) -> list[str]:
    found = []
    for field in _CLAIM_FIELDS:
        if field not in payload:
            continue
        value = payload[field]
        if isinstance(value, Mapping):
            truthy = [k for k, v in value.items() if v]
            if truthy:
                found.append(f"{field}:{','.join(sorted(map(str, truthy)))}")
        elif value is True or (isinstance(value, str) and value in
                               ("reproduced", "confirmed", "confirmed", "ok", "vulnerable",
                                "true", "yes")):
            found.append(f"{field}={value}")
    return found


def _normalize_calls(raw_calls: Any) -> tuple[list[dict[str, Any]] | None, str]:
    if not isinstance(raw_calls, list) or not raw_calls:
        return None, "в probe нет вызовов (calls)"
    if len(raw_calls) > MAX_CALLS:
        return None, f"слишком много вызовов: {len(raw_calls)} > {MAX_CALLS}"
    calls: list[dict[str, Any]] = []
    for index, raw in enumerate(raw_calls):
        if not isinstance(raw, Mapping):
            return None, f"вызов {index} не является объектом"
        inputs = raw.get("inputs")
        inputs_canonical = _canonical(inputs if inputs is not None else {})
        if inputs_canonical is None:
            return None, f"входные данные вызова {index} не сериализуются"
        observations_raw = raw.get("observations")
        if not isinstance(observations_raw, Mapping):
            return None, f"в вызове {index} нет наблюдений (observations)"
        observations: dict[str, str] = {}
        for name, value in observations_raw.items():
            if not isinstance(name, str) or not _NAME.match(name):
                return None, f"недопустимое имя наблюдения в вызове {index}: {name!r}"
            scalar = _scalar(value)
            if scalar is None:
                return None, (f"значение наблюдения {name!r} в вызове {index} "
                              "должно быть строкой или числом")
            observations[name] = scalar
        calls.append({"inputs": inputs_canonical, "observations": observations})
    return calls, ""


def _distinct_across_calls(calls: list[dict[str, Any]], variable: str) -> tuple[str, str]:
    if len(calls) < 2:
        return "insufficient", "для проверки постоянства нужно не менее двух вызовов"
    values = []
    for index, call in enumerate(calls):
        if variable not in call["observations"]:
            return "insufficient", f"наблюдение {variable!r} отсутствует в вызове {index}"
        values.append(call["observations"][variable])
    if len(set(values)) == 1:
        return "violation", (f"{variable} одинаков во всех {len(calls)} вызовах: "
                             f"значение не меняется между вызовами")
    return "holds", (f"{variable} различается между вызовами "
                     f"({len(set(values))} разных значений из {len(values)})")


def _distinct_across_inputs(calls: list[dict[str, Any]], name: str) -> tuple[str, str]:
    outputs: list[str] = []
    for index, call in enumerate(calls):
        if name not in call["observations"]:
            return "insufficient", f"наблюдение {name!r} отсутствует в вызове {index}"
        outputs.append(call["observations"][name])
    by_input: dict[str, set[str]] = {}
    for call, output in zip(calls, outputs):
        by_input.setdefault(call["inputs"], set()).add(output)
    if len(by_input) < 2:
        return "insufficient", "нужны вызовы с не менее чем двумя разными входами"
    for inputs, seen in by_input.items():
        if len(seen) > 1:
            return "violation", "одинаковые входы дали разные значения (недетерминизм)"
    seen_outputs: dict[str, str] = {}
    for inputs, seen in by_input.items():
        value = next(iter(seen))
        if value in seen_outputs and seen_outputs[value] != inputs:
            return "violation", (f"разные входы дали одинаковое значение {name!r}: "
                                 "вывод не зависит от контекста")
        seen_outputs[value] = inputs
    return "holds", (f"{name} различается для {len(by_input)} разных наборов входов "
                     "и стабилен для одинаковых")


def _preserves_input(calls: list[dict[str, Any]]) -> tuple[str, str]:
    for index, call in enumerate(calls):
        for name in ("input", "output"):
            if name not in call["observations"]:
                return "insufficient", f"наблюдение {name!r} отсутствует в вызове {index}"
        if call["observations"]["output"] != call["observations"]["input"]:
            return "violation", f"выход вызова {index} не совпадает с исходным входом"
    by_input: dict[str, set[str]] = {}
    for call in calls:
        by_input.setdefault(call["inputs"], set()).add(call["observations"]["output"])
    for seen in by_input.values():
        if len(seen) > 1:
            return "violation", "одинаковые входы дали разные результаты (недетерминизм)"
    return "holds", "результат совпадает с исходным входом во всех вызовах"


def _expected_decision(calls: list[dict[str, Any]]) -> tuple[str, str]:
    for index, call in enumerate(calls):
        expected = call["observations"].get("expected")
        accepted = call["observations"].get("accepted")
        if expected not in ("accept", "reject") or accepted not in ("true", "false"):
            return "insufficient", (f"в вызове {index} нужны expected=accept|reject "
                                    "и accepted=true|false")
        if (expected == "accept") != (accepted == "true"):
            return "violation", (f"вызов {index}: ожидалось {expected}, "
                                 f"получено accepted={accepted}")
    return "holds", "решение проверки совпало с ожидаемым во всех вызовах"


_EVALUATORS = {
    "distinct-across-calls": _distinct_across_calls,
    "distinct-across-inputs": _distinct_across_inputs,
    "preserves-input": _preserves_input,
    "expected-decision": _expected_decision,
}


def assess(payload: Any) -> dict[str, Any]:
    """Independently evaluate probe payload; never trusts self-declared claims."""
    if not isinstance(payload, Mapping):
        return _verdict("insufficient", "probe не предоставил структурированный результат")
    claims = _claims(payload)
    if payload.get("protocol") != PROTOCOL:
        return _verdict("insufficient", (
            "probe не предоставил структурированных наблюдений по протоколу "
            f"{PROTOCOL}"), claims=claims)
    version = payload.get("test_version")
    if not isinstance(version, str) or not version.strip() or len(version) > 64:
        return _verdict("insufficient", "в probe не указана версия теста", claims=claims)
    raw_property = payload.get("property")
    if not isinstance(raw_property, Mapping):
        return _verdict("insufficient", "в probe не описано проверяемое свойство",
                        claims=claims)
    property_id = raw_property.get("id")
    if not isinstance(property_id, str) or property_id not in PROPERTIES:
        return _verdict("insufficient",
                        f"свойство {property_id!r} не поддерживается движком",
                        claims=claims)
    requirement, required, needs_variable = PROPERTIES[property_id]
    variables: list[str] = []
    variable = raw_property.get("variable")
    if needs_variable:
        if not isinstance(variable, str) or not _NAME.match(variable):
            return _verdict("insufficient",
                            f"для свойства {property_id} не указана переменная наблюдения",
                            property_id=property_id, claims=claims)
        variables.append(variable)
    else:
        for name in required:
            if name not in variables:
                variables.append(name)
    raw_target = payload.get("target")
    if not isinstance(raw_target, Mapping) or not any(
            isinstance(raw_target.get(key), str) and raw_target.get(key)
            for key in ("function", "operation")):
        return _verdict("insufficient", "в probe не указана цель проверки",
                        property_id=property_id, claims=claims)
    calls, problem = _normalize_calls(payload.get("calls"))
    if calls is None:
        return _verdict("insufficient", problem, property_id=property_id, claims=claims)
    evaluator = _EVALUATORS[requirement]
    if requirement == "distinct-across-calls":
        verdict, detail = evaluator(calls, variables[0])
    else:
        verdict, detail = evaluator(calls)
    if claims and verdict != "violation":
        detail = (detail + "; заявленные probe поля (" + ", ".join(claims) +
                  ") не подтверждены наблюдениями")
    return _verdict(verdict, detail, property_id=property_id, calls=calls, claims=claims)


def outcome(assessment: Mapping[str, Any]) -> str:
    return VERDICT_OUTCOME.get(str(assessment.get("verdict")), "inconclusive")
