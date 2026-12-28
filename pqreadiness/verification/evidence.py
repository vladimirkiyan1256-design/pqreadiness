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
        {"inputs": {"call": 1}, "observations": {"iv": "<value>"}},
        {"inputs": {"call": 2}, "observations": {},
         "observation_errors": {"iv": "unhashable"}}
      ]
    }

Observation failures are typed: a call may carry an optional
``observation_errors`` map from observation name to an allowlisted error code
(``unhashable`` for a failed digest, ``duplicate-observation`` when a probe
observed the same name more than once in one call).  Error names must be
mandatory observation names for the payload's property (the fixed names in
``PROPERTIES``, or the declared variable for ``nonce-uniqueness``); an error for
an unknown name, for a name known to another property but non-mandatory here,
or for a duplicate of a value is rejected.  The error name must not also appear
in ``observations``, and an error code outside the allowlist or a malformed
entry rejects the payload.  An error on a mandatory observation makes the
verdict ``insufficient`` (inconclusive); a forged error status can only
downgrade a result, never promote it to ``violation`` or ``holds``.  The
literal string ``unhashable`` is reserved and is rejected if it appears as an
observation value.

``assess`` returns a verdict: ``violation`` (observations show the property is
violated), ``holds`` (observations show it holds for the observed calls) or
``insufficient`` (missing, incomplete or malformed observations, an
``observation_errors`` entry for a mandatory observation, a reserved
observation value, or an unknown property).  Only an engine-validated
``violation`` can become ``reproduced``.
"""
from __future__ import annotations

import functools
import hashlib
import hmac
import json
import math
import re
import secrets
import sys
from typing import Any, Mapping

PROTOCOL = "pqreadiness-probe/2"
TEST_VERSION = "1"
MAX_CALLS = 64
MAX_NAME = 64
MAX_VALUE = 4096
MAX_INPUT = 2048
# Error code in a call's ``observation_errors`` map when a digest could not be
# computed.  It is an observation failure, never an observed value; the same
# string is reserved and rejected inside ``observations``.
UNHASHABLE = "unhashable"
DUPLICATE_OBSERVATION = "duplicate-observation"
OBSERVATION_ERROR_CODES = frozenset({UNHASHABLE, DUPLICATE_OBSERVATION})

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

KNOWN_OBSERVATION_NAMES = frozenset(
    name for _, required, _ in PROPERTIES.values() for name in required)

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
        "observations_integrity": "untrusted-worker",
        "advisory": True,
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
            if scalar == UNHASHABLE:
                return None, (f"значение наблюдения {name!r} в вызове {index} равно "
                              f"зарезервированному маркеру {UNHASHABLE!r}; ошибка наблюдения "
                              "передаётся в поле observation_errors")
            observations[name] = scalar
        errors: dict[str, str] = {}
        errors_raw = raw.get("observation_errors", {})
        if not isinstance(errors_raw, Mapping):
            return None, f"поле observation_errors вызова {index} должно быть объектом"
        for name, status in errors_raw.items():
            if not isinstance(name, str) or not _NAME.match(name):
                return None, (f"недопустимое имя наблюдения в observation_errors "
                              f"вызова {index}: {name!r}")
            if not isinstance(status, str) or status not in OBSERVATION_ERROR_CODES:
                return None, (f"недопустимый статус ошибки наблюдения {name!r} в вызове "
                              f"{index}: {status!r}")
            if name in observations:
                return None, (f"наблюдение {name!r} в вызове {index} одновременно имеет "
                              "значение и ошибку наблюдения")
            errors[name] = status
        calls.append({"inputs": inputs_canonical, "observations": observations,
                      "observation_errors": errors})
    return calls, ""


def _error_name_problem(calls: list[dict[str, Any]], allowed: list[str]) -> str:
    allowed_names = set(allowed)
    for index, call in enumerate(calls):
        for name in call["observation_errors"]:
            if name in allowed_names:
                continue
            if name in KNOWN_OBSERVATION_NAMES:
                return (f"ошибка наблюдения {name!r} в вызове {index} задана для "
                        "известного, но необязательного для этого свойства имени; "
                        "допустимы только обязательные наблюдения")
            return (f"ошибка наблюдения для неизвестного имени {name!r} "
                    f"в вызове {index}")
    return ""


def _unobserved_error(calls: list[dict[str, Any]], names: list[str]) -> str:
    for index, call in enumerate(calls):
        for name in names:
            status = call["observation_errors"].get(name)
            if status is not None:
                return (f"наблюдение {name!r} в вызове {index} не получено: "
                        f"probe сообщил ошибку {status!r}")
    return ""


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
    bad_error_name = _error_name_problem(calls, variables)
    if bad_error_name:
        return _verdict("insufficient", bad_error_name,
                        property_id=property_id, claims=claims)
    unobserved = _unobserved_error(calls, variables)
    if unobserved:
        verdict, detail = "insufficient", unobserved
    else:
        evaluator = _EVALUATORS[requirement]
        if requirement in ("distinct-across-calls", "distinct-across-inputs"):
            verdict, detail = evaluator(calls, variables[0])
        else:
            verdict, detail = evaluator(calls)
    if claims and verdict != "violation":
        detail = (detail + "; заявленные probe поля (" + ", ".join(claims) +
                  ") не подтверждены наблюдениями")
    return _verdict(verdict, detail, property_id=property_id, calls=calls, claims=claims)


def outcome(assessment: Mapping[str, Any]) -> str:
    if assessment.get("observations_trusted") is not True:
        return "inconclusive"
    if assessment.get("observations_integrity") != "verified":
        return "inconclusive"
    return VERDICT_OUTCOME.get(str(assessment.get("verdict")), "inconclusive")


# Engine generators allowed to mint trusted provenance.  The origin id is
# ``<module>:<function>``; any other builder is refused at mint time.
_TRUSTED_GENERATORS: dict[tuple[str, str], str] = {
    ("pqreadiness.xmodule.integration", "probe"): "source",
    ("pqreadiness.xmodule.properties", "probe"): "source",
    ("pqreadiness.xmodule.fuzzing", "probe"): "source",
    ("pqreadiness.xmodule.languages", "go_program"): "program",
    ("pqreadiness.xmodule.languages", "java_program"): "program",
    ("pqreadiness.xmodule.languages", "javascript_program"): "program",
    ("pqreadiness.xmodule.languages", "typescript_program"): "program",
    ("pqreadiness.xmodule.languages", "kotlin_program"): "program",
    ("pqreadiness.xmodule.languages", "rust_program"): "program",
    ("pqreadiness.xmodule.languages", "c_program"): "program",
    ("pqreadiness.xmodule.languages", "cpp_program"): "program",
    ("pqreadiness.xmodule.languages", "csharp_program"): "program",
}


def _make_origin_authority(allowed: Mapping[tuple[str, str], str]):
    """Build the cookie-sealed origin marker and its read-only verifiers.

    The signing key, marker classes and verifier closures live only in this
    closure.  A marker binds the origin id and the SHA-256 of its content
    under an HMAC, so copying a marker or editing a marked mapping does not
    carry provenance to different content.  No public function wraps
    arbitrary probe text into a trusted marker.
    """
    key = secrets.token_bytes(32)
    source_origins = frozenset(
        f"{module}:{qualname}" for (module, qualname), kind in allowed.items()
        if kind == "source")
    program_origins = frozenset(
        f"{module}:{qualname}" for (module, qualname), kind in allowed.items()
        if kind == "program")

    class _TrustedSource(str):
        __slots__ = ("_pqr_origin", "_pqr_mac")

        def __new__(cls, value: str, origin: str, mac: str):
            obj = str.__new__(cls, value)
            obj._pqr_origin = origin
            obj._pqr_mac = mac
            return obj

    class _TrustedProgram(dict):
        __slots__ = ("_pqr_origin", "_pqr_mac", "_pqr_digest")

    class _BoundFiles(dict):
        __slots__ = ("_pqr_origin", "_pqr_mac", "_pqr_digest")

    def _plain(value: Any) -> Any:
        if isinstance(value, Mapping):
            return {str(item_key): _plain(item)
                    for item_key, item in dict.items(value)}
        if isinstance(value, (list, tuple)):
            return [_plain(item) for item in value]
        return value

    def _mac(kind: str, origin: str, digest: str) -> str:
        body = f"{kind}\x00{origin}\x00{digest}".encode("utf-8")
        return hmac.new(key, body, hashlib.sha256).hexdigest()

    def _source_digest(text: str) -> str:
        return hashlib.sha256(text.encode("utf-8")).hexdigest()

    def _program_digest(files: Any, commands: Any, env: Any) -> str:
        body = {"files": _plain(files), "commands": _plain(commands),
                "env": _plain(env or {})}
        text = json.dumps(body, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=True, allow_nan=False)
        return hashlib.sha256(text.encode("utf-8")).hexdigest()

    registered: dict[tuple[str, str], Any] = {}

    def _register_builder(builder: Any, kind: str) -> str:
        if not callable(builder):
            raise TypeError("engine generator must be callable")
        module = str(getattr(builder, "__module__", ""))
        qualname = str(getattr(builder, "__qualname__", ""))
        if allowed.get((module, qualname)) != kind:
            raise PermissionError(
                f"{module}:{qualname} is not a trusted {kind} generator")
        loaded = sys.modules.get(module)
        if loaded is None \
                or getattr(builder, "__globals__", None) is not vars(loaded):
            raise PermissionError(
                f"{module}:{qualname} is not the generator bound in {module}")
        origin = f"{module}:{qualname}"
        existing = registered.get((origin, kind))
        if existing is None:
            registered[(origin, kind)] = builder
        elif existing is not builder:
            raise PermissionError(
                f"{module}:{qualname} is not the generator bound in {module}")
        return origin

    def _builder_origin(builder: Any, kind: str) -> str:
        origin = _register_builder(builder, kind)
        module, qualname = origin.rsplit(":", 1)
        loaded = sys.modules.get(module)
        target: Any = loaded
        for part in qualname.split("."):
            target = getattr(target, part, None) if target is not None else None
        if registered.get((origin, kind)) is not builder \
                or (target is not builder
                    and getattr(target, "__wrapped__", None) is not builder):
            raise PermissionError(
                f"{module}:{qualname} is not the generator bound in {module}")
        return origin

    def _mint_source(builder: Any, value: Any) -> str:
        origin = _builder_origin(builder, "source")
        if not isinstance(value, str):
            raise TypeError("probe source generator must return str")
        text = str(value)
        digest = _source_digest(text)
        return _TrustedSource(text, origin, _mac("source", origin, digest))

    def _mint_program_with_origin(origin: str, program: Mapping[str, Any]) -> dict:
        files = program.get("files")
        commands = program.get("commands", [])
        env = program.get("env", {}) or {}
        digest = _program_digest(files, commands, env)
        mac = _mac("program", origin, digest)
        top = _TrustedProgram()
        for item_key, item in program.items():
            top[item_key] = _BoundFiles(files) if item_key == "files" else item
        top._pqr_origin = origin
        top._pqr_mac = mac
        top._pqr_digest = digest
        top["files"]._pqr_origin = origin
        top["files"]._pqr_mac = mac
        top["files"]._pqr_digest = digest
        return top

    def _mint_program(builder: Any, value: Any) -> dict:
        origin = _builder_origin(builder, "program")
        if not isinstance(value, Mapping):
            raise TypeError("probe program generator must return a mapping")
        if not isinstance(value.get("files"), Mapping):
            raise TypeError("probe program generator must return files")
        return _mint_program_with_origin(origin, value)

    def _origin_of_source(value: Any) -> str:
        if type(value) is not _TrustedSource:
            return ""
        try:
            origin = value._pqr_origin
            mac = value._pqr_mac
        except AttributeError:
            return ""
        if origin not in source_origins:
            return ""
        digest = _source_digest(str.__str__(value))
        if not isinstance(mac, str) or not hmac.compare_digest(
                mac, _mac("source", origin, digest)):
            return ""
        return origin

    def _origin_of_program(value: Any) -> str:
        if type(value) is not _TrustedProgram:
            return ""
        try:
            origin = value._pqr_origin
            mac = value._pqr_mac
        except AttributeError:
            return ""
        if origin not in program_origins:
            return ""
        digest = _program_digest(dict.get(value, "files", {}),
                                 dict.get(value, "commands", []),
                                 dict.get(value, "env", {}))
        if not isinstance(mac, str) or not hmac.compare_digest(
                mac, _mac("program", origin, digest)):
            return ""
        return origin

    def _origin_of_program_files(files: Any, commands: Any,
                                 env: Any = None) -> str:
        if type(files) is not _BoundFiles:
            return ""
        try:
            origin = files._pqr_origin
            mac = files._pqr_mac
        except AttributeError:
            return ""
        if origin not in program_origins:
            return ""
        digest = _program_digest(files, commands, env)
        if not isinstance(mac, str) or not hmac.compare_digest(
                mac, _mac("program", origin, digest)):
            return ""
        return origin

    def _origin_of(value: Any) -> str:
        source_origin = _origin_of_source(value)
        if source_origin:
            return source_origin
        return _origin_of_program(value)

    def _known_origin(origin: Any) -> bool:
        return isinstance(origin, str) and (
            origin in source_origins or origin in program_origins)

    def _adopt_program(source: Any, normalized: Mapping[str, Any],
                       language: str | None = None) -> dict:
        """Re-mark an engine-normalized program that equals a trusted source.

        Normalization may add the language label and an empty env.  The
        normalized mapping must be structurally identical to the trusted
        source descriptor; otherwise the result is returned unmarked.
        """
        origin = _origin_of(source)
        if not origin:
            return dict(normalized)
        if isinstance(source, Mapping):
            if source.get("language") not in (None, language):
                return dict(normalized)
            candidate = {
                "language": source.get("language", language),
                "files": source.get("files", {}),
                "commands": source.get("commands", []),
                "env": source.get("env", {}) or {},
            }
        else:
            return dict(normalized)
        if _plain(candidate) != _plain(normalized):
            return dict(normalized)
        return _mint_program_with_origin(origin, normalized)

    def _trusted_source_result(builder):
        _register_builder(builder, "source")

        @functools.wraps(builder)
        def build(*args, **kwargs):
            return _mint_source(builder, builder(*args, **kwargs))
        return build

    def _trusted_program_result(builder):
        _register_builder(builder, "program")

        @functools.wraps(builder)
        def build(*args, **kwargs):
            return _mint_program(builder, builder(*args, **kwargs))
        return build

    return {
        "origin_of": _origin_of,
        "origin_of_program_files": _origin_of_program_files,
        "known_origin": _known_origin,
        "adopt_program": _adopt_program,
        "trusted_source_result": _trusted_source_result,
        "trusted_program_result": _trusted_program_result,
    }


_ORIGIN = _make_origin_authority(_TRUSTED_GENERATORS)


def origin_of(value: Any) -> str:
    """Return the verified engine origin of a probe value, or an empty string."""
    return _ORIGIN["origin_of"](value)


def origin_of_program_files(files: Any, commands: Any, env: Any = None) -> str:
    """Verify a bound program (files + commands + env) from the harness path."""
    return _ORIGIN["origin_of_program_files"](files, commands, env)


def is_generated(value: Any) -> bool:
    return bool(origin_of(value))


def _known_origin(origin: Any) -> bool:
    return _ORIGIN["known_origin"](origin)


def _adopt_program(source: Any, normalized: Mapping[str, Any],
                   language: str | None = None) -> dict:
    return _ORIGIN["adopt_program"](source, normalized, language)


def _trusted_source_result(builder):
    return _ORIGIN["trusted_source_result"](builder)


def _trusted_program_result(builder):
    return _ORIGIN["trusted_program_result"](builder)


def untrusted_observations(assessment: Mapping[str, Any]) -> dict[str, Any]:
    """Downgrade an assessment whose observations come from a worker process.

    Target code executes in the same worker process as the generated
    instrumentation, so it can fabricate or interfere with every reported
    observation, including digests computed from them.  Execution provenance
    proves which worker ran, not what it observed; the verdict stays visible
    as an advisory observation, but it cannot confirm, reject or prove safety.
    """
    verdict = str(assessment.get("verdict") or "insufficient")
    return {
        **assessment,
        "observations_trusted": False,
        "observations_integrity": "untrusted-worker",
        "advisory": True,
        "observations_verdict": verdict,
        "detail": (
            "наблюдения получены из недоверенного worker-процесса, совместного с "
            "целевым кодом; движок не может подтвердить, что они сняты доверенным "
            "адаптером, поэтому такой результат является совещательным и не "
            "подтверждает и не опровергает дефект "
            f"(вывод по наблюдениям: {verdict}); {assessment.get('detail', '')}"
        ),
    }


# Registered trusted oracles that independently observe a property without
# executing target code in the oracle's process.  A future oracle must also be
# attested by harness-signed provenance; until one exists, every worker
# observation stays untrusted.  None of the current probes qualify: they all
# execute the target together with the instrumented adapter.
_VERIFIED_ORACLES: tuple[str, ...] = ()


def verified_observations(provenance: Mapping[str, Any] | Any,
                          assessment: Mapping[str, Any]) -> bool:
    """True only when harness-signed provenance and a registered oracle agree.

    Requirements for any future ``True``: an oracle outside the target's
    process and supplied inputs; a non-forgeable relation to the observation;
    harness-attested oracle provenance; negative forgery tests.  A separate
    process or typed interface alone does not satisfy them.
    """
    if not _VERIFIED_ORACLES:
        return False
    if not isinstance(provenance, Mapping) or not isinstance(assessment, Mapping):
        return False
    if provenance.get("attested") is not True:
        return False
    oracle = provenance.get("verified_oracle")
    return (provenance.get("observations_integrity") == "verified"
            and isinstance(oracle, str) and oracle in _VERIFIED_ORACLES)


def trusted_observations(assessment: Mapping[str, Any]) -> dict[str, Any]:
    """Mark an engine assessment as coming from a registered verified oracle."""
    return {
        **assessment,
        "observations_trusted": True,
        "observations_integrity": "verified",
        "advisory": False,
    }
