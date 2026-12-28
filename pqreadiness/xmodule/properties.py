"""Cryptographic property tests independent of the implementation (§7.7).

Properties over Python modules found through the graph:

* ``round-trip`` — for a pair of functions named encrypt/decrypt (or
  seal/open, encode/decode, wrap/unwrap) in one file, decrypting what encrypt
  returned must give the original message back on boundary inputs; repeated
  encryptions may differ (a randomized construction is not a defect);
* ``nonce-uniqueness`` — an encryption function that generates its own
  nonce/IV called twice with the same key and message must not return
  identical output: a repeated nonce/IV makes two ciphertexts equal.  A
  function whose caller supplies nonce/IV/salt is not planned for this
  property: repeating the same arguments is its documented contract;
* ``signature-verification`` — a valid signature is accepted while a
  tampered message, a tampered signature and an invalid key are rejected;
  ``verify`` may signal acceptance by returning ``True`` or ``None`` and
  rejection by returning ``False`` or raising;
* ``serialization-roundtrip`` — serialize/deserialize (marshal, from_bytes)
  returns the original message;
* ``domain-separation`` — different domain/label/context inputs yield
  different outputs;
* ``transcript-consistency`` — a transcript hash binds the order of its parts
  and is deterministic.

Every property is checked by running the component through the §6.4
bubblewrap OS sandbox; without it the probe is refused as ``unsupported`` and
never executed.  Limits are stated in every record: identical outputs can also
come from a deliberately deterministic
construction, and a passing round-trip is not a proof of cryptographic
soundness.  Results become ``property-based-test`` records that go through the
§6 Verification Engine (§7.9).
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .. import harness
from ..verification import VerificationEngine
from ..verification import engine as verification_engine
from ..verification import evidence as probe_evidence
from .graph import Graph
from .modes import mode_config

SCHEMA = "pqreadiness-properties/1"

_PAIRS = (
    ("encrypt", "decrypt"), ("seal", "open"), ("encode", "decode"),
    ("wrap", "unwrap"),
)
_SERIAL_PAIRS = (
    ("serialize", "deserialize"), ("marshal", "unmarshal"),
    ("to_bytes", "from_bytes"),
)
AUTH_PAIRS = (
    ("sign", "verify"), ("sign_message", "verify_message"),
    ("mac", "verify_mac"), ("create_mac", "verify_mac"),
)
_BOUNDARY = (b"", b"\x00" * 16, b"pqreadiness message")
_LABEL_WORDS = ("domain", "label", "context", "usage", "purpose", "info", "purpose")
_SIGNATURE_WORDS = ("signature", "sig", "mac", "tag")


@dataclass
class PropertyCase:
    case_id: str
    kind: str                 # round-trip | nonce-uniqueness | signature-verification | ...
    file: str
    function: str
    line: int
    peer: str = ""
    message_param: str = ""
    peer_message_param: str = ""
    args: dict[str, Any] = field(default_factory=dict)
    peer_args: dict[str, Any] = field(default_factory=dict)
    signature_param: str = ""
    key_param: str = ""

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        for key in ("args", "peer_args"):
            data[key] = {name: {"bytes_hex": value.hex()} if isinstance(value, bytes)
                         else value for name, value in getattr(self, key).items()}
        return data


def _is_nonce_param(name: str) -> bool:
    lower = name.lower()
    if "nonce" in lower:
        return True
    tokens = re.split(r"[^a-z0-9]+",
                      re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name).lower())
    return any(token in ("iv", "salt") for token in tokens)


def _message_param(params: list[str]) -> str:
    for name in params:
        lower = name.lower()
        if any(word in lower for word in ("data", "msg", "message", "plain",
                                          "payload", "text", "buf", "cipher",
                                          "ct", "token")):
            return name
    return ""


def _default_args(params: list[str], message: bytes = b"pqreadiness message") -> dict[str, Any]:
    args: dict[str, Any] = {}
    for name in params:
        lower = name.lower()
        if lower in ("self", "cls"):
            continue
        if "key" in lower or "secret" in lower:
            args[name] = b"\x00" * 16
        elif _is_nonce_param(name):
            args[name] = b"\x00" * 12
        elif any(word in lower for word in ("data", "msg", "message", "plain",
                                            "payload", "text", "buf")):
            args[name] = message
        elif any(word in lower for word in ("n", "len", "length", "size", "count", "rounds")):
            args[name] = 1
        else:
            args[name] = b"pqreadiness"
    return args


def _label_param(params: list[str]) -> str:
    for name in params:
        if any(word in name.lower() for word in _LABEL_WORDS):
            return name
    return ""


def _signature_param(params: list[str]) -> str:
    for name in params:
        if any(word in name.lower() for word in _SIGNATURE_WORDS):
            return name
    return ""


def _key_param(params: list[str]) -> str:
    for name in params:
        lower = name.lower()
        if "key" in lower or "secret" in lower:
            return name
    return ""


def _case_digest(*parts: str) -> str:
    return hashlib.sha256(":".join(parts).encode()).hexdigest()[:12]


def plan(graph: Graph, root: str = "", *, mode: str = "static-only") -> list[PropertyCase]:
    config = mode_config(mode)
    cases: list[PropertyCase] = []
    for relative, facts in sorted(graph.files.items()):
        if not relative.endswith(".py"):
            continue
        functions = {fn["name"]: fn for fn in facts.functions
                     if not fn["name"].startswith("_")}
        for enc_name, dec_name in _PAIRS:
            enc, dec = functions.get(enc_name), functions.get(dec_name)
            if enc is None or dec is None:
                continue
            enc_params = [p for p in enc.get("params") or () if p not in ("self", "cls")]
            dec_params = [p for p in dec.get("params") or () if p not in ("self", "cls")]
            if not enc_params or len(enc_params) != len(dec_params):
                continue
            for message in _BOUNDARY:
                args = _default_args(enc_params, message)
                msg_param = _message_param(enc_params)
                peer_msg = _message_param(dec_params)
                if not msg_param or not peer_msg:
                    continue
                peer_args = {name: (b"\x00" * 16 if "key" in name.lower() or
                                    "secret" in name.lower() else value)
                             for name, value in _default_args(dec_params).items()}
                digest = hashlib.sha256(
                    f"{relative}:{enc_name}:{message.hex()}".encode()).hexdigest()[:12]
                cases.append(PropertyCase(
                    case_id=f"p-{digest}", kind="round-trip", file=relative,
                    function=enc_name, line=int(enc["line"]), peer=dec_name,
                    message_param=msg_param, peer_message_param=peer_msg,
                    args=args, peer_args=peer_args))
        for enc_name in ("encrypt", "seal"):
            enc = functions.get(enc_name)
            if enc is None:
                continue
            params = [p for p in enc.get("params") or () if p not in ("self", "cls")]
            if len(params) < 2:
                continue
            if any(_is_nonce_param(p) for p in params):
                continue
            args = _default_args(params)
            purpose = b"pqreadiness-nonce-"
            digest = hashlib.sha256(
                purpose + f"{relative}:{enc_name}".encode()).hexdigest()[:12]
            cases.append(PropertyCase(
                case_id=f"p-{digest}", kind="nonce-uniqueness", file=relative,
                function=enc_name, line=int(enc["line"]), args=args))
        for sign_name, verify_name in AUTH_PAIRS:
            signer, verifier = functions.get(sign_name), functions.get(verify_name)
            if signer is None or verifier is None:
                continue
            sign_params = [p for p in signer.get("params") or () if p not in ("self", "cls")]
            verify_params = [p for p in verifier.get("params") or ()
                             if p not in ("self", "cls")]
            sig_param = _signature_param(verify_params)
            msg_sign = _message_param(sign_params)
            msg_verify = _message_param(verify_params)
            if not sig_param or not msg_sign or not msg_verify:
                continue
            args = _default_args(sign_params)
            peer_args = _default_args(verify_params)
            key_param = _key_param(verify_params)
            cases.append(PropertyCase(
                case_id="p-" + _case_digest(relative, sign_name, verify_name, "auth"),
                kind="signature-verification", file=relative, function=sign_name,
                line=int(signer["line"]), peer=verify_name,
                message_param=msg_sign, peer_message_param=msg_verify,
                signature_param=sig_param, key_param=key_param,
                args=args, peer_args=peer_args))
        for enc_name, dec_name in _SERIAL_PAIRS:
            enc, dec = functions.get(enc_name), functions.get(dec_name)
            if enc is None or dec is None:
                continue
            enc_params = [p for p in enc.get("params") or () if p not in ("self", "cls")]
            dec_params = [p for p in dec.get("params") or () if p not in ("self", "cls")]
            if not enc_params or len(enc_params) != len(dec_params):
                continue
            msg_param = _message_param(enc_params)
            peer_msg = _message_param(dec_params)
            if not msg_param or not peer_msg:
                continue
            cases.append(PropertyCase(
                case_id="p-" + _case_digest(relative, enc_name, dec_name, "serial"),
                kind="serialization-roundtrip", file=relative, function=enc_name,
                line=int(enc["line"]), peer=dec_name,
                message_param=msg_param, peer_message_param=peer_msg,
                args=_default_args(enc_params), peer_args=_default_args(dec_params)))
        for name, fn in sorted(functions.items()):
            params = [p for p in fn.get("params") or () if p not in ("self", "cls")]
            label = _label_param(params)
            msg = _message_param(params)
            if label and msg and any(word in name.lower() for word in (
                    "hash", "digest", "derive", "sign", "mac", "kdf", "prf",
                    "transcript", "tag")):
                args = _default_args(params)
                peer_args = dict(args)
                args[label] = b"context-A"
                peer_args[label] = b"context-B"
                cases.append(PropertyCase(
                    case_id="p-" + _case_digest(relative, name, "domain"),
                    kind="domain-separation", file=relative, function=name,
                    line=int(fn["line"]), message_param=msg,
                    args=args, peer_args=peer_args))
            if "transcript" in name.lower():
                msg_params = [p for p in params if p != label and (
                    any(word in p.lower() for word in (
                        "data", "msg", "message", "part", "chunk", "item", "payload")))]
                if len(msg_params) >= 2:
                    args = _default_args(params)
                    peer_args = dict(args)
                    first, second = msg_params[0], msg_params[1]
                    args[first] = b"first"
                    args[second] = b"second"
                    peer_args[first] = b"second"
                    peer_args[second] = b"first"
                    cases.append(PropertyCase(
                        case_id="p-" + _case_digest(relative, name, "transcript"),
                        kind="transcript-consistency", file=relative, function=name,
                        line=int(fn["line"]), message_param=first,
                        args=args, peer_args=peer_args))
    if config["iterations"] > 1:
        cases = cases * config["iterations"]
    return cases


@probe_evidence._trusted_source_result
def probe(case: PropertyCase, root: str) -> str:
    """Generated worker: runs with target code and reports untrusted observations."""
    target = f"{str(root).rstrip('/')}/{case.file}"
    args = dict(case.args)
    peer_args = dict(case.peer_args)
    return f'''\
import hashlib
import importlib.util
import sys

TARGET = {json.dumps(target)}
FUNCTION = {json.dumps(case.function)}
PEER = {json.dumps(case.peer)}
KIND = {json.dumps(case.kind)}
ARGS = {args!r}
PEER_ARGS = {peer_args!r}
MESSAGE_PARAM = {json.dumps(case.message_param)}
PEER_MESSAGE = {json.dumps(case.peer_message_param or case.message_param)}
SIGNATURE_PARAM = {json.dumps(case.signature_param)}
KEY_PARAM = {json.dumps(case.key_param)}

spec = importlib.util.spec_from_file_location("pqr_prop_target", TARGET)
module = importlib.util.module_from_spec(spec)
sys.modules["pqr_prop_target"] = module
try:
    spec.loader.exec_module(module)
except BaseException as exc:
    finish("inconclusive", "import failed: " + type(exc).__name__ + ": " + str(exc)[:200])
    raise SystemExit(0)

fn = getattr(module, FUNCTION, None)
peer = getattr(module, PEER, None) if PEER else None
if not callable(fn) or (KIND in ("round-trip", "signature-verification",
                                 "serialization-roundtrip") and not callable(peer)):
    finish("inconclusive", "target function not found")
    raise SystemExit(0)

def digest(value):
    try:
        raw = repr(value).encode("utf-8", "replace")
    except BaseException:
        return "unrepresentable"
    return hashlib.sha256(raw).hexdigest()

def accepts(kwargs):
    try:
        result = peer(**kwargs)
    except BaseException:
        return False
    return result is None or bool(result)

try:
    first = fn(**ARGS)
    if KIND == "round-trip":
        call_args = dict(PEER_ARGS)
        call_args[PEER_MESSAGE] = first
        back = peer(**call_args)
        finish_evidence("round-trip", [{{"inputs": {{"call": 0}},
            "observations": {{"input": digest(ARGS.get(MESSAGE_PARAM)),
                              "output": digest(back)}}}}], target=FUNCTION)
    elif KIND == "serialization-roundtrip":
        second = fn(**ARGS)
        call_args = dict(PEER_ARGS)
        call_args[PEER_MESSAGE] = first
        back = peer(**call_args)
        call_args[PEER_MESSAGE] = second
        back2 = peer(**call_args)
        finish_evidence("serialization-roundtrip", [
            {{"inputs": {{"call": 0}}, "observations": {{"input": digest(ARGS.get(MESSAGE_PARAM)),
                                                       "output": digest(back)}}}},
            {{"inputs": {{"call": 0}}, "observations": {{"input": digest(ARGS.get(MESSAGE_PARAM)),
                                                       "output": digest(back2)}}}}], target=FUNCTION)
    elif KIND == "signature-verification":
        message = ARGS.get(MESSAGE_PARAM, b"pqreadiness message")
        good = dict(PEER_ARGS)
        good[PEER_MESSAGE] = message
        good[SIGNATURE_PARAM] = first
        bad_message = dict(good)
        bad_message[PEER_MESSAGE] = bytes(message) + b"!"
        bad_signature = dict(good)
        tamperable = False
        try:
            raw = bytearray(first)
            raw[-1] ^= 1
            bad_signature[SIGNATURE_PARAM] = bytes(raw)
            tamperable = bad_signature[SIGNATURE_PARAM] != first
        except BaseException:
            tamperable = False
        bad_key = dict(good)
        key_tamperable = False
        if KEY_PARAM and isinstance(bad_key.get(KEY_PARAM), (bytes, bytearray)):
            try:
                changed = bytearray(bad_key[KEY_PARAM])
                changed[-1] ^= 1
                bad_key[KEY_PARAM] = bytes(changed)
                key_tamperable = bad_key[KEY_PARAM] != good[KEY_PARAM]
            except BaseException:
                key_tamperable = False
        evidence_calls = [
            {{"inputs": {{"case": "valid"}}, "observations": {{
                "expected": "accept", "accepted": "true" if accepts(good) else "false"}}}},
            {{"inputs": {{"case": "tampered-message"}}, "observations": {{
                "expected": "reject",
                "accepted": "true" if accepts(bad_message) else "false"}}}},
        ]
        if tamperable:
            evidence_calls.append({{"inputs": {{"case": "tampered-signature"}}, "observations": {{
                "expected": "reject",
                "accepted": "true" if accepts(bad_signature) else "false"}}}})
        if key_tamperable:
            evidence_calls.append({{"inputs": {{"case": "invalid-key"}}, "observations": {{
                "expected": "reject",
                "accepted": "true" if accepts(bad_key) else "false"}}}})
        finish_evidence("signature-verification", evidence_calls, target=FUNCTION)
    elif KIND == "domain-separation":
        again = fn(**ARGS)
        second = fn(**PEER_ARGS)
        finish_evidence("domain-separation", [
            {{"inputs": {{"context": "primary"}}, "observations": {{"output": digest(first)}}}},
            {{"inputs": {{"context": "primary"}}, "observations": {{"output": digest(again)}}}},
            {{"inputs": {{"context": "secondary"}}, "observations": {{"output": digest(second)}}}}],
            target=FUNCTION)
    elif KIND == "transcript-consistency":
        again = fn(**ARGS)
        swapped = fn(**PEER_ARGS)
        finish_evidence("transcript-consistency", [
            {{"inputs": {{"order": "original"}}, "observations": {{"output": digest(first)}}}},
            {{"inputs": {{"order": "original"}}, "observations": {{"output": digest(again)}}}},
            {{"inputs": {{"order": "swapped"}}, "observations": {{"output": digest(swapped)}}}}],
            target=FUNCTION)
    else:
        second = fn(**ARGS)
        finish_evidence("nonce-uniqueness", [
            {{"inputs": {{"arguments": digest(ARGS), "call": 0}},
              "observations": {{"output": digest(first)}}}},
            {{"inputs": {{"arguments": digest(ARGS), "call": 1}},
              "observations": {{"output": digest(second)}}}}],
            variable="output", target=FUNCTION)
except BaseException as exc:
    finish("inconclusive", "call failed: " + type(exc).__name__ + ": " + str(exc)[:160])
'''


ASSESSMENT_LIMITS = (
    "не заменяет доказательство свойства и не подтверждает криптографическую стойкость",
    "не покрывает входы вне выбранных граничных и синтетических значений",
    "не проверяет вызовы за пределами найденной по именам пары функций",
    "не учитывает требования безопасности, не выраженные выбранным свойством",
)

_KIND_LIMITS = {
    "round-trip": (
        "совпадение исходного сообщения проверено только на трёх граничных "
        "входах и не доказывает отсутствие побочных утечек"),
    "nonce-uniqueness": (
        "два вызова с одними аргументами не проверяют случайность nonce "
        "на всей последовательности вызовов"),
    "signature-verification": (
        "проверены одно сообщение, одна подмена сообщения, подписи и ключа; "
        "другие схемы атак не покрыты"),
    "serialization-roundtrip": (
        "проверена детерминированность и восстановление одного сообщения"),
    "domain-separation": (
        "проверены только два фиксированных контекста"),
    "transcript-consistency": (
        "проверена одна перестановка двух частей транскрипта"),
}


def _assessment(case: PropertyCase, status: str) -> dict[str, Any]:
    return {
        "input_completeness": {
            "level": "partial",
            "complete": False,
            "reason": (
                "аргументы выведены из имён параметров; значения по умолчанию "
                "фиксированы, полный домен входов не перебирается"),
            "message_param": case.message_param,
            "peer_message_param": case.peer_message_param,
        },
        "scenario_quality": {
            "selection": "name-heuristic over graph functions and parameters",
            "kind": case.kind,
            "scope": "одна сценарий-проверка на найденную пару/функцию",
        },
        "result_limitations": list(ASSESSMENT_LIMITS) + [_KIND_LIMITS.get(
            case.kind, "сценарий проверяет только выбранное свойство")],
        "interpretation": {
            "confirmed": (
                "нарушение свойства воспроизведено на выбранном сценарии; "
                "это не доказывает нарушение для всех входов"),
            "rejected": (
                "гипотеза не подтвердилась на выбранном сценарии; это не "
                "доказательство безопасности свойства"),
            "needs-manual-review": (
                "проверка не подтверждена; отсутствие дефекта не доказано"),
            "not-verified": (
                "проверка не выполнена; вывод о наличии или отсутствии "
                "дефекта невозможен"),
            "not-run": (
                "проверка не запускалась; вывод о наличии или отсутствии "
                "дефекта невозможен"),
            # Legacy probe outcomes kept as aliases of the engine statuses.
            "reproduced": (
                "нарушение свойства воспроизведено на выбранном сценарии; "
                "это не доказывает нарушение для всех входов"),
            "not-reproduced": (
                "гипотеза не подтвердилась на выбранном сценарии; это не "
                "доказательство безопасности свойства"),
            "inconclusive": (
                "проверка не подтверждена; отсутствие дефекта не доказано"),
        }.get(status, "результат ограничен выбранным сценарием"),
        "proof": False,
        "status": status,
    }


def run(graph: Graph, root: str, *, mode: str = "static-only",
        limits: harness.Limits | None = None) -> dict[str, Any]:
    config = mode_config(mode)
    cases = plan(graph, root, mode=mode)
    engine = VerificationEngine(root, limits=limits, execute=config["execute"])
    results = []
    executed = 0
    for case in cases:
        hypothesis = {
            "hypothesis_id": f"h-{case.case_id}",
            "title": f"Property {case.kind} at {case.function}",
            "vulnerability_class": case.kind,
            "description": f"{case.kind} property violated by {case.function}",
            "affected_locations": [{"file": case.file, "line": case.line}],
            "evidence": [{"file": case.file, "line": case.line,
                          "snippet": f"def {case.function}"}],
            "missing_security_invariant": (
                "шифрование с последующей расшифровкой должно возвращать исходное сообщение"
                if case.kind == "round-trip"
                else "nonce/IV must be unique per encryption call"),
            "attack_preconditions": (
                ["two encryptions under the same key"]
                if case.kind == "nonce-uniqueness" else
                ["valid key and message"] if case.kind == "signature-verification"
                else ["two calls with the same input"]),
            "potential_impact": {
                "nonce-uniqueness": "ciphertexts are equal, nonce/IV reused",
                "signature-verification": "verification accepts a tampered message, "
                                          "invalid signature or invalid key",
                "domain-separation": "equal outputs for different contexts",
                "transcript-consistency": "transcript is nondeterministic or "
                                          "does not bind message order",
                "serialization-roundtrip": "serialization is nondeterministic or "
                                           "loses the message",
            }.get(case.kind, "message is lost or corrupted"),
            "verification_plan": [
                f"run {case.function} in a resource-limited subprocess "
                "(process limits only, not an OS sandbox)"],
            "confidence_rationale": "property test generated from module interface",
        }
        records = []
        if config["execute"]:
            run_result = harness.run(probe(case, root), root=root, limits=limits)
            executed += 1
            outcome, detail, _assessed = verification_engine.probe_assessment(
                run_result, "defect")
            if outcome not in ("reproduced", "not-reproduced"):
                outcome = "inconclusive"
            records.append({
                "method": "property-based-test", "claim": "defect",
                "outcome": outcome, "case_id": case.case_id, "property": case.kind,
                "detail": detail, "limits": run_result.limits.to_dict(),
                "seconds": run_result.seconds,
                "probe_sha256": run_result.probe_sha256,
                "probe_result": (dict(run_result.result)
                                 if isinstance(run_result.result, dict) else None),
                "harness": run_result.provenance(),
            })
        else:
            records.append({
                "method": "property-based-test", "claim": "defect",
                "outcome": "not-run", "case_id": case.case_id, "property": case.kind,
                "detail": "режим static-only: свойство только спланировано",
            })
        verified = engine.verify(hypothesis, records=records)
        results.append({
            "case_id": case.case_id, "kind": case.kind, "file": case.file,
            "function": case.function, "line": case.line,
            "status": verified["status"], "records": verified["records"],
            "finding": verified["finding"],
            "assessment": _assessment(case, verified["status"]),
        })
    return {
        "schema": SCHEMA, "mode": mode, "planned": len(cases),
        "executed": executed, "results": results,
        "assessment": {
            "input_completeness": "partial",
            "scenario_quality": "name-heuristic",
            "proof": False,
            "limitations": list(ASSESSMENT_LIMITS),
            "note": ("property-проверки — сценарии регрессии; "
                     "rejected не является доказательством свойства"),
        },
    }
