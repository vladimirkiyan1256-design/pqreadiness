"""Cryptographic property tests independent of the implementation (§7.7).

Two properties over Python modules found through the graph:

* ``round-trip`` — for a pair of functions named encrypt/decrypt (or
  seal/open, encode/decode, wrap/unwrap) in one file, decrypting what encrypt
  returned must give the original message back on boundary inputs;
* ``nonce-uniqueness`` — an encryption function called twice with the same
  key and message must not return identical output: a repeated nonce/IV makes
  two ciphertexts equal.

Both properties are checked by running the component through the §6.4
harness; limits are stated in every record: identical outputs can also come
from a deliberately deterministic construction, and a passing round-trip is
not a proof of cryptographic soundness.  Results become ``property-based-test``
records that go through the §6 Verification Engine (§7.9).
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .. import harness
from ..verification import VerificationEngine
from .graph import Graph
from .modes import mode_config

SCHEMA = "pqreadiness-properties/1"

_PAIRS = (
    ("encrypt", "decrypt"), ("seal", "open"), ("encode", "decode"),
    ("wrap", "unwrap"),
)
_BOUNDARY = (b"", b"\x00" * 16, b"pqreadiness message")


@dataclass
class PropertyCase:
    case_id: str
    kind: str                 # round-trip | nonce-uniqueness
    file: str
    function: str
    line: int
    peer: str = ""
    message_param: str = ""
    peer_message_param: str = ""
    args: dict[str, Any] = field(default_factory=dict)
    peer_args: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        for key in ("args", "peer_args"):
            data[key] = {name: {"bytes_hex": value.hex()} if isinstance(value, bytes)
                         else value for name, value in getattr(self, key).items()}
        return data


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
        elif "nonce" in lower or lower in ("iv", "salt"):
            args[name] = b"\x00" * 12
        elif any(word in lower for word in ("data", "msg", "message", "plain",
                                            "payload", "text", "buf")):
            args[name] = message
        elif any(word in lower for word in ("n", "len", "length", "size", "count", "rounds")):
            args[name] = 1
        else:
            args[name] = b"pqreadiness"
    return args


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
            args = _default_args(params)
            digest = hashlib.sha256(
                f"{relative}:{enc_name}:nonce".encode()).hexdigest()[:12]
            cases.append(PropertyCase(
                case_id=f"p-{digest}", kind="nonce-uniqueness", file=relative,
                function=enc_name, line=int(enc["line"]), args=args))
    if config["iterations"] > 1:
        cases = cases * config["iterations"]
    return cases


def probe(case: PropertyCase, root: str) -> str:
    target = f"{str(root).rstrip('/')}/{case.file}"
    args = dict(case.args)
    peer_args = dict(case.peer_args)
    return f'''\
import importlib.util
import sys

TARGET = {json.dumps(target)}
FUNCTION = {json.dumps(case.function)}
PEER = {json.dumps(case.peer)}
KIND = {json.dumps(case.kind)}
ARGS = {args!r}
PEER_ARGS = {peer_args!r}
MESSAGE_PARAM = {json.dumps(case.message_param)}
PEER_MESSAGE = {json.dumps(case.peer_message_param)}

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
if not callable(fn) or (KIND == "round-trip" and not callable(peer)):
    finish("inconclusive", "target function not found")
    raise SystemExit(0)

try:
    first = fn(**ARGS)
    if KIND == "round-trip":
        call_args = dict(PEER_ARGS)
        call_args[PEER_MESSAGE] = first
        back = peer(**call_args)
        if back == ARGS.get(MESSAGE_PARAM):
            finish("not-reproduced", "round-trip preserved the message")
        else:
            finish("reproduced", "round-trip did not restore the message")
    else:
        second = fn(**ARGS)
        if first == second:
            finish("reproduced", "two identical calls returned the same output")
        else:
            finish("not-reproduced", "two identical calls returned different outputs")
except BaseException as exc:
    finish("inconclusive", "call failed: " + type(exc).__name__ + ": " + str(exc)[:160])
'''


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
            "attack_preconditions": ["two encryptions under the same key"],
            "potential_impact": ("ciphertexts are equal, nonce/IV reused"
                                 if case.kind == "nonce-uniqueness"
                                 else "message is lost or corrupted"),
            "verification_plan": [f"run {case.function} in isolated harness"],
            "confidence_rationale": "property test generated from module interface",
        }
        records = []
        if config["execute"]:
            run_result = harness.run(probe(case, root), root=root, limits=limits)
            executed += 1
            outcome = run_result.outcome
            if outcome not in ("reproduced", "not-reproduced"):
                outcome = "inconclusive"
            records.append({
                "method": "property-based-test", "claim": "defect",
                "outcome": outcome, "case_id": case.case_id, "property": case.kind,
                "detail": run_result.detail, "limits": run_result.limits.to_dict(),
                "seconds": run_result.seconds,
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
        })
    return {
        "schema": SCHEMA, "mode": mode, "planned": len(cases),
        "executed": executed, "results": results,
    }
