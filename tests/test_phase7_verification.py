"""Phase 7 — Verification Engine hardening (master specification §6)."""
from __future__ import annotations

import json

import pytest

from pqreadiness import cli, harness, verify
from pqreadiness.verification import (
    VerificationEngine,
    normalize_record,
    run_verification,
)

SOURCE = (
    "def check_nonce(iv):\n"
    "    return iv == b'\\x00' * 16\n"
)


def _hypothesis(hyp_id="H-1"):
    return {
        "hypothesis_id": hyp_id,
        "title": "Fixed IV in seal",
        "vulnerability_class": "static-iv",
        "description": "IV is constant",
        "affected_locations": [{"file": "cipher.py", "line": 2}],
        "related_functions": ["check_nonce"],
        "evidence": [{"file": "cipher.py", "line": 2,
                      "snippet": "return iv == b'\\x00' * 16"}],
        "missing_security_invariant": "IV must be unique per encryption",
        "attack_preconditions": ["attacker observes two ciphertexts"],
        "potential_impact": "keystream reuse",
        "verification_plan": ["check IV constant across calls"],
        "recommended_references": [],
        "confidence_rationale": "constant byte string",
    }


def _root(tmp_path):
    (tmp_path / "cipher.py").write_text(SOURCE, encoding="utf-8")
    return tmp_path


def test_dynamic_record_without_harness_provenance_is_refused(tmp_path):
    root = _root(tmp_path)
    fake = {"method": "unit-test", "outcome": "reproduced",
            "detail": "looks fixed"}
    result = VerificationEngine(root).verify(_hypothesis(), records=[fake])
    assert result["status"] != verify.CONFIRMED
    assert result["promoted"] is False
    assert result["finding"] is None
    assert result["refused_records"]
    assert "harness" in result["refused_records"][0]["reason"]


def test_forged_or_incomplete_provenance_is_refused():
    good_limits = {"timeout": 10, "cpu_seconds": 10, "memory_mb": 512, "file_mb": 16}
    cases = [
        {"engine": "pqreadiness.harness", "isolated": True, "limits": {}},
        {"engine": "pqreadiness.harness", "isolated": False, "limits": good_limits},
        {"engine": "other", "isolated": True, "limits": good_limits},
        {"engine": "pqreadiness.harness", "isolated": True, "limits": good_limits,
         "timed_out": True, "probe_sha256": "0" * 64},
        {"engine": "pqreadiness.harness", "isolated": True, "limits": good_limits,
         "timed_out": False, "probe_sha256": "short"},
        {"engine": "pqreadiness.harness", "isolated": True, "limits": good_limits,
         "timed_out": False, "probe_sha256": "a" * 64, "sandbox": "bwrap",
         "network": "blocked", "signature": "0" * 64},
    ]
    for prov in cases:
        record, reason = normalize_record({"method": "unit-test", "outcome": "reproduced",
                                           "harness": prov})
        assert record is None
        assert reason


def test_status_aggregation_respects_claim_and_method():
    assert verify.status([{"claim": "reachability", "outcome": "reproduced",
                           "method": "unit-test"}]) != verify.CONFIRMED
    assert verify.status([{"claim": "defect", "outcome": "reproduced",
                           "method": "static-review"}]) != verify.CONFIRMED
    assert verify.status([{"claim": "defect", "outcome": "reproduced",
                           "method": "unit-test"}]) == verify.CONFIRMED
    forged = {"method": "cryptographic-invariant", "outcome": "reproduced",
              "check": "anything"}
    record, reason = normalize_record(forged)
    assert record is None and "внутренней" in reason


def test_engine_probe_record_carries_harness_provenance_and_confirms(tmp_path):
    root = _root(tmp_path)
    probe = "finish('reproduced', 'fixed iv')\n"
    result = VerificationEngine(root, execute=True).verify(_hypothesis(), probe=probe)
    assert result["status"] == verify.CONFIRMED
    record = result["records"][-1]
    prov = record["harness"]
    assert prov["engine"] == "pqreadiness.harness"
    assert prov["isolated"] is True
    assert prov["network"] == "blocked"
    assert prov["timed_out"] is False
    assert set(prov["limits"]) >= {"timeout", "cpu_seconds", "memory_mb", "file_mb"}
    assert len(prov["probe_sha256"]) == 64
    assert prov["probe_sha256"] == record["probe_sha256"]
    assert result["finding"]["tests"][-1]["harness"]["isolated"] is True


def test_engine_refuses_execution_when_harness_is_unavailable(tmp_path, monkeypatch):
    root = _root(tmp_path)
    monkeypatch.setattr(harness, "available", lambda: False)
    result = VerificationEngine(root, execute=True).verify(
        _hypothesis(), probe="finish('reproduced', 'fixed iv')\n")
    assert result["status"] != verify.CONFIRMED
    assert result["promoted"] is False
    record = result["records"][-1]
    assert record["outcome"] == "unsupported"
    assert "отклонено" in record["detail"]
    payload = run_verification([_hypothesis()], root,
                               probes={"H-1": "finish('reproduced', 'x')\n"},
                               execute=True)
    assert payload["execution"]["requested"] is True
    assert payload["execution"]["performed"] is False
    assert payload["execution"]["refusal"]
    assert payload["findings"] == []


def test_cli_refuses_test_assisted_when_isolation_unavailable(tmp_path, monkeypatch, capsys):
    root = _root(tmp_path)
    hypotheses = tmp_path / "hypotheses.json"
    hypotheses.write_text(json.dumps({"schema": "pqreadiness-hypotheses/1",
                                      "hypotheses": [_hypothesis()]}), encoding="utf-8")
    probes = tmp_path / "probes.json"
    probes.write_text(json.dumps({"H-1": "finish('reproduced', 'ok')\n"}), encoding="utf-8")
    out = tmp_path / "verification.json"
    monkeypatch.setattr(harness, "available", lambda: False)
    code = cli.main(["verify", str(hypotheses), "--root", str(root), "--out", str(out),
                     "--probes", str(probes), "--test-assisted"])
    assert code == 2
    assert not out.exists()
    assert "refused" in capsys.readouterr().err


def test_harness_blocks_sendto_bind_and_child_processes(tmp_path):
    root = _root(tmp_path)
    for body, blocked in [
        ("import socket\ns = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"
         "s.sendto(b'x', ('127.0.0.1', 9))\n",
         "NetworkBlocked"),
        ("import socket\ns = socket.socket()\ns.bind(('127.0.0.1', 0))\n",
         "NetworkBlocked"),
        ("import subprocess\nsubprocess.run(['true'], check=True)\n",
         "ProcessBlocked"),
    ]:
        wrapped = (
            "import sys\n"
            "try:\n"
            + "".join("    " + line + "\n" for line in body.splitlines())
            + "    finish('reproduced', 'not blocked')\n"
            "except OSError as exc:\n"
            "    finish('not-reproduced', type(exc).__name__ + ': ' + str(exc))\n"
        )
        result = harness.run(wrapped, root=root, limits=harness.Limits(timeout=10))
        assert result.outcome == "not-reproduced", result
        assert blocked in result.detail


def test_provenance_records_reproducible_probe_hash(tmp_path):
    root = _root(tmp_path)
    probe = "finish('reproduced', 'fixed iv')\n"
    first = harness.run(probe, root=root, limits=harness.Limits(timeout=10))
    second = harness.run(probe, root=root, limits=harness.Limits(timeout=10))
    other = harness.run(probe + "# changed\n", root=root,
                        limits=harness.Limits(timeout=10))
    assert first.outcome == second.outcome == "reproduced"
    assert first.probe_sha256 == second.probe_sha256
    assert len(first.probe_sha256) == 64
    assert first.probe_sha256 != other.probe_sha256
    prov = first.provenance()
    assert prov["isolated"] is True
    assert prov["probe_sha256"] == first.probe_sha256
    assert prov["limits"] == harness.Limits(timeout=10).to_dict()


def test_harness_unavailable_run_reports_not_isolated(tmp_path, monkeypatch):
    root = _root(tmp_path)
    monkeypatch.setattr(harness, "available", lambda: False)
    result = harness.run("finish('reproduced', 'x')\n", root=root,
                         limits=harness.Limits(timeout=10))
    assert result.outcome == "error"
    assert result.isolated is False
    assert result.provenance()["isolated"] is False


def test_static_run_reports_execution_not_performed(tmp_path):
    root = _root(tmp_path)
    payload = run_verification([_hypothesis()], root)
    assert payload["execution"]["requested"] is False
    assert payload["execution"]["performed"] is False
    assert payload["execution"]["refusal"] == ""
    assert payload["execution"]["isolation"]["engine"] == "pqreadiness.harness"
    assert payload["execution"]["isolation"]["network"] == "blocked"
