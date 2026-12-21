"""Phase 7 — Verification Engine hardening (master specification §6)."""
from __future__ import annotations

import json
from pathlib import Path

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

requires_sandbox = pytest.mark.skipif(
    not harness.available(),
    reason="bubblewrap OS sandbox is unavailable; dynamic probes are refused as unsupported",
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


@requires_sandbox
def test_engine_probe_record_carries_harness_provenance_and_confirms(tmp_path):
    root = _root(tmp_path)
    probe = ("finish_evidence('nonce-uniqueness', "
             "[{'inputs': {'call': 0}, 'observations': {'iv': 'fixed'}}, "
             "{'inputs': {'call': 1}, 'observations': {'iv': 'fixed'}}], "
             "variable='iv', target='encrypt', detail='fixed iv')\n")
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


@requires_sandbox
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


@requires_sandbox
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
    assert result.outcome == "unsupported"
    assert "bubblewrap" in result.detail
    assert result.isolated is False
    assert result.provenance()["isolated"] is False


def _refuse_process(*args, **kwargs):
    raise AssertionError("probe must not be executed without OS sandbox")


def test_bwrap_missing_probe_code_is_not_executed(tmp_path, monkeypatch):
    root = _root(tmp_path)
    marker = tmp_path / "executed.txt"
    probe = f"open({str(marker)!r}, 'w').write('x')\nfinish('reproduced', 'x')\n"
    monkeypatch.setattr(harness, "_SANDBOX_AVAILABLE", None)
    monkeypatch.setattr(harness.shutil, "which", lambda name: None)
    monkeypatch.setattr(harness.subprocess, "Popen", _refuse_process)
    assert harness.available() is False
    result = harness.run(probe, root=root, limits=harness.Limits(timeout=10))
    assert result.outcome == "unsupported"
    assert result.isolated is False
    assert result.sandbox == ""
    assert not marker.exists()


def test_bwrap_probe_failure_probe_code_is_not_executed(tmp_path, monkeypatch):
    root = _root(tmp_path)
    marker = tmp_path / "executed.txt"
    probe = f"open({str(marker)!r}, 'w').write('x')\nfinish('reproduced', 'x')\n"

    class _FailedProbe:
        returncode = 1

    monkeypatch.setattr(harness, "_SANDBOX_AVAILABLE", None)
    monkeypatch.setattr(harness.shutil, "which", lambda name: "/usr/bin/bwrap")
    monkeypatch.setattr(harness.subprocess, "run", lambda *a, **k: _FailedProbe())
    monkeypatch.setattr(harness.subprocess, "Popen", _refuse_process)
    assert harness.available() is False
    result = harness.run(probe, root=root, limits=harness.Limits(timeout=10))
    assert result.outcome == "unsupported"
    assert result.isolated is False
    assert result.sandbox == ""
    assert not marker.exists()


def test_bwrap_command_never_mounts_root(tmp_path, monkeypatch):
    """The sandbox must expose a minimal runtime, never the whole host /."""
    seen = {}
    root = _root(tmp_path)

    class _Ok:
        returncode = 0

    def _run(command, **kwargs):
        seen["command"] = command
        return _Ok()

    monkeypatch.setattr(harness, "_SANDBOX_AVAILABLE", None)
    monkeypatch.setattr(harness.shutil, "which", lambda name: "/usr/bin/bwrap")
    monkeypatch.setattr(harness.subprocess, "run", _run)
    harness._RUNTIME_BINDS = None
    assert harness.available() is True
    command = seen["command"]
    for flag, target in zip(command, command[1:]):
        if flag == "--ro-bind":
            assert target != "/", "bwrap mounts the whole host filesystem"
    assert "--ro-bind" in command
    for flag in ("--unshare-net", "--unshare-pid", "--unshare-ipc",
                 "--unshare-uts", "--clearenv"):
        assert flag in command
    # run() builds the same command shape: probe root read-only, workdir
    # writable, and no "/" bind anywhere.
    seen.clear()

    def _popen(command, **kwargs):
        seen["command"] = command
        raise AssertionError("stop before executing probe in test")

    monkeypatch.setattr(harness.subprocess, "Popen", _popen)
    with pytest.raises(AssertionError):
        harness.run("finish('reproduced', 'x')\n", root=root,
                    limits=harness.Limits(timeout=10))
    command = seen["command"]
    for flag, target in zip(command, command[1:]):
        if flag == "--ro-bind":
            assert target != "/"
    binds = dict(zip(command, command[1:]))
    ro_targets = [command[i + 1] for i, flag in enumerate(command)
                  if flag == "--ro-bind"]
    assert str(root) in ro_targets
    assert "/" not in ro_targets
    writable = [command[i + 2] for i, flag in enumerate(command)
                if flag == "--bind"]
    assert str(root) not in writable


def test_fallback_never_creates_confirming_provenance(tmp_path, monkeypatch):
    root = _root(tmp_path)
    monkeypatch.setattr(harness, "available", lambda: False)
    result = harness.run("finish('reproduced', 'x')\n", root=root,
                         limits=harness.Limits(timeout=10))
    proof = result.provenance()
    assert proof["isolated"] is False
    assert proof["sandbox"] == ""
    assert proof["network"] == "none"
    record, reason = normalize_record({
        "method": "reproduction-harness", "claim": "defect",
        "outcome": "reproduced", "probe_sha256": result.probe_sha256,
        "harness": proof,
    })
    assert record is None
    assert reason


def test_unsupported_result_cannot_become_confirmed(tmp_path, monkeypatch):
    root = _root(tmp_path)
    assert verify.status_for("defect", "unsupported") == verify.MANUAL
    record, reason = normalize_record({
        "method": "reproduction-harness", "claim": "defect",
        "outcome": "unsupported", "status": verify.CONFIRMED,
    })
    assert reason == ""
    assert record["status"] == verify.MANUAL
    monkeypatch.setattr(harness, "available", lambda: False)
    result = VerificationEngine(root, execute=True).verify(
        _hypothesis(), probe="finish('reproduced', 'x')\n")
    assert result["records"][-1]["outcome"] == "unsupported"
    assert result["status"] == verify.MANUAL
    assert result["finding"] is None


@requires_sandbox
def test_probe_root_under_tmp_is_readable_inside_sandbox(tmp_path):
    root = _root(tmp_path)
    probe = (
        "import os, pathlib\n"
        "p = pathlib.Path(os.environ['PQR_TEST_ROOT']) / 'cipher.py'\n"
        "finish('reproduced', 'found') if p.is_file() else finish('error', 'missing')\n"
    )
    result = harness.run(probe, root=root, limits=harness.Limits(timeout=10))
    assert result.outcome == "reproduced", result.detail
    assert result.isolated is True


@requires_sandbox
def test_sandbox_cannot_read_forbidden_host_paths(tmp_path):
    """With a real bwrap the probe must not read host secrets, but must
    read the probe root and use the Python runtime."""
    root = _root(tmp_path)
    secrets = {}
    for name, rel in (
        ("home", Path.home() / "pqreadiness-canary.txt"),
        ("ssh", Path.home() / ".ssh" / "pqreadiness-canary-key"),
    ):
        try:
            rel.parent.mkdir(parents=True, exist_ok=True)
            rel.write_text("pqreadiness-canary", encoding="utf-8")
            secrets[name] = rel
        except OSError:
            pass
    try:
        checks = ", ".join(
            f"'{name}': pathlib.Path({str(path)!r}).exists()"
            for name, path in secrets.items()
        )
        if checks:
            checks += ", "
        probe = (
            "import os, pathlib, sys\n"
            "visible = {" + checks + "'shadow': pathlib.Path('/etc/shadow').exists()}\n"
            "leaked = [k for k, v in visible.items() if v]\n"
            "runtime_ok = sys.version_info[:2] >= (3, 8)\n"
            "project_ok = pathlib.Path(os.environ['PQR_TEST_ROOT'], 'cipher.py').is_file()\n"
            "finish('reproduced', 'clean') if not leaked and runtime_ok and project_ok"
            " else finish('error', 'leaked=' + ','.join(leaked))\n"
        )
        result = harness.run(probe, root=root,
                             limits=harness.Limits(timeout=10))
        assert result.outcome == "reproduced", result.detail
        assert result.isolated is True
    finally:
        for path in secrets.values():
            try:
                path.unlink()
            except OSError:
                pass


def test_artificial_run_cannot_produce_attested_provenance(tmp_path):
    fake = harness.Run(
        result={"outcome": "reproduced", "detail": "probe claims to be from the harness"},
        isolated=True, sandbox="bwrap", probe_sha256="a" * 64,
        limits=harness.Limits(timeout=10), exit_code=0,
        timed_out=False, run_id="f" * 32,
    )
    proof = fake.provenance()
    assert proof["attested"] is False
    assert proof["signature"] == ""
    record, reason = normalize_record({
        "method": "reproduction-harness", "claim": "defect",
        "outcome": "reproduced", "detail": proof["detail"],
        "probe_sha256": proof["probe_sha256"], "exit_code": 0,
        "limits": proof["limits"], "run_id": proof["run_id"],
        "harness": proof,
    })
    assert record is None
    assert reason


def test_provenance_signing_key_is_not_exposed_in_payload():
    proof = harness.Run().provenance()
    serialized = json.dumps(proof)
    assert not any(name in proof for name in ("usign", "key", "secret"))
    assert not hasattr(harness, "_SIGNING_KEY")
    assert not hasattr(harness, "_ATTESTATION_KEY")
    assert not hasattr(harness, "_ISSUED_ATTESTATIONS")
    assert not hasattr(harness, "_issue_attestation")


@requires_sandbox
def test_provenance_binds_outcome_detail_probe_hash_and_limits(tmp_path):
    root = _root(tmp_path)
    holds_probe = ("finish_evidence('nonce-uniqueness', "
                   "[{'inputs': {'call': 0}, 'observations': {'iv': 'first'}}, "
                   "{'inputs': {'call': 1}, 'observations': {'iv': 'second'}}], "
                   "variable='iv', target='encrypt', detail='iv differs')\n")
    violation_probe = ("finish_evidence('nonce-uniqueness', "
                       "[{'inputs': {'call': 0}, 'observations': {'iv': 'same'}}, "
                       "{'inputs': {'call': 1}, 'observations': {'iv': 'same'}}], "
                       "variable='iv', target='encrypt', detail='fixed iv')\n")
    result = harness.run(holds_probe, root=root,
                         limits=harness.Limits(timeout=10))
    assert result.outcome == "not-reproduced", result.detail
    proof = result.provenance()
    assert proof["attested"] is True
    assert proof["signature"]
    assert proof["outcome"] == result.outcome
    assert proof["detail"] == result.detail
    assert proof["probe_sha256"] == result.probe_sha256
    assert proof["result_sha256"]
    base_record = {
        "method": "reproduction-harness", "claim": "defect",
        "outcome": result.outcome, "detail": result.detail,
        "probe_sha256": result.probe_sha256, "exit_code": result.exit_code,
        "limits": harness.Limits(timeout=10).to_dict(),
        "run_id": result.run_id, "harness": proof,
    }
    admitted, reason = normalize_record(base_record)
    assert admitted is not None, reason

    # A flipped declared outcome is ignored: the engine derives the verdict
    # from the attested observations.
    flipped = dict(base_record, outcome="reproduced")
    admitted, reason = normalize_record(flipped)
    assert admitted is not None, reason
    assert admitted["outcome"] == "not-reproduced"
    assert admitted["evidence"]["verdict"] == "holds"

    # Changing signed fields breaks the signature or the sealed snapshot.
    for field_name, value in (
        ("outcome", "reproduced"),
        ("detail", "rewritten"),
        ("probe_sha256", "b" * 64),
        ("limits", {**proof["limits"], "timeout": 999}),
    ):
        tampered = dict(proof)
        tampered[field_name] = value
        admitted, reason = normalize_record(dict(base_record, harness=tampered))
        assert admitted is None, field_name
        assert reason

    # A genuine record from another run cannot be replayed with this record.
    other = harness.run(violation_probe, root=root,
                        limits=harness.Limits(timeout=10))
    replay = dict(base_record, outcome=other.outcome, detail=other.detail,
                  probe_sha256=other.probe_sha256, run_id=other.run_id,
                  harness=other.provenance())
    admitted, reason = normalize_record(dict(replay, outcome="reproduced",
                                             harness=proof))
    assert admitted is None
    assert reason

    # Mutating a Run's result after execution invalidates its attestation.
    result.result = {"outcome": "reproduced", "detail": "rewritten"}
    changed = result.provenance()
    assert changed["signature"] == ""
    assert changed["attested"] is False


def test_static_run_reports_execution_not_performed(tmp_path):
    root = _root(tmp_path)
    payload = run_verification([_hypothesis()], root)
    assert payload["execution"]["requested"] is False
    assert payload["execution"]["performed"] is False
    assert payload["execution"]["refusal"] == ""
    assert payload["execution"]["isolation"]["engine"] == "pqreadiness.harness"
    assert payload["execution"]["isolation"]["network"] == "blocked"


def test_program_probe_descriptor_validation():
    from pqreadiness.verification.engine import program_probe, probe_problem

    flat = {
        "language": "go",
        "files": {"main.go": "package main\n"},
        "commands": [{"argv": ["go", "run", "main.go"], "phase": "run"}],
    }
    normalized, reason = program_probe(flat)
    assert reason == ""
    assert normalized == {
        "language": "go",
        "files": {"main.go": "package main\n"},
        "commands": [{"argv": ["go", "run", "main.go"], "phase": "run"}],
        "env": {},
    }
    nested, reason = program_probe({
        "language": "ts",
        "program": {
            "files": {"probe.ts": "let x: number = 1;\n"},
            "commands": [{"argv": ["tsc", "probe.ts"]}],
        },
    })
    assert reason == ""
    assert nested is not None and nested["language"] == "typescript"
    assert probe_problem("finish('reproduced', 'ok')\n") == ""
    assert probe_problem(flat) == ""

    for invalid, expected in (
        ("", "пуст"),
        (42, "строкой"),
        ({"files": {}, "commands": []}, "язык"),
        ({"language": "ruby", "files": {"a": "b"}, "commands": [{"argv": ["x"]}]},
         "не поддерживается"),
        ({"language": "go", "files": {}, "commands": [{"argv": ["x"]}]}, "файлов"),
        ({"language": "go", "files": {"a": "b"}, "commands": []}, "команд"),
        ({"language": "go", "files": {"a": "b"}, "commands": [{"argv": []}]}, "argv"),
        ({"language": "go", "files": {"a": "b"},
          "commands": [{"argv": ["x"], "phase": "nope"}]}, "фаза"),
        ({"language": "go", "files": {"a": "b"}, "commands": [{"argv": ["x"]}],
          "unknown": 1}, "неизвестные поля"),
    ):
        reason = probe_problem(invalid)
        assert expected in reason


def test_engine_dispatches_language_program_probe_to_run_program(tmp_path, monkeypatch):
    from pqreadiness.xmodule import runners

    root = _root(tmp_path)
    calls = []

    payload = {
        "outcome": "evidence", "detail": "go probe reproduced the defect",
        "protocol": "pqreadiness-probe/2", "test_version": "1",
        "property": {"id": "nonce-uniqueness", "variable": "iv"},
        "target": {"function": "encrypt"},
        "calls": [
            {"inputs": {"call": 0}, "observations": {"iv": "a" * 64}},
            {"inputs": {"call": 1}, "observations": {"iv": "a" * 64}},
        ],
    }

    class FakeRun:
        outcome = "evidence"
        detail = "go probe reproduced the defect"
        result = payload
        seconds = 0.25
        exit_code = 0
        probe_sha256 = "a" * 64
        result_sha256 = harness._result_digest(payload)
        run_id = "run-go-probe"

        def provenance(self):
            return {
                "engine": "pqreadiness.harness", "isolated": True,
                "network": "blocked", "sandbox": "bwrap", "timed_out": False,
                "probe_sha256": self.probe_sha256, "run_id": self.run_id,
                "exit_code": 0, "outcome": self.outcome, "detail": self.detail,
                "limits": harness.Limits().to_dict(), "attested": True,
                "result_sha256": self.result_sha256,
                "signature": "0" * 64,
            }

    def fake_run_program(files, commands, *, root, limits=None, env=None):
        calls.append({"files": files, "commands": commands, "root": root,
                      "limits": limits, "env": env})
        return FakeRun()

    monkeypatch.setattr(harness, "available", lambda: True)
    monkeypatch.setattr(harness, "run_program", fake_run_program)
    monkeypatch.setattr(harness, "verify_provenance", lambda *a, **k: "")
    monkeypatch.setattr(runners, "supports", lambda language: language == "go")
    probe = {
        "language": "go",
        "files": {"main.go": "package main\n"},
        "commands": [{"argv": ["go", "run", "main.go"], "phase": "run"}],
        "env": {"PQR_EXTRA": "1"},
    }
    engine = VerificationEngine(root, execute=True)
    record = engine._probe_record(probe)
    assert record["outcome"] == "reproduced"
    assert "iv" in record["detail"]
    assert record["probe_sha256"] == "a" * 64
    assert len(calls) == 1
    assert calls[0]["files"] == {"main.go": "package main\n"}
    assert calls[0]["commands"] == [{"argv": ["go", "run", "main.go"],
                                     "phase": "run"}]
    assert calls[0]["env"] == {"PQR_EXTRA": "1"}
    assert calls[0]["root"] == root

    result = engine.verify(_hypothesis(), probe=probe)
    assert result["status"] == verify.CONFIRMED
    assert result["promoted"] is True
    assert result["finding"]["tests"][-1]["harness"]["isolated"] is True


def test_engine_refuses_invalid_program_probe_before_execution(tmp_path, monkeypatch):
    root = _root(tmp_path)
    monkeypatch.setattr(harness, "available", lambda: True)

    def fail_run_program(*args, **kwargs):
        raise AssertionError("invalid probe must not reach the harness")

    monkeypatch.setattr(harness, "run_program", fail_run_program)
    record = VerificationEngine(root, execute=True)._probe_record(
        {"language": "go", "files": {"main.go": "x"},
         "commands": [{"argv": []}]})
    assert record["outcome"] == "unsupported"
    assert "некорректный probe" in record["detail"]


def _require_probe_toolchain(language):
    from pqreadiness.xmodule import languages

    if not languages.toolchain_available(language):
        pytest.fail(f"required toolchain for {language} is unavailable")


GO_PROBE = {
    "language": "go",
    "files": {"main.go": (
        'package main\n'
        'import ("encoding/json"; "os")\n'
        'func main() {\n'
        '  body, _ := json.Marshal(map[string]any{\n'
        '    "outcome": "evidence", "protocol": "pqreadiness-probe/2",\n'
        '    "test_version": "1", "detail": "go probe reproduced fixed iv",\n'
        '    "reached": true, "error": "",\n'
        '    "property": map[string]any{"id": "nonce-uniqueness", "variable": "iv"},\n'
        '    "target": map[string]any{"function": "encrypt"},\n'
        '    "calls": []map[string]any{\n'
        '      {"inputs": map[string]any{"call": 0}, "observations": map[string]any{"iv": "abc"}},\n'
        '      {"inputs": map[string]any{"call": 1}, "observations": map[string]any{"iv": "abc"}},\n'
        '    },\n'
        '  })\n'
        '  _ = os.WriteFile(os.Getenv("PQR_TEST_RESULT"), body, 0600)\n'
        '}\n')},
    "commands": [
        {"argv": ["go", "build", "-o", "probe", "main.go"], "phase": "build",
         "memory_mb": 4096},
        {"argv": ["./probe"], "phase": "run", "memory_mb": 4096},
    ],
}

JAVA_PROBE = {
    "language": "java",
    "files": {"Probe.java": r'''import java.nio.file.*;
public class Probe {
  public static void main(String[] args) throws Exception {
    String json = "{\"outcome\":\"evidence\",\"protocol\":\"pqreadiness-probe/2\",\"test_version\":\"1\",\"detail\":\"java probe reproduced fixed iv\",\"reached\":true,\"error\":\"\",\"property\":{\"id\":\"nonce-uniqueness\",\"variable\":\"iv\"},\"target\":{\"function\":\"encrypt\"},\"calls\":[{\"inputs\":{\"call\":0},\"observations\":{\"iv\":\"abc\"}},{\"inputs\":{\"call\":1},\"observations\":{\"iv\":\"abc\"}}]}";
    Files.writeString(Path.of(System.getenv("PQR_TEST_RESULT")), json);
  }
}
'''},
    "commands": [
        {"argv": ["javac", "-J-Xmx256m", "-d", "classes", "Probe.java"],
         "phase": "build", "memory_mb": 4096},
        {"argv": ["java", "-Xmx256m", "-XX:MaxMetaspaceSize=128m",
                  "-XX:ReservedCodeCacheSize=64m", "-cp", "classes", "Probe"],
         "phase": "run", "memory_mb": 4096},
    ],
}


@requires_sandbox
@pytest.mark.parametrize("language,probe", [
    ("go", GO_PROBE), ("java", JAVA_PROBE),
])
def test_engine_language_probe_confirms_with_real_sandbox_provenance(
        tmp_path, language, probe):
    _require_probe_toolchain(language)
    root = _root(tmp_path)
    result = VerificationEngine(
        root, execute=True, limits=harness.Limits(timeout=120),
    ).verify(_hypothesis(), probe=probe)
    assert result["status"] == verify.CONFIRMED, result
    record = result["records"][-1]
    prov = record["harness"]
    assert prov["engine"] == "pqreadiness.harness"
    assert prov["isolated"] is True
    assert prov["sandbox"] == harness.SANDBOX
    assert prov["network"] == "blocked"
    assert prov["timed_out"] is False
    assert prov["exit_code"] == 0
    assert harness.verify_provenance(prov) == ""
    assert result["finding"]["tests"][-1]["harness"]["isolated"] is True


def test_engine_refuses_forged_language_probe_provenance(tmp_path, monkeypatch):
    from pqreadiness.xmodule import runners

    root = _root(tmp_path)

    class ForgedRun:
        outcome = "reproduced"
        detail = "go probe reproduced fixed iv"
        seconds = 0.1
        exit_code = 0
        probe_sha256 = "a" * 64
        run_id = "forged-run"

        def provenance(self):
            return {
                "engine": "pqreadiness.harness", "isolated": True,
                "network": "blocked", "sandbox": "bwrap", "timed_out": False,
                "probe_sha256": self.probe_sha256, "run_id": self.run_id,
                "exit_code": 0, "outcome": self.outcome, "detail": self.detail,
                "limits": harness.Limits().to_dict(), "attested": True,
                "signature": "0" * 64,
            }

    monkeypatch.setattr(harness, "available", lambda: True)
    monkeypatch.setattr(harness, "run_program", lambda *a, **k: ForgedRun())
    monkeypatch.setattr(runners, "supports", lambda language: True)
    result = VerificationEngine(root, execute=True).verify(
        _hypothesis(), probe=GO_PROBE)
    assert result["status"] != verify.CONFIRMED
    assert result["promoted"] is False
    assert result["finding"] is None
    assert result["refused_records"]
    assert "подлинности" in result["refused_records"][0]["reason"]


def test_engine_refuses_unsigned_or_timed_out_language_probe(tmp_path, monkeypatch):
    from pqreadiness.xmodule import runners

    root = _root(tmp_path)

    class UnsignedRun:
        probe_sha256 = "a" * 64
        run_id = "unsigned-run"

        def __init__(self, *, isolated, timed_out):
            self.isolated = isolated
            self.timed_out = timed_out
            self.outcome = "timeout" if timed_out else "reproduced"
            self.detail = "unsandboxed result"

        def provenance(self):
            return {"engine": "pqreadiness.harness", "isolated": self.isolated,
                    "network": "blocked", "sandbox": "bwrap"
                    if self.isolated else "", "timed_out": self.timed_out,
                    "limits": harness.Limits().to_dict()}

    monkeypatch.setattr(harness, "available", lambda: True)
    monkeypatch.setattr(runners, "supports", lambda language: True)
    for isolated, timed_out in ((False, False), (True, True)):
        monkeypatch.setattr(
            harness, "run_program",
            lambda *a, _i=isolated, _t=timed_out, **k: UnsignedRun(
                isolated=_i, timed_out=_t))
        result = VerificationEngine(root, execute=True).verify(
            _hypothesis(), probe=GO_PROBE)
        assert result["status"] != verify.CONFIRMED
        assert result["promoted"] is False
        assert result["finding"] is None
        assert result["refused_records"]


def test_integration_passes_program_env_to_harness(tmp_path, monkeypatch):
    from pqreadiness.xmodule import integration, runners

    captured = {}

    def fake_run_program(files, commands, *, root, limits=None, env=None):
        captured["env"] = env
        return harness.Run(isolated=False)

    class FakeRunner:
        program = staticmethod(lambda test, root: {
            "files": {"main.go": "package main\n"},
            "commands": [{"argv": ["go", "run", "main.go"], "phase": "run"}],
            "env": {"PQR_EXTRA": "1"},
        })

    test = integration.Test(id="T-1", kind="nonce-constant", claim="defect",
                            hypothesis="h", file="main.go", line=1,
                            function="f", language="go", names=["iv"])
    monkeypatch.setattr(integration, "plan", lambda graph, assets, root: [test])
    monkeypatch.setattr(integration, "invariants",
                        lambda graph, root, assets: {})
    monkeypatch.setattr(runners, "runner_for", lambda language: FakeRunner())
    monkeypatch.setattr(harness, "run_program", fake_run_program)
    summary = integration.run({}, str(tmp_path), [], execute=True)
    assert captured["env"] == {"PQR_EXTRA": "1"}
    assert summary["planned"] == 1





def test_probe_self_declared_claims_are_ignored():
    from pqreadiness.verification import evidence

    payload = {
        "protocol": "pqreadiness-probe/2", "test_version": "1",
        "outcome": "reproduced", "reproduced": True, "confirmed": True,
        "property": {"id": "nonce-uniqueness", "variable": "iv"},
        "target": {"function": "encrypt"},
        "calls": [
            {"inputs": {"call": 0}, "observations": {"iv": "a"}},
            {"inputs": {"call": 1}, "observations": {"iv": "b"}},
        ],
    }
    assessed = evidence.assess(payload)
    assert assessed["ignored_claims"]
    assert evidence.outcome(assessed) == "not-reproduced"


def test_probe_without_protocol_is_insufficient():
    from pqreadiness.verification import evidence

    assessed = evidence.assess({
        "outcome": "reproduced", "reproduced": True,
        "property": {"id": "nonce-uniqueness", "variable": "iv"},
        "calls": [
            {"inputs": {"call": 0}, "observations": {"iv": "a"}},
            {"inputs": {"call": 1}, "observations": {"iv": "b"}},
        ],
    })
    assert evidence.outcome(assessed) == "inconclusive"


def test_engine_refuses_tampered_probe_result_digest(monkeypatch):
    from pqreadiness.verification import engine as verification_engine

    monkeypatch.setattr(harness, "verify_provenance", lambda *a, **k: "")
    payload = {"protocol": "pqreadiness-probe/2", "test_version": "1",
               "property": {"id": "nonce-uniqueness", "variable": "iv"},
               "target": {"function": "encrypt"},
               "calls": [{"inputs": {"call": 0}, "observations": {"iv": "a"}}]}
    record = {
        "harness": {
            "engine": "pqreadiness.harness", "isolated": True,
            "timed_out": False, "probe_sha256": "a" * 64,
            "result_sha256": "b" * 64,
            "limits": harness.Limits().to_dict(),
        },
        "probe_result": payload, "probe_sha256": "a" * 64,
        "exit_code": 0, "run_id": "r",
    }
    reason = verification_engine._harness_provenance_problem(
        record, "reproduced")
    assert "дайджест" in reason
