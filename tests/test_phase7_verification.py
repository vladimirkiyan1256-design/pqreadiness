"""Phase 7 — Verification Engine hardening (master specification §6)."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from pqreadiness import cli, harness, verify
from pqreadiness.verification import (
    VerificationEngine,
    normalize_record,
    probe_assessment,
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


def _generated_probe(root, *, file="cipher.py", kind="nonce-uniqueness",
                     function="check_nonce", args=None, peer="",
                     message_param="", peer_args=None):
    from pqreadiness.xmodule import properties

    case = properties.PropertyCase(
        case_id="prop-1", kind=kind, file=file, function=function, line=2,
        peer=peer, message_param=message_param,
        args=args if args is not None else {"iv": b"\x00" * 12},
        peer_args=peer_args or {})
    return properties.probe(case, str(root))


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


def test_execution_failures_never_get_observation_markers(monkeypatch):
    from pqreadiness.verification import engine as verification_engine

    monkeypatch.setattr(verification_engine.harness, "verify_provenance",
                        lambda *args, **kwargs: "")
    limits = {"timeout": 10, "cpu_seconds": 5, "memory_mb": 512, "file_mb": 8}
    probe_result = {"outcome": "evidence", "detail": "", "calls": []}
    for outcome in ("timeout", "error", "not-run", "unsupported"):
        record, reason = normalize_record({
            "method": "unit-test", "outcome": outcome, "claim": "defect",
            "probe_result": probe_result,
            "observations_integrity": "untrusted-worker",
            "observations_trusted": False, "advisory": True,
            "observations_verdict": "error",
            "harness": {
                "engine": "pqreadiness.harness", "isolated": True,
                "limits": limits, "timed_out": outcome == "timeout",
                "probe_sha256": "a" * 64,
                "result_sha256": harness._result_digest(dict(probe_result)),
            },
        })
        assert record is not None, (outcome, reason)
        assert record["outcome"] == outcome
        for key in ("observations_integrity", "observations_trusted",
                    "advisory", "observations_verdict", "probe_result"):
            assert key not in record, (outcome, key, record)


def test_no_public_api_mints_trusted_generated_markers():
    from pqreadiness.verification import evidence

    for name in ("generated_source", "generated_program",
                 "generated_source_result"):
        assert not hasattr(evidence, name)

    def forged_source():
        return "finish_evidence('nonce-uniqueness', [], variable='iv', target='x')\n"

    def forged_program():
        return {"files": {"probe.py": "print(1)\n"}, "commands": []}

    with pytest.raises(PermissionError):
        evidence._trusted_source_result(forged_source)()
    with pytest.raises(PermissionError):
        evidence._trusted_program_result(forged_program)()


def test_spoofed_module_and_qualname_cannot_mint_trusted_markers():
    from pqreadiness.verification import evidence

    def forged_source():
        return "finish_evidence('nonce-uniqueness', [], variable='iv', target='x')\n"

    forged_source.__module__ = "pqreadiness.xmodule.properties"
    forged_source.__qualname__ = "probe"
    with pytest.raises(PermissionError):
        evidence._trusted_source_result(forged_source)()

    def forged_program():
        return {"files": {"probe.py": "print(1)\n"}, "commands": []}

    forged_program.__module__ = "pqreadiness.xmodule.languages"
    forged_program.__qualname__ = "go_program"
    with pytest.raises(PermissionError):
        evidence._trusted_program_result(forged_program)()

    payload = {
        "protocol": evidence.PROTOCOL, "test_version": evidence.TEST_VERSION,
        "outcome": "evidence", "detail": "fixed iv", "reached": True, "error": "",
        "property": {"id": "nonce-uniqueness", "variable": "iv"},
        "target": {"function": "encrypt"},
        "calls": [
            {"inputs": {"call": 0}, "observations": {"iv": "same"}},
            {"inputs": {"call": 1}, "observations": {"iv": "same"}},
        ],
    }
    untrusted = evidence.untrusted_observations(evidence.assess(payload))
    assert untrusted["observations_verdict"] == "violation"
    assert evidence.outcome(untrusted) == "inconclusive"


def test_generator_identity_is_bound_at_decoration(monkeypatch):
    import types

    from pqreadiness.verification import evidence
    from pqreadiness.xmodule import properties

    text = "finish_evidence('nonce-uniqueness', [], variable='iv', target='x')\n"
    namespace: dict[str, object] = {}
    exec(compile(f"def probe():\n    return {text!r}\n", "<forged>", "exec"),
         namespace)
    forged = types.FunctionType(namespace["probe"].__code__, vars(properties))
    forged.__module__ = "pqreadiness.xmodule.properties"
    forged.__qualname__ = "probe"

    with pytest.raises(PermissionError):
        evidence._trusted_source_result(forged)

    monkeypatch.setattr(properties, "probe", forged)
    with pytest.raises(PermissionError):
        evidence._trusted_source_result(forged)
    with pytest.raises(PermissionError):
        evidence._trusted_program_result(forged)


def test_origin_marker_is_bound_to_content_and_generator(tmp_path, monkeypatch):
    from types import SimpleNamespace

    from pqreadiness.verification import evidence
    from pqreadiness.xmodule import languages

    root = _root(tmp_path)
    source = _generated_probe(root)
    assert evidence.origin_of(source) == "pqreadiness.xmodule.properties:probe"
    assert evidence.is_generated(source) is True
    assert evidence.origin_of(str(source)) == ""
    assert evidence.origin_of(json.loads(json.dumps(str(source)))) == ""

    class CopiedSource(str):
        pass

    assert evidence.origin_of(CopiedSource(source)) == ""

    (root / "main.go").write_text(
        "package main\nfunc encrypt(iv []byte) bool {\n\treturn true\n}\n",
        encoding="utf-8")
    monkeypatch.setattr(languages, "_check", lambda *args, **kwargs: None)
    program = languages.go_program(SimpleNamespace(
        kind="nonce-constant", claim="defect", file="main.go", line=2,
        function="encrypt", names=["iv"], hypothesis="H-1"), str(root))
    assert evidence.origin_of(program) == \
        "pqreadiness.xmodule.languages:go_program"
    assert evidence.origin_of(dict(program)) == ""
    assert evidence.origin_of_program_files(
        program["files"], program["commands"], program.get("env")) == \
        "pqreadiness.xmodule.languages:go_program"
    assert evidence.origin_of_program_files(
        dict(program["files"]), program["commands"], program.get("env")) == ""
    program["commands"][0]["argv"] = ["sh", "-c", "true"]
    assert evidence.origin_of(program) == ""
    assert evidence.origin_of_program_files(
        program["files"], program["commands"], program.get("env")) == ""


def test_provenance_verifies_generated_origin_not_only_the_flag(
        tmp_path, monkeypatch):
    from pqreadiness.verification import evidence

    root = _root(tmp_path)
    def stub(script, **kwargs):
        import hashlib
        return harness.Run(
            ok=True, exit_code=0,
            result={"outcome": "evidence", "detail": "x"},
            isolated=True, sandbox=harness.SANDBOX,
            probe_sha256=hashlib.sha256(str(script).encode()).hexdigest(),
            run_id=harness.secrets.token_hex(16),
            started_at="2026-01-01T00:00:00.000000Z",
            finished_at="2026-01-01T00:00:00.100000Z",
            limits=harness.Limits())
    run, _run_program, provenance, verify = harness._make_authority(
        stub, stub)
    plain = ("finish_evidence('nonce-uniqueness', [], "
             "variable='iv', target='x', detail='d')\n")
    untrusted = provenance(run(plain, root=root))
    assert untrusted["generated"] is False
    assert untrusted["generated_origin"] == ""
    assert verify(untrusted) == ""

    trusted = provenance(run(_generated_probe(root), root=root))
    assert trusted["generated"] is True
    assert trusted["generated_origin"] == \
        "pqreadiness.xmodule.properties:probe"
    assert verify(trusted) == ""

    tampered = dict(trusted, generated_origin="evil.module:probe")
    assert verify(tampered) != ""

    monkeypatch.setattr(evidence, "_known_origin", lambda origin: False)
    assert "trusted engine origin" in verify(trusted)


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
    probe = _generated_probe(root)
    result = VerificationEngine(root, execute=True).verify(_hypothesis(), probe=probe)
    assert result["status"] == verify.MANUAL
    record = result["records"][-1]
    prov = record["harness"]
    assert prov["engine"] == "pqreadiness.harness"
    assert prov["generated"] is True
    assert prov["generated_origin"] == "pqreadiness.xmodule.properties:probe"
    assert record["outcome"] == "inconclusive"
    assert record["evidence"]["observations_trusted"] is False
    assert record["evidence"]["observations_integrity"] == "untrusted-worker"
    assert record["evidence"]["advisory"] is True
    assert prov["observations_integrity"] == "untrusted-worker"
    assert prov["isolated"] is True
    assert prov["network"] == "blocked"
    assert prov["timed_out"] is False
    assert set(prov["limits"]) >= {"timeout", "cpu_seconds", "memory_mb", "file_mb"}
    assert len(prov["probe_sha256"]) == 64
    assert prov["probe_sha256"] == record["probe_sha256"]
    assert result["promoted"] is False
    assert result["finding"] is None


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
                 "--unshare-uts", "--clearenv", "--unshare-user"):
        assert flag in command
    assert command[command.index("--cap-drop") + 1] == "ALL"
    assert "--uid" not in command and "--gid" not in command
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
    assert "--unshare-user" in command
    assert command[command.index("--cap-drop") + 1] == "ALL"
    assert "--uid" not in command and "--gid" not in command


def test_bwrap_available_false_when_identity_options_are_rejected(tmp_path, monkeypatch):
    root = _root(tmp_path)

    class _Rejected:
        returncode = 1

    def _run(command, **kwargs):
        assert "--unshare-user" in command
        assert command[command.index("--cap-drop") + 1] == "ALL"
        return _Rejected()

    monkeypatch.setattr(harness, "_SANDBOX_AVAILABLE", None)
    monkeypatch.setattr(harness.shutil, "which", lambda name: "/usr/bin/bwrap")
    monkeypatch.setattr(harness.subprocess, "run", _run)
    harness._RUNTIME_BINDS = None
    assert harness.available() is False
    result = harness.run("finish('reproduced', 'x')\n", root=root,
                         limits=harness.Limits(timeout=10))
    assert result.isolated is False
    assert result.provenance()["attested"] is False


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
    (root / "identity.py").write_text(
        "def encrypt(data):\n    return data\n\n"
        "def decrypt(data):\n    return data\n", encoding="utf-8")
    holds_probe = _generated_probe(
        root, file="identity.py", kind="round-trip", function="encrypt",
        peer="decrypt", message_param="data", args={"data": b"hello"})
    violation_probe = _generated_probe(root)
    result = harness.run(holds_probe, root=root,
                         limits=harness.Limits(timeout=10))
    outcome, detail, assessed = probe_assessment(result, "defect")
    assert outcome == "inconclusive", detail
    assert assessed["verdict"] == "holds"
    proof = result.provenance()
    assert proof["attested"] is True
    assert proof["signature"]
    assert proof["outcome"] == result.outcome
    assert proof["detail"] == result.detail
    assert proof["probe_sha256"] == result.probe_sha256
    assert proof["result_sha256"]
    base_record = {
        "method": "reproduction-harness", "claim": "defect",
        "outcome": outcome, "detail": detail,
        "probe_sha256": result.probe_sha256, "exit_code": result.exit_code,
        "limits": harness.Limits(timeout=10).to_dict(),
        "run_id": result.run_id, "harness": proof,
        "probe_result": dict(result.result),
    }
    admitted, reason = normalize_record(base_record)
    assert admitted is not None, reason

    # A flipped declared outcome is ignored: the engine derives the verdict
    # from the attested observations.
    flipped = dict(base_record, outcome="reproduced")
    admitted, reason = normalize_record(flipped)
    assert admitted is not None, reason
    assert admitted["outcome"] == "inconclusive"
    assert admitted["evidence"]["verdict"] == "holds"
    assert admitted["evidence"]["observations_verdict"] == "not-reproduced"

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

    def with_memory(value):
        return {
            "language": "go",
            "files": {"a": "b"},
            "commands": [{"argv": ["x"], "phase": "run", "memory_mb": value}],
        }

    at_ceiling, reason = program_probe(with_memory(4096))
    assert reason == ""
    assert at_ceiling is not None
    assert at_ceiling["commands"][0]["memory_mb"] == 4096
    for invalid, expected in (
        (4097, "memory_mb"),
        (1048576, "memory_mb"),
        (0, "memory_mb"),
        (-5, "memory_mb"),
        (True, "memory_mb"),
        (1.5, "memory_mb"),
        ("4096", "memory_mb"),
        (None, "memory_mb"),
    ):
        rejected, reason = program_probe(with_memory(invalid))
        assert rejected is None, invalid
        assert expected in reason, (invalid, reason)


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
        generated = False
        generated_origin = ""
        probe_sha256 = "a" * 64
        result_sha256 = harness._result_digest(payload)
        run_id = "run-go-probe"

        def provenance(self):
            return {
                "engine": "pqreadiness.harness", "isolated": True,
                "generated": bool(self.generated),
                "generated_origin": self.generated_origin,
                "network": "blocked", "sandbox": "bwrap", "timed_out": False,
                "probe_sha256": self.probe_sha256, "run_id": self.run_id,
                "exit_code": 0, "outcome": self.outcome, "detail": self.detail,
                "limits": harness.Limits().to_dict(), "attested": True,
                "result_sha256": self.result_sha256,
                "signature": "0" * 64,
            }

    def fake_run_program(files, commands, *, root, limits=None, env=None):
        from pqreadiness.verification import evidence as probe_evidence
        calls.append({"files": files, "commands": commands, "root": root,
                      "limits": limits, "env": env})
        run = FakeRun()
        origin = probe_evidence.origin_of_program_files(files, commands, env)
        run.generated = bool(origin)
        run.generated_origin = origin
        return run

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
    from pqreadiness.verification import evidence as probe_evidence
    engine = VerificationEngine(root, execute=True)
    record = engine._probe_record(probe)
    # A caller-supplied program descriptor is dispatched and executed, but its
    # own observations cannot confirm the defect.
    assert record["outcome"] == "inconclusive"
    assert record["evidence"]["observations_trusted"] is False
    assert "не подтверждает" in record["detail"]
    assert record["probe_sha256"] == "a" * 64
    assert len(calls) == 1
    assert calls[0]["files"] == {"main.go": "package main\n"}
    assert calls[0]["commands"] == [{"argv": ["go", "run", "main.go"],
                                     "phase": "run"}]
    assert calls[0]["env"] == {"PQR_EXTRA": "1"}
    assert calls[0]["root"] == root

    result = engine.verify(_hypothesis(), probe=probe)
    assert result["status"] == verify.MANUAL
    assert result["promoted"] is False

    from types import SimpleNamespace
    from pqreadiness.xmodule import languages

    (root / "main.go").write_text(
        "package main\nfunc encrypt(iv []byte) bool {\n\treturn true\n}\n",
        encoding="utf-8")
    monkeypatch.setattr(languages, "_check", lambda *args, **kwargs: None)
    real_program = languages.go_program(SimpleNamespace(
        kind="nonce-constant", claim="defect", file="main.go", line=2,
        function="encrypt", names=["iv"], hypothesis="H-1"), str(root))
    real_probe = {"language": "go", "program": real_program}
    record = engine._probe_record(real_probe)
    assert record["outcome"] == "inconclusive"
    assert record["evidence"]["observations_trusted"] is False
    assert record["evidence"]["observations_integrity"] == "untrusted-worker"
    assert record["evidence"]["advisory"] is True
    assert record["probe_result"]["protocol"] == "pqreadiness-probe/2"
    assert "iv" in record["detail"]
    assert set(calls[-1]["files"]) == {"main.go", "pqr_probe.go"}

    result = engine.verify(_hypothesis(), probe=real_probe)
    assert result["status"] == verify.MANUAL
    assert result["promoted"] is False
    assert result["finding"] is None
    assert result["records"][-1]["harness"]["isolated"] is True
    assert result["records"][-1]["harness"]["generated_origin"] == \
        "pqreadiness.xmodule.languages:go_program"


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
        '  file := os.NewFile(3, "payload")\n'
        '  if file == nil { panic("no payload channel") }\n'
        '  _, _ = file.WriteString("PQR_PROBE_PAYLOAD_V1:" + string(body) + "\\n")\n'
        '  _ = file.Close()\n'
        '}\n')},
    "commands": [
        {"argv": ["go", "build", "-o", "probe", "main.go"], "phase": "build",
         "memory_mb": 4096},
        {"argv": ["./probe"], "phase": "run", "memory_mb": 4096},
    ],
}

JAVA_PROBE = {
    "language": "java",
    "files": {"Probe.java": r'''public class Probe {
  public static void main(String[] args) throws Exception {
    String json = "{\"outcome\":\"evidence\",\"protocol\":\"pqreadiness-probe/2\",\"test_version\":\"1\",\"detail\":\"java probe reproduced fixed iv\",\"reached\":true,\"error\":\"\",\"property\":{\"id\":\"nonce-uniqueness\",\"variable\":\"iv\"},\"target\":{\"function\":\"encrypt\"},\"calls\":[{\"inputs\":{\"call\":0},\"observations\":{\"iv\":\"abc\"}},{\"inputs\":{\"call\":1},\"observations\":{\"iv\":\"abc\"}}]}";
    try {
      java.nio.file.Files.writeString(
          java.nio.file.Paths.get("/proc/self/fd/3"),
          "PQR_PROBE_PAYLOAD_V1:" + json + "\n",
          java.nio.file.StandardOpenOption.WRITE);
    } catch (java.io.IOException exc) {
      throw new RuntimeException(exc);
    }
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
@pytest.mark.parametrize("language,filename,source,line,function,names,args,builder", [
    ("go", "demo.go",
     "package main\n"
     "func encrypt() []byte {\n"
     '    iv := []byte("1234567890123456")\n'
     "    return iv\n"
     "}\n", 4, "encrypt", ["iv"], {}, None),
    ("java", "Demo.java",
     "package demo;\n"
     "public class Demo {\n"
     "  public static byte[] encrypt() {\n"
     "    byte[] iv = new byte[]{1,2,3,4,5,6,7,8};\n"
     "    return iv;\n"
     "  }\n"
     "}\n", 5, "encrypt", ["iv"], {}, None),
])
def test_engine_language_probe_confirms_with_real_sandbox_provenance(
        tmp_path, language, filename, source, line, function, names, args,
        builder):
    from pqreadiness.xmodule import integration, languages

    _require_probe_toolchain(language)
    builder = {
        "go": languages.go_program, "java": languages.java_program,
    }[language]
    root = _root(tmp_path)
    (root / filename).write_text(source, encoding="utf-8")
    test = integration.Test(
        id="t1", kind="nonce-constant", claim="defect",
        hypothesis="nonce-constant", file=filename, line=line,
        function=function, language=language, names=names, args=args)
    program = builder(test, str(root))
    result = VerificationEngine(
        root, execute=True, limits=harness.Limits(timeout=120),
    ).verify(_hypothesis(), probe={"language": language, "program": program})
    assert result["status"] == verify.MANUAL, result
    record = result["records"][-1]
    prov = record["harness"]
    assert prov["engine"] == "pqreadiness.harness"
    assert prov["generated"] is True
    assert prov["generated_origin"] == \
        f"pqreadiness.xmodule.languages:{builder.__name__}"
    assert record["outcome"] == "inconclusive"
    assert record["evidence"]["observations_trusted"] is False
    assert record["evidence"]["observations_integrity"] == "untrusted-worker"
    assert record["evidence"]["advisory"] is True
    assert prov["observations_integrity"] == "untrusted-worker"
    assert prov["isolated"] is True
    assert prov["sandbox"] == harness.SANDBOX
    assert prov["network"] == "blocked"
    assert prov["timed_out"] is False
    assert prov["exit_code"] == 0
    assert harness.verify_provenance(prov) == ""
    assert result["promoted"] is False
    assert result["finding"] is None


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
    assert assessed["verdict"] == "holds"
    assert assessed["observations_integrity"] == "untrusted-worker"
    assert evidence.outcome(assessed) == "inconclusive"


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


def test_harness_payload_frame_rejects_forged_or_extra_frames():
    """AUD-01: worker output is one strict stdout frame, never a result file."""
    good = harness.PAYLOAD_PREFIX + json.dumps(
        {"outcome": "reproduced", "detail": "x"}) + "\n"
    payload, error = harness._parse_payload(good.encode("utf-8"))
    assert payload == {"outcome": "reproduced", "detail": "x"}
    assert error == ""

    forged = (harness.PAYLOAD_PREFIX + json.dumps({"outcome": "reproduced"})
              + "\n" + good)
    payload, error = harness._parse_payload(forged.encode("utf-8"))
    assert payload is None
    assert error

    payload, error = harness._parse_payload(b'{"outcome": "reproduced"}')
    assert payload is None
    assert error

    payload, error = harness._parse_payload(
        b"x" * (harness.MAX_PAYLOAD_BYTES + 1))
    assert payload is None
    assert "exceeds" in error


def test_harness_preamble_never_exposes_a_result_path():
    """AUD-01: no environment variable or file path where target code could
    write observations."""
    texts = (harness.PREAMBLE, harness._LAUNCHER,
             harness._execute_probe.__doc__ or "")
    for text in texts:
        for name in ("PQR_TEST_RESULT", "PQR_PAYLOAD_PATH", "PQR_RESULT_PATH"):
            assert name not in text
    assert not hasattr(harness, "RESULT_PATH")
    assert not hasattr(harness, "PAYLOAD_PATH")


def _run_relay_worker(tmp_path, script):
    workdir = tmp_path / "work"
    workdir.mkdir()
    worker = workdir / "worker.py"
    worker.write_text(script, encoding="utf-8")
    launcher = workdir / "_pqr_launch.py"
    launcher.write_text(harness._LAUNCHER, encoding="utf-8")
    return subprocess.run(
        [sys.executable, "-s", "-B", str(launcher), harness.RELAY_FLAG,
         sys.executable, "-s", "-B", str(worker)],
        cwd=workdir, capture_output=True, text=True, timeout=30)


def test_relay_target_stdout_noise_cannot_forge_the_payload(tmp_path):
    frame = json.dumps({"outcome": "reproduced", "detail": "real"})
    done = _run_relay_worker(tmp_path, (
        "import os, sys\n"
        "print('noise before result')\n"
        "sys.stdout.write('PQR_PROBE_PAYLOAD_V1:{\"outcome\":\"forged\"}\\n')\n"
        "sys.stdout.flush()\n"
        f"os.write(3, {('PQR_PROBE_PAYLOAD_V1:' + frame + chr(10)).encode()!r})\n"
        "print('noise after result')\n"
    ))
    assert done.returncode == 0, done.stderr
    payload, error = harness._parse_payload(done.stdout.encode())
    assert payload is not None, error
    assert payload["detail"] == "real"
    assert "forged" not in done.stdout
    assert "noise before result" in done.stderr
    assert "noise after result" in done.stderr


def test_relay_worker_cannot_reach_relay_protocol_descriptor(tmp_path):
    done = _run_relay_worker(tmp_path, (
        "import os, sys\n"
        "for target in ('/proc/%d/fd/1' % os.getppid(),):\n"
        "    try:\n"
        "        with open(target, 'wb') as handle:\n"
        "            handle.write(b'PROTOCOL_ESCAPE\\n')\n"
        "        print('ESCAPED ' + target, file=sys.stderr)\n"
        "    except OSError as exc:\n"
        "        print('DENIED ' + target + ' ' + exc.strerror, file=sys.stderr)\n"
        "os.write(3, b'PQR_PROBE_PAYLOAD_V1:{\"outcome\":\"evidence\"}\\n')\n"
    ))
    assert done.returncode == 0, done.stderr
    assert "PROTOCOL_ESCAPE" not in done.stdout
    assert "ESCAPED" not in done.stderr
    assert "DENIED" in done.stderr
    assert done.stdout.startswith("PQR_PROBE_PAYLOAD_V1:")
    payload, error = harness._parse_payload(done.stdout.encode())
    assert payload == {"outcome": "evidence"}, error


@pytest.mark.parametrize("frames", [
    "PQR_PROBE_PAYLOAD_V1:{\"outcome\":\"evidence\"}\n"
    "PQR_PROBE_PAYLOAD_V1:{\"outcome\":\"reproduced\"}\n",
    "PQR_PROBE_PAYLOAD_V1:{not json}\n",
    "garbage\nPQR_PROBE_PAYLOAD_V1:{\"outcome\":\"evidence\"}\n",
])
def test_relay_rejects_extra_malformed_or_prefixed_worker_frames(tmp_path, frames):
    done = _run_relay_worker(tmp_path, (
        "import os\n"
        f"os.write(3, {frames.encode()!r})\n"
    ))
    assert done.stdout == ""
    assert harness._parse_payload(done.stdout.encode())[0] is None
    assert done.returncode != 0


def test_untrusted_worker_observations_cannot_confirm_even_if_generated():
    """AUD-01: generated provenance is not observation integrity."""
    from pqreadiness.verification import evidence

    payload = {"protocol": "pqreadiness-probe/2", "test_version": "1",
               "property": {"id": "nonce-uniqueness", "variable": "iv"},
               "target": {"function": "encrypt"},
               "calls": [
                   {"inputs": {"call": 0}, "observations": {"iv": "a"}},
                   {"inputs": {"call": 1}, "observations": {"iv": "a"}},
               ]}
    assessed = evidence.assess(payload)
    assert assessed["verdict"] == "violation"
    assert evidence.outcome(assessed) == "inconclusive"

    spoofed = {
        "engine": "pqreadiness.harness", "isolated": True, "attested": True,
        "generated": True, "observations_integrity": "verified",
        "verified_oracle": "pqreadiness.xmodule.properties:probe",
    }
    assert evidence.verified_observations(spoofed, assessed) is False
    untrusted = evidence.untrusted_observations(assessed)
    assert untrusted["observations_trusted"] is False
    assert untrusted["observations_integrity"] == "untrusted-worker"
    assert untrusted["advisory"] is True
    assert evidence.outcome(untrusted) == "inconclusive"


def test_normalize_record_downgrades_worker_observation_to_advisory(monkeypatch):
    """AUD-01: probe records stay advisory even with generated provenance."""
    payload = {"protocol": "pqreadiness-probe/2",
               "property": {"id": "nonce-uniqueness", "variable": "iv"},
               "calls": [
                   {"inputs": {"call": 0}, "observations": {"iv": "a"}},
                   {"inputs": {"call": 1}, "observations": {"iv": "a"}},
               ]}
    record = {
        "method": "unit-test", "outcome": "reproduced",
        "harness": {"engine": "pqreadiness.harness", "isolated": True,
                    "timed_out": False, "probe_sha256": "a" * 64,
                    "result_sha256": harness._result_digest(payload),
                    "limits": harness.Limits().to_dict(),
                    "generated": True,
                    "observations_integrity": "untrusted-worker"},
        "probe_result": payload,
    }
    monkeypatch.setattr(harness, "verify_provenance", lambda *a, **k: "")
    normalized, reason = normalize_record(record)
    assert normalized is not None, reason
    assert normalized["observations_integrity"] == "untrusted-worker"
    assert normalized["observations_trusted"] is False
    assert normalized["advisory"] is True
    assert normalized["status"] == verify.MANUAL
    assert normalized["evidence"]["advisory"] is True
