import hashlib
import json
import os
import sys
import shutil
import struct
import subprocess
from pathlib import Path

import pytest

from pqreadiness import harness
from pqreadiness.verification import evidence
from pqreadiness.xmodule import integration, languages

OBSERVE_DOMAIN = b"pqreadiness-probe/observe/v1\x00"


def _digest(data: bytes) -> str:
    return hashlib.sha256(OBSERVE_DOMAIN + data).hexdigest()


def _observations(result, index: int = 0) -> dict:
    return dict(result["calls"][index]["observations"])


def _probe_outcome(result) -> str:
    # Worker-reported observations are untrusted testimony: evidence.outcome()
    # always says "inconclusive".  These tests verify the generated probe itself,
    # so they read the advisory verdict the engine derives from the observations.
    if result.get("protocol") == "pqreadiness-probe/2":
        assessed = evidence.assess(result)
        return evidence.VERDICT_OUTCOME.get(str(assessed.get("verdict")), "inconclusive")
    return str(result.get("outcome"))


SOURCES = {
    "go": (
        "go", "demo.go", "package demo\n"
        "func Encrypt(plain []byte) []byte {\n"
        '    iv := []byte("1234567890123456")\n'
        "    return append(iv, plain...)\n"
        "}\n", 4, "Encrypt", ["iv"], {"plain": "x"}, languages.go_program),
    "java": (
        "javac", "Demo.java", "package demo;\n"
        "public class Demo {\n"
        "  public static byte[] encrypt(byte[] plain) {\n"
        '    System.out.println("target noise on stdout");\n'
        "    byte[] iv = new byte[]{1,2,3,4,5,6,7,8};\n"
        "    return iv;\n"
        "  }\n"
        "}\n", 6, "encrypt", ["iv"], {"plain": "x"}, languages.java_program),
    "javascript": (
        "node", "demo.js",
        "function encrypt(plain) {\n"
        '  const iv = "1234567890123456";\n'
        "  return iv + plain;\n"
        "}\n", 3, "encrypt", ["iv"], {"plain": "x"}, languages.javascript_program),
    "rust": (
        "rustc", "demo.rs", "pub fn encrypt(plain: &[u8]) -> Vec<u8> {\n"
        '    let iv = b"1234567890123456";\n'
        "    let _ = plain;\n"
        "    iv.to_vec()\n"
        "}\n", 4, "encrypt", ["iv"], {"plain": "x"}, languages.rust_program),
    "c": (
        "gcc", "demo.c", "#include <string.h>\n"
        "unsigned char *encrypt(const char *plain) {\n"
        "    static unsigned char iv[8] = {1,2,3,4,5,6,7,8};\n"
        "    return iv;\n"
        "}\n", 4, "encrypt", ["iv"], {"plain": "x"}, languages.c_program),
    "c++": (
        "g++", "demo.cpp", "#include <cstring>\n"
        "unsigned char *encrypt(const char *plain) {\n"
        "    static unsigned char iv[8] = {1,2,3,4,5,6,7,8};\n"
        "    return iv;\n"
        "}\n", 4, "encrypt", ["iv"], {"plain": "x"}, languages.cpp_program),
    "csharp": (
        "csc", "Demo.cs", "public class Demo {\n"
        "  public static byte[] Encrypt(byte[] plain) {\n"
        "    byte[] iv = new byte[]{1,2,3,4,5,6,7,8};\n"
        "    return iv;\n"
        "  }\n"
        "}\n", 4, "Encrypt", ["iv"], {"plain": "x"}, languages.csharp_program),
    "typescript": (
        "tsc", "demo.ts", "function encrypt(plain: string): string {\n"
        '  const iv: string = "1234567890123456";\n'
        "  return iv + plain;\n"
        "}\n", 3, "encrypt", ["iv"], {"plain": "x"},
        languages.typescript_program),
    "kotlin": (
        "kotlinc", "demo.kt", "fun encrypt(plain: ByteArray): ByteArray {\n"
        "    val iv = byteArrayOf(1,2,3,4,5,6,7,8)\n"
        "    return iv\n"
        "}\n", 3, "encrypt", ["iv"], {"plain": "x"},
        languages.kotlin_program),
}


def _test(file, line, function, names, args, language):
    return integration.Test(
        id="t1", kind="nonce-constant", claim="defect", hypothesis="nonce-constant",
        file=file, line=line, function=function, language=language,
        names=names, args=args)


REQUIRE_ENV = "PQR_REQUIRE_TOOLCHAINS"


def _require_in_ci():
    # The workflow opts into mandatory toolchains in the GitHub Actions run;
    # other environments skip the check with a reason instead of failing.
    return (os.environ.get(REQUIRE_ENV) == "1"
            and os.environ.get("GITHUB_ACTIONS") == "true")


def _require_toolchain(language):
    if languages.toolchain_available(language):
        return
    message = f"toolchain for {language} is unavailable (compiler/runtime missing or smoke test failed)"
    if _require_in_ci():
        pytest.fail(f"required {message}")
    pytest.skip(message)


def _require_sandbox():
    if harness.available():
        return
    message = "bubblewrap OS sandbox is unavailable"
    if _require_in_ci():
        pytest.fail(f"required {message}")
    pytest.skip(message)


def _direct_env(workdir):
    env = dict(os.environ)
    env.update({
        "GO111MODULE": "off", "GOCACHE": str(workdir / ".gocache"),
        "GOPATH": str(workdir / ".gopath"),
    })
    return env


def _run_direct(program, workdir):
    """Test-only: build and run generated files without the OS sandbox."""
    workdir.mkdir(parents=True, exist_ok=True)
    for rel, text in program["files"].items():
        target = workdir / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    env = _direct_env(workdir)
    # Unsandboxed runs share the host uid, so RLIMIT_NPROC counts unrelated
    # processes too; at 64 the JVM failed to start threads with EAGAIN.
    env.update({"PQR_LIMIT_CPU": "30", "PQR_LIMIT_MEM": "4096",
                "PQR_LIMIT_FILE": "256", "PQR_LIMIT_NPROC": "512"})
    launcher = workdir / "_pqr_launch.py"
    launcher.write_text(harness._LAUNCHER, encoding="utf-8")
    run_stdout = ""
    for step in program["commands"]:
        argv = step["argv"]
        if step.get("phase") == "run":
            argv = [sys.executable, "-s", "-B", str(launcher),
                    harness.RELAY_FLAG, *argv]
        done = subprocess.run(argv, cwd=workdir, env=env,
                              capture_output=True, text=True, timeout=90)
        assert done.returncode == 0, done.stderr
        if step.get("phase") == "run":
            run_stdout = done.stdout
    payload, parse_error = harness._parse_payload(run_stdout.encode())
    assert payload is not None, parse_error
    return payload


def _run_direct_failure(program, workdir):
    """Test-only: build, then run the untrusted command without a relay."""
    workdir.mkdir(parents=True, exist_ok=True)
    for rel, text in program["files"].items():
        target = workdir / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    env = _direct_env(workdir)
    env.update({"PQR_LIMIT_CPU": "30", "PQR_LIMIT_MEM": "4096",
                "PQR_LIMIT_FILE": "256", "PQR_LIMIT_NPROC": "512"})
    failure = None
    for step in program["commands"]:
        done = subprocess.run(step["argv"], cwd=workdir, env=env,
                              capture_output=True, text=True, timeout=90)
        if step.get("phase") == "run":
            failure = done
            break
        assert done.returncode == 0, done.stderr
    assert failure is not None
    assert failure.returncode != 0
    return failure


def test_python_preamble_payload_survives_target_stdout(tmp_path):
    workdir = tmp_path / "work"
    workdir.mkdir()
    script = workdir / "probe.py"
    script.write_text(
        harness.PREAMBLE + "\n"
        "print('noise before result')\n"
        "finish('reproduced', 'fixed iv')\n"
        "print('noise after result')\n", encoding="utf-8")
    env = _direct_env(workdir)
    env["PQR_TEST_ROOT"] = str(workdir)
    done = subprocess.run([sys.executable, "-s", "-B", str(script)],
                          cwd=workdir, env=env, capture_output=True,
                          text=True, timeout=30)
    assert done.returncode == 0, done.stderr
    assert "noise before result" in done.stderr
    assert "noise after result" in done.stderr
    assert "noise" not in done.stdout
    payload, parse_error = harness._parse_payload(done.stdout.encode())
    assert payload is not None, parse_error
    assert payload["outcome"] == "reproduced"
    assert payload["detail"] == "fixed iv"


@pytest.mark.parametrize("language", sorted(SOURCES))
def test_generated_probe_runs_and_observes_sink(tmp_path, language):
    binary, filename, source, line, function, names, args, builder = SOURCES[language]
    src = tmp_path / "src" / filename
    src.parent.mkdir(parents=True)
    src.write_text(source, encoding="utf-8")
    test = _test(f"src/{filename}", line, function, names, args, language)
    try:
        program = builder(test, str(tmp_path))
    except languages.ToolchainMissing:
        assert not languages.toolchain_available(language)
        _require_toolchain(language)
    result = _run_direct(program, tmp_path / "work")
    assert _probe_outcome(result) == "reproduced"
    assert result["reached"] is True
    assert result["calls"][0]["observations"] == result["calls"][1]["observations"]
    assert result["property"] == {"id": "nonce-uniqueness", "variable": "iv"}
    assert "1234567890123456" not in json.dumps(result)

    direct = harness.Run(isolated=False, exit_code=0, result=result)
    record = integration.evaluate(test, direct)
    assert record["outcome"] == "unsupported"
    assert record["status"] != "confirmed"


@pytest.mark.parametrize("language", sorted(SOURCES))
def test_generated_probe_runs_inside_real_sandbox(tmp_path, language):
    _require_sandbox()
    _require_toolchain(language)
    binary, filename, source, line, function, names, args, builder = SOURCES[language]
    src = tmp_path / "src" / filename
    src.parent.mkdir(parents=True)
    src.write_text(source, encoding="utf-8")
    test = _test(f"src/{filename}", line, function, names, args, language)
    program = builder(test, str(tmp_path))
    run = harness.run_program(program["files"], program["commands"],
                              root=tmp_path, limits=harness.Limits(timeout=120))
    assert run.isolated is True
    assert run.sandbox == harness.SANDBOX
    assert run.outcome == "ok", run.error or run.stderr
    assert run.exit_code == 0
    assert harness.verify_provenance(run.provenance()) == ""
    record = integration.evaluate(test, run)
    assert record["outcome"] == "inconclusive"
    assert record["observations_trusted"] is False
    assert record["observations_integrity"] == "untrusted-worker"
    assert record["advisory"] is True
    assert record["probe_result"]["protocol"] == "pqreadiness-probe/2"
    assert evidence.assess(record["probe_result"])["verdict"] == "violation"


def test_different_values_between_calls_are_not_reproduced(tmp_path):
    source = ("function encrypt(plain) {\n"
              "  const iv = String(Math.random());\n"
              "  return iv + plain;\n"
              "}\n")
    src = tmp_path / "src" / "demo.js"
    src.parent.mkdir(parents=True)
    src.write_text(source, encoding="utf-8")
    test = _test("src/demo.js", 3, "encrypt", ["iv"], {"plain": "x"}, "javascript")
    try:
        program = languages.javascript_program(test, str(tmp_path))
    except languages.ToolchainMissing:
        _require_toolchain("javascript")
    result = _run_direct(program, tmp_path / "work")
    assert _probe_outcome(result) == "not-reproduced"
    assert result["calls"][0]["observations"] != result["calls"][1]["observations"]
    record = integration.evaluate(
        test, harness.Run(isolated=False, exit_code=0, result=result))
    assert record["outcome"] == "unsupported"


def _nonce_payload(first: str, second: str) -> dict:
    return {
        "protocol": evidence.PROTOCOL,
        "test_version": evidence.TEST_VERSION,
        "property": {"id": "nonce-uniqueness", "variable": "iv"},
        "target": {"function": "seal"},
        "calls": [
            {"inputs": {"call": 0}, "observations": {"iv": first}},
            {"inputs": {"call": 1}, "observations": {"iv": second}},
        ],
    }


def test_unhashable_observations_in_both_calls_are_inconclusive():
    payload = _nonce_payload(evidence.UNHASHABLE, evidence.UNHASHABLE)
    assessed = evidence.assess(payload)
    assert assessed["verdict"] == "insufficient"
    assert evidence.UNHASHABLE in assessed["detail"]
    assert _probe_outcome(payload) == "inconclusive"


@pytest.mark.parametrize("unhashable_index", [0, 1])
def test_unhashable_observation_in_one_of_two_calls_is_inconclusive(unhashable_index):
    values = [_digest(b"iv-0"), _digest(b"iv-1")]
    values[unhashable_index] = evidence.UNHASHABLE
    payload = _nonce_payload(*values)
    assessed = evidence.assess(payload)
    assert assessed["verdict"] == "insufficient"
    assert f"вызове {unhashable_index}" in assessed["detail"]
    assert _probe_outcome(payload) == "inconclusive"


def test_unhashable_observations_never_hold_or_violate_other_properties():
    round_trip = {
        "protocol": evidence.PROTOCOL,
        "test_version": evidence.TEST_VERSION,
        "property": {"id": "round-trip"},
        "target": {"function": "encrypt"},
        "calls": [
            {"inputs": {"call": 0},
             "observations": {"input": evidence.UNHASHABLE, "output": evidence.UNHASHABLE}},
        ],
    }
    domain_separation = {
        "protocol": evidence.PROTOCOL,
        "test_version": evidence.TEST_VERSION,
        "property": {"id": "domain-separation"},
        "target": {"operation": "derive"},
        "calls": [
            {"inputs": {"context": "a"}, "observations": {"output": evidence.UNHASHABLE}},
            {"inputs": {"context": "b"}, "observations": {"output": evidence.UNHASHABLE}},
        ],
    }
    for payload in (round_trip, domain_separation):
        assessed = evidence.assess(payload)
        assert assessed["verdict"] == "insufficient"
        assert _probe_outcome(payload) == "inconclusive"


def test_identical_sha256_digests_are_still_a_violation():
    same = _digest(b"fixed-iv")
    payload = _nonce_payload(same, same)
    assessed = evidence.assess(payload)
    assert assessed["verdict"] == "violation"
    assert _probe_outcome(payload) == "reproduced"
    distinct = _nonce_payload(_digest(b"iv-0"), _digest(b"iv-1"))
    assert evidence.assess(distinct)["verdict"] == "holds"
    assert _probe_outcome(distinct) == "not-reproduced"


def _property_payload(property_id: str, calls: list[dict], variable: str | None = None) -> dict:
    prop = {"id": property_id}
    if variable is not None:
        prop["variable"] = variable
    return {
        "protocol": evidence.PROTOCOL,
        "test_version": evidence.TEST_VERSION,
        "property": prop,
        "target": {"function": "seal"},
        "calls": calls,
    }


def _typed_error_call(call: dict, field: str) -> dict:
    observations = {k: v for k, v in call["observations"].items() if k != field}
    return {"inputs": call["inputs"], "observations": observations,
            "observation_errors": {field: evidence.UNHASHABLE}}


_MANDATORY_ERROR_CASES = [
    ("nonce-uniqueness", "iv", "iv", [
        {"inputs": {"call": 0}, "observations": {"iv": _digest(b"iv-0")}},
        {"inputs": {"call": 1}, "observations": {"iv": _digest(b"iv-1")}},
    ]),
    ("domain-separation", None, "output", [
        {"inputs": {"context": "a"}, "observations": {"output": _digest(b"a")}},
        {"inputs": {"context": "b"}, "observations": {"output": _digest(b"b")}},
    ]),
    ("transcript-consistency", None, "output", [
        {"inputs": {"transcript": "a"}, "observations": {"output": _digest(b"a")}},
        {"inputs": {"transcript": "b"}, "observations": {"output": _digest(b"b")}},
    ]),
    ("round-trip", None, "input", [
        {"inputs": {"call": 0},
         "observations": {"input": _digest(b"m"), "output": _digest(b"m")}},
    ]),
    ("round-trip", None, "output", [
        {"inputs": {"call": 0},
         "observations": {"input": _digest(b"m"), "output": _digest(b"m")}},
    ]),
    ("serialization-roundtrip", None, "input", [
        {"inputs": {"call": 0},
         "observations": {"input": _digest(b"s"), "output": _digest(b"s")}},
    ]),
    ("serialization-roundtrip", None, "output", [
        {"inputs": {"call": 0},
         "observations": {"input": _digest(b"s"), "output": _digest(b"s")}},
    ]),
    ("signature-verification", None, "expected", [
        {"inputs": {"call": 0},
         "observations": {"expected": "accept", "accepted": "true"}},
    ]),
    ("signature-verification", None, "accepted", [
        {"inputs": {"call": 0},
         "observations": {"expected": "reject", "accepted": "false"}},
    ]),
]


@pytest.mark.parametrize(
    "property_id,variable,field,calls", _MANDATORY_ERROR_CASES,
    ids=[f"{case[0]}-{case[2]}" for case in _MANDATORY_ERROR_CASES])
def test_observation_error_in_mandatory_field_is_inconclusive(property_id, variable, field,
                                                               calls):
    for index in range(len(calls)):
        errored = list(calls)
        errored[index] = _typed_error_call(calls[index], field)
        payload = _property_payload(property_id, errored, variable)
        assessed = evidence.assess(payload)
        assert assessed["verdict"] == "insufficient", assessed
        assert field in assessed["detail"]
        assert _probe_outcome(payload) == "inconclusive"
    all_errored = [_typed_error_call(call, field) for call in calls]
    payload = _property_payload(property_id, all_errored, variable)
    assert evidence.assess(payload)["verdict"] == "insufficient"
    assert _probe_outcome(payload) == "inconclusive"


def test_observation_error_in_one_of_two_calls_with_other_real_digest_is_inconclusive():
    payload = _property_payload("nonce-uniqueness", [
        _typed_error_call({"inputs": {"call": 0}, "observations": {"iv": _digest(b"iv-0")}}, "iv"),
        {"inputs": {"call": 1}, "observations": {"iv": _digest(b"iv-1")}},
    ], "iv")
    assessed = evidence.assess(payload)
    assert assessed["verdict"] == "insufficient"
    assert "вызове 0" in assessed["detail"]
    assert _probe_outcome(payload) == "inconclusive"


def test_observation_error_beats_identical_real_digests():
    payload = _nonce_payload(_digest(b"fixed-iv"), _digest(b"fixed-iv"))
    payload["calls"][1] = _typed_error_call(payload["calls"][1], "iv")
    assessed = evidence.assess(payload)
    assert assessed["verdict"] == "insufficient"
    assert _probe_outcome(payload) == "inconclusive"


def test_reserved_unhashable_value_is_rejected_by_contract():
    payload = _nonce_payload(evidence.UNHASHABLE, _digest(b"iv-1"))
    assessed = evidence.assess(payload)
    assert assessed["verdict"] == "insufficient"
    assert "зарезервирован" in assessed["detail"]
    assert "observation_errors" in assessed["detail"]
    assert _probe_outcome(payload) == "inconclusive"


@pytest.mark.parametrize("bad_errors", [
    {"iv": "reproduced"},
    {"iv": "ok"},
    {"iv": "UNHASHABLE"},
    {"iv": ""},
    {"iv": 1},
    {"iv": True},
    {"iv": None},
    {"iv": {"status": "unhashable"}},
    {"iv": ["unhashable"]},
    {"bad name": "unhashable"},
    {"../iv": "unhashable"},
])
def test_forged_or_malformed_error_status_is_rejected(bad_errors):
    payload = _nonce_payload(_digest(b"iv-0"), _digest(b"iv-1"))
    payload["calls"][0]["observation_errors"] = bad_errors
    assessed = evidence.assess(payload)
    assert assessed["verdict"] == "insufficient"
    assert _probe_outcome(payload) == "inconclusive"


@pytest.mark.parametrize("raw_errors", [None, [], "unhashable", 1])
def test_non_mapping_observation_errors_is_rejected(raw_errors):
    payload = _nonce_payload(_digest(b"iv-0"), _digest(b"iv-1"))
    payload["calls"][0]["observation_errors"] = raw_errors
    assessed = evidence.assess(payload)
    assert assessed["verdict"] == "insufficient"
    assert _probe_outcome(payload) == "inconclusive"


def test_same_name_with_value_and_error_is_rejected():
    payload = _nonce_payload(_digest(b"iv-0"), _digest(b"iv-1"))
    payload["calls"][0]["observation_errors"] = {"iv": evidence.UNHASHABLE}
    assessed = evidence.assess(payload)
    assert assessed["verdict"] == "insufficient"
    assert "одновременно" in assessed["detail"]
    assert _probe_outcome(payload) == "inconclusive"


def test_real_sha256_digests_remain_valid_with_typed_errors_supported():
    same = _digest(b"fixed-iv")
    distinct = _digest(b"iv-1")
    assert len(same) == 64 and same != evidence.UNHASHABLE
    violated = _nonce_payload(same, same)
    assert evidence.assess(violated)["verdict"] == "violation"
    assert _probe_outcome(violated) == "reproduced"
    held = _nonce_payload(_digest(b"iv-0"), distinct)
    assert evidence.assess(held)["verdict"] == "holds"
    assert _probe_outcome(held) == "not-reproduced"


def test_observation_error_on_unknown_name_is_rejected():
    payload = _nonce_payload(_digest(b"iv-0"), _digest(b"iv-1"))
    payload["calls"][0]["observation_errors"] = {"secret": evidence.UNHASHABLE}
    assessed = evidence.assess(payload)
    assert assessed["verdict"] == "insufficient"
    assert "неизвестного имени" in assessed["detail"]
    assert _probe_outcome(payload) == "inconclusive"


def test_observation_error_on_known_but_non_mandatory_name_is_rejected():
    payload = _nonce_payload(_digest(b"iv-0"), _digest(b"iv-1"))
    payload["calls"][0]["observation_errors"] = {"output": evidence.UNHASHABLE}
    assessed = evidence.assess(payload)
    assert assessed["verdict"] == "insufficient"
    assert "необязательного" in assessed["detail"]
    assert _probe_outcome(payload) == "inconclusive"


def test_observation_error_on_mandatory_output_is_inconclusive():
    payload = {
        "protocol": evidence.PROTOCOL,
        "test_version": evidence.TEST_VERSION,
        "property": {"id": "domain-separation"},
        "target": {"operation": "derive"},
        "calls": [
            {"inputs": {"context": "a"}, "observations": {},
             "observation_errors": {"output": evidence.UNHASHABLE}},
            {"inputs": {"context": "b"}, "observations": {"output": _digest(b"b")}},
        ],
    }
    assert evidence.assess(payload)["verdict"] == "insufficient"
    assert _probe_outcome(payload) == "inconclusive"


def test_duplicate_observation_error_is_inconclusive():
    payload = _nonce_payload(_digest(b"iv-0"), _digest(b"iv-1"))
    payload["calls"][0] = _typed_error_call(payload["calls"][0], "iv")
    payload["calls"][0]["observation_errors"] = {
        "iv": evidence.DUPLICATE_OBSERVATION}
    assessed = evidence.assess(payload)
    assert assessed["verdict"] == "insufficient"
    assert evidence.DUPLICATE_OBSERVATION in assessed["detail"]
    assert _probe_outcome(payload) == "inconclusive"


def test_missing_toolchain_is_unsupported(monkeypatch, tmp_path):
    monkeypatch.setattr(languages.shutil, "which", lambda name: None)
    (tmp_path / "demo.go").write_text("package main\nfunc f() {}\n", encoding="utf-8")
    test = _test("demo.go", 2, "f", ["iv"], {}, "go")
    with pytest.raises(languages.ToolchainMissing) as excinfo:
        languages.go_program(test, str(tmp_path))
    assert "unsupported: для языка go" in str(excinfo.value)


def test_csharp_probe_shape(monkeypatch, tmp_path):
    monkeypatch.setattr(languages.shutil, "which", lambda name: "/usr/bin/" + name)
    monkeypatch.setattr(languages, "_compiler_works", lambda binary, path: True)
    source = ("public class Demo {\n"
              "  public static byte[] Encrypt(byte[] plain) {\n"
              "    byte[] iv = new byte[]{1,2,3};\n"
              "    return iv;\n"
              "  }\n"
              "}\n")
    (tmp_path / "Demo.cs").write_text(source, encoding="utf-8")
    test = _test("Demo.cs", 4, "Encrypt", ["iv"], {"plain": "x"}, "csharp")
    program = languages.csharp_program(test, str(tmp_path))
    probe = program["files"]["Probe.cs"]
    target = program["files"]["Target.cs"]
    assert '__PqrProbe.Observe("iv", iv);' in target
    assert "new object[] { new byte[]{1, 2, 3} }" in probe
    assert program["commands"][0]["argv"][0] == "csc"
    assert program["commands"][1]["argv"][0] == "mono"
    assert languages._csharp_enclosing_class(source.splitlines(), 4) == "Demo"


def test_sandbox_program_env_and_node_memory_budget(monkeypatch, tmp_path):
    goroot = (tmp_path / "go").resolve()
    (goroot / "bin").mkdir(parents=True)
    (goroot / "bin" / "go").write_text("", encoding="utf-8")
    jdk = (tmp_path / "jdk").resolve()
    (jdk / "bin").mkdir(parents=True)
    (jdk / "bin" / "javac").write_text("", encoding="utf-8")
    table = {"go": str(goroot / "bin" / "go"),
             "javac": str(jdk / "bin" / "javac"),
             "java": str(jdk / "bin" / "java")}
    monkeypatch.setattr(harness.shutil, "which", lambda name: table.get(name))
    roots = harness._program_roots() + [tmp_path.resolve()]
    monkeypatch.setattr(harness, "_program_roots", lambda: roots)
    monkeypatch.setattr(harness, "_PROGRAM_DENIED", ())
    env = harness._program_env(tmp_path)
    assert env["GOROOT"] == str(goroot)
    assert env["JAVA_HOME"] == str(jdk)
    assert str(jdk / "bin") in env["PATH"].split(":")
    assert "/usr/bin" in env["PATH"].split(":")

    source = ("function encrypt(plain) {\n"
              '  const iv = "1234567890123456";\n'
              "  return iv + plain;\n"
              "}\n")
    (tmp_path / "demo.js").write_text(source, encoding="utf-8")
    test = _test("demo.js", 3, "encrypt", ["iv"], {"plain": "x"}, "javascript")
    monkeypatch.setattr(languages.shutil, "which",
                        lambda name: "/usr/bin/node" if name == "node" else None)
    monkeypatch.setattr(languages, "_compiler_works", lambda binary, path: True)
    assert languages.toolchain_available("javascript")
    program = languages.javascript_program(test, str(tmp_path))
    assert program["commands"][0]["memory_mb"] == 2048


def test_node_based_programs_have_two_gb_run_budget(monkeypatch, tmp_path):
    monkeypatch.setattr(languages.shutil, "which",
                        lambda name: f"/usr/bin/{name}"
                        if name in ("node", "tsc") else None)
    monkeypatch.setattr(languages, "_compiler_works", lambda binary, path: True)
    js_source = ("function encrypt(plain) {\n"
                 '  const iv = "1234567890123456";\n'
                 "  return iv + plain;\n"
                 "}\n")
    (tmp_path / "demo.js").write_text(js_source, encoding="utf-8")
    ts_source = ("function encrypt(plain: string): string {\n"
                 '  const iv: string = "1234567890123456";\n'
                 "  return iv + plain;\n"
                 "}\n")
    (tmp_path / "demo.ts").write_text(ts_source, encoding="utf-8")
    js = languages.javascript_program(
        _test("demo.js", 3, "encrypt", ["iv"], {"plain": "x"}, "javascript"),
        str(tmp_path))
    ts = languages.typescript_program(
        _test("demo.ts", 3, "encrypt", ["iv"], {"plain": "x"}, "typescript"),
        str(tmp_path))
    js_run = [cmd["memory_mb"] for cmd in js["commands"] if cmd["phase"] == "run"]
    ts_run = [cmd["memory_mb"] for cmd in ts["commands"] if cmd["phase"] == "run"]
    assert js_run == [2048], js["commands"]
    assert ts_run == [2048], ts["commands"]
    assert [cmd["argv"] for cmd in js["commands"]
            if cmd["phase"] == "run"] == [["node", "probe.js"]], js["commands"]
    assert [cmd["argv"] for cmd in ts["commands"]
            if cmd["phase"] == "run"] == [["node", "out/probe.js"]], ts["commands"]


def test_csharp_falls_back_to_mono_csc_when_csc_is_missing(monkeypatch, tmp_path):
    available = {"mono": "/usr/bin/mono", "mono-csc": "/usr/bin/mono-csc"}
    monkeypatch.setattr(languages.shutil, "which", lambda name: available.get(name))
    monkeypatch.setattr(languages, "_compiler_works", lambda binary, path: True)
    source = ("public class Demo {\n"
              "  public static byte[] Encrypt(byte[] plain) {\n"
              "    byte[] iv = new byte[]{1,2,3};\n"
              "    return iv;\n"
              "  }\n"
              "}\n")
    (tmp_path / "Demo.cs").write_text(source, encoding="utf-8")
    test = _test("Demo.cs", 4, "Encrypt", ["iv"], {"plain": "x"}, "csharp")
    assert languages.toolchain_available("csharp")
    program = languages.csharp_program(test, str(tmp_path))
    assert program["commands"][0]["argv"][0] == "mono-csc"
    assert program["commands"][1]["argv"][0] == "mono"


def test_csharp_namespace_and_nested_types_resolve_to_full_name(monkeypatch, tmp_path):
    source = ("namespace Acme.Security {\n"
              "  public class Demo {\n"
              "    public static byte[] Encrypt(byte[] plain) {\n"
              "      byte[] iv = new byte[]{1};\n"
              "      return iv;\n"
              "    }\n"
              "  }\n"
              "}\n")
    lines = source.splitlines()
    assert languages._csharp_enclosing_class(lines, 5) == "Acme.Security.Demo"
    file_scoped = ("namespace Acme.Crypto;\n"
                   "public class Outer {\n"
                   "  public class Inner {\n"
                   "    void Run() {}\n"
                   "  }\n"
                   "}\n")
    assert languages._csharp_enclosing_class(file_scoped.splitlines(), 4) == "Acme.Crypto.Outer+Inner"
    assert languages._csharp_enclosing_class(["namespace A {", "  class B {"], 2) == "A.B"
    assert languages._csharp_enclosing_class(["  int x = 1;"], 1) == ""

    monkeypatch.setattr(languages.shutil, "which", lambda name: "/usr/bin/" + name)
    monkeypatch.setattr(languages, "_compiler_works", lambda binary, path: True)
    (tmp_path / "Demo.cs").write_text(source, encoding="utf-8")
    test = _test("Demo.cs", 5, "Encrypt", ["iv"], {"plain": "x"}, "csharp")
    program = languages.csharp_program(test, str(tmp_path))
    assert 'candidate.FullName == "Acme.Security.Demo"' in program["files"]["Probe.cs"]


def test_csharp_unresolved_class_requests_manual_review(monkeypatch, tmp_path):
    monkeypatch.setattr(languages.shutil, "which", lambda name: "/usr/bin/" + name)
    monkeypatch.setattr(languages, "_compiler_works", lambda binary, path: True)
    (tmp_path / "Orphan.cs").write_text("namespace A {\n  int x = 1;\n}\n", encoding="utf-8")
    test = _test("Orphan.cs", 2, "Encrypt", ["iv"], {}, "csharp")
    with pytest.raises(languages.TargetUnresolved):
        languages.csharp_program(test, str(tmp_path))


def test_csharp_generic_class_arity_matches_reflection_full_name():
    lines = ("namespace Acme {\n"
             "  public class Crypto<T> {\n"
             "    public class Inner<U, V> {\n"
             "      void Run() {}\n"
             "    }\n"
             "  }\n"
             "  public class Plain {\n"
             "    void Run() {}\n"
             "  }\n"
             "}\n").splitlines()
    assert languages._csharp_enclosing_class(lines, 4) == "Acme.Crypto`1+Inner`2"
    assert languages._csharp_enclosing_class(lines, 8) == "Acme.Plain"


def test_csharp_generic_target_is_counted_as_inconclusive(monkeypatch, tmp_path):
    from pqreadiness.models import AlgorithmInfo, CryptoAsset
    from pqreadiness.xmodule import build

    monkeypatch.setattr(languages.shutil, "which", lambda name: "/usr/bin/" + name)
    monkeypatch.setattr(languages, "_compiler_works", lambda binary, path: True)
    source = ("namespace Acme {\n"
              "  public class Crypto<T> {\n"
              "    public static byte[] Encrypt(byte[] plain) {\n"
              "      byte[] iv = new byte[]{1};\n"
              "      (void)plain;\n"
              "      return iv;\n"
              "    }\n"
              "  }\n"
              "}\n")
    (tmp_path / "Crypto.cs").write_text(source, encoding="utf-8")
    graph = build(tmp_path)
    asset = CryptoAsset(
        algorithm=AlgorithmInfo(key="aes", label="AES-128", family="symmetric",
                                primitive="cipher", severity="low"),
        surface="source", location="Crypto.cs", line=6)
    asset.data_flow_paths = [{
        "material": "nonce", "status": "hypothetical",
        "steps": [
            {"file": "Crypto.cs", "line": 1, "function": "Encrypt", "name": "iv",
             "channel": "global", "status": "hypothetical"},
            {"file": "Crypto.cs", "line": 6, "function": "Encrypt", "name": "iv",
             "channel": "sink", "status": "hypothetical"},
        ],
        "sink": {"file": "Crypto.cs", "line": 6, "function": "Encrypt", "name": "iv"},
    }]
    summary = integration.run(graph, str(tmp_path), [asset])
    assert summary["executed"] == 0
    assert summary["inconclusive"] == 1
    record = asset.validation[0]
    assert record["outcome"] == "inconclusive"
    assert record["status"] == "needs-manual-review"


def test_csharp_generic_class_requests_manual_review(monkeypatch, tmp_path):
    monkeypatch.setattr(languages.shutil, "which", lambda name: "/usr/bin/" + name)
    monkeypatch.setattr(languages, "_compiler_works", lambda binary, path: True)
    source = ("namespace Acme {\n"
              "  public class Crypto<T> {\n"
              "    public static byte[] Encrypt(byte[] plain) {\n"
              "      byte[] iv = new byte[]{1};\n"
              "      (void)plain;\n"
              "      return iv;\n"
              "    }\n"
              "  }\n"
              "}\n")
    (tmp_path / "Crypto.cs").write_text(source, encoding="utf-8")
    test = _test("Crypto.cs", 5, "Encrypt", ["iv"], {"plain": "x"}, "csharp")
    with pytest.raises(languages.TargetUnresolved) as error:
        languages.csharp_program(test, str(tmp_path))
    assert "Acme.Crypto`1" in str(error.value)


JAVA_SNAPSHOT_SOURCE = (
    "public class Demo {\n"
    "  static int counter = 0;\n"
    "  public static String encrypt(String plain) {\n"
    "    String iv = Integer.toString(counter++);\n"
    "    return iv + plain;\n"
    "  }\n"
    "}\n"
)


def test_java_snapshots_two_calls_independently(tmp_path):
    _require_toolchain("java")
    src = tmp_path / "src" / "Demo.java"
    src.parent.mkdir(parents=True)
    src.write_text(JAVA_SNAPSHOT_SOURCE, encoding="utf-8")
    test = _test("src/Demo.java", 5, "encrypt", ["iv"], {"plain": "x"}, "java")
    program = languages.java_program(test, str(tmp_path))
    result = _run_direct(program, tmp_path / "work")
    assert _probe_outcome(result) == "not-reproduced"
    assert len(result["calls"]) == 2
    first = _observations(result, 0)["iv"]
    second = _observations(result, 1)["iv"]
    assert first == _digest(b"0")
    assert second == _digest(b"1")
    assert first != second


def test_java_and_csharp_probe_keep_independent_call_lists(monkeypatch, tmp_path):
    java_program = languages._JAVA_PROBE
    assert "calls.add(new ArrayList<>(current))" in java_program
    assert "current.clear();" in java_program
    assert "putIfAbsent" not in java_program
    csharp_program = languages._CSHARP_PROBE
    assert "calls.Add(new List<string[]>(current))" in csharp_program
    assert "current.Clear();" in csharp_program


DYNAMIC_SOURCES = {
    "go": (
        "demo.go", "package demo\n"
        "var counter byte = 0\n"
        "func Encrypt(plain []byte) []byte {\n"
        "    iv := []byte{counter}; counter++\n"
        "    return append(iv, plain...)\n"
        "}\n", 5, "Encrypt", {"plain": "x"}, languages.go_program),
    "java": (
        "Demo.java", JAVA_SNAPSHOT_SOURCE, 5, "encrypt", {"plain": "x"},
        languages.java_program),
    "javascript": (
        "demo.js", "function encrypt(plain) {\n"
        "  const iv = String(Math.random());\n"
        "  return iv + plain;\n"
        "}\n", 3, "encrypt", {"plain": "x"}, languages.javascript_program),
    "rust": (
        "demo.rs", "use std::sync::atomic::{AtomicU8, Ordering};\n"
        "static COUNTER: AtomicU8 = AtomicU8::new(0);\n"
        "pub fn encrypt(plain: &[u8]) -> Vec<u8> {\n"
        "    let iv = [COUNTER.fetch_add(1, Ordering::SeqCst)];\n"
        "    let _ = plain;\n"
        "    iv.to_vec()\n"
        "}\n", 6, "encrypt", {"plain": "x"}, languages.rust_program),
    "c": (
        "demo.c", "#include <string.h>\n"
        "static int counter = 0;\n"
        "unsigned char *encrypt(const char *plain) {\n"
        "    static unsigned char iv[1];\n"
        "    iv[0] = (unsigned char)(counter++);\n"
        "    return iv;\n"
        "}\n", 6, "encrypt", {"plain": "x"}, languages.c_program),
    "c++": (
        "demo.cpp", "#include <cstring>\n"
        "static int counter = 0;\n"
        "unsigned char *encrypt(const char *plain) {\n"
        "    static unsigned char iv[1];\n"
        "    iv[0] = (unsigned char)(counter++);\n"
        "    return iv;\n"
        "}\n", 6, "encrypt", {"plain": "x"}, languages.cpp_program),
    "csharp": (
        "Demo.cs", "public class Demo {\n"
        "  static int counter = 0;\n"
        "  public static byte[] Encrypt(byte[] plain) {\n"
        "    byte[] iv = new byte[]{(byte)(counter++)};\n"
        "    return iv;\n"
        "  }\n"
        "}\n", 5, "Encrypt", {"plain": "x"}, languages.csharp_program),
}


@pytest.mark.parametrize("language", sorted(DYNAMIC_SOURCES))
def test_changing_value_between_calls_is_detected(tmp_path, language):
    filename, source, line, function, args, builder = DYNAMIC_SOURCES[language]
    _require_toolchain(language)
    src = tmp_path / "src" / filename
    src.parent.mkdir(parents=True)
    src.write_text(source, encoding="utf-8")
    test = _test(f"src/{filename}", line, function, ["iv"], args, language)
    program = builder(test, str(tmp_path))
    result = _run_direct(program, tmp_path / "work")
    assert _probe_outcome(result) == "not-reproduced", result.get("detail")
    first = _observations(result, 0)["iv"]
    second = _observations(result, 1)["iv"]
    assert first != second


_DUPLICATE_SOURCES = {
    "java": DYNAMIC_SOURCES["java"],
    "c": DYNAMIC_SOURCES["c"],
    "c++": DYNAMIC_SOURCES["c++"],
    "kotlin": (
        "demo.kt", "fun encrypt(plain: ByteArray): ByteArray {\n"
        "    val iv = byteArrayOf(1,2,3,4,5,6,7,8)\n"
        "    return iv\n"
        "}\n", 3, "encrypt", {"plain": "x"}, languages.kotlin_program),
}


@pytest.mark.parametrize("language", sorted(_DUPLICATE_SOURCES))
def test_duplicate_observation_name_is_reported_as_error(tmp_path, language):
    _require_toolchain(language)
    filename, source, line, function, args, builder = _DUPLICATE_SOURCES[language]
    src = tmp_path / "src" / filename
    src.parent.mkdir(parents=True)
    src.write_text(source, encoding="utf-8")
    test = _test(f"src/{filename}", line, function, ["iv", "iv"], args, language)
    program = builder(test, str(tmp_path))
    result = _run_direct(program, tmp_path / "work")
    assert result.get("protocol") == evidence.PROTOCOL
    assert _observations(result, 0) == {}
    assert result["calls"][0]["observation_errors"] == {
        "iv": evidence.DUPLICATE_OBSERVATION}
    assert _probe_outcome(result) == "inconclusive"
    assert evidence.assess(result)["verdict"] == "insufficient"


_DUPLICATE_BEFORE_RENDER_SOURCES = {
    "java": {
        "duplicate-precedes-render": (
            "Demo.java",
            "public class Demo {\n"
            "  static final class Flaky {\n"
            "    int renders = 0;\n"
            "    public String toString() {\n"
            "      renders++;\n"
            "      return \"value-\" + renders;\n"
            "    }\n"
            "  }\n"
            "  public static byte[] encrypt(byte[] plain) {\n"
            "    Flaky iv = new Flaky();\n"
            "    return plain;\n"
            "  }\n"
            "}\n", 11, "encrypt"),
        "render-throws-on-repeat": (
            "Demo.java",
            "public class Demo {\n"
            "  static final class Flaky {\n"
            "    int renders = 0;\n"
            "    public String toString() {\n"
            "      renders++;\n"
            "      if (renders > 1) throw new IllegalStateException(\"render exploded\");\n"
            "      return \"value\";\n"
            "    }\n"
            "  }\n"
            "  public static byte[] encrypt(byte[] plain) {\n"
            "    Flaky iv = new Flaky();\n"
            "    return plain;\n"
            "  }\n"
            "}\n", 12, "encrypt"),
        "first-digest-fails": (
            "Demo.java",
            "public class Demo {\n"
            "  public static byte[] encrypt(byte[] plain) {\n"
            "    java.security.Security.removeProvider(\"SUN\");\n"
            "    String iv = \"value\";\n"
            "    return plain;\n"
            "  }\n"
            "}\n", 5, "encrypt"),
        "first-render-throws-then-repeat": (
            "Demo.java",
            "public class Demo {\n"
            "  static final class Once {\n"
            "    public String toString() {\n"
            "      throw new IllegalStateException(\"render exploded\");\n"
            "    }\n"
            "  }\n"
            "  public static byte[] encrypt(byte[] plain) {\n"
            "    Once iv = new Once();\n"
            "    for (int i = 0; i < 2; i++) {\n"
            "      try {\n"
            "        return plain;\n"
            "      } catch (RuntimeException ignored) {\n"
            "        continue;\n"
            "      }\n"
            "    }\n"
            "    return plain;\n"
            "  }\n"
            "}\n", 11, "encrypt"),
    },
    "kotlin": {
        "duplicate-precedes-render": (
            "demo.kt",
            "class Flaky {\n"
            "    private var renders = 0\n"
            "    override fun toString(): String {\n"
            "        renders++\n"
            "        return \"value-\" + renders\n"
            "    }\n"
            "}\n"
            "fun encrypt(plain: ByteArray): ByteArray {\n"
            "    val iv = Flaky()\n"
            "    return plain\n"
            "}\n", 10, "encrypt"),
        "render-throws-on-repeat": (
            "demo.kt",
            "class Flaky {\n"
            "    private var renders = 0\n"
            "    override fun toString(): String {\n"
            "        renders++\n"
            "        if (renders > 1) throw IllegalStateException(\"render exploded\")\n"
            "        return \"value\"\n"
            "    }\n"
            "}\n"
            "fun encrypt(plain: ByteArray): ByteArray {\n"
            "    val iv = Flaky()\n"
            "    return plain\n"
            "}\n", 11, "encrypt"),
        "first-digest-fails": (
            "demo.kt",
            "fun encrypt(plain: ByteArray): ByteArray {\n"
            "    java.security.Security.removeProvider(\"SUN\")\n"
            "    val iv = byteArrayOf(1,2,3,4,5,6,7,8)\n"
            "    return plain\n"
            "}\n", 4, "encrypt"),
        "first-render-throws-then-repeat": (
            "demo.kt",
            "class Once {\n"
            "    override fun toString(): String {\n"
            "        throw IllegalStateException(\"render exploded\")\n"
            "    }\n"
            "}\n"
            "fun encrypt(plain: ByteArray): ByteArray {\n"
            "    val iv = Once()\n"
            "    for (i in 0 until 2) {\n"
            "        try {\n"
            "            return plain\n"
            "        } catch (exc: RuntimeException) {\n"
            "            continue\n"
            "        }\n"
            "    }\n"
            "    return plain\n"
            "}\n", 10, "encrypt"),
    },
}


@pytest.mark.parametrize("language", sorted(_DUPLICATE_BEFORE_RENDER_SOURCES))
@pytest.mark.parametrize(
    "scenario", sorted(_DUPLICATE_BEFORE_RENDER_SOURCES["java"]))
@pytest.mark.parametrize("repeats", [2, 3])
def test_duplicate_name_is_registered_before_render_and_hash(
        tmp_path, language, scenario, repeats):
    _require_toolchain(language)
    filename, source, line, function = (
        _DUPLICATE_BEFORE_RENDER_SOURCES[language][scenario])
    src = tmp_path / "src" / filename
    src.parent.mkdir(parents=True)
    src.write_text(source, encoding="utf-8")
    test = _test(f"src/{filename}", line, function, ["iv"] * repeats,
                 {"plain": "x"}, language)
    program = {
        "java": languages.java_program,
        "kotlin": languages.kotlin_program,
    }[language](test, str(tmp_path))
    result = _run_direct(program, tmp_path / "work")
    assert result.get("protocol") == evidence.PROTOCOL
    for call in result["calls"]:
        assert call["observations"] == {}
        assert call["observation_errors"] == {
            "iv": evidence.DUPLICATE_OBSERVATION}
    assert _probe_outcome(result) == "inconclusive"
    assert evidence.assess(result)["verdict"] == "insufficient"


@pytest.mark.parametrize("language", sorted(_DUPLICATE_BEFORE_RENDER_SOURCES))
def test_render_exception_is_reported_as_unhashable(tmp_path, language):
    _require_toolchain(language)
    filename, source, line, function = (
        _DUPLICATE_BEFORE_RENDER_SOURCES[language]["first-render-throws-then-repeat"])
    src = tmp_path / "src" / filename
    src.parent.mkdir(parents=True)
    src.write_text(source, encoding="utf-8")
    test = _test(f"src/{filename}", line, function, ["iv"],
                 {"plain": "x"}, language)
    program = {
        "java": languages.java_program,
        "kotlin": languages.kotlin_program,
    }[language](test, str(tmp_path))
    result = _run_direct(program, tmp_path / "work")
    assert result.get("protocol") == evidence.PROTOCOL
    for call in result["calls"]:
        assert call["observations"] == {}
        assert call["observation_errors"] == {"iv": evidence.UNHASHABLE}
    assert _probe_outcome(result) == "inconclusive"
    assert evidence.assess(result)["verdict"] == "insufficient"


_JVM_FATAL_ERRORS = (
    "OutOfMemoryError",
    "StackOverflowError",
    "ThreadDeath",
    "LinkageError",
)


@pytest.mark.parametrize("language", ["java", "kotlin"])
@pytest.mark.parametrize("error_class", _JVM_FATAL_ERRORS)
def test_critical_jvm_error_is_not_reported_as_observation_error(
        tmp_path, language, error_class):
    _require_toolchain(language)
    construct = (f"java.lang.{error_class}()" if error_class == "ThreadDeath"
                 else f"java.lang.{error_class}(\"critical render failure\")")
    if language == "java":
        filename, line, function = "Demo.java", 9, "encrypt"
        source = (
            "public class Demo {\n"
            "  static final class Fatal {\n"
            "    public String toString() {\n"
            f"      throw new {construct};\n"
            "    }\n"
            "  }\n"
            "  public static byte[] encrypt(byte[] plain) {\n"
            "    Fatal iv = new Fatal();\n"
            "    return plain;\n"
            "  }\n"
            "}\n")
        builder = languages.java_program
    else:
        filename, line, function = "demo.kt", 8, "encrypt"
        source = (
            "class Fatal {\n"
            "    override fun toString(): String {\n"
            f"        throw {construct}\n"
            "    }\n"
            "}\n"
            "fun encrypt(plain: ByteArray): ByteArray {\n"
            "    val iv = Fatal()\n"
            "    return plain\n"
            "}\n")
        builder = languages.kotlin_program
    src = tmp_path / "src" / filename
    src.parent.mkdir(parents=True)
    src.write_text(source, encoding="utf-8")
    test = _test(f"src/{filename}", line, function, ["iv"],
                 {"plain": "x"}, language)
    program = builder(test, str(tmp_path))
    failure = _run_direct_failure(program, tmp_path / "work")
    assert harness.PAYLOAD_PREFIX not in failure.stdout
    assert error_class in failure.stderr


@pytest.mark.parametrize("language", ["java", "kotlin"])
@pytest.mark.parametrize("error_class", _JVM_FATAL_ERRORS)
def test_critical_jvm_error_after_observation_has_no_payload(
        tmp_path, language, error_class):
    _require_toolchain(language)
    construct = (f"java.lang.{error_class}()" if error_class == "ThreadDeath"
                 else f"java.lang.{error_class}(\"fatal after observation\")")
    if language == "java":
        filename, line, function = "Demo.java", 7, "encrypt"
        source = (
            "public class Demo {\n"
            "  static int calls = 0;\n"
            "  public static byte[] encrypt(byte[] plain) {\n"
            "    calls++;\n"
            f"    if (calls == 2) throw new {construct};\n"
            "    byte[] iv = new byte[]{1, 2, 3, 4, 5, 6, 7, 8};\n"
            "    return iv;\n"
            "  }\n"
            "}\n")
        builder = languages.java_program
    else:
        filename, line, function = "demo.kt", 6, "encrypt"
        source = (
            "var calls = 0\n"
            "fun encrypt(plain: ByteArray): ByteArray {\n"
            "    calls++\n"
            f"    if (calls == 2) throw {construct}\n"
            "    val iv = byteArrayOf(1, 2, 3, 4, 5, 6, 7, 8)\n"
            "    return iv\n"
            "}\n")
        builder = languages.kotlin_program
    src = tmp_path / "src" / filename
    src.parent.mkdir(parents=True)
    src.write_text(source, encoding="utf-8")
    test = _test(f"src/{filename}", line, function, ["iv"],
                 {"plain": "x"}, language)
    program = builder(test, str(tmp_path))
    failure = _run_direct_failure(program, tmp_path / "work")
    assert harness.PAYLOAD_PREFIX not in failure.stdout
    assert error_class in failure.stderr


_JVM_FATAL_AFTER_OBSERVATION = {
    "java": ("Demo.java", 7, "encrypt",
             "public class Demo {\n"
             "  static int calls = 0;\n"
             "  public static byte[] encrypt(byte[] plain) {\n"
             "    calls++;\n"
             "    if (calls == 2) throw new java.lang.StackOverflowError(\"fatal after observation\");\n"
             "    byte[] iv = new byte[]{1, 2, 3, 4, 5, 6, 7, 8};\n"
             "    return iv;\n"
             "  }\n"
             "}\n"),
    "kotlin": ("demo.kt", 6, "encrypt",
               "var calls = 0\n"
               "fun encrypt(plain: ByteArray): ByteArray {\n"
               "    calls++\n"
               "    if (calls == 2) throw java.lang.StackOverflowError(\"fatal after observation\")\n"
               "    val iv = byteArrayOf(1, 2, 3, 4, 5, 6, 7, 8)\n"
               "    return iv\n"
               "}\n"),
}


def _write_direct_program(program, workdir):
    workdir.mkdir(parents=True, exist_ok=True)
    for rel, text in program["files"].items():
        target = workdir / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")


def _fatal_after_observation_program(tmp_path, language):
    filename, line, function, source = _JVM_FATAL_AFTER_OBSERVATION[language]
    src = tmp_path / "src" / filename
    src.parent.mkdir(parents=True, exist_ok=True)
    src.write_text(source, encoding="utf-8")
    test = _test(f"src/{filename}", line, function, ["iv"], {"plain": "x"}, language)
    builder = languages.java_program if language == "java" else languages.kotlin_program
    return test, builder(test, str(tmp_path))


@pytest.mark.parametrize("language", ["java", "kotlin"])
def test_critical_jvm_error_after_observation_is_rejected_by_relay(tmp_path, language):
    """Ordinary relay branch: RELAY_FLAG without CONFINE_FLAG (no USER_NOTIF).

    The confined relay / USER_NOTIF path and the generated-program sandbox
    path are covered by
    test_critical_jvm_error_is_not_accepted_as_a_result_in_sandbox and
    test_real_bwrap_confined_relay_user_notif_exec_once_and_second_exec_denied.
    """
    _require_toolchain(language)
    _test_obj, program = _fatal_after_observation_program(tmp_path, language)
    workdir = tmp_path / "work"
    _write_direct_program(program, workdir)
    env = _direct_env(workdir)
    env.update({"PQR_LIMIT_CPU": "30", "PQR_LIMIT_MEM": "4096",
                "PQR_LIMIT_FILE": "256", "PQR_LIMIT_NPROC": "512"})
    launcher = workdir / "_pqr_launch.py"
    launcher.write_text(harness._LAUNCHER, encoding="utf-8")
    for step in program["commands"]:
        argv = step["argv"]
        if step.get("phase") == "run":
            argv = [sys.executable, "-s", "-B", str(launcher),
                    harness.RELAY_FLAG, *argv]
        done = subprocess.run(argv, cwd=workdir, env=env,
                              capture_output=True, text=True, timeout=90)
        if step.get("phase") == "run":
            assert done.returncode != 0
            assert harness.PAYLOAD_PREFIX not in done.stdout
            payload, _parse_error = harness._parse_payload(done.stdout.encode())
            assert payload is None
            assert "StackOverflowError" in done.stderr
        else:
            assert done.returncode == 0, done.stderr


@pytest.mark.parametrize("language", ["java", "kotlin"])
def test_critical_jvm_error_is_not_accepted_as_a_result_in_sandbox(tmp_path, language):
    """Generated-program sandbox path: harness.run_program runs the run phase
    through the confined relay (RELAY_FLAG + CONFINE_FLAG, seccomp USER_NOTIF)."""
    _require_sandbox()
    _require_toolchain(language)
    test, program = _fatal_after_observation_program(tmp_path, language)
    run = harness.run_program(program["files"], program["commands"],
                              root=tmp_path, limits=harness.Limits(timeout=120))
    assert run.isolated is True
    assert run.result is None
    assert run.ok is False
    assert run.exit_code != 0
    assert run.outcome == "error"
    assert run.error
    assert run.detail == run.error
    assert "StackOverflowError" in run.stderr
    proof = run.provenance()
    assert harness.verify_provenance(proof) == ""
    assert proof["outcome"] == "error"
    assert proof["exit_code"] == run.exit_code
    assert proof["detail"] == run.error
    assert proof["result_sha256"] == ""
    record = integration.evaluate(test, run)
    assert record["outcome"] == "error"
    assert record["detail"] == run.error
    assert record["harness"] == proof
    assert "observations_trusted" not in record
    assert "probe_result" not in record


@pytest.mark.parametrize("language", ["java", "kotlin"])
def test_caught_jvm_error_after_observation_withdraws_observations(
        tmp_path, language):
    _require_toolchain(language)
    if language == "java":
        filename, line, function = "Demo.java", 7, "encrypt"
        source = (
            "public class Demo {\n"
            "  static int calls = 0;\n"
            "  public static byte[] encrypt(byte[] plain) {\n"
            "    calls++;\n"
            "    if (calls == 2) throw new IllegalArgumentException(\"second\");\n"
            "    byte[] iv = new byte[]{1, 2, 3, 4, 5, 6, 7, 8};\n"
            "    return iv;\n"
            "  }\n"
            "}\n")
        builder = languages.java_program
    else:
        filename, line, function = "demo.kt", 6, "encrypt"
        source = (
            "var calls = 0\n"
            "fun encrypt(plain: ByteArray): ByteArray {\n"
            "    calls++\n"
            "    if (calls == 2) throw IllegalArgumentException(\"second\")\n"
            "    val iv = byteArrayOf(1, 2, 3, 4, 5, 6, 7, 8)\n"
            "    return iv\n"
            "}\n")
        builder = languages.kotlin_program
    src = tmp_path / "src" / filename
    src.parent.mkdir(parents=True)
    src.write_text(source, encoding="utf-8")
    test = _test(f"src/{filename}", line, function, ["iv"],
                 {"plain": "x"}, language)
    program = builder(test, str(tmp_path))
    result = _run_direct(program, tmp_path / "work")
    assert result["outcome"] == "error"
    assert "IllegalArgumentException" in result["error"]
    assert result.get("protocol") is None
    assert evidence.assess(result)["verdict"] == "insufficient"


@pytest.mark.parametrize("language", sorted(DYNAMIC_SOURCES))
def test_changing_value_is_not_reproduced_inside_real_sandbox(tmp_path, language):
    _require_sandbox()
    _require_toolchain(language)
    filename, source, line, function, args, builder = DYNAMIC_SOURCES[language]
    src = tmp_path / "src" / filename
    src.parent.mkdir(parents=True)
    src.write_text(source, encoding="utf-8")
    test = _test(f"src/{filename}", line, function, ["iv"], args, language)
    program = builder(test, str(tmp_path))
    run = harness.run_program(program["files"], program["commands"],
                              root=tmp_path, limits=harness.Limits(timeout=120))
    assert run.isolated is True
    assert run.sandbox == harness.SANDBOX
    assert run.outcome == "ok", run.error or run.stderr
    assert run.exit_code == 0
    assert harness.verify_provenance(run.provenance()) == ""
    record = integration.evaluate(test, run)
    assert record["outcome"] == "inconclusive"
    assert record["status"] == "needs-manual-review"
    assert record["advisory"] is True
    assert record["observations_verdict"] == "not-reproduced"
    assert evidence.assess(record["probe_result"])["verdict"] == "holds"


def test_c_pointer_string_literal_hashes_content(tmp_path):
    _require_toolchain("c")
    source = ("unsigned char *encrypt(const char *plain) {\n"
              '    char *iv = "abcdef";\n'
              "    (void)plain;\n"
              "    return (unsigned char *)iv;\n"
              "}\n")
    src = tmp_path / "src" / "demo.c"
    src.parent.mkdir(parents=True)
    src.write_text(source, encoding="utf-8")
    test = _test("src/demo.c", 4, "encrypt", ["iv"], {"plain": "x"}, "c")
    program = languages.c_program(test, str(tmp_path))
    all_files = "\n".join(program["files"].values())
    assert '__pqr_observe_ptr("iv", iv, 6);' in all_files
    assert "__pqr_observe_str" not in all_files
    result = _run_direct(program, tmp_path / "work")
    assert _probe_outcome(result) == "reproduced"
    assert _observations(result)["iv"] == _digest(b"abcdef")


def test_c_pointer_without_safe_length_is_inconclusive(tmp_path):
    _require_toolchain("c")
    source = ("unsigned char *encrypt(const char *plain, unsigned char *key) {\n"
              "    (void)plain;\n"
              "    return key;\n"
              "}\n")
    src = tmp_path / "src" / "demo.c"
    src.parent.mkdir(parents=True)
    src.write_text(source, encoding="utf-8")
    test = _test("src/demo.c", 3, "encrypt", ["key"], {"plain": "x", "key": "x"}, "c")
    program = languages.c_program(test, str(tmp_path))
    all_files = "\n".join(program["files"].values())
    assert '__pqr_observe_inconclusive("key");' in all_files
    result = _run_direct(program, tmp_path / "work")
    assert result["outcome"] == "inconclusive"
    assert "key" in result.get("detail", "")
    record = integration.evaluate(
        test, harness.Run(isolated=False, exit_code=0, result=result))
    assert record["status"] == "needs-manual-review"


def test_c_pointer_calloc_uses_known_length(tmp_path):
    _require_toolchain("c")
    source = ("#include <stdlib.h>\n"
              "unsigned char *encrypt(const char *plain) {\n"
              "    unsigned char *iv = (unsigned char *)calloc(8, 1);\n"
              "    (void)plain;\n"
              "    return iv;\n"
              "}\n")
    src = tmp_path / "src" / "demo.c"
    src.parent.mkdir(parents=True)
    src.write_text(source, encoding="utf-8")
    test = _test("src/demo.c", 5, "encrypt", ["iv"], {"plain": "x"}, "c")
    program = languages.c_program(test, str(tmp_path))
    all_files = "\n".join(program["files"].values())
    assert '__pqr_observe_ptr("iv", iv, 8);' in all_files
    result = _run_direct(program, tmp_path / "work")
    assert _probe_outcome(result) == "reproduced"
    assert _observations(result)["iv"] == _digest(b"\0" * 8)


def test_c_known_length_buffer_hashes_internal_nul_bytes(tmp_path):
    _require_toolchain("c")
    source = ("#include <stdlib.h>\n"
              "unsigned char *encrypt(const char *plain) {\n"
              "    unsigned char *iv = (unsigned char *)malloc(4);\n"
              "    iv[0] = 0x41; iv[1] = 0x00; iv[2] = 0x42; iv[3] = 0x00;\n"
              "    (void)plain;\n"
              "    return iv;\n"
              "}\n")
    src = tmp_path / "src" / "demo.c"
    src.parent.mkdir(parents=True)
    src.write_text(source, encoding="utf-8")
    test = _test("src/demo.c", 6, "encrypt", ["iv"], {"plain": "x"}, "c")
    program = languages.c_program(test, str(tmp_path))
    all_files = "\n".join(program["files"].values())
    assert '__pqr_observe_ptr("iv", iv, 4);' in all_files
    result = _run_direct(program, tmp_path / "work")
    assert _probe_outcome(result) == "reproduced"
    assert _observations(result)["iv"] == _digest(b"A\x00B\x00")


def test_c_string_literal_with_embedded_nul_hashes_every_literal_byte(tmp_path):
    _require_toolchain("c")
    source = ("unsigned char *encrypt(const char *plain) {\n"
              '    const char *iv = "ab\\0cd";\n'
              "    (void)plain;\n"
              "    return (unsigned char *)iv;\n"
              "}\n")
    src = tmp_path / "src" / "demo.c"
    src.parent.mkdir(parents=True)
    src.write_text(source, encoding="utf-8")
    test = _test("src/demo.c", 4, "encrypt", ["iv"], {"plain": "x"}, "c")
    program = languages.c_program(test, str(tmp_path))
    all_files = "\n".join(program["files"].values())
    assert '__pqr_observe_ptr("iv", iv, 5);' in all_files
    assert "__pqr_observe_str" not in all_files
    result = _run_direct(program, tmp_path / "work")
    assert _probe_outcome(result) == "reproduced"
    assert _observations(result)["iv"] == _digest(b"ab\x00cd")


@pytest.mark.parametrize("expr, expected", [
    ("malloc(32)", 32),
    ("(unsigned char *)malloc(32)", 32),
    ("(unsigned char *)(malloc(32))", 32),
    ("malloc(32 + 0)", 32),
    ("malloc(32) + 1", None),
    ("(char *)(malloc(32) + 1)", None),
    ("((char *)malloc(32)) + 1", None),
    ("malloc(32) - (1)", None),
    ("(unsigned char *)malloc(32) + 1", None),
    ("calloc(8, 4)", 32),
    ("calloc(8, 4) + 1", None),
    ("(unsigned char *)(calloc(8, 4) + 1)", None),
    ("(unsigned char *)calloc(8, 4) + 1", None),
    ("new uint8_t[32]", 32),
    ("new uint8_t[32] + 1", None),
    ("(uint8_t *)new uint8_t[32] + 1", None),
    ("new uint32_t[8]", 32),
    ("new int[4]", None),
    ("new double[2]", None),
    ("new unsigned char[8 + 2]", 10),
    ("new unsigned char[2 * 8]", 16),
    ("new std::uint32_t[4]", 16),
    ("new int[4]()", None),
    ("new int[4]{}", None),
    ("new const unsigned char[16]", 16),
    ("new long[4]", None),
    ("new MyStruct[4]", None),
    ("new int*[4]", None),
    ("new int[4][4]", None),
    ("new int[0]", None),
    ("new int[2000000]", None),
    ('"abcdef" + 2', None),
    ('("abcdef" + 2)', None),
    ('(char *)("abcdef" + 2)', None),
    ('"abcdef"', 6),
    ('("ab" "cd")', 4),
    ("malloc(sizeof(int) * 4)", None),
    ("malloc(2000000)", None),
])
def test_c_pointer_expr_length_rejects_pointer_arithmetic(expr, expected):
    assert languages._c_pointer_expr_length(expr) == expected


@pytest.mark.parametrize("expr, expected", [
    ("new int[4]", "4 * sizeof(int)"),
    ("new double[2]", "2 * sizeof(double)"),
    ("new long[4]", "4 * sizeof(long)"),
    ("new unsigned long long[3]", "3 * sizeof(unsigned long long)"),
    ("new const short[5]", "5 * sizeof(short)"),
    ("new uint32_t[8]", "32"),
    ("new MyStruct[4]", None),
    ("new int*[4]", None),
    ("new int[4][4]", None),
    ("new int[2000000]", None),
    ("malloc(32)", "32"),
])
def test_c_pointer_expr_size_uses_target_compiler_sizeof(expr, expected):
    assert languages._c_pointer_expr_size(expr) == expected


@pytest.mark.parametrize("statement", [
    "++iv;", "--iv;", "iv++;", "iv--;", "iv += 1;", "iv -= 1;", "iv = iv + 1;", "iv = buf + 1;",
    "++\n    iv;", "--\n    iv;", "iv\n    ++;", "iv\n    --;",
    "iv\n    += 1;", "iv\n    -= 1;", "iv\n    =\n    iv + buf;",
])
def test_c_pointer_increment_and_arithmetic_forms_are_inconclusive(tmp_path, statement):
    lines = [
        "unsigned char *encrypt(const char *plain, unsigned char *buf) {",
        '    const char *iv = "abcdef";',
        f"    {statement}",
        "    (void)plain; (void)buf;",
        "    return (unsigned char *)iv;",
        "}",
    ]
    sink_line = lines.index("    return (unsigned char *)iv;") + 1
    source = "\n".join(lines) + "\n"
    src = tmp_path / "src" / "demo.c"
    src.parent.mkdir(parents=True)
    src.write_text(source, encoding="utf-8")
    test = _test("src/demo.c", sink_line, "encrypt", ["iv"], {"plain": "x", "buf": "x"}, "c")
    program = languages.c_program(test, str(tmp_path))
    all_files = "\n".join(program["files"].values())
    assert '__pqr_observe_inconclusive("iv");' in all_files
    assert "__pqr_observe_ptr" not in "\n".join(
        line for line in all_files.splitlines() if '"iv"' in line and "observe_ptr" in line)


def test_c_pointer_prefix_increment_after_declaration_same_line_is_inconclusive(tmp_path):
    source = ("#include <stdlib.h>\n"
              "unsigned char *encrypt(const char *plain) {\n"
              "    unsigned char *iv = (unsigned char *)malloc(8); ++iv;\n"
              "    (void)plain;\n"
              "    return iv;\n"
              "}\n")
    src = tmp_path / "src" / "demo.c"
    src.parent.mkdir(parents=True)
    src.write_text(source, encoding="utf-8")
    test = _test("src/demo.c", 5, "encrypt", ["iv"], {"plain": "x"}, "c")
    program = languages.c_program(test, str(tmp_path))
    all_files = "\n".join(program["files"].values())
    assert '__pqr_observe_inconclusive("iv");' in all_files


def test_c_pointer_offset_init_does_not_hash_source_length(tmp_path):
    _require_toolchain("c")
    source = ("#include <stdlib.h>\n"
              "unsigned char *encrypt(const char *plain) {\n"
              "    unsigned char *iv = (unsigned char *)malloc(32) + 1;\n"
              "    (void)plain;\n"
              "    return iv;\n"
              "}\n")
    src = tmp_path / "src" / "demo.c"
    src.parent.mkdir(parents=True)
    src.write_text(source, encoding="utf-8")
    test = _test("src/demo.c", 5, "encrypt", ["iv"], {"plain": "x"}, "c")
    program = languages.c_program(test, str(tmp_path))
    all_files = "\n".join(program["files"].values())
    assert '__pqr_observe_inconclusive("iv");' in all_files
    result = _run_direct(program, tmp_path / "work")
    assert result["outcome"] == "inconclusive"


def test_c_pointer_multiline_offset_assignment_is_inconclusive(tmp_path):
    _require_toolchain("c")
    lines = [
        "#include <stdlib.h>",
        "unsigned char *encrypt(const char *plain) {",
        "    unsigned char *iv = (unsigned char *)malloc(32)\n        + 1;",
        "    (void)plain;",
        "    return iv;",
        "}",
    ]
    sink_line = 5
    source = "\n".join(lines) + "\n"
    src = tmp_path / "src" / "demo.c"
    src.parent.mkdir(parents=True)
    src.write_text(source, encoding="utf-8")
    test = _test("src/demo.c", sink_line, "encrypt", ["iv"], {"plain": "x"}, "c")
    program = languages.c_program(test, str(tmp_path))
    all_files = "\n".join(program["files"].values())
    assert '__pqr_observe_inconclusive("iv");' in all_files
    result = _run_direct(program, tmp_path / "work")
    assert result["outcome"] == "inconclusive"


def test_c_pointer_multiline_assignment_keeps_known_pointer_size(tmp_path):
    _require_toolchain("c")
    lines = [
        "#include <stdlib.h>",
        "unsigned char *encrypt(const char *plain) {",
        "    unsigned char *iv;",
        "    iv",
        "        = (unsigned char *)malloc(",
        "        8",
        "    );",
        "    for (int i = 0; i < 8; ++i) iv[i] = 0x41;",
        "    (void)plain;",
        "    return iv;",
        "}",
    ]
    sink_line = lines.index("    return iv;") + 1
    source = "\n".join(lines) + "\n"
    src = tmp_path / "src" / "demo.c"
    src.parent.mkdir(parents=True)
    src.write_text(source, encoding="utf-8")
    test = _test("src/demo.c", sink_line, "encrypt", ["iv"], {"plain": "x"}, "c")
    program = languages.c_program(test, str(tmp_path))
    all_files = "\n".join(program["files"].values())
    assert '__pqr_observe_ptr("iv", iv, 8);' in all_files
    result = _run_direct(program, tmp_path / "work")
    assert _probe_outcome(result) == "reproduced"
    expected = _digest(b"A" * 8)
    for call in result["calls"]:
        assert dict(call["observations"])["iv"] == expected


def test_cpp_new_array_observes_bytes_not_element_count(tmp_path):
    _require_toolchain("c++")
    source = ("#include <cstdint>\n"
              "unsigned char *encrypt(const char *plain) {\n"
              "    uint32_t *iv = new uint32_t[8];\n"
              "    for (int i = 0; i < 8; ++i) iv[i] = 0x41424344u;\n"
              "    (void)plain;\n"
              "    return (unsigned char *)iv;\n"
              "}\n")
    src = tmp_path / "src" / "demo.cpp"
    src.parent.mkdir(parents=True)
    src.write_text(source, encoding="utf-8")
    test = _test("src/demo.cpp", 6, "encrypt", ["iv"], {"plain": "x"}, "c++")
    program = languages.cpp_program(test, str(tmp_path))
    all_files = "\n".join(program["files"].values())
    assert '__pqr_observe_ptr("iv", iv, 32);' in all_files
    result = _run_direct(program, tmp_path / "work")
    assert _probe_outcome(result) == "reproduced"
    expected = _digest(b"DCBA" * 8)
    assert _observations(result, 0)["iv"] == expected
    assert _observations(result, 1)["iv"] == expected


def test_cpp_new_array_of_abi_type_uses_target_sizeof(tmp_path):
    _require_toolchain("c++")
    source = ("unsigned char *encrypt(const char *plain) {\n"
              "    int *iv = new int[4];\n"
              "    for (int i = 0; i < 4; ++i) iv[i] = 0x41424344;\n"
              "    (void)plain;\n"
              "    return (unsigned char *)iv;\n"
              "}\n")
    src = tmp_path / "src" / "demo.cpp"
    src.parent.mkdir(parents=True)
    src.write_text(source, encoding="utf-8")
    test = _test("src/demo.cpp", 5, "encrypt", ["iv"], {"plain": "x"}, "c++")
    program = languages.cpp_program(test, str(tmp_path))
    all_files = "\n".join(program["files"].values())
    assert '__pqr_observe_ptr("iv", iv, 4 * sizeof(int));' in all_files
    result = _run_direct(program, tmp_path / "work")
    assert _probe_outcome(result) == "reproduced"
    expected = _digest(struct.pack("=4i", *([0x41424344] * 4)))
    assert _observations(result)["iv"] == expected


def test_cpp_new_array_of_unknown_type_is_inconclusive(tmp_path):
    _require_toolchain("c++")
    source = ("struct Blob { int a; int b; };\n"
              "unsigned char *encrypt(const char *plain) {\n"
              "    Blob *iv = new Blob[2];\n"
              "    iv[0].a = 1;\n"
              "    (void)plain;\n"
              "    return (unsigned char *)iv;\n"
              "}\n")
    src = tmp_path / "src" / "demo.cpp"
    src.parent.mkdir(parents=True)
    src.write_text(source, encoding="utf-8")
    test = _test("src/demo.cpp", 6, "encrypt", ["iv"], {"plain": "x"}, "c++")
    program = languages.cpp_program(test, str(tmp_path))
    all_files = "\n".join(program["files"].values())
    assert '__pqr_observe_inconclusive("iv");' in all_files
    result = _run_direct(program, tmp_path / "work")
    assert result["outcome"] == "inconclusive"


def test_cpp_new_array_with_pointer_arithmetic_is_inconclusive(tmp_path):
    _require_toolchain("c++")
    source = ("#include <cstdint>\n"
              "unsigned char *encrypt(const char *plain) {\n"
              "    uint8_t *iv = new uint8_t[32] + 1;\n"
              "    iv[0] = 1;\n"
              "    (void)plain;\n"
              "    return (unsigned char *)iv;\n"
              "}\n")
    src = tmp_path / "src" / "demo.cpp"
    src.parent.mkdir(parents=True)
    src.write_text(source, encoding="utf-8")
    test = _test("src/demo.cpp", 6, "encrypt", ["iv"], {"plain": "x"}, "c++")
    program = languages.cpp_program(test, str(tmp_path))
    all_files = "\n".join(program["files"].values())
    assert '__pqr_observe_inconclusive("iv");' in all_files
    result = _run_direct(program, tmp_path / "work")
    assert result["outcome"] == "inconclusive"


def test_c_unknown_char_pointer_and_parameter_array_are_inconclusive(tmp_path):
    source = ("int encrypt(const char *plain, char key[]) {\n"
              "    (void)plain;\n"
              "    const char *iv = plain;\n"
              "    (void)iv;\n"
              "    return key[0] + iv[0];\n"
              "}\n")
    src = tmp_path / "src" / "demo.c"
    src.parent.mkdir(parents=True)
    src.write_text(source, encoding="utf-8")
    parameters = {"plain": "x", "key": "x"}
    for name, line in (("key", 5), ("iv", 5)):
        test = _test("src/demo.c", line, "encrypt", [name], parameters, "c")
        monkeypatch = pytest.MonkeyPatch()
        try:
            monkeypatch.setattr(languages, "_check", lambda binary, language: "/usr/bin/" + binary)
            program = languages.c_program(test, str(tmp_path))
        finally:
            monkeypatch.undo()
        all_files = "\n".join(program["files"].values())
        assert f'__pqr_observe_inconclusive("{name}");' in all_files
        assert "__pqr_observe_str" not in all_files


def test_c_pointer_incremented_before_sink_is_inconclusive(tmp_path, monkeypatch):
    source = ("unsigned char *encrypt(const char *plain) {\n"
              '    const char *iv = "abcdef";\n'
              "    iv += 1;\n"
              "    (void)plain;\n"
              "    return (unsigned char *)iv;\n"
              "}\n")
    src = tmp_path / "src" / "demo.c"
    src.parent.mkdir(parents=True)
    src.write_text(source, encoding="utf-8")
    test = _test("src/demo.c", 5, "encrypt", ["iv"], {"plain": "x"}, "c")
    monkeypatch.setattr(languages, "_check", lambda binary, language: "/usr/bin/" + binary)
    program = languages.c_program(test, str(tmp_path))
    all_files = "\n".join(program["files"].values())
    assert '__pqr_observe_inconclusive("iv");' in all_files
    assert "__pqr_observe_str" not in all_files


def test_c_array_parameter_uses_declared_dimension(tmp_path, monkeypatch):
    source = ("unsigned char *encrypt(const char *plain, unsigned char buf[4]) {\n"
              "    (void)plain;\n"
              "    return buf;\n"
              "}\n")
    src = tmp_path / "src" / "demo.c"
    src.parent.mkdir(parents=True)
    src.write_text(source, encoding="utf-8")
    test = _test("src/demo.c", 3, "encrypt", ["buf"], {"plain": "x", "buf": "x"}, "c")
    monkeypatch.setattr(languages, "_check", lambda binary, language: "/usr/bin/" + binary)
    program = languages.c_program(test, str(tmp_path))
    all_files = "\n".join(program["files"].values())
    assert '__pqr_observe_ptr("buf", buf, 4);' in all_files


def test_clear_preserves_strings_and_character_literals():
    text = ('char *url = "http://x/*y*/"; // tail\n'
            "char c = '/'; char q = '\\''; /* block\ncomment */ int x; // end\n")
    cleared = languages._clear(text)
    assert '"http://x/*y*/"' in cleared
    assert "tail" not in cleared
    assert "end" not in cleared
    assert "block" not in cleared
    assert "'/'" in cleared and "'\\''" in cleared
    assert cleared.count("\n") == text.count("\n")
    assert '"a // b"' in languages._clear('const char *s = "a // b"; // gone')
    assert '`a /* b */ c`' in languages._clear("const s = `a /* b */ c`; /* gone */")
    assert '@"a ""//"" b"' in languages._clear('var s = @"a ""//"" b"; // gone')
    assert '"//"' in languages._clear('var s = "//"; // gone')


def test_clear_preserves_cpp_raw_strings():
    text = ('auto a = R"tag(// not comment /* keep */ "x")tag"; // gone\n'
            'auto b = R"(raw "//" text)"; /* gone */ int value = 1;\n'
            'auto c = u8R"d(/* also text */)d"; // gone\n')
    cleared = languages._clear(text)
    assert 'R"tag(// not comment /* keep */ "x")tag"' in cleared
    assert 'R"(raw "//" text)"' in cleared
    assert 'u8R"d(/* also text */)d"' in cleared
    assert "gone" not in cleared
    assert "int value = 1" in cleared
    assert cleared.count("\n") == text.count("\n")


def test_c_number_accepts_only_safe_integer_arithmetic():
    assert languages._c_number("4 * 8") == 32
    assert languages._c_number("0x10 + 2") == 18
    assert languages._c_number("(2 + 2) * 3") == 12
    assert languages._c_number("1 + 2 << 2") == 12
    assert languages._c_number("9 % 4") == 1
    assert languages._c_number("-1 + 2") == 1
    assert languages._c_number("010") == 8
    assert languages._c_number("0") is None
    assert languages._c_number("1 / 0") is None
    assert languages._c_number("1 << 32") is None
    assert languages._c_number("2 ** 10") is None
    assert languages._c_number("__import__('os').system('id')") is None
    assert languages._c_number("abs(-1)") is None
    assert languages._c_number("1 +") is None
    assert languages._c_number("2(3)") is None
    assert languages._c_number("(" * 40 + "1" + ")" * 40) is None
    assert languages._c_number("1" * 200) is None


def test_run_program_without_sandbox_executes_nothing(monkeypatch, tmp_path):
    monkeypatch.setattr(harness, "available", lambda: False)
    marker = tmp_path / "marker"
    run = harness.run_program(
        {"a.txt": "x"}, [{"argv": ["sh", "-c", f"touch {marker}"]}],
        root=tmp_path)
    assert run.isolated is False
    assert run.outcome == "unsupported"
    assert not marker.exists()


def test_evaluate_rejects_results_without_isolation_or_with_failed_exit(tmp_path):
    import hashlib

    (tmp_path / "demo.py").write_text("def encrypt():\n    return 1\n", encoding="utf-8")
    test = _test("demo.py", 2, "encrypt", ["iv"], {}, "python")
    digest = hashlib.sha256(b"x").hexdigest()
    result = {"outcome": "ok", "reached": True, "error": "", "detail": "",
              "calls": [[["iv", digest]], [["iv", digest]]]}
    not_isolated = harness.Run(isolated=False, exit_code=0, result=result)
    assert integration.evaluate(test, not_isolated)["outcome"] == "unsupported"
    failed = harness.Run(isolated=False, exit_code=1, result=result)
    assert integration.evaluate(test, failed)["outcome"] == "error"
    runtime_error = harness.Run(isolated=False, exit_code=0,
                                error="panic: runtime failure")
    assert integration.evaluate(test, runtime_error)["outcome"] == "error"
    timed_out = harness.Run(isolated=False, timed_out=True, exit_code=None,
                            result=result)
    assert integration.evaluate(test, timed_out)["outcome"] == "timeout"


def test_java_zero_argument_call_compiles_and_runs(tmp_path):
    assert languages.toolchain_available("java"), "javac/java not installed"
    source = ("public class Demo {\n"
              "  public static String iv() {\n"
              "    String iv = \"abc\";\n"
              "    return iv;\n"
              "  }\n"
              "}\n")
    (tmp_path / "Demo.java").write_text(source, encoding="utf-8")
    test = _test("Demo.java", 4, "iv", ["iv"], {}, "java")
    program = languages.java_program(test, str(tmp_path))
    result = _run_direct(program, tmp_path / "work")
    assert _probe_outcome(result) == "reproduced"
    assert result["reached"] is True


def test_c_probe_digest_is_sha256(tmp_path):
    import hashlib

    assert languages.toolchain_available("c"), "gcc not installed"
    source = ('unsigned char *f(const char *plain) {\n'
              '  const char iv[] = "abc";\n'
              '  (void)plain;\n'
              '  return (unsigned char *)iv;\n'
              '}\n')
    (tmp_path / "demo.c").write_text(source, encoding="utf-8")
    test = _test("demo.c", 4, "f", ["iv"], {"plain": "x"}, "c")
    program = languages.c_program(test, str(tmp_path))
    result = _run_direct(program, tmp_path / "work")
    assert _probe_outcome(result) == "reproduced"
    assert _observations(result)["iv"] == _digest(b"abc\x00")


def test_program_launcher_resolves_command_from_path(tmp_path):
    import sys

    launcher = tmp_path / "_pqr_launch.py"
    launcher.write_text(harness._LAUNCHER, encoding="utf-8")
    done = subprocess.run(
        [sys.executable, str(launcher), "true"],
        env={"PATH": "/usr/bin:/bin", "PQR_LIMIT_CPU": "5",
             "PQR_LIMIT_MEM": "512", "PQR_LIMIT_FILE": "8",
             "PQR_LIMIT_NPROC": "128"},
        capture_output=True, text=True, timeout=10,
    )
    assert done.returncode == 0, done.stderr


@pytest.mark.parametrize("language", sorted(SOURCES))
def test_missing_toolchain_for_each_language_is_unsupported(monkeypatch, tmp_path, language):
    binary, filename, source, line, function, names, args, builder = SOURCES[language]
    monkeypatch.setattr(languages.shutil, "which", lambda name: None)
    src = tmp_path / filename
    src.write_text(source, encoding="utf-8")
    test = _test(filename, line, function, names, args, language)
    with pytest.raises(languages.ToolchainMissing) as excinfo:
        builder(test, str(tmp_path))
    assert f"unsupported: для языка {language}" in str(excinfo.value)
    assert not languages.toolchain_available(language)


@pytest.mark.parametrize("language", sorted(SOURCES))
def test_broken_toolchain_is_reported_unavailable(monkeypatch, language):
    monkeypatch.setattr(languages.shutil, "which", lambda name: "/usr/bin/" + name)
    monkeypatch.setattr(languages, "_compiler_works", lambda binary, path: False)
    assert not languages.toolchain_available(language)


def test_toolchain_requires_every_component(monkeypatch):
    monkeypatch.setattr(languages.shutil, "which", lambda name: "/usr/bin/" + name)
    monkeypatch.setattr(languages, "_compiler_works",
                        lambda binary, path: binary == "javac")
    assert not languages.toolchain_available("java")
    monkeypatch.setattr(languages, "_compiler_works",
                        lambda binary, path: binary == "csc")
    assert not languages.toolchain_available("csharp")


def test_compiler_probe_compiles_runs_and_cleans_up(tmp_path, monkeypatch):
    import tempfile

    def make(name, body):
        path = tmp_path / name
        path.write_text("#!/bin/sh\n" + body, encoding="utf-8")
        path.chmod(0o755)
        return str(path)

    emit = ('out=""; while [ $# -gt 0 ]; do case "$1" in -o) shift; out="$1";; esac; shift; done; '
            'printf \'#!/bin/sh\\necho %s\\n\' > "$out"; chmod +x "$out"; exit 0\n')
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(scratch))
    good = make("gcc-good", emit % "pqr-ok")
    wrong = make("gcc-wrong", emit % "something-else")
    bad = make("gcc-bad", "exit 1\n")
    assert languages._compiler_works("gcc", good) is True
    assert not list(scratch.iterdir())
    assert languages._compiler_works("gcc", wrong) is False
    assert not list(scratch.iterdir())
    assert languages._compiler_works("gcc", bad) is False
    assert not list(scratch.iterdir())
    assert languages._compiler_works("gcc", str(tmp_path / "missing-gcc")) is False
    monkeypatch.setattr(languages.subprocess, "run",
                        lambda *args, **kwargs: (_ for _ in ()).throw(
                            subprocess.TimeoutExpired(args[0], 10)))
    assert languages._compiler_works("rustc", str(tmp_path / "rustc-hang")) is False
    assert not list(scratch.iterdir())


@pytest.mark.parametrize("language", sorted(SOURCES))
def test_invalid_source_for_each_language_fails_build(tmp_path, language):
    binary, filename, source, line, function, names, args, builder = SOURCES[language]
    src = tmp_path / filename
    src.write_text(source + "\nthis is not valid source !!!\n", encoding="utf-8")
    test = _test(filename, line, function, names, args, language)
    try:
        program = builder(test, str(tmp_path))
    except languages.ToolchainMissing:
        assert not languages.toolchain_available(language)
        _require_toolchain(language)
    workdir = tmp_path / "work"
    workdir.mkdir(parents=True)
    for rel, text in program["files"].items():
        target = workdir / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    env = _direct_env(workdir)
    assert program["commands"]
    failures = []
    for step in program["commands"]:
        done = subprocess.run(step["argv"], cwd=workdir, env=env,
                              capture_output=True, text=True, timeout=90)
        if done.returncode != 0:
            failures.append(done)
            break
    assert failures, "invalid source unexpectedly built and ran"


def test_java_program_raises_memory_and_sandbox_binds_usr_share(monkeypatch, tmp_path):
    assert Path("/usr/share") in harness._runspace_binds()
    monkeypatch.setattr(languages.shutil, "which",
                        lambda name: f"/usr/bin/{name}" if name in ("javac", "go") else None)
    monkeypatch.setattr(languages, "_compiler_works", lambda binary, path: True)
    source = ("public class Demo {\n"
              "  public static byte[] Encrypt(byte[] plain) {\n"
              "    byte[] iv = new byte[]{1,2,3};\n"
              "    return iv;\n"
              "  }\n"
              "}\n")
    (tmp_path / "Demo.java").write_text(source, encoding="utf-8")
    test = _test("Demo.java", 4, "Encrypt", ["iv"], {"plain": "x"}, "java")
    program = languages.java_program(test, str(tmp_path))
    assert [command["memory_mb"] for command in program["commands"]] == [4096, 4096]
    assert "-J-Xmx256m" in program["commands"][0]["argv"]
    assert "-Xmx256m" in program["commands"][1]["argv"]
    (tmp_path / "demo.go").write_text(
        "package demo\n"
        "func Encrypt(plain []byte) []byte {\n"
        '    iv := []byte("1234567890123456")\n'
        "    return append(iv, plain...)\n"
        "}\n", encoding="utf-8")
    go_test = _test("demo.go", 4, "Encrypt", ["iv"], {"plain": "x"}, "go")
    go_program = languages.go_program(go_test, str(tmp_path))
    assert [command["memory_mb"] for command in go_program["commands"]] == [4096, 4096]


def test_typescript_params_handle_annotations_optional_and_defaults():
    lines = [
        "export function encrypt(data: string, key: Buffer,"
        " rounds: number = 3, optional?: number,"
        " cb: (x: number) => void): string {\n",
        "  return data;\n",
        "}\n",
    ]
    assert languages._ts_params(lines, "encrypt", 3) == [
        "data", "key", "rounds", "optional", "cb"]


def test_kotlin_params_handle_nullable_defaults_vararg_and_annotations():
    lines = [
        "fun encrypt(@Suppress(\"UNUSED\") data: ByteArray, key: String?,"
        " mode: String = \"GCM\", vararg extra: Byte): ByteArray {\n",
        "    return data\n",
        "}\n",
    ]
    assert languages._kotlin_params(lines, "encrypt", 3) == [
        ("data", "ByteArray"), ("key", "String?"),
        ("mode", "String"), ("extra", "Byte")]


def test_kotlin_literal_maps_arrays_and_rejects_unknown_types():
    assert languages._kotlin_literal("String?") == "null"
    assert languages._kotlin_literal("ShortArray") == "shortArrayOf(1, 2, 3)"
    assert languages._kotlin_literal("DoubleArray") == "doubleArrayOf(0.0)"
    assert languages._kotlin_literal("javax.crypto.Cipher") is None
    assert languages._kotlin_literal("Cipher?") is None
    assert languages._kotlin_literal("Mode", {"Mode"}) == "Mode.values()[0]"


TS_RUNTIME_ERROR = (
    "demo.ts",
    "function encrypt(plain: string): string {\n"
    '  if (plain) { throw new Error("boom"); }\n'
    '  const iv: string = "1234567890123456";\n'
    "  return iv + plain;\n"
    "}\n",
    4, "encrypt", {"plain": "x"}, languages.typescript_program,
)

KT_RUNTIME_ERROR = (
    "demo.kt",
    "fun encrypt(plain: ByteArray): ByteArray {\n"
    '    if (plain.isNotEmpty()) throw IllegalStateException("boom")\n'
    "    val iv = byteArrayOf(1, 2, 3)\n"
    "    return iv\n"
    "}\n",
    4, "encrypt", {"plain": "x"}, languages.kotlin_program,
)


@pytest.mark.parametrize("spec", [TS_RUNTIME_ERROR, KT_RUNTIME_ERROR],
                         ids=["typescript", "kotlin"])
def test_typescript_and_kotlin_runtime_error_is_error_not_confirmed(
        tmp_path, spec):
    filename, source, line, function, args, builder = spec
    language = "typescript" if filename.endswith(".ts") else "kotlin"
    _require_toolchain(language)
    src = tmp_path / "src" / filename
    src.parent.mkdir(parents=True)
    src.write_text(source, encoding="utf-8")
    test = _test(f"src/{filename}", line, function, ["iv"], args, language)
    program = builder(test, str(tmp_path))
    result = _run_direct(program, tmp_path / "work")
    assert result["outcome"] == "error"
    assert "boom" in result["detail"]
    run = harness.Run(isolated=True, sandbox=harness.SANDBOX, exit_code=0,
                      result=result)
    record = integration.evaluate(test, run)
    assert record["outcome"] == "error"
    assert record["status"] != "confirmed"


@pytest.mark.parametrize("language", ["typescript", "kotlin"])
def test_typescript_and_kotlin_compile_error_never_confirms(tmp_path, language):
    test = _test("demo.ts" if language == "typescript" else "demo.kt",
                 1, "encrypt", ["iv"], {"plain": "x"}, language)
    run = harness.Run(isolated=True, sandbox=harness.SANDBOX, exit_code=1,
                      error="error: compilation failed")
    record = integration.evaluate(test, run)
    assert record["outcome"] == "error"
    assert record["status"] != "confirmed"


@pytest.mark.parametrize("spec", [
    ("demo.ts",
     "function encrypt(plain: string): string {\n"
     '  const iv: string = "1234567890123456";\n'
     "  const end = Date.now() + 10000;\n"
     "  while (Date.now() < end) {}\n"
     "  return iv + plain;\n"
     "}\n", 5, "encrypt", {"plain": "x"}, languages.typescript_program,
     "typescript"),
    ("demo.kt",
     "fun encrypt(plain: ByteArray): ByteArray {\n"
     "    val iv = byteArrayOf(1, 2, 3)\n"
     "    val end = System.currentTimeMillis() + 10000\n"
     "    while (System.currentTimeMillis() < end) {}\n"
     "    return iv\n"
     "}\n", 5, "encrypt", {"plain": "x"}, languages.kotlin_program,
     "kotlin"),
], ids=["typescript", "kotlin"])
def test_typescript_and_kotlin_timeout_is_not_confirmed(tmp_path, spec):
    filename, source, line, function, args, builder, language = spec
    _require_sandbox()
    _require_toolchain(language)
    src = tmp_path / "src" / filename
    src.parent.mkdir(parents=True)
    src.write_text(source, encoding="utf-8")
    test = _test(f"src/{filename}", line, function, ["iv"], args, language)
    program = builder(test, str(tmp_path))
    run = harness.run_program(program["files"], program["commands"],
                              root=tmp_path,
                              limits=harness.Limits(timeout=2))
    assert run.isolated is True
    assert run.timed_out is True
    assert run.outcome == "timeout"
    provenance = run.provenance()
    assert provenance["isolated"] is True
    assert provenance["timed_out"] is True
    assert harness.verify_provenance(provenance) == \
        "provenance records a timed-out probe"
    record = integration.evaluate(test, run)
    assert record["outcome"] == "timeout"
    assert record["status"] != "confirmed"


@pytest.mark.parametrize("spec", [TS_RUNTIME_ERROR, KT_RUNTIME_ERROR],
                         ids=["typescript", "kotlin"])
def test_typescript_and_kotlin_probe_runs_isolated_with_provenance(
        tmp_path, spec):
    filename, source, line, function, args, builder = spec
    language = "typescript" if filename.endswith(".ts") else "kotlin"
    _require_sandbox()
    _require_toolchain(language)
    src = tmp_path / "src" / filename
    src.parent.mkdir(parents=True)
    src.write_text(source, encoding="utf-8")
    test = _test(f"src/{filename}", line, function, ["iv"], args, language)
    program = builder(test, str(tmp_path))
    run = harness.run_program(program["files"], program["commands"],
                              root=tmp_path,
                              limits=harness.Limits(timeout=60))
    assert run.isolated is True
    assert run.sandbox == harness.SANDBOX
    prov = run.provenance()
    assert prov["network"] == "blocked"
    assert harness.verify_provenance(prov) == ""
    record = integration.evaluate(test, run)
    assert record["outcome"] == "error"
    assert record["status"] != "confirmed"


def test_language_toolchain_lookup_ignores_unbound_binary(tmp_path, monkeypatch):
    home_bin = tmp_path / "home" / ".cargo" / "bin"
    home_bin.mkdir(parents=True)
    binary = home_bin / "rustc"
    binary.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    binary.chmod(0o755)
    monkeypatch.setenv("PATH", f"{home_bin}:/usr/bin")
    assert languages._which("pqr-unbound-tool") is None
    found = languages._which("rustc")
    assert found is None or str(home_bin) not in found
