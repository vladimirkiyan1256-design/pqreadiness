import json
import shutil
import subprocess
from pathlib import Path

import pytest

from pqreadiness import harness
from pqreadiness.xmodule import integration, languages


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
        "    byte[] iv = new byte[]{1,2,3,4,5,6,7,8};\n"
        "    return iv;\n"
        "  }\n"
        "}\n", 5, "encrypt", ["iv"], {"plain": "x"}, languages.java_program),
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
}


def _test(file, line, function, names, args, language):
    return integration.Test(
        id="t1", kind="nonce-constant", claim="defect", hypothesis="nonce-constant",
        file=file, line=line, function=function, language=language,
        names=names, args=args)


def _run_direct(program, workdir):
    """Test-only: build and run generated files without the OS sandbox."""
    workdir.mkdir(parents=True, exist_ok=True)
    for rel, text in program["files"].items():
        target = workdir / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    env = {
        "PATH": "/usr/local/go/bin:/opt/java/jdk/bin:/opt/cargo/bin:"
                "/usr/local/bin:/usr/bin:/bin",
        "HOME": str(workdir),
        "PQR_TEST_RESULT": str(workdir / "result.json"),
        "GO111MODULE": "off", "GOCACHE": str(workdir / ".gocache"),
        "GOPATH": str(workdir / ".gopath"), "GOROOT": "/usr/local/go",
        "JAVA_HOME": "/opt/java/jdk",
        "RUSTUP_HOME": "/opt/rustup", "CARGO_HOME": "/opt/cargo",
    }
    for step in program["commands"]:
        done = subprocess.run(step["argv"], cwd=workdir, env=env,
                              capture_output=True, text=True, timeout=90)
        assert done.returncode == 0, done.stderr
    return json.loads((workdir / "result.json").read_text(encoding="utf-8"))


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
        assert not shutil.which(binary)
        return
    result = _run_direct(program, tmp_path / "work")
    assert result["outcome"] == "ok"
    assert result["reached"] is True
    assert result["calls"][0] == result["calls"][1]
    assert "1234567890123456" not in json.dumps(result)

    run = harness.Run(isolated=True, sandbox=harness.SANDBOX, exit_code=0,
                      result=result, seconds=0.1)
    record = integration.evaluate(test, run)
    assert record["outcome"] == "reproduced"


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
        assert not shutil.which("node")
        return
    result = _run_direct(program, tmp_path / "work")
    assert result["outcome"] == "ok"
    assert result["calls"][0] != result["calls"][1]
    record = integration.evaluate(test, harness.Run(
        isolated=True, sandbox=harness.SANDBOX, exit_code=0, result=result))
    assert record["outcome"] == "not-reproduced"


def test_missing_toolchain_is_unsupported(monkeypatch, tmp_path):
    monkeypatch.setattr(languages.shutil, "which", lambda name: None)
    (tmp_path / "demo.go").write_text("package main\nfunc f() {}\n", encoding="utf-8")
    test = _test("demo.go", 2, "f", ["iv"], {}, "go")
    with pytest.raises(languages.ToolchainMissing) as excinfo:
        languages.go_program(test, str(tmp_path))
    assert "unsupported: для языка go" in str(excinfo.value)


def test_csharp_probe_shape(monkeypatch, tmp_path):
    monkeypatch.setattr(languages.shutil, "which", lambda name: "/usr/bin/" + name)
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
    isolated = harness.Run(isolated=True, sandbox=harness.SANDBOX, exit_code=0,
                           result=result)
    assert integration.evaluate(test, isolated)["outcome"] == "reproduced"
    not_isolated = harness.Run(isolated=False, exit_code=0, result=result)
    assert integration.evaluate(test, not_isolated)["outcome"] == "unsupported"
    failed = harness.Run(isolated=True, sandbox=harness.SANDBOX, exit_code=1,
                         result=result)
    assert integration.evaluate(test, failed)["outcome"] == "error"
    runtime_error = harness.Run(isolated=True, sandbox=harness.SANDBOX,
                                exit_code=0, error="panic: runtime failure")
    assert integration.evaluate(test, runtime_error)["outcome"] == "error"
    timed_out = harness.Run(isolated=True, sandbox=harness.SANDBOX,
                            timed_out=True, exit_code=None, result=result)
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
    assert result["outcome"] == "ok"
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
    assert result["calls"][0][0][1] == hashlib.sha256(b"abc\x00").hexdigest()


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
def test_invalid_source_for_each_language_fails_build(tmp_path, language):
    binary, filename, source, line, function, names, args, builder = SOURCES[language]
    src = tmp_path / filename
    src.write_text(source + "\nthis is not valid source !!!\n", encoding="utf-8")
    test = _test(filename, line, function, names, args, language)
    try:
        program = builder(test, str(tmp_path))
    except languages.ToolchainMissing:
        assert not shutil.which(binary)
        return
    workdir = tmp_path / "work"
    workdir.mkdir(parents=True)
    for rel, text in program["files"].items():
        target = workdir / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    env = {
        "PATH": "/usr/local/go/bin:/opt/java/jdk/bin:/opt/cargo/bin:"
                "/usr/local/bin:/usr/bin:/bin",
        "HOME": str(workdir),
        "GO111MODULE": "off", "GOCACHE": str(workdir / ".gocache"),
        "GOPATH": str(workdir / ".gopath"), "GOROOT": "/usr/local/go",
        "JAVA_HOME": "/opt/java/jdk",
        "RUSTUP_HOME": "/opt/rustup", "CARGO_HOME": "/opt/cargo",
    }
    assert program["commands"]
    failures = []
    for step in program["commands"]:
        done = subprocess.run(step["argv"], cwd=workdir, env=env,
                              capture_output=True, text=True, timeout=90)
        if done.returncode != 0:
            failures.append(done)
            break
    assert failures, "invalid source unexpectedly built and ran"
