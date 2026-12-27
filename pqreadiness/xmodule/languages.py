"""Generated tests for compiled and JIT languages (master specification §6.3–§6.4, §7.5).

Each language gets the same treatment as the Python probe: a copy of the
target file is instrumented on the sink line, a small driver calls the target
function twice with synthesised arguments and records SHA-256 digests of the
tracked variables (never the values themselves).  The generated program is
built and run inside the §6.4 bubblewrap sandbox through
``harness.run_program`` — nothing runs on the host.

Observation digests are SHA-256 (64 hex chars) over a domain-separated language
value representation (Go ``%#v``, Java ``String.valueOf``/``Arrays``, Kotlin
``toString``/``java.util.Arrays``, C# ``Convert.ToString`` with recursive
arrays, JS ``JSON.stringify`` with ``String`` fallback, Rust ``{:?}``, raw bytes
for C/C++). Java and Kotlin record each observation name in a per-call set,
cleared in ``reset()``, before rendering or hashing its value: a repeated name,
including one whose first render threw, is omitted from observations and
recorded in the call's ``observation_errors`` map as ``duplicate-observation``.
A render failure or changed value cannot hide the duplicate or cause a later
value to be accepted as the observation.  A render/``toString`` ``Exception``
or a catchable digest-operation failure in Java and Kotlin is reported there
as ``unhashable`` (never as an observation value) and does not propagate into
the target; C/C++ also do when hashing or buffer allocation fails.  The JVM
error contract is exact: only the fatal families propagate — subclasses of
``VirtualMachineError``, ``ThreadDeath`` and ``LinkageError``, matched by
``instanceof``/``is`` in ``rethrowFatal``, so all their subclasses
(``StackOverflowError``, ``OutOfMemoryError``, ``NoClassDefFoundError``, …)
leave ``observe`` and the JVM driver.  Every other ``Throwable``,
including non-``Exception`` ``Error``s such as ``AssertionError`` or
``IOError``, does not propagate: the driver's ``catch (Throwable)`` around
the target invocation records it as a probe error (``__PqrProbe.error``).
Consequences: a JVM fatal error can never lead to ``outcome == "ok"``
(``write()`` never runs, the process exits non-zero with no payload, and the
supervisor records a probe execution error — abnormal termination, distinct
from a returned result); an ordinary render/``toString`` failure is an
observation-level ``unhashable``, not an execution failure of the probe; and
any probe error recorded after an observation makes the outcome ``error``
and withdraws the whole probe (its previous observations are untrusted).
``unhashable`` is an observation failure, not an observed value: ``evidence.assess``
rejects it as an observation value and treats an ``observation_errors`` entry for
a mandatory observation as ``insufficient`` (inconclusive), never as a violation
or a held property.  Property
probes emit typed observations under protocol ``pqreadiness-probe/2`` with inputs,
target, property and per-call observations; the verification engine evaluates the
property and derives ``reproduced``/``not-reproduced`` from them, so the probe's own
outcome text is never trusted.  Worker observations are untrusted testimony: the
probe-level verdict is exposed only as the advisory ``observations_verdict``, and
the record outcome stays ``inconclusive`` unless a trusted oracle verifies the
provenance.  Digest collisions are computationally infeasible
under normal assumptions about SHA-256; the digest avoids including raw observed
values in reports, but it does not guarantee that low-entropy values cannot be inferred.

Arguments are zero-like values typed from the target function's own signature.
A signature or type the generator cannot understand makes the program fail to
build and the test reports ``error``, never a finding — the same contract as
the Python synthesizer.  Only single-file functions can be reached: a target
that cannot compile alone reports the compiler error, not a negative result.

When the language's toolchain is missing, the runner reports ``unsupported``
with the missing compiler's name.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from .. import harness
from ..verification import evidence as probe_evidence

CALLS = 2


def _engine_generated(builder):
    return probe_evidence._trusted_program_result(builder)


class ToolchainMissing(RuntimeError):
    """The language's compiler/interpreter is not installed on this host."""


class TargetUnresolved(RuntimeError):
    """The target type cannot be identified uniquely from the source."""


def _target_lines(root: str, test: Any) -> list[str]:
    path = f"{str(root).rstrip('/')}/{test.file}"
    with open(path, encoding="utf-8", errors="replace") as handle:
        return handle.readlines()


def _insert_before_sink(lines: list[str], line: int, statement: str) -> list[str]:
    index = max(0, min(len(lines), int(line) - 1))
    original = lines[index] if index < len(lines) else ""
    indent = original[: len(original) - len(original.lstrip())]
    return lines[:index] + [indent + statement + "\n"] + lines[index:]


def _instrument(lines: list[str], line: int, names: list[str], render) -> list[str]:
    patched = list(lines)
    for name in names:
        patched = _insert_before_sink(patched, line, render(name))
    return patched


def _signature(lines: list[str], function: str, before: int) -> tuple[str, str] | None:
    """Return (text before the parameter list, parameter text) of the target."""
    pattern = re.compile(r"\b" + re.escape(function) + r"\s*(?:<[^<>()]*>)?\s*\(")
    for index in range(max(0, before - 1), -1, -1):
        match = pattern.search(lines[index])
        if not match:
            continue
        text = "".join(lines[index:before])
        start = text.find("(", match.start())
        if start < 0:
            continue
        depth = 0
        for offset in range(start, len(text)):
            char = text[offset]
            if char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
                if depth == 0:
                    return text[match.start():start], text[start + 1:offset]
        return None
    return None


def _split_params(text: str) -> list[str]:
    parts: list[str] = []
    depth = 0
    current: list[str] = []
    for char in text:
        if char in "(<[{":
            depth += 1
        elif char in ")>]}":
            depth -= 1
        if char == "," and depth == 0:
            parts.append("".join(current))
            current = []
        else:
            current.append(char)
    if "".join(current).strip():
        parts.append("".join(current))
    return [part.strip() for part in parts if part.strip()]


_RAW_STRING = re.compile(r'(?:[bB]?[rR]|[rR][bB]?)(#+)"|(?:[bB]?[rR]|[rR][bB]?)"')
_CPP_RAW_STRING = re.compile(r'(?:u8|[uUL])?R"([^\s()\\]{0,16})\(')


def _clear(text: str) -> str:
    """Remove // and /* */ comments without touching string or char literals.

    The scanner understands backslash escapes, Python triple quotes, JS
    template literals, C# verbatim strings and Rust raw strings.  It is a
    lexical pass, not a full parser: heredocs and preprocessor macros that
    synthesize quotes are not modelled.
    """
    out: list[str] = []
    index = 0
    length = len(text)
    while index < length:
        char = text[index]
        if char in ('"', "'"):
            if text.startswith(char * 3, index):
                end = text.find(char * 3, index + 3)
                end = length if end < 0 else end + 3
                while end - 3 > index and text[end - 4] == "\\" and \
                        text.count("\\", index, end - 3) % 2 == 1:
                    found = text.find(char * 3, end)
                    end = length if found < 0 else found + 3
                out.append(text[index:end])
                index = end
                continue
            quote = char
            out.append(char)
            index += 1
            while index < length:
                current = text[index]
                if current == "\\" and index + 1 < length:
                    out.append(text[index:index + 2])
                    index += 2
                    continue
                out.append(current)
                index += 1
                if current == quote or current in "\r\n":
                    break
            continue
        if char == "`":
            out.append(char)
            index += 1
            while index < length:
                current = text[index]
                if current == "\\" and index + 1 < length:
                    out.append(text[index:index + 2])
                    index += 2
                    continue
                out.append(current)
                index += 1
                if current == "`":
                    break
            continue
        if char == "@" and text.startswith('"', index + 1):
            out.append('@"')
            index += 2
            while index < length:
                current = text[index]
                out.append(current)
                index += 1
                if current == '"':
                    if index < length and text[index] == '"':
                        out.append('"')
                        index += 1
                        continue
                    break
            continue
        if char in "uULR" and (index == 0 or not (text[index - 1].isalnum() or text[index - 1] == "_")):
            match = _CPP_RAW_STRING.match(text, index)
            if match:
                delimiter = match.group(1)
                closing = ")" + delimiter + '"'
                end = text.find(closing, match.end())
                end = length if end < 0 else end + len(closing)
                out.append(text[index:end])
                index = end
                continue
        if char in "rRbB" and (index == 0 or not (text[index - 1].isalnum() or text[index - 1] == "_")):
            match = _RAW_STRING.match(text, index)
            if match:
                marker = match.group(0)
                hashes = match.group(1) or ""
                closing = '"' + hashes
                end = text.find(closing, match.end())
                end = length if end < 0 else end + len(closing)
                out.append(text[index:end])
                index = end
                continue
        if char == "/" and index + 1 < length and text[index + 1] == "/":
            index += 2
            while index < length and text[index] not in "\r\n":
                index += 1
            continue
        if char == "/" and index + 1 < length and text[index + 1] == "*":
            end = text.find("*/", index + 2)
            end = length if end < 0 else end + 2
            out.append("\n" * text.count("\n", index, end))
            index = end
            continue
        out.append(char)
        index += 1
    return "".join(out)


TOOLCHAINS = {
    "python": (),
    "go": ("go",),
    "java": ("javac", "java"),
    "javascript": ("node",),
    "rust": ("rustc",),
    "c": ("gcc",),
    "c++": ("g++",),
    "csharp": ("mono",),
    "typescript": ("node", "tsc"),
    "kotlin": ("kotlinc", "java"),
}

_SMOKE_TIMEOUT = 30
_SMOKE_MARKER = "pqr-ok"
_SMOKE_C = (
    '#include <stdio.h>\n'
    'int main(void) { puts("pqr-ok"); return 0; }\n'
)
_SMOKE_GO = (
    'package main\n'
    'import "fmt"\n'
    'func main() { fmt.Println("pqr-ok") }\n'
)
_SMOKE_RUST = 'fn main() { println!("pqr-ok"); }\n'
_SMOKE_JS = 'console.log("pqr-ok");\n'
_SMOKE_TS = 'const smoke: string = "pqr-ok";\nconsole.log(smoke);\n'
_SMOKE_KT = 'fun main() { println("pqr-ok") }\n'
_SMOKE_JAVA = (
    'public class Smoke {\n'
    '    public static void main(String[] args) { System.out.println("pqr-ok"); }\n'
    '}\n'
)
_SMOKE_CS = (
    'public class Smoke {\n'
    '    public static void Main() { System.Console.WriteLine("pqr-ok"); }\n'
    '}\n'
)
CSHARP_COMPILERS = ("csc", "mcs", "mono-csc")
_TOOLCHAIN_SMOKE: dict[tuple[str, str], bool] = {}


def _which(name: str) -> str | None:
    """Resolve a toolchain binary only in directories the sandbox binds read-only."""
    return harness.sandbox_which(name)


def _run_smoke(binary: str, path: str) -> bool:
    """Compile and run a minimal program; only a matching run proves the toolchain works."""
    with tempfile.TemporaryDirectory(prefix="pqr-toolchain-") as directory:
        folder = Path(directory)
        env = dict(os.environ)
        env.update({
            "GO111MODULE": "off",
            "GOCACHE": str(folder / "gocache"),
            "GOPATH": str(folder / "gopath"),
        })

        def execute(argv: list[str]) -> subprocess.CompletedProcess | None:
            try:
                return subprocess.run(argv, cwd=str(folder), env=env,
                                      capture_output=True, text=True,
                                      timeout=_SMOKE_TIMEOUT)
            except (OSError, subprocess.SubprocessError, ValueError):
                return None

        def passed(done: subprocess.CompletedProcess | None) -> bool:
            return (done is not None and done.returncode == 0
                    and _SMOKE_MARKER in (done.stdout or ""))

        if binary in ("gcc", "g++"):
            source = folder / "smoke.c"
            source.write_text(_SMOKE_C, encoding="utf-8")
            output = folder / "smoke"
            build = execute([path, "-w", "-o", str(output), str(source)])
            if build is None or build.returncode != 0 or not output.is_file():
                return False
            return passed(execute([str(output)]))
        if binary == "go":
            source = folder / "main.go"
            source.write_text(_SMOKE_GO, encoding="utf-8")
            output = folder / "smoke"
            build = execute([path, "build", "-o", str(output), str(source)])
            if build is None or build.returncode != 0 or not output.is_file():
                return False
            return passed(execute([str(output)]))
        if binary == "rustc":
            source = folder / "main.rs"
            source.write_text(_SMOKE_RUST, encoding="utf-8")
            output = folder / "smoke"
            build = execute([path, "-o", str(output), str(source)])
            if build is None or build.returncode != 0 or not output.is_file():
                return False
            return passed(execute([str(output)]))
        if binary == "node":
            source = folder / "smoke.js"
            source.write_text(_SMOKE_JS, encoding="utf-8")
            return passed(execute([path, str(source)]))
        if binary == "tsc":
            node = _which("node")
            if not node:
                return False
            source = folder / "Smoke.ts"
            source.write_text(_SMOKE_TS, encoding="utf-8")
            build = execute([path, "--target", "ES2020", "--module", "commonjs",
                             "--skipLibCheck", "--outDir", str(folder / "out"),
                             str(source)])
            emitted = folder / "out" / "Smoke.js"
            if build is None or build.returncode != 0 or not emitted.is_file():
                return False
            return passed(execute([node, str(emitted)]))
        if binary == "kotlinc":
            java = _which("java")
            if not java:
                return False
            source = folder / "Smoke.kt"
            source.write_text(_SMOKE_KT, encoding="utf-8")
            output = folder / "Smoke.jar"
            build = execute([path, str(source), "-include-runtime", "-d", str(output)])
            if build is None or build.returncode != 0 or not output.is_file():
                return False
            return passed(execute([java, "-jar", str(output)]))
        if binary == "javac":
            source = folder / "Smoke.java"
            source.write_text(_SMOKE_JAVA, encoding="utf-8")
            build = execute([path, "-d", str(folder), str(source)])
            return (build is not None and build.returncode == 0
                    and (folder / "Smoke.class").is_file())
        if binary == "java":
            javac = _which("javac")
            if not javac:
                return False
            source = folder / "Smoke.java"
            source.write_text(_SMOKE_JAVA, encoding="utf-8")
            build = execute([javac, "-d", str(folder), str(source)])
            if build is None or build.returncode != 0:
                return False
            return passed(execute([path, "-cp", str(folder), "Smoke"]))
        if binary in CSHARP_COMPILERS:
            source = folder / "Smoke.cs"
            source.write_text(_SMOKE_CS, encoding="utf-8")
            output = folder / "Smoke.exe"
            build = execute([path, f"-out:{output}", str(source)])
            return (build is not None and build.returncode == 0
                    and output.is_file())
        if binary == "mono":
            compiler = next((found for name in CSHARP_COMPILERS
                             if (found := _which(name))), None)
            if not compiler:
                return False
            source = folder / "Smoke.cs"
            source.write_text(_SMOKE_CS, encoding="utf-8")
            output = folder / "Smoke.exe"
            build = execute([compiler, f"-out:{output}", str(source)])
            if build is None or build.returncode != 0 or not output.is_file():
                return False
            return passed(execute([path, str(output)]))
    return False


def _compiler_works(binary: str, path: str) -> bool:
    """True when the binary compiles and runs a minimal program with the expected output."""
    key = (binary, path)
    if key not in _TOOLCHAIN_SMOKE:
        _TOOLCHAIN_SMOKE[key] = _run_smoke(binary, path)
    return _TOOLCHAIN_SMOKE[key]


def _csharp_compiler() -> str | None:
    for name in CSHARP_COMPILERS:
        path = _which(name)
        if path and _compiler_works(name, path):
            return name
    return None


def toolchain_available(language: str) -> bool:
    """True when every binary the language runner invokes actually runs."""
    required = TOOLCHAINS.get(language)
    if required is None:
        return False
    for binary in required:
        path = _which(binary)
        if not path or not _compiler_works(binary, path):
            return False
    if language == "csharp":
        return _csharp_compiler() is not None
    return True


def _check(binary: str, language: str) -> str:
    found = _which(binary)
    if not found:
        raise ToolchainMissing(f"unsupported: для языка {language} нет компилятора {binary}")
    if not _compiler_works(binary, found):
        raise ToolchainMissing(
            f"unsupported: для языка {language} компилятор {binary} не работает")
    return found


def _quote(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _probe_property(test: Any) -> tuple[str, str]:
    """Property id and observed variable a probe must report as evidence.

    Reachability probes keep the plain reached/not-reached payload; only
    property checks go through the structured evidence protocol.
    """
    if getattr(test, "kind", "") in ("nonce-constant", "nonce-uniqueness"):
        names = list(getattr(test, "names", ()) or ())
        return "nonce-uniqueness", (names[0] if names else "")
    return "", ""


# --------------------------------------------------------------------- Go ----

def _go_params(lines: list[str], function: str, before: int) -> list[tuple[str, str]]:
    found = _signature(lines, function, before)
    if found is None:
        return []
    pending: list[str] = []
    params: list[tuple[str, str]] = []
    for part in _split_params(_clear(found[1])):
        tokens = part.split()
        if len(tokens) == 1 and re.fullmatch(r"[A-Za-z_]\w*", tokens[0]):
            pending.append(tokens[0])
            continue
        if len(tokens) >= 2:
            if pending:
                kind = " ".join(tokens[1:]) if len(tokens) > 2 else tokens[-1]
                for name in pending:
                    params.append((name, kind))
                pending = []
                if len(tokens) >= 2 and re.fullmatch(r"[A-Za-z_]\w*", tokens[0]):
                    params.append((tokens[0], kind))
                continue
            name = tokens[0]
            kind = " ".join(tokens[1:])
            if re.fullmatch(r"[A-Za-z_]\w*", name):
                params.append((name, kind))
    for name in pending:
        params.append((name, ""))
    return params


def _go_literal(kind: str) -> str:
    kind = kind.strip()
    if kind == "string":
        return '"pqreadiness"'
    if kind in ("[]byte", "[]uint8"):
        return '[]byte("pqreadiness")'
    if kind == "bool":
        return "false"
    if re.fullmatch(r"(u?int|u?int(8|16|32|64)|float(32|64)|byte|rune|uintptr)", kind):
        return "1"
    if not kind:
        return "nil"
    return f"*new({kind})"


_GO_HELPER = """package main

import (
\t"crypto/sha256"
\t"encoding/hex"
\t"encoding/json"
\t"fmt"
\t"os"
\t"syscall"
)

var __pqrCalls [][][2]string
var __pqrCurrent [][2]string
var __pqrReached bool
var __pqrError string
var __pqrPropertyID = __PQR_PROPERTY_ID__
var __pqrPropertyVariable = __PQR_PROPERTY_VARIABLE__
var __pqrTarget = __PQR_TARGET_NAME__

type __pqrCall struct {
\tInputs       map[string]interface{} `json:"inputs"`
\tObservations map[string]string      `json:"observations"`
}

// __pqrSha256 domain-separates probe observation digests from any other hash.
func __pqrSha256(text string) string {
\treturn __pqrDigest("pqreadiness-probe/observe/v1\\x00" + text)
}

func __pqrDigest(text string) string {
\tsum := sha256.Sum256([]byte(text))
\treturn hex.EncodeToString(sum[:])
}

func __pqrObserve(name string, value interface{}) {
\t__pqrReached = true
\tpair := [2]string{name, __pqrSha256(fmt.Sprintf("%#v", value))}
\tfor _, item := range __pqrCurrent {
\t\tif item == pair {
\t\t\treturn
\t\t}
\t}
\t__pqrCurrent = append(__pqrCurrent, pair)
}

func __pqrInvoke() {
\tdefer func() {
\t\tif recovered := recover(); recovered != nil {
\t\t\t__pqrError = fmt.Sprint("panic: ", recovered)
\t\t\t__pqrCalls = append(__pqrCalls, __pqrCurrent)
\t\t}
\t}()
\tTARGET_FUNCTION(CALL_ARGS)
\t__pqrCalls = append(__pqrCalls, __pqrCurrent)
}

func init() {
\tsyscall.CloseOnExec(3)
\tfor i := 0; i < CALL_COUNT; i++ {
\t\t__pqrCurrent = nil
\t\t__pqrInvoke()
\t}
\toutcome := "ok"
\tdetail := ""
\tif !__pqrReached && __pqrError != "" {
\t\toutcome = "error"
\t\tdetail = __pqrError
\t} else if !__pqrReached {
\t\toutcome = "not-reached"
\t}
\tstructured := make([]__pqrCall, 0, len(__pqrCalls))
\tfor i, call := range __pqrCalls {
\t\tobs := map[string]string{}
\t\tfor _, pair := range call {
\t\t\tobs[pair[0]] = pair[1]
\t\t}
\t\tstructured = append(structured, __pqrCall{
\t\t\tInputs: map[string]interface{}{"call": i}, Observations: obs})
\t}
\tpayload := map[string]interface{}{
\t\t"outcome": outcome, "detail": detail, "reached": __pqrReached,
\t\t"calls": structured, "error": __pqrError,
\t}
\tif __pqrPropertyID != "" && outcome == "ok" {
\t\tpayload["outcome"] = "evidence"
\t\tpayload["protocol"] = "pqreadiness-probe/2"
\t\tpayload["test_version"] = "1"
\t\tpayload["property"] = map[string]interface{}{
\t\t\t"id": __pqrPropertyID, "variable": __pqrPropertyVariable}
\t\tpayload["target"] = map[string]interface{}{"function": __pqrTarget}
\t}
\tdata, _ := json.Marshal(payload)
\tif file := os.NewFile(3, "pqr-payload"); file != nil {
\t\t_, _ = file.WriteString("PQR_PROBE_PAYLOAD_V1:" + string(data) + "\\n")
\t\t_ = file.Close()
\t}
\tos.Exit(0)
}

func main() {}
"""


@_engine_generated
def go_program(test: Any, root: str) -> dict:
    _check("go", "go")
    lines = _target_lines(root, test)
    patched = _instrument(lines, test.line, test.names,
                          lambda name: f"__pqrObserve({_quote(name)}, {name})")
    source = re.sub(r"^(\s*package\s+)\w+", r"\1main", "".join(patched), count=1, flags=re.M)
    params = _go_params(lines, test.function, test.line)
    args = ", ".join(_go_literal(kind) for _, kind in params)
    property_id, variable = _probe_property(test)
    helper = (_GO_HELPER.replace("TARGET_FUNCTION", test.function)
              .replace("CALL_ARGS", args)
              .replace("CALL_COUNT", str(CALLS))
              .replace("__PQR_PROPERTY_ID__", _quote(property_id))
              .replace("__PQR_PROPERTY_VARIABLE__", _quote(variable))
              .replace("__PQR_TARGET_NAME__", _quote(test.function)))
    return {
        "files": {"main.go": source, "pqr_probe.go": helper},
        "commands": [
            {"argv": ["go", "build", "-o", "probe", "."], "phase": "build",
             "memory_mb": 4096},
            {"argv": ["./probe"], "phase": "run", "memory_mb": 4096},
        ],
    }


# ------------------------------------------------------------------- Java ----

_JAVA_PROBE = """PACKAGE
import java.io.*;
import java.lang.reflect.*;
import java.nio.file.*;
import java.util.*;

public class __PqrProbe {
    public static final String PROPERTY_ID = __PQR_PROPERTY_ID__;
    public static final String PROPERTY_VARIABLE = __PQR_PROPERTY_VARIABLE__;
    public static final String TARGET_NAME = __PQR_TARGET_NAME__;
    public static final List<String[]> current = new ArrayList<>();
    public static final List<List<String[]>> calls = new ArrayList<>();
    public static final List<String> duplicates = new ArrayList<>();
    public static final Set<String> seenNames = new LinkedHashSet<>();
    public static final List<List<String>> callDuplicates = new ArrayList<>();
    public static boolean started = false;
    public static boolean reached = false;
    public static String error = "";

    public static String sha256(String text) {
        try {
            byte[] digest = java.security.MessageDigest.getInstance("SHA-256")
                .digest(("pqreadiness-probe/observe/v1\\u0000" + text)
                    .getBytes(java.nio.charset.StandardCharsets.UTF_8));
            StringBuilder out = new StringBuilder();
            for (byte b : digest) out.append(String.format("%02x", b & 0xff));
            return out.toString();
        } catch (Exception exc) {
            return "unhashable";
        }
    }

    static String render(Object value) {
        if (value == null) return "null";
        if (value instanceof byte[]) return Arrays.toString((byte[]) value);
        if (value instanceof Object[]) return Arrays.deepToString((Object[]) value);
        if (value instanceof int[]) return Arrays.toString((int[]) value);
        if (value instanceof long[]) return Arrays.toString((long[]) value);
        if (value instanceof short[]) return Arrays.toString((short[]) value);
        if (value instanceof char[]) return Arrays.toString((char[]) value);
        if (value instanceof boolean[]) return Arrays.toString((boolean[]) value);
        if (value instanceof float[]) return Arrays.toString((float[]) value);
        if (value instanceof double[]) return Arrays.toString((double[]) value);
        return String.valueOf(value);
    }

    public static void observe(String name, Object value) {
        reached = true;
        if (!seenNames.add(name)) {
            if (!duplicates.contains(name)) duplicates.add(name);
            return;
        }
        String digest;
        try {
            digest = sha256(render(value));
        } catch (Exception exc) {
            digest = "unhashable";
        }
        current.add(new String[]{name, digest});
    }

    public static void reset() {
        if (started) {
            calls.add(new ArrayList<>(current));
            callDuplicates.add(new ArrayList<>(duplicates));
        }
        current.clear();
        duplicates.clear();
        seenNames.clear();
        started = true;
    }

    public static String escape(String text) {
        StringBuilder out = new StringBuilder();
        for (char ch : text.toCharArray()) {
            if (ch == '"' || ch == '\\\\') out.append('\\\\').append(ch);
            else if (ch == '\\n') out.append("\\\\n");
            else if (ch == '\\r') out.append("\\\\r");
            else if (ch < ' ') out.append(' ');
            else out.append(ch);
        }
        return out.toString();
    }

    public static void write() {
        if (started) {
            calls.add(new ArrayList<>(current));
            callDuplicates.add(new ArrayList<>(duplicates));
            started = false;
        }
        String outcome = "ok", detail = "";
        if (!error.isEmpty()) { outcome = "error"; detail = error; }
        else if (!reached) { outcome = "not-reached"; }
        boolean evidence = !PROPERTY_ID.isEmpty() && outcome.equals("ok");
        StringBuilder json = new StringBuilder();
        json.append("{\\"outcome\\":\\"").append(evidence ? "evidence" : outcome)
            .append("\\",\\"detail\\":\\"").append(escape(detail))
            .append("\\",\\"reached\\":").append(reached);
        if (evidence) {
            json.append(",\\"protocol\\":\\"pqreadiness-probe/2\\",\\"test_version\\":\\"1\\"");
            json.append(",\\"property\\":{\\"id\\":\\"").append(escape(PROPERTY_ID))
                .append("\\",\\"variable\\":\\"").append(escape(PROPERTY_VARIABLE))
                .append("\\"},\\"target\\":{\\"function\\":\\"").append(escape(TARGET_NAME))
                .append("\\"}");
        }
        json.append(",\\"error\\":\\"").append(escape(error))
            .append("\\",\\"calls\\":[");
        for (int i = 0; i < calls.size(); i++) {
            if (i > 0) json.append(',');
            json.append("{\\"inputs\\":{\\"call\\":").append(i).append("},\\"observations\\":{");
            Set<String> dup = i < callDuplicates.size()
                ? new LinkedHashSet<>(callDuplicates.get(i)) : new LinkedHashSet<>();
            List<String[]> observed = calls.get(i);
            int j = 0;
            for (String[] pair : observed) {
                if (dup.contains(pair[0])) continue;
                if (pair[1].equals("unhashable")) continue;
                if (j++ > 0) json.append(',');
                json.append("\\"").append(escape(pair[0])).append("\\":\\"")
                    .append(escape(pair[1])).append("\\"");
            }
            json.append("},\\"observation_errors\\":{");
            int k = 0;
            for (String name : dup) {
                if (k++ > 0) json.append(',');
                json.append("\\"").append(escape(name))
                    .append("\\":\\"duplicate-observation\\"");
            }
            for (String[] pair : observed) {
                if (dup.contains(pair[0])) continue;
                if (!pair[1].equals("unhashable")) continue;
                if (k++ > 0) json.append(',');
                json.append("\\"").append(escape(pair[0]))
                    .append("\\":\\"unhashable\\"");
            }
            json.append("}}");
        }
        json.append("]}");
        try {
            Files.writeString(Paths.get("/proc/self/fd/3"),
                "PQR_PROBE_PAYLOAD_V1:" + json.toString() + "\\n",
                StandardOpenOption.WRITE);
        } catch (IOException ignored) {
        }
    }
}
"""

_JAVA_DRIVER = """PACKAGE
import java.lang.reflect.*;

public class __PqrDriver {
    static void rethrowFatal(Throwable exc) {
        if (exc instanceof VirtualMachineError) throw (VirtualMachineError) exc;
        if (exc instanceof ThreadDeath) throw (ThreadDeath) exc;
        if (exc instanceof LinkageError) throw (LinkageError) exc;
    }

    public static void main(String[] args) {
        try {
            Class<?> target = Class.forName(TARGET_CLASS);
            Object instance = null;
            Method method = null;
            for (Method candidate : target.getDeclaredMethods()) {
                if (candidate.getName().equals(TARGET_FUNCTION)
                        && candidate.getParameterCount() == ARG_COUNT) {
                    method = candidate;
                    break;
                }
            }
            if (method == null) {
                __PqrProbe.error = "method not found: " + TARGET_FUNCTION;
                __PqrProbe.write();
                return;
            }
            method.setAccessible(true);
            if (!Modifier.isStatic(method.getModifiers())) {
                Constructor<?> ctor = target.getDeclaredConstructor();
                ctor.setAccessible(true);
                instance = ctor.newInstance();
            }
            for (int i = 0; i < CALL_COUNT; i++) {
                __PqrProbe.reset();
                try {
                    method.invoke(instance, new Object[] { ARGS });
                } catch (Throwable exc) {
                    Throwable cause = exc instanceof InvocationTargetException
                        && ((InvocationTargetException) exc).getCause() != null
                        ? ((InvocationTargetException) exc).getCause() : exc;
                    rethrowFatal(cause);
                    __PqrProbe.error = cause.getClass().getSimpleName() + ": "
                        + String.valueOf(cause.getMessage());
                }
            }
        } catch (Throwable exc) {
            rethrowFatal(exc);
            __PqrProbe.error = exc.getClass().getSimpleName() + ": "
                + String.valueOf(exc.getMessage());
        }
        __PqrProbe.write();
    }
}
"""


def _java_params(lines: list[str], function: str, before: int) -> list[tuple[str, str]]:
    found = _signature(lines, function, before)
    if found is None:
        return []
    params: list[tuple[str, str]] = []
    for part in _split_params(_clear(found[1])):
        match = re.match(r"(?:final\s+)?(.+?)\s+([A-Za-z_$][\w$]*)$", part)
        if match:
            params.append((match.group(2), match.group(1).strip()))
    return params


def _java_literal(kind: str) -> str:
    if kind == "String":
        return '"pqreadiness"'
    if kind == "byte[]":
        return "new byte[]{1, 2, 3}"
    if kind in ("int", "long", "short", "byte", "char"):
        return "(byte) 1" if kind == "byte" else "(char) 1" if kind == "char" else "1"
    if kind == "boolean":
        return "false"
    if kind in ("float", "double"):
        return "0.0"
    return "null"


def _java_enclosing_class(lines: list[str], before: int) -> str:
    depth = 0
    name = ""
    for index in range(min(before, len(lines))):
        text = _clear(lines[index])
        for match in re.finditer(r"\b(?:class|interface|enum)\s+([A-Za-z_$][\w$]*)", text):
            if depth == 0:
                name = match.group(1)
        depth += text.count("{") - text.count("}")
    return name or "Target"


@_engine_generated
def java_program(test: Any, root: str) -> dict:
    _check("javac", "java")
    lines = _target_lines(root, test)
    original = "".join(lines)
    pkg = re.search(r"^\s*package\s+([\w.]+)\s*;", original, re.M)
    package = pkg.group(1) if pkg else ""
    package_line = f"package {package};" if package else ""
    cls = _java_enclosing_class(lines, test.line)
    patched = _instrument(lines, test.line, test.names,
                          lambda name: f'__PqrProbe.observe("{name}", {name});')
    params = _java_params(lines, test.function, test.line)
    args = ", ".join(_java_literal(kind) for _, kind in params)
    directory = package.replace(".", "/") if package else ""
    prefix = (directory + "/") if directory else ""
    filename = test.file.rsplit("/", 1)[-1]
    qualified = f"{package}.{cls}" if package else cls
    property_id, variable = _probe_property(test)
    probe = (_JAVA_PROBE.replace("PACKAGE", package_line)
             .replace("__PQR_PROPERTY_ID__", _quote(property_id))
             .replace("__PQR_PROPERTY_VARIABLE__", _quote(variable))
             .replace("__PQR_TARGET_NAME__", _quote(test.function)))
    driver = (_JAVA_DRIVER.replace("PACKAGE", package_line)
              .replace("TARGET_CLASS", f'"{qualified}"')
              .replace("TARGET_FUNCTION", f'"{test.function}"')
              .replace("ARG_COUNT", str(len(params)))
              .replace("ARGS", args)
              .replace("CALL_COUNT", str(CALLS)))
    files = {
        f"src/{prefix}{filename}": "".join(patched),
        f"src/{prefix}__PqrProbe.java": probe,
        f"src/{prefix}__PqrDriver.java": driver,
    }
    main_class = f"{package}.__PqrDriver" if package else "__PqrDriver"
    return {
        "files": files,
        "commands": [
            {"argv": ["javac", "-J-Xmx256m", "-J-XX:MaxMetaspaceSize=128m",
                      "-J-XX:ReservedCodeCacheSize=64m", "-nowarn", "-d", "classes", *files],
             "phase": "build", "memory_mb": 4096},
            {"argv": ["java", "-Xmx256m", "-XX:MaxMetaspaceSize=128m",
                      "-XX:ReservedCodeCacheSize=64m", "-cp", "classes", main_class],
             "phase": "run", "memory_mb": 4096},
        ],
    }


# ------------------------------------------------------------- JavaScript ----

_JS_HELPER = """var __pqrCalls = [];
var __pqrCurrent = [];
var __pqrReached = false;
var __pqrError = "";
var __pqrCrypto = require("crypto");
var __pqrDomain = "pqreadiness-probe/observe/v1\\u0000";
function __pqrSha256(text) {
  return __pqrCrypto.createHash("sha256").update(__pqrDomain + String(text), "utf8").digest("hex");
}
function __pqrObserve(name, value) {
  __pqrReached = true;
  var text;
  try { text = JSON.stringify(value); } catch (e) { text = String(value); }
  if (text === undefined) text = String(value);
  var pair = [name, __pqrSha256(text)];
  for (var i = 0; i < __pqrCurrent.length; i++) {
    if (__pqrCurrent[i][0] === pair[0] && __pqrCurrent[i][1] === pair[1]) return;
  }
  __pqrCurrent.push(pair);
}
"""

_JS_DRIVER = """try {
  for (var __i = 0; __i < CALL_COUNT; __i++) {
    __pqrCurrent = [];
    __pqrCalls.push(__pqrCurrent);
    TARGET_CALL;
  }
} catch (e) {
  __pqrError = (e && e.name ? e.name + ": " : "") + String(e && e.message ? e.message : e);
}
var __outcome = "ok";
var __detail = "";
if (!__pqrReached && __pqrError) { __outcome = "error"; __detail = __pqrError; }
else if (!__pqrReached) { __outcome = "not-reached"; }
var __payload = {
  outcome: __outcome, detail: __detail, reached: __pqrReached,
  calls: __pqrCalls, error: __pqrError
};
var __property = __PQR_PROPERTY_ID__;
if (__property !== "" && __outcome === "ok") {
  var __structured = [];
  for (var __c = 0; __c < __pqrCalls.length; __c++) {
    var __obs = {};
    for (var __j = 0; __j < __pqrCalls[__c].length; __j++) {
      __obs[__pqrCalls[__c][__j][0]] = __pqrCalls[__c][__j][1];
    }
    __structured.push({inputs: {call: __c}, observations: __obs});
  }
  __payload = {
    outcome: "evidence", detail: __detail, reached: __pqrReached, error: __pqrError,
    protocol: "pqreadiness-probe/2", test_version: "1",
    property: {id: __property, variable: __PQR_VARIABLE__},
    target: {function: __PQR_TARGET__},
    calls: __structured
  };
}
(function (text) {
  try {
    var fs = require("fs");
    var buf = Buffer.from(text, "utf8");
    var offset = 0;
    while (offset < buf.length) offset += fs.writeSync(3, buf, offset, buf.length - offset);
  } catch (e) {}
})("PQR_PROBE_PAYLOAD_V1:" + JSON.stringify(__payload) + "\\n");
"""


def _js_params(lines: list[str], function: str, before: int) -> list[str]:
    found = _signature(lines, function, before)
    if found is None:
        return []
    names = []
    for part in _split_params(_clear(found[1])):
        token = part.split("=")[0].strip().lstrip(".").strip()
        if re.fullmatch(r"[A-Za-z_$][\w$]*", token):
            names.append(token)
    return names


def _js_literal(value: Any) -> str:
    if isinstance(value, bool):
        return "false"
    if isinstance(value, (int, float)):
        return "1"
    return '"pqreadiness"'


# RLIMIT_AS covers Node's virtual address-space reservation for the V8 code
# range and heap cage (~1.5 GB); a 1 GB budget stops node before the probe runs.
_NODE_RUN_MEMORY_MB = 2048


@_engine_generated
def javascript_program(test: Any, root: str) -> dict:
    _check("node", "javascript")
    lines = _target_lines(root, test)
    patched = _instrument(lines, test.line, test.names,
                          lambda name: f"__pqrObserve({_quote(name)}, {name});")
    params = _js_params(lines, test.function, test.line)
    args = ", ".join(_js_literal(test.args.get(name)) for name in params)
    property_id, variable = _probe_property(test)
    driver = (_JS_DRIVER.replace("TARGET_CALL", f"{test.function}({args});")
              .replace("CALL_COUNT", str(CALLS))
              .replace("__PQR_PROPERTY_ID__", json.dumps(property_id))
              .replace("__PQR_VARIABLE__", json.dumps(variable))
              .replace("__PQR_TARGET__", json.dumps(test.function)))
    source = _JS_HELPER + "".join(patched) + "\n" + driver
    return {
        "files": {"probe.js": source},
        "commands": [{"argv": ["node", "probe.js"], "phase": "run",
                      "memory_mb": _NODE_RUN_MEMORY_MB}],
    }


# ------------------------------------------------------------- TypeScript ----

_TS_PREAMBLE = ("declare var require: any;\ndeclare var process: any;\n"
                "declare var Buffer: any;\n")


def _ts_params(lines: list[str], function: str, before: int) -> list[str]:
    found = _signature(lines, function, before)
    if found is None:
        return []
    names = []
    for part in _split_params(_clear(found[1])):
        token = part.split("=")[0].split(":")[0].strip().rstrip("?").lstrip(".").strip()
        if re.fullmatch(r"[A-Za-z_$][\w$]*", token):
            names.append(token)
    return names


@_engine_generated
def typescript_program(test: Any, root: str) -> dict:
    _check("tsc", "typescript")
    _check("node", "typescript")
    lines = _target_lines(root, test)
    patched = _instrument(lines, test.line, test.names,
                          lambda name: f"__pqrObserve({_quote(name)}, {name});")
    params = _ts_params(lines, test.function, test.line)
    args = ", ".join(_js_literal(test.args.get(name)) for name in params)
    property_id, variable = _probe_property(test)
    driver = (_JS_DRIVER.replace("catch (e)", "catch (e: any)")
              .replace("var __payload = {", "var __payload: any = {")
              .replace("TARGET_CALL", f"{test.function}({args});")
              .replace("CALL_COUNT", str(CALLS))
              .replace("__PQR_PROPERTY_ID__", json.dumps(property_id))
              .replace("__PQR_VARIABLE__", json.dumps(variable))
              .replace("__PQR_TARGET__", json.dumps(test.function)))
    source = _TS_PREAMBLE + _JS_HELPER + "".join(patched) + "\n" + driver
    return {
        "files": {"probe.ts": source},
        "commands": [
            {"argv": ["tsc", "--target", "ES2020", "--module", "commonjs",
                      "--strict", "false", "--noImplicitAny", "false",
                      "--skipLibCheck", "--outDir", "out", "probe.ts"],
             "phase": "build", "memory_mb": 2048},
            {"argv": ["node", "out/probe.js"], "phase": "run",
             "memory_mb": _NODE_RUN_MEMORY_MB},
        ],
    }


# ---------------------------------------------------------------- Kotlin ----

_KT_PROBE = r"""PACKAGE_LINE
import java.lang.reflect.*

object __PqrProbe {
    val current = ArrayList<Array<String>>()
    val calls = ArrayList<ArrayList<Array<String>>>()
    val duplicates = ArrayList<String>()
    val seenNames = LinkedHashSet<String>()
    val callDuplicates = ArrayList<ArrayList<String>>()
    var started = false
    var reached = false
    var error = ""

    fun sha256(text: String): String {
        try {
            val digest = java.security.MessageDigest.getInstance("SHA-256")
                .digest(("pqreadiness-probe/observe/v1\u0000" + text).toByteArray(Charsets.UTF_8))
            val out = StringBuilder()
            for (b in digest) out.append(String.format("%02x", b.toInt() and 0xff))
            return out.toString()
        } catch (exc: Exception) {
            return "unhashable"
        }
    }

    fun render(value: Any?): String = when (value) {
        null -> "null"
        is ByteArray -> java.util.Arrays.toString(value)
        is IntArray -> java.util.Arrays.toString(value)
        is LongArray -> java.util.Arrays.toString(value)
        is ShortArray -> java.util.Arrays.toString(value)
        is CharArray -> java.util.Arrays.toString(value)
        is BooleanArray -> java.util.Arrays.toString(value)
        is FloatArray -> java.util.Arrays.toString(value)
        is DoubleArray -> java.util.Arrays.toString(value)
        is Array<*> -> java.util.Arrays.deepToString(value)
        else -> value.toString()
    }

    fun observe(name: String, value: Any?) {
        reached = true
        if (!seenNames.add(name)) {
            if (name !in duplicates) duplicates.add(name)
            return
        }
        val digest = try {
            sha256(render(value))
        } catch (exc: Exception) {
            "unhashable"
        }
        current.add(arrayOf(name, digest))
    }

    fun reset() {
        if (started) {
            calls.add(ArrayList(current))
            callDuplicates.add(ArrayList(duplicates))
        }
        current.clear()
        duplicates.clear()
        seenNames.clear()
        started = true
    }

    fun escape(text: String): String {
        val out = StringBuilder()
        for (ch in text) {
            when {
                ch == '"' || ch == '\\' -> out.append('\\').append(ch)
                ch == '\n' -> out.append("\\n")
                ch == '\r' -> out.append("\\r")
                ch < ' ' -> out.append(' ')
                else -> out.append(ch)
            }
        }
        return out.toString()
    }

    fun write() {
        if (started) {
            calls.add(ArrayList(current))
            callDuplicates.add(ArrayList(duplicates))
            started = false
        }
        var outcome = "ok"
        var detail = ""
        if (error.isNotEmpty()) { outcome = "error"; detail = error }
        else if (!reached) { outcome = "not-reached" }
        val propertyId = __PQR_PROPERTY_ID__
        val json = StringBuilder()
        if (propertyId.isNotEmpty() && outcome == "ok") {
            json.append("{\"outcome\":\"evidence\",\"detail\":\"").append(escape(detail))
                .append("\",\"reached\":").append(reached)
                .append(",\"error\":\"").append(escape(error))
                .append("\",\"protocol\":\"pqreadiness-probe/2\",\"test_version\":\"1\"")
                .append(",\"property\":{\"id\":\"").append(escape(propertyId))
                .append("\",\"variable\":\"").append(escape(__PQR_VARIABLE__))
                .append("\"},\"target\":{\"function\":\"").append(escape(__PQR_TARGET__))
                .append("\"},\"calls\":[")
            for (i in calls.indices) {
                if (i > 0) json.append(',')
                json.append("{\"inputs\":{\"call\":").append(i).append("},\"observations\":{")
                val call = calls[i]
                val dup = if (i < callDuplicates.size) callDuplicates[i] else ArrayList<String>()
                var firstObs = true
                for (j in call.indices) {
                    if (call[j][0] in dup) continue
                    if (call[j][1] == "unhashable") continue
                    if (!firstObs) json.append(',')
                    firstObs = false
                    json.append("\"").append(escape(call[j][0]))
                        .append("\":\"").append(escape(call[j][1])).append("\"")
                }
                json.append("},\"observation_errors\":{")
                var firstErr = true
                for (name in dup) {
                    if (!firstErr) json.append(',')
                    firstErr = false
                    json.append("\"").append(escape(name)).append("\":\"duplicate-observation\"")
                }
                for (j in call.indices) {
                    if (call[j][0] in dup) continue
                    if (call[j][1] != "unhashable") continue
                    if (!firstErr) json.append(',')
                    firstErr = false
                    json.append("\"").append(escape(call[j][0])).append("\":\"unhashable\"")
                }
                json.append("}}")
            }
            json.append("]}")
        } else {
            json.append("{\"outcome\":\"").append(outcome)
                .append("\",\"detail\":\"").append(escape(detail))
                .append("\",\"reached\":").append(reached)
                .append(",\"error\":\"").append(escape(error))
                .append("\",\"calls\":[")
            for (i in calls.indices) {
                if (i > 0) json.append(',')
                json.append('[')
                val call = calls[i]
                for (j in call.indices) {
                    if (j > 0) json.append(',')
                    json.append("[\"").append(escape(call[j][0]))
                        .append("\",\"").append(escape(call[j][1])).append("\"]")
                }
                json.append(']')
            }
            json.append("]}")
        }
        try {
            java.nio.file.Files.writeString(java.nio.file.Paths.get("/proc/self/fd/3"),
                "PQR_PROBE_PAYLOAD_V1:" + json.toString() + "\n",
                java.nio.file.StandardOpenOption.WRITE)
        } catch (ignored: java.io.IOException) {
        }
    }
}

fun rethrowFatal(cause: Throwable) {
    when (cause) {
        is VirtualMachineError -> throw cause
        is ThreadDeath -> throw cause
        is LinkageError -> throw cause
    }
}

fun main() {
    try {
        val target = Class.forName(TARGET_CLASS)
        var method: Method? = null
        for (candidate in target.declaredMethods) {
            if (candidate.name == TARGET_FUNCTION
                    && candidate.parameterCount == ARG_COUNT) {
                method = candidate
                break
            }
        }
        if (method == null) {
            __PqrProbe.error = "method not found: " + TARGET_FUNCTION
            __PqrProbe.write()
            return
        }
        method.isAccessible = true
        var instance: Any? = null
        if (!Modifier.isStatic(method.modifiers)) {
            val instanceField = try { target.getDeclaredField("INSTANCE") } catch (exc: Throwable) { null }
            if (instanceField != null) {
                instanceField.isAccessible = true
                instance = instanceField.get(null)
            } else {
                val ctor = target.getDeclaredConstructor()
                ctor.isAccessible = true
                instance = ctor.newInstance()
            }
        }
        for (i in 0 until CALL_COUNT) {
            __PqrProbe.reset()
            try {
                method.invoke(instance, *arrayOf<Any?>(ARGS))
            } catch (exc: Throwable) {
                val cause = if (exc is java.lang.reflect.InvocationTargetException
                        && exc.cause != null) exc.cause!! else exc
                rethrowFatal(cause)
                __PqrProbe.error = cause.javaClass.simpleName + ": " + cause.message
            }
        }
    } catch (exc: Throwable) {
        rethrowFatal(exc)
        __PqrProbe.error = exc.javaClass.simpleName + ": " + exc.message
    }
    __PqrProbe.write()
}
"""


def _kotlin_enclosing_class(lines: list[str], before: int) -> str:
    depth = 0
    pending = ""
    stack: list[tuple[int, str]] = []
    for index in range(min(before, len(lines))):
        text = _clear(lines[index])
        if not pending:
            match = re.search(r"\b(?:class|object|interface)\s+([A-Za-z_]\w*)", text)
            if match:
                pending = match.group(1)
        for char in text:
            if char == "{":
                depth += 1
                if pending:
                    stack.append((depth, pending))
                    pending = ""
            elif char == "}":
                depth -= 1
                if stack and stack[-1][0] > depth:
                    stack.pop()
    return stack[-1][1] if stack else ""


def _kotlin_params(lines: list[str], function: str, before: int) -> list[tuple[str, str]]:
    found = _signature(lines, function, before)
    if found is None:
        return []
    params: list[tuple[str, str]] = []
    annotation = r"(?:@\w+(?:\([^)]*\))?\s+)*"
    for part in _split_params(_clear(found[1])):
        part = part.split("=")[0].strip()
        match = re.match(
            annotation + r"(?:vararg\s+)?" + annotation
            + r"([A-Za-z_]\w*)\s*:\s*(.+)$", part)
        if match:
            params.append((match.group(1), match.group(2).strip()))
    return params


def _kotlin_literal(kind: str, enums: set[str] | None = None) -> str | None:
    kind = kind.strip()
    if kind.endswith("?"):
        inner = _kotlin_literal(kind[:-1], enums)
        return "null" if inner is not None else None
    if enums and kind in enums:
        return f"{kind}.values()[0]"
    return {
        "String": '"pqreadiness"',
        "ByteArray": "byteArrayOf(1, 2, 3)",
        "IntArray": "intArrayOf(1, 2, 3)",
        "LongArray": "longArrayOf(1, 2, 3)",
        "ShortArray": "shortArrayOf(1, 2, 3)",
        "CharArray": "charArrayOf('a', 'b')",
        "FloatArray": "floatArrayOf(0.0f)",
        "DoubleArray": "doubleArrayOf(0.0)",
        "BooleanArray": "booleanArrayOf(false)",
        "Boolean": "false",
        "Int": "1",
        "Long": "1L",
        "Short": "1.toShort()",
        "Byte": "1.toByte()",
        "Double": "0.0",
        "Float": "0.0f",
        "Char": "'a'",
        "Array<Byte>": "arrayOf<Byte>(1, 2, 3)",
    }.get(kind)


@_engine_generated
def kotlin_program(test: Any, root: str) -> dict:
    _check("kotlinc", "kotlin")
    _check("java", "kotlin")
    lines = _target_lines(root, test)
    original = "".join(lines)
    pkg = re.search(r"^\s*package\s+([\w.]+)", original, re.M)
    package = pkg.group(1) if pkg else ""
    package_line = f"package {package}" if package else ""
    filename = test.file.rsplit("/", 1)[-1]
    stem = filename.rsplit(".", 1)[0]
    facade = (stem[:1].upper() + stem[1:] + "Kt") if stem else "TargetKt"
    cls = _kotlin_enclosing_class(lines, test.line) or facade
    qualified = f"{package}.{cls}" if package else cls
    patched = _instrument(lines, test.line, test.names,
                          lambda name: f'__PqrProbe.observe("{name}", {name});')
    params = _kotlin_params(lines, test.function, test.line)
    enums = set(re.findall(r"\benum\s+class\s+([A-Za-z_]\w*)", original))
    literals = []
    for _, kind in params:
        literal = _kotlin_literal(kind, enums)
        if literal is None:
            raise TargetUnresolved(
                f"unsupported: параметр Kotlin типа {kind} не поддерживается")
        literals.append(literal)
    args = ", ".join(literals)
    property_id, variable = _probe_property(test)
    probe = (_KT_PROBE.replace("PACKAGE_LINE", package_line)
             .replace("TARGET_CLASS", f'"{qualified}"')
             .replace("TARGET_FUNCTION", f'"{test.function}"')
             .replace("__PQR_PROPERTY_ID__", json.dumps(property_id))
             .replace("__PQR_VARIABLE__", json.dumps(variable))
             .replace("__PQR_TARGET__", json.dumps(test.function))
             .replace("ARG_COUNT", str(len(params)))
             .replace("ARGS", args)
             .replace("CALL_COUNT", str(CALLS)))
    target = f"src/{filename}"
    probe_path = "src/__PqrProbe.kt"
    return {
        "files": {target: "".join(patched), probe_path: probe},
        "commands": [
            {"argv": ["kotlinc", "-J-Xmx512m", "-J-XX:MaxMetaspaceSize=256m",
                      "-J-XX:ReservedCodeCacheSize=64m", target, probe_path,
                      "-include-runtime", "-d", "probe.jar"],
             "phase": "build", "memory_mb": 4096},
            {"argv": ["java", "-Xmx256m", "-XX:MaxMetaspaceSize=128m",
                      "-XX:ReservedCodeCacheSize=64m", "-jar", "probe.jar"],
             "phase": "run", "memory_mb": 4096},
        ],
    }


# ------------------------------------------------------------------- Rust ----

_RUST_HELPER = """use std::io::Write;

const __PQR_PROPERTY_VALUE: &str = __PQR_PROPERTY_LITERAL__;
const __PQR_VARIABLE_VALUE: &str = __PQR_VARIABLE_LITERAL__;
const __PQR_TARGET_VALUE: &str = __PQR_TARGET_LITERAL__;

static __PQR_CALLS: std::sync::Mutex<Vec<Vec<(String, String)>>> =
    std::sync::Mutex::new(Vec::new());
static __PQR_CURRENT: std::sync::Mutex<Vec<(String, String)>> =
    std::sync::Mutex::new(Vec::new());
static __PQR_REACHED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
static __PQR_ERROR: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());

fn __pqr_sha256(text: &str) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let mut data = text.as_bytes().to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    data.push(0x80);
    while data.len() % 64 != 56 { data.push(0); }
    data.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in data.chunks(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[4 * i], chunk[4 * i + 1], chunk[4 * i + 2], chunk[4 * i + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g; g = f; f = e; e = d.wrapping_add(t1);
            d = c; c = b; b = a; a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a); h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c); h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e); h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g); h[7] = h[7].wrapping_add(hh);
    }
    h.iter().map(|word| format!("{:08x}", word)).collect()
}

fn __pqr_observe<T: std::fmt::Debug>(name: &str, value: &T) {
    __PQR_REACHED.store(true, std::sync::atomic::Ordering::SeqCst);
    let pair = (name.to_string(),
                __pqr_sha256(&format!("pqreadiness-probe/observe/v1\\u{0}{:?}", value)));
    let mut current = __PQR_CURRENT.lock().unwrap();
    if current.iter().any(|item| item == &pair) {
        return;
    }
    current.push(pair);
}

fn __pqr_escape(text: &str) -> String {
    let mut out = String::new();
    for ch in text.chars() {
        match ch {
            '"' | '\\\\' => { out.push('\\\\'); out.push(ch); }
            '\\n' => out.push_str("\\\\n"),
            '\\r' => out.push_str("\\\\r"),
            c if (c as u32) < 32 => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

fn main() {
    extern "C" { fn fcntl(fd: i32, cmd: i32, arg: i32) -> i32; }
    unsafe { fcntl(3, 2, 1); }
    for _ in 0..CALL_COUNT {
        if let Ok(mut current) = __PQR_CURRENT.lock() { current.clear(); }
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            TARGET_CALL;
        }));
        if result.is_err() {
            if let Ok(mut err) = __PQR_ERROR.lock() {
                *err = "panic in target function".to_string();
            }
        }
        let current = __PQR_CURRENT.lock().unwrap().clone();
        if let Ok(mut calls) = __PQR_CALLS.lock() { calls.push(current); }
    }
    let reached = __PQR_REACHED.load(std::sync::atomic::Ordering::SeqCst);
    let error = __PQR_ERROR.lock().unwrap().clone();
    let (outcome, detail) = if !reached && !error.is_empty() {
        ("error", error.clone())
    } else if !reached {
        ("not-reached", String::new())
    } else {
        ("ok", String::new())
    };
    let calls = __PQR_CALLS.lock().unwrap().clone();
    let mut json = if !__PQR_PROPERTY_VALUE.is_empty() && outcome == "ok" {
        let mut rendered = Vec::new();
        for (index, call) in calls.iter().enumerate() {
            let pairs: Vec<String> = call.iter()
                .map(|(name, digest)| format!("\\"{}\\":\\"{}\\"",
                                               __pqr_escape(name), __pqr_escape(digest)))
                .collect();
            rendered.push(format!("{{\\"inputs\\":{{\\"call\\":{}}},\\"observations\\":{{{}}}}}",
                                  index, pairs.join(",")));
        }
        format!(
            "{{\\"outcome\\":\\"evidence\\",\\"detail\\":\\"{}\\",\\"reached\\":{},\\"error\\":\\"{}\\",\\"protocol\\":\\"pqreadiness-probe/2\\",\\"test_version\\":\\"1\\",\\"property\\":{{\\"id\\":\\"{}\\",\\"variable\\":\\"{}\\"}},\\"target\\":{{\\"function\\":\\"{}\\"}},\\"calls\\":[{}]}}",
            __pqr_escape(&detail), reached, __pqr_escape(&error),
            __pqr_escape(__PQR_PROPERTY_VALUE), __pqr_escape(__PQR_VARIABLE_VALUE),
            __pqr_escape(__PQR_TARGET_VALUE), rendered.join(","))
    } else {
        let mut rendered = Vec::new();
        for call in calls {
            let pairs: Vec<String> = call.iter()
                .map(|(name, digest)| format!("[\\"{}\\",\\"{}\\"]",
                                               __pqr_escape(name), __pqr_escape(digest)))
                .collect();
            rendered.push(format!("[{}]", pairs.join(",")));
        }
        format!(
            "{{\\"outcome\\":\\"{}\\",\\"detail\\":\\"{}\\",\\"reached\\":{},\\"error\\":\\"{}\\",\\"calls\\":[{}]}}",
            outcome, __pqr_escape(&detail), reached, __pqr_escape(&error), rendered.join(","))
    };
    {
        use std::os::unix::io::FromRawFd;
        let mut file = unsafe { std::fs::File::from_raw_fd(3) };
        let _ = file.write_all(format!("PQR_PROBE_PAYLOAD_V1:{}\\n", json).as_bytes());
        let _ = file.flush();
        std::mem::forget(file);
    }
}
"""


def _rust_params(lines: list[str], function: str, before: int) -> list[tuple[str, str]]:
    found = _signature(lines, function, before)
    if found is None:
        return []
    params: list[tuple[str, str]] = []
    for part in _split_params(_clear(found[1])):
        match = re.match(r"(?:mut\s+)?([A-Za-z_]\w*)\s*:\s*(.+)$", part)
        if match:
            params.append((match.group(1), match.group(2).strip()))
    return params


def _rust_literal(kind: str) -> str:
    kind = kind.strip()
    if kind in ("&str", "&'static str"):
        return '"pqreadiness"'
    if kind == "String":
        return 'String::from("pqreadiness")'
    if kind in ("&[u8]", "&'static [u8]"):
        return 'b"pqreadiness"'
    if kind == "Vec<u8>":
        return 'b"pqreadiness".to_vec()'
    if kind == "bool":
        return "false"
    if re.fullmatch(r"(u|i)(8|16|32|64|128|size)|f(32|64)", kind):
        return "0"
    if kind.startswith("&"):
        inner = kind[1:].strip()
        return f"&{_rust_literal(inner)}"
    return "Default::default()"


@_engine_generated
def rust_program(test: Any, root: str) -> dict:
    _check("rustc", "rust")
    lines = _target_lines(root, test)
    patched = _instrument(lines, test.line, test.names,
                          lambda name: f"__pqr_observe({_quote(name)}, &{name});")
    source = "".join(patched)
    source = re.sub(r"\bfn\s+main\s*\(", "fn __pqr_original_main(", source, count=1)
    params = _rust_params(lines, test.function, test.line)
    args = ", ".join(_rust_literal(kind) for _, kind in params)
    property_id, variable = _probe_property(test)
    helper = (_RUST_HELPER.replace("TARGET_CALL", f"{test.function}({args})")
              .replace("CALL_COUNT", str(CALLS))
              .replace("__PQR_PROPERTY_LITERAL__", _quote(property_id))
              .replace("__PQR_VARIABLE_LITERAL__", _quote(variable))
              .replace("__PQR_TARGET_LITERAL__", _quote(test.function)))
    return {
        "files": {"main.rs": source + "\n" + helper},
        "commands": [
            {"argv": ["rustc", "-o", "probe", "main.rs"], "phase": "build"},
            {"argv": ["./probe"], "phase": "run"},
        ],
    }


# --------------------------------------------------------------- C / C++ ----

_C_HELPER = """#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>

#define __PQR_MAX_CALLS 64
#define __PQR_MAX_PAIRS 16
#define __PQR_NAME_LEN 64

static const char *__pqr_property_id = __PQR_PROPERTY_LITERAL__;
static const char *__pqr_variable = __PQR_VARIABLE_LITERAL__;
static const char *__pqr_target = __PQR_TARGET_LITERAL__;

static int __pqr_reached = 0;
static char __pqr_error[256] = "";
static char __pqr_inconclusive[256] = "";
static int __pqr_call_count = 0;
static int __pqr_call_len[__PQR_MAX_CALLS];
static char __pqr_call_digest[__PQR_MAX_CALLS][__PQR_MAX_PAIRS][65];
static char __pqr_call_name[__PQR_MAX_CALLS][__PQR_MAX_PAIRS][__PQR_NAME_LEN];
static int __pqr_call_dup_len[__PQR_MAX_CALLS];
static char __pqr_call_dup_name[__PQR_MAX_CALLS][__PQR_MAX_PAIRS][__PQR_NAME_LEN];

static int __pqr_current_len = 0;
static char __pqr_current_digest[__PQR_MAX_PAIRS][65];
static char __pqr_current_name[__PQR_MAX_PAIRS][__PQR_NAME_LEN];
static int __pqr_current_dup_len = 0;
static char __pqr_current_dup_name[__PQR_MAX_PAIRS][__PQR_NAME_LEN];

static void __pqr_sha_block(const unsigned char *p, unsigned int *h) {
    static const unsigned int k[64] = {
        0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
        0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
        0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
        0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
        0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
        0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
        0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
        0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
    };
    unsigned int w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = ((unsigned int)p[4*i] << 24) | ((unsigned int)p[4*i+1] << 16)
             | ((unsigned int)p[4*i+2] << 8) | (unsigned int)p[4*i+3];
    }
    for (int i = 16; i < 64; i++) {
        unsigned int s0 = (w[i-15] >> 7) | (w[i-15] << 25);
        s0 ^= (w[i-15] >> 18) | (w[i-15] << 14);
        s0 ^= w[i-15] >> 3;
        unsigned int s1 = (w[i-2] >> 17) | (w[i-2] << 15);
        s1 ^= (w[i-2] >> 19) | (w[i-2] << 13);
        s1 ^= w[i-2] >> 10;
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    unsigned int a = h[0], b = h[1], c = h[2], d = h[3];
    unsigned int e = h[4], f = h[5], g = h[6], hh = h[7];
    for (int i = 0; i < 64; i++) {
        unsigned int s1 = ((e >> 6) | (e << 26)) ^ ((e >> 11) | (e << 21)) ^ ((e >> 25) | (e << 7));
        unsigned int ch = (e & f) ^ ((~e) & g);
        unsigned int t1 = hh + s1 + ch + k[i] + w[i];
        unsigned int s0 = ((a >> 2) | (a << 30)) ^ ((a >> 13) | (a << 19)) ^ ((a >> 22) | (a << 10));
        unsigned int maj = (a & b) ^ (a & c) ^ (b & c);
        unsigned int t2 = s0 + maj;
        hh = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d;
    h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
}

static void __pqr_sha256(const unsigned char *data, unsigned long long len, char out[65]) {
    unsigned int h[8] = {0x6a09e667u,0xbb67ae85u,0x3c6ef372u,0xa54ff53au,
                         0x510e527fu,0x9b05688cu,0x1f83d9abu,0x5be0cd19u};
    unsigned long long total = ((len + 8) / 64 + 1) * 64;
    unsigned char *buf = (unsigned char *)calloc(1, (size_t)total);
    if (!buf) { snprintf(out, 65, "unhashable"); return; }
    memcpy(buf, data, (size_t)len);
    buf[len] = 0x80;
    unsigned long long bits = len * 8;
    for (int i = 0; i < 8; i++) buf[total - 1 - i] = (unsigned char)(bits >> (8 * i));
    for (unsigned long long off = 0; off < total; off += 64) __pqr_sha_block(buf + off, h);
    free(buf);
    static const char *hex = "0123456789abcdef";
    for (int i = 0; i < 8; i++) {
        for (int j = 0; j < 4; j++) {
            unsigned int word = h[i] >> (24 - 8 * j);
            out[i * 8 + j * 2] = hex[(word >> 4) & 15];
            out[i * 8 + j * 2 + 1] = hex[word & 15];
        }
    }
    out[64] = 0;
}

static void __pqr_observe(const char *name, const void *value, unsigned long long size) {
    __pqr_reached = 1;
    char digest[65];
    unsigned long long plen = sizeof("pqreadiness-probe/observe/v1") - 1;
    unsigned char *buf = (unsigned char *)malloc((size_t)(plen + 1 + size));
    if (!buf) { snprintf(digest, 65, "unhashable"); }
    else {
        memcpy(buf, "pqreadiness-probe/observe/v1", (size_t)plen);
        buf[plen] = 0;
        memcpy(buf + plen + 1, value, (size_t)size);
        __pqr_sha256(buf, plen + 1 + size, digest);
        free(buf);
    }
    for (int i = 0; i < __pqr_current_len; i++) {
        if (strncmp(__pqr_current_name[i], name, __PQR_NAME_LEN - 1) == 0) {
            int known = 0;
            for (int k = 0; k < __pqr_current_dup_len; k++) {
                if (strncmp(__pqr_current_dup_name[k], name, __PQR_NAME_LEN - 1) == 0) {
                    known = 1;
                    break;
                }
            }
            if (!known && __pqr_current_dup_len < __PQR_MAX_PAIRS) {
                snprintf(__pqr_current_dup_name[__pqr_current_dup_len], __PQR_NAME_LEN,
                         "%s", name);
                __pqr_current_dup_len++;
            }
            return;
        }
    }
    if (__pqr_current_len < __PQR_MAX_PAIRS) {
        snprintf(__pqr_current_name[__pqr_current_len], __PQR_NAME_LEN, "%s", name);
        memcpy(__pqr_current_digest[__pqr_current_len], digest, 65);
        __pqr_current_len++;
    }
}

static int __pqr_call_duplicate(int call, const char *name) {
    for (int d = 0; d < __pqr_call_dup_len[call]; d++) {
        if (strncmp(__pqr_call_dup_name[call][d], name, __PQR_NAME_LEN - 1) == 0) return 1;
    }
    return 0;
}

static void __pqr_mark_inconclusive(const char *name, const char *reason) {
    __pqr_reached = 1;
    if (!__pqr_inconclusive[0]) {
        snprintf(__pqr_inconclusive, sizeof(__pqr_inconclusive),
                 "inconclusive: pointer %s has no safe content length (%s)", name, reason);
    }
}

static void __pqr_observe_inconclusive(const char *name) {
    __pqr_mark_inconclusive(name, "unknown pointer target");
}

static void __pqr_observe_ptr(const char *name, const void *value, unsigned long long size) {
    if (!value) { __pqr_mark_inconclusive(name, "null pointer"); return; }
    __pqr_observe(name, value, size);
}

static void __pqr_escape(const char *in, char *out, int cap) {
    int j = 0;
    for (int i = 0; in[i] && j < cap - 2; i++) {
        if (in[i] == '"' || in[i] == '\\\\') { out[j++] = '\\\\'; out[j++] = in[i]; }
        else if (in[i] == '\\n' || in[i] == '\\r') out[j++] = ' ';
        else out[j++] = in[i];
    }
    out[j] = 0;
}

static void __pqr_finish(void) {
    FILE *file = fdopen(3, "w");
    if (!file) return;
    fputs("PQR_PROBE_PAYLOAD_V1:", file);
    char detail[512];
    char source_detail[256] = "";
    if (__pqr_inconclusive[0]) snprintf(source_detail, sizeof(source_detail), "%s", __pqr_inconclusive);
    else if (!__pqr_reached) snprintf(source_detail, sizeof(source_detail), "%s", __pqr_error);
    __pqr_escape(source_detail, detail, 512);
    const char *outcome = __pqr_inconclusive[0] ? "inconclusive"
        : (__pqr_reached ? "ok" : (__pqr_error[0] ? "error" : "not-reached"));
    if (__pqr_property_id[0] && strcmp(outcome, "ok") == 0) {
        fprintf(file, "{\\"outcome\\":\\"evidence\\",\\"detail\\":\\"%s\\",\\"reached\\":true,"
                       "\\"error\\":\\"%s\\",\\"protocol\\":\\"pqreadiness-probe/2\\","
                       "\\"test_version\\":\\"1\\",\\"property\\":{\\"id\\":\\"%s\\","
                       "\\"variable\\":\\"%s\\"},\\"target\\":{\\"function\\":\\"%s\\"},"
                       "\\"calls\\":[",
                detail, detail, __pqr_property_id, __pqr_variable, __pqr_target);
        for (int i = 0; i < __pqr_call_count; i++) {
            if (i) fputc(',', file);
            fprintf(file, "{\\"inputs\\":{\\"call\\":%d},\\"observations\\":{", i);
            int obs = 0;
            for (int j = 0; j < __pqr_call_len[i]; j++) {
                if (__pqr_call_duplicate(i, __pqr_call_name[i][j])) continue;
                if (strcmp(__pqr_call_digest[i][j], "unhashable") == 0) continue;
                if (obs++) fputc(',', file);
                fprintf(file, "\\"%s\\":\\"%s\\"",
                        __pqr_call_name[i][j], __pqr_call_digest[i][j]);
            }
            fputs("},\\"observation_errors\\":{", file);
            int err = 0;
            for (int d = 0; d < __pqr_call_dup_len[i]; d++) {
                if (err++) fputc(',', file);
                fprintf(file, "\\"%s\\":\\"duplicate-observation\\"",
                        __pqr_call_dup_name[i][d]);
            }
            for (int j = 0; j < __pqr_call_len[i]; j++) {
                if (__pqr_call_duplicate(i, __pqr_call_name[i][j])) continue;
                if (strcmp(__pqr_call_digest[i][j], "unhashable") != 0) continue;
                if (err++) fputc(',', file);
                fprintf(file, "\\"%s\\":\\"unhashable\\"", __pqr_call_name[i][j]);
            }
            fputs("}}", file);
        }
        fputs("]}\\n", file);
        fflush(file);
        fclose(file);
        return;
    }
    fprintf(file, "{\\"outcome\\":\\"%s\\",\\"detail\\":\\"%s\\",\\"reached\\":%s,"
                   "\\"error\\":\\"%s\\",\\"calls\\":[",
            outcome, (__pqr_reached && !__pqr_inconclusive[0]) ? "" : detail,
            __pqr_reached ? "true" : "false", detail);
    for (int i = 0; i < __pqr_call_count; i++) {
        if (i) fputc(',', file);
        fputc('[', file);
        for (int j = 0; j < __pqr_call_len[i]; j++) {
            if (j) fputc(',', file);
            fprintf(file, "[\\"%s\\",\\"%s\\"]",
                    __pqr_call_name[i][j], __pqr_call_digest[i][j]);
        }
        fputc(']', file);
    }
    fputs("]}\\n", file);
    fflush(file);
    fclose(file);
}
"""

_C_MAIN = """
int main(void) {
    fcntl(3, F_SETFD, FD_CLOEXEC);
    for (int i = 0; i < CALL_COUNT; i++) {
        __pqr_current_len = 0;
        __pqr_current_dup_len = 0;
        CALL_LINE;
        if (__pqr_call_count < __PQR_MAX_CALLS) {
            int n = __pqr_current_len;
            int dn = __pqr_current_dup_len;
            __pqr_call_len[__pqr_call_count] = n;
            __pqr_call_dup_len[__pqr_call_count] = dn;
            for (int j = 0; j < n; j++) {
                memcpy(__pqr_call_digest[__pqr_call_count][j], __pqr_current_digest[j], 65);
                memcpy(__pqr_call_name[__pqr_call_count][j], __pqr_current_name[j],
                       __PQR_NAME_LEN);
            }
            for (int j = 0; j < dn; j++) {
                memcpy(__pqr_call_dup_name[__pqr_call_count][j], __pqr_current_dup_name[j],
                       __PQR_NAME_LEN);
            }
            __pqr_call_count++;
        }
    }
    __pqr_finish();
    return 0;
}
"""


def _c_params(lines: list[str], function: str, before: int) -> list[tuple[str, str]]:
    found = _signature(lines, function, before)
    if found is None:
        return []
    params: list[tuple[str, str]] = []
    for part in _split_params(_clear(found[1])):
        cleaned = part.strip()
        if cleaned in ("void", ""):
            continue
        cleaned = re.sub(r"=\s*.*$", "", cleaned).strip()
        match = re.match(r"(.+?[\s*])([A-Za-z_]\w*)(\s*\[[^\]]*\])?$", cleaned)
        if match:
            params.append((match.group(2), (match.group(1) + (match.group(3) or "")).strip()))
    return params


def _c_literal(kind: str) -> str:
    if re.search(r"char\s*\*", kind):
        return '(char *)"pqreadiness"'
    if "*" in kind or "[" in kind:
        return "NULL"
    if re.search(r"float|double", kind):
        return "0.0"
    return "0"


_C_DECL = (
    r"(?:^|[;{}])\s*"
    r"(?:(?:static|const|volatile|register|extern|unsigned|signed|long|short|struct|class)\s+)*"
    r"(?P<type>(?!(?:return|if|for|while|switch|case|goto|else|do|break|continue|throw)\b)"
    r"[A-Za-z_]\w*(?:::[A-Za-z_]\w*)*(?:\s*<[^;{}]*>)?)\s*"
    r"(?P<ptr>(?:[*&]\s*)*)"
    r"(?P<name>PQR_NAME)\b\s*(?P<array>\[[^\]]*\])?\s*"
    r"(?P<init>=\s*(?P<expr>[^;]*))?"
)


_C_NUMBER_MAX_LENGTH = 128
_C_NUMBER_MAX_INTERMEDIATE = 1 << 40
_C_NUMBER_LIMIT = 1 << 20
_C_TOKEN = re.compile(
    r"\s*(?:(0[xX][0-9a-fA-F]+|[0-9]+)[uUlL]*|(<<|>>|[()+\-*/%&|^~]))")


def _c_number(expr: str) -> int | None:
    """Evaluate a small C integer constant expression without eval()."""
    text = expr.strip()
    if not text or len(text) > _C_NUMBER_MAX_LENGTH:
        return None
    tokens: list[tuple[str, str]] = []
    position = 0
    while position < len(text):
        if text[position:].strip() == "":
            break
        match = _C_TOKEN.match(text, position)
        if not match:
            return None
        if match.group(1) is not None:
            tokens.append(("num", match.group(1)))
        else:
            tokens.append(("op", match.group(2)))
        position = match.end()
    if not tokens:
        return None
    index = 0
    depth = 0

    def parse_number(token: str) -> int:
        if token.lower().startswith("0x"):
            return int(token, 16)
        if len(token) > 1 and token.startswith("0"):
            try:
                return int(token, 8)
            except ValueError:
                raise ValueError("bad octal")
        return int(token, 10)

    def bound(value: int) -> int:
        if abs(value) > _C_NUMBER_MAX_INTERMEDIATE:
            raise ValueError("intermediate overflow")
        return value

    def peek() -> tuple[str, str] | None:
        return tokens[index] if index < len(tokens) else None

    def take() -> tuple[str, str]:
        nonlocal index
        token = tokens[index]
        index += 1
        return token

    def parse_primary() -> int:
        nonlocal depth
        token = peek()
        if token is None:
            raise ValueError("unexpected end")
        kind, value = take()
        if kind == "num":
            return parse_number(value)
        if value == "(":
            depth += 1
            if depth > 32:
                raise ValueError("too deep")
            inner = parse_binary(0)
            closing = peek()
            if closing != ("op", ")"):
                raise ValueError("missing )")
            take()
            depth -= 1
            return inner
        if value in ("+", "-", "~"):
            operand = parse_primary()
            if value == "-":
                return bound(-operand)
            if value == "~":
                return bound(~operand)
            return operand
        raise ValueError("unexpected token")

    precedence = [
        ("|",), ("^",), ("&",), ("<<", ">>"), ("+", "-"), ("*", "/", "%"),
    ]

    def parse_binary(level: int) -> int:
        if level >= len(precedence):
            return parse_primary()
        left = parse_binary(level + 1)
        while True:
            token = peek()
            if token is None or token[0] != "op" or token[1] not in precedence[level]:
                return left
            operator = take()[1]
            right = parse_binary(level + 1)
            if operator == "+":
                left = bound(left + right)
            elif operator == "-":
                left = bound(left - right)
            elif operator == "*":
                left = bound(left * right)
            elif operator in ("/", "%"):
                if right == 0:
                    raise ValueError("division by zero")
                if left < 0 or right < 0:
                    raise ValueError("negative division")
                left = left // right if operator == "/" else left % right
            elif operator == "<<":
                if right < 0 or right > 32:
                    raise ValueError("bad shift")
                left = bound(left << right)
            elif operator == ">>":
                if right < 0 or right > 32 or left < 0:
                    raise ValueError("bad shift")
                left = bound(left >> right)
            elif operator == "&":
                left = bound(left & right)
            elif operator == "|":
                left = bound(left | right)
            else:
                left = bound(left ^ right)

    try:
        value = parse_binary(0)
    except (ValueError, IndexError):
        return None
    if index != len(tokens):
        return None
    if isinstance(value, int) and 0 < value <= _C_NUMBER_LIMIT:
        return value
    return None


def _c_declaration(lines: list[str], name: str, before: int) -> dict | None:
    pattern = re.compile(_C_DECL.replace("PQR_NAME", re.escape(name)))
    found = None
    for index in range(min(before - 1, len(lines))):
        text = _clear(lines[index])
        for match in pattern.finditer(text):
            found = {
                "line": index,
                "type": match.group("type").strip(),
                "ptr": match.group("ptr") or "",
                "array": match.group("array") or "",
                "expr": (match.group("expr") or "").strip() or None,
            }
    return found


def _c_array_length(array: str) -> int | None:
    match = re.fullmatch(r"\[([^\]]*)\]", array.strip())
    if not match:
        return None
    inner = match.group(1).strip()
    if not inner:
        return None
    return _c_number(inner)


_C_STRING_LITERAL = re.compile(r'(?:u8)?"((?:\\.|[^"\\])*)"')


def _c_string_literal_length(text: str) -> int | None:
    """Decoded byte length of adjacent C string literals, or None if not a plain literal."""
    position = 0
    total = 0
    cleaned = text.strip()
    if not cleaned:
        return None
    while position < len(cleaned):
        while position < len(cleaned) and cleaned[position].isspace():
            position += 1
        match = _C_STRING_LITERAL.match(cleaned, position)
        if not match:
            return None
        raw = match.group(1)
        length = 0
        index = 0
        while index < len(raw):
            char = raw[index]
            if char != "\\":
                length += len(char.encode("utf-8"))
                index += 1
                continue
            index += 1
            if index >= len(raw):
                return None
            escape = raw[index]
            if escape in "abfnrtv\\'\"?":
                length += 1
                index += 1
            elif escape in "01234567":
                end = index
                while end < len(raw) and end < index + 3 and raw[end] in "01234567":
                    end += 1
                length += 1
                index = end
            elif escape == "x":
                end = index + 1
                while end < len(raw) and raw[end] in "0123456789abcdefABCDEF":
                    end += 1
                if end == index + 1:
                    return None
                length += 1
                index = end
            elif escape in ("u", "U"):
                width = 4 if escape == "u" else 8
                digits = raw[index + 1:index + 1 + width]
                if len(digits) != width or not re.fullmatch(r"[0-9a-fA-F]+", digits):
                    return None
                code = int(digits, 16)
                if code > 0x10FFFF or 0xD800 <= code <= 0xDFFF:
                    return None
                length += len(chr(code).encode("utf-8"))
                index += 1 + width
            else:
                return None
        total += length
        position = match.end()
    return total


_C_SIZEOF_BYTES = {
    "char": 1, "signed char": 1, "unsigned char": 1,
    "int8_t": 1, "uint8_t": 1, "std::int8_t": 1, "std::uint8_t": 1,
    "char8_t": 1, "std::byte": 1,
    "int16_t": 2, "uint16_t": 2, "std::int16_t": 2, "std::uint16_t": 2,
    "int32_t": 4, "uint32_t": 4, "std::int32_t": 4, "std::uint32_t": 4,
    "int64_t": 8, "uint64_t": 8, "std::int64_t": 8, "std::uint64_t": 8,
}

_C_TARGET_SIZED_TYPES = {
    "short", "short int", "signed short", "signed short int",
    "unsigned short", "unsigned short int",
    "int", "signed", "signed int", "unsigned", "unsigned int",
    "long", "long int", "signed long", "signed long int",
    "unsigned long", "unsigned long int",
    "long long", "long long int", "signed long long", "signed long long int",
    "unsigned long long", "unsigned long long int",
    "float", "double", "long double",
    "char16_t", "char32_t", "wchar_t",
}


def _c_type_size(type_text: str) -> int | None:
    cleaned = re.sub(r"\b(?:const|volatile|static|register)\b", " ", type_text)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    if not cleaned or re.search(r"[*&<>\[]", cleaned):
        return None
    return _C_SIZEOF_BYTES.get(cleaned)


def _c_type_size_expr(type_text: str) -> str | None:
    """Byte-size expression evaluated by the target compiler, or None if unknown."""
    cleaned = re.sub(r"\b(?:const|volatile|static|register)\b", " ", type_text)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    if not cleaned or re.search(r"[*&<>\[]", cleaned):
        return None
    size = _C_SIZEOF_BYTES.get(cleaned)
    if size is not None:
        return str(size)
    if cleaned in _C_TARGET_SIZED_TYPES:
        return f"sizeof({cleaned})"
    return None


def _c_unwrap_parentheses(text: str) -> str:
    while text.startswith("("):
        depth = 0
        closing = -1
        for index, char in enumerate(text):
            if char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
                if depth == 0:
                    closing = index
                    break
        if closing != len(text) - 1:
            break
        text = text[1:-1].strip()
    return text


def _c_pointer_expr_size(expr: str | None) -> str | None:
    """C expression for the pointed allocation's byte count, or None if unknown.

    Sizes of ABI-dependent types are emitted as sizeof(T) so the target
    compiler, not this host process, decides the byte count.
    """
    if expr is None:
        return None
    text = expr.strip()
    while True:
        unwrapped = _c_unwrap_parentheses(text)
        stripped = re.sub(r"^\((?:[^()]*)\)\s*", "", unwrapped)
        if stripped == text:
            break
        text = stripped
    if not text:
        return None
    literal = _c_string_literal_length(text)
    if literal is not None:
        return str(literal)
    match = re.fullmatch(r"malloc\s*\(\s*([^()]+?)\s*\)", text)
    if match:
        size = _c_number(match.group(1))
        if size is not None and 0 < size <= _C_NUMBER_LIMIT:
            return str(size)
        return None
    match = re.fullmatch(r"calloc\s*\(\s*([^,()]+?)\s*,\s*([^,()]+?)\s*\)", text)
    if match:
        left, right = _c_number(match.group(1)), _c_number(match.group(2))
        if left and right and 0 < left * right <= _C_NUMBER_LIMIT:
            return str(left * right)
        return None
    match = re.fullmatch(
        r"new\s+(?P<type>[A-Za-z_][\w:]*(?:\s+[A-Za-z_]\w*)*)\s*"
        r"\[\s*(?P<count>[^\[\]]*?)\s*\]\s*(?:\(\s*\)|\{\s*\})?", text)
    if match:
        count = _c_number(match.group("count"))
        element = _c_type_size_expr(match.group("type"))
        if element is None or count is None or count <= 0:
            return None
        if element.isdecimal():
            total = count * int(element)
            return str(total) if total <= _C_NUMBER_LIMIT else None
        # Target-compiler sizeof: bound the element count so the probe cannot
        # hash an arbitrarily large buffer; sizeof of any standard type is <= 16.
        if count * 16 > _C_NUMBER_LIMIT:
            return None
        return f"{count} * {element}"
    return None


def _c_pointer_expr_length(expr: str | None) -> int | None:
    size = _c_pointer_expr_size(expr)
    if size is None or not size.isdecimal():
        return None
    value = int(size)
    return value if 0 < value <= _C_NUMBER_LIMIT else None


def _c_pointer_state(lines: list[str], name: str, before: int, decl: dict | None) -> tuple[str | None, bool]:
    """Last assigned expression and whether pointer arithmetic changed the address.

    C/C++ treat newlines as whitespace, so the prefix is analysed as one token
    stream: operators and identifiers may be split across lines. Anything that
    might change the address is treated conservatively.
    """
    last_expr = decl.get("expr") if decl is not None else None
    modified = False
    ident = r"(?<![\w.>])" + re.escape(name) + r"(?!\w)"
    assign = re.compile(ident + r"\s*=(?!=)\s*([^;]+)")
    modify = re.compile(
        r"(?:\+\+|--)\s*" + ident
        + r"|" + ident + r"\s*(?:\+\+|--|\+=|-=)"
        + r"|&\s*" + ident + r"(?!\s*\[)"
    )
    decl_pattern = re.compile(_C_DECL.replace("PQR_NAME", re.escape(name)))
    cleared = [_clear(lines[index]) for index in range(min(before - 1, len(lines)))]
    for match in assign.finditer("\n".join(cleared)):
        last_expr = match.group(1).strip()
    modify_lines = list(cleared)
    if decl is not None and 0 <= decl.get("line", -1) < len(modify_lines):
        modify_lines[decl["line"]] = decl_pattern.sub("", modify_lines[decl["line"]])
    if modify.search("\n".join(modify_lines)):
        modified = True
    return last_expr, modified


def _c_observation(lines: list[str], before: int, name: str,
                   params: dict[str, str]) -> str:
    quoted = _quote(name)
    decl = _c_declaration(lines, name, before)
    param_type = params.get(name)
    if decl is not None:
        type_text, ptr, array, is_local = decl["type"], decl["ptr"], decl["array"], True
    elif param_type is not None:
        match = re.match(r"^(.*?)(\s*\[[^\]]*\])?$", param_type.strip())
        type_text = match.group(1).strip() if match else param_type
        array = (match.group(2) or "").strip() if match else ""
        ptr = ""
        is_local = False
    else:
        return f"__pqr_observe_inconclusive({quoted});"

    cleaned = re.sub(r"\b(?:const|volatile|static|register|extern)\b", "", type_text).strip()
    has_pointer = "*" in ptr or "*" in cleaned
    is_array = bool(array)
    is_string_type = bool(re.search(r"\b(?:std::)?string\b", cleaned)) and not has_pointer

    if is_string_type:
        return f"__pqr_observe({quoted}, ({name}).data(), ({name}).size());"
    if is_local and is_array and not has_pointer:
        return f"__pqr_observe({quoted}, &({name}), sizeof({name}));"
    if is_local and is_array and has_pointer:
        return f"__pqr_observe_inconclusive({quoted});"
    if has_pointer or is_array:
        if is_array and has_pointer:
            return f"__pqr_observe_inconclusive({quoted});"
        dimension = _c_array_length(array) if is_array and not is_local else None
        if dimension:
            return f"__pqr_observe_ptr({quoted}, {name}, {dimension});"
        if is_array and is_local:
            return f"__pqr_observe({quoted}, &({name}), sizeof({name}));"
        expr, modified = _c_pointer_state(lines, name, before, decl)
        if modified:
            return f"__pqr_observe_inconclusive({quoted});"
        size = _c_pointer_expr_size(expr)
        if size is None:
            return f"__pqr_observe_inconclusive({quoted});"
        return f"__pqr_observe_ptr({quoted}, {name}, {size});"
    return f"__pqr_observe({quoted}, &({name}), sizeof({name}));"


def _c_program(test: Any, root: str, language: str, compiler: str) -> dict:
    _check(compiler, language)
    lines = _target_lines(root, test)
    params = _c_params(lines, test.function, test.line)
    param_types = dict(params)
    patched = _instrument(
        lines, test.line, test.names,
        lambda name: _c_observation(lines, test.line, name, param_types))
    source = "".join(patched)
    if re.search(r"\bint\s+main\s*\(", source):
        source = re.sub(r"\bint\s+main\s*\(", "int __pqr_original_main(", source, count=1)
    args = ", ".join(_c_literal(kind) for _, kind in params)
    property_id, variable = _probe_property(test)
    helper = (_C_HELPER.replace("__PQR_PROPERTY_LITERAL__", _quote(property_id))
              .replace("__PQR_VARIABLE_LITERAL__", _quote(variable))
              .replace("__PQR_TARGET_LITERAL__", _quote(test.function)))
    main = (_C_MAIN.replace("CALL_LINE", f"{test.function}({args});")
            .replace("CALL_COUNT", str(CALLS)))
    filename = "probe.cpp" if language == "c++" else "probe.c"
    return {
        "files": {filename: helper + "\n" + source + "\n" + main},
        "commands": [
            {"argv": [compiler, "-w", "-o", "probe", filename], "phase": "build"},
            {"argv": ["./probe"], "phase": "run"},
        ],
    }


@_engine_generated
def c_program(test: Any, root: str) -> dict:
    return _c_program(test, root, "c", "gcc")


@_engine_generated
def cpp_program(test: Any, root: str) -> dict:
    return _c_program(test, root, "c++", "g++")


# ------------------------------------------------------------------- C# ------

_CSHARP_PROBE = """using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

public static class __PqrProbe {
    public static readonly List<string[]> current = new List<string[]>();
    public static readonly List<List<string[]>> calls = new List<List<string[]>>();
    public static bool started = false;
    public static bool reached = false;
    public static string error = "";
    public static string propertyId = __PQR_PROPERTY_LITERAL__;
    public static string variable = __PQR_VARIABLE_LITERAL__;
    public static string target = __PQR_TARGET_LITERAL__;

    public static string Sha256(string text) {
        using (var sha = System.Security.Cryptography.SHA256.Create()) {
            byte[] hash = sha.ComputeHash(Encoding.UTF8.GetBytes(text));
            var outText = new StringBuilder();
            foreach (byte b in hash) outText.Append(b.ToString("x2"));
            return outText.ToString();
        }
    }

    static string Render(object value) {
        if (value == null) return "null";
        if (value is Array) {
            var parts = new List<string>();
            foreach (object item in (Array) value) parts.Add(Render(item));
            return "[" + string.Join(",", parts) + "]";
        }
        return Convert.ToString(value);
    }

    public static void Observe(string name, object value) {
        reached = true;
        string[] pair = new string[] { name, Sha256("pqreadiness-probe/observe/v1\\0" + Render(value)) };
        foreach (string[] item in current) {
            if (item[0] == pair[0] && item[1] == pair[1]) return;
        }
        current.Add(pair);
    }

    public static void Reset() {
        if (started) calls.Add(new List<string[]>(current));
        current.Clear();
        started = true;
    }

    public static string Escape(string text) {
        var outText = new StringBuilder();
        foreach (char ch in text) {
            if (ch == '"' || ch == '\\\\') outText.Append('\\\\').Append(ch);
            else if (ch == '\\n') outText.Append("\\\\n");
            else if (ch == '\\r') outText.Append("\\\\r");
            else if (ch < ' ') outText.Append(' ');
            else outText.Append(ch);
        }
        return outText.ToString();
    }

    public static void Write() {
        if (started) { calls.Add(new List<string[]>(current)); started = false; }
        string outcome = "ok", detail = "";
        if (!reached && error.Length > 0) { outcome = "error"; detail = error; }
        else if (!reached) { outcome = "not-reached"; }
        var json = new StringBuilder();
        if (propertyId.Length > 0 && outcome == "ok") {
            json.Append("{\\"outcome\\":\\"evidence\\",\\"detail\\":\\"").Append(Escape(detail))
                .Append("\\",\\"reached\\":true,\\"error\\":\\"").Append(Escape(error))
                .Append("\\",\\"protocol\\":\\"pqreadiness-probe/2\\",\\"test_version\\":\\"1\\"")
                .Append(",\\"property\\":{\\"id\\":\\"").Append(Escape(propertyId))
                .Append("\\",\\"variable\\":\\"").Append(Escape(variable))
                .Append("\\"},\\"target\\":{\\"function\\":\\"").Append(Escape(target))
                .Append("\\"},\\"calls\\":[");
            for (int i = 0; i < calls.Count; i++) {
                if (i > 0) json.Append(',');
                json.Append("{\\"inputs\\":{\\"call\\":").Append(i).Append("},\\"observations\\":{");
                List<string[]> call = calls[i];
                for (int j = 0; j < call.Count; j++) {
                    if (j > 0) json.Append(',');
                    json.Append("\\"").Append(Escape(call[j][0]))
                        .Append("\\":\\"").Append(Escape(call[j][1])).Append("\\"");
                }
                json.Append("}}");
            }
            json.Append("]}");
            {
                try {
                    byte[] frame = Encoding.UTF8.GetBytes("PQR_PROBE_PAYLOAD_V1:" + json.ToString() + "\\n");
                    using (var stream = new FileStream("/proc/self/fd/3", FileMode.Open, FileAccess.Write, FileShare.ReadWrite))
                        stream.Write(frame, 0, frame.Length);
                } catch (IOException ignored) {}
            }
            return;
        }
        json.Append("{\\"outcome\\":\\"").Append(outcome)
            .Append("\\",\\"detail\\":\\"").Append(Escape(detail))
            .Append("\\",\\"reached\\":").Append(reached ? "true" : "false")
            .Append(",\\"error\\":\\"").Append(Escape(error))
            .Append("\\",\\"calls\\":[");
        for (int i = 0; i < calls.Count; i++) {
            if (i > 0) json.Append(',');
            json.Append('[');
            List<string[]> call = calls[i];
            for (int j = 0; j < call.Count; j++) {
                if (j > 0) json.Append(',');
                json.Append("[\\"").Append(Escape(call[j][0]))
                    .Append("\\",\\"").Append(Escape(call[j][1])).Append("\\"]");
            }
            json.Append(']');
        }
        json.Append("]}");
        {
            try {
                byte[] frame = Encoding.UTF8.GetBytes("PQR_PROBE_PAYLOAD_V1:" + json.ToString() + "\\n");
                using (var stream = new FileStream("/proc/self/fd/3", FileMode.Open, FileAccess.Write, FileShare.ReadWrite))
                    stream.Write(frame, 0, frame.Length);
            } catch (IOException ignored) {}
        }
    }
}
"""

_CSHARP_DRIVER = """
public static class __PqrDriver {
    [System.Runtime.InteropServices.DllImport("libc")]
    static extern int fcntl(int fd, int cmd, int arg);
    public static void Main() {
        fcntl(3, 2, 1);
        try {
            Type target = null;
            foreach (Type candidate in typeof(__PqrDriver).Assembly.GetTypes()) {
                if (candidate.FullName == TARGET_CLASS) { target = candidate; break; }
            }
            if (target == null) {
                __PqrProbe.error = "class not found: " + TARGET_CLASS;
                __PqrProbe.Write();
                return;
            }
            System.Reflection.MethodInfo method = null;
            foreach (System.Reflection.MethodInfo candidate in target.GetMethods(
                    System.Reflection.BindingFlags.Public |
                    System.Reflection.BindingFlags.NonPublic |
                    System.Reflection.BindingFlags.Static |
                    System.Reflection.BindingFlags.Instance)) {
                if (candidate.Name == TARGET_FUNCTION
                        && candidate.GetParameters().Length == ARG_COUNT) {
                    method = candidate;
                    break;
                }
            }
            if (method == null) {
                __PqrProbe.error = "method not found: " + TARGET_FUNCTION;
                __PqrProbe.Write();
                return;
            }
            object instance = method.IsStatic ? null : Activator.CreateInstance(target);
            for (int i = 0; i < CALL_COUNT; i++) {
                __PqrProbe.Reset();
                try {
                    method.Invoke(instance, new object[] { ARGS });
                } catch (Exception exc) {
                    Exception cause = exc.InnerException ?? exc;
                    __PqrProbe.error = cause.GetType().Name + ": " + cause.Message;
                }
            }
        } catch (Exception exc) {
            __PqrProbe.error = exc.GetType().Name + ": " + exc.Message;
        }
        __PqrProbe.Write();
    }
}
"""


def _csharp_params(lines: list[str], function: str, before: int) -> list[tuple[str, str]]:
    found = _signature(lines, function, before)
    if found is None:
        return []
    params: list[tuple[str, str]] = []
    for part in _split_params(_clear(found[1])):
        cleaned = re.sub(r"=.*$", "", part).strip()
        match = re.match(r"(.+?)\s+([A-Za-z_]\w*)$", cleaned)
        if match:
            params.append((match.group(2), match.group(1).strip()))
    return params


def _csharp_literal(kind: str) -> str:
    if kind == "string":
        return '"pqreadiness"'
    if kind == "byte[]":
        return "new byte[]{1, 2, 3}"
    if kind in ("int", "long", "short", "byte", "char"):
        return "1"
    if kind == "bool":
        return "false"
    if kind == "float":
        return "0.0f"
    if kind == "double":
        return "0.0"
    return "null"


_CSHARP_TOKEN = re.compile(
    r"(?P<namespace>\bnamespace\s+(?P<ns>[A-Za-z_]\w*(?:\s*\.\s*[A-Za-z_]\w*)*))"
    r"|\b(?:class|struct|record(?:\s+(?:class|struct))?)\s+(?P<type_name>[A-Za-z_]\w*)"
    r"|(?P<open>\{)|(?P<close>\})|(?P<semi>;)")
_CSHARP_LITERALS = re.compile(
    r'@"(?:""|[^"])*"'
    r'|"(?:\\.|[^"\\])*"'
    r"|'(?:\\.|[^'\\])*'"
    r'|`(?:\\.|[^`\\])*`')


def _csharp_generic_arity(text: str, position: int) -> int:
    cursor = position
    while cursor < len(text) and text[cursor].isspace():
        cursor += 1
    if cursor >= len(text) or text[cursor] != "<":
        return 0
    depth = 0
    commas = 0
    for index in range(cursor, len(text)):
        char = text[index]
        if char == "<":
            depth += 1
        elif char == ">":
            depth -= 1
            if depth == 0:
                return commas + 1
        elif char == "," and depth == 1:
            commas += 1
        elif char in "{;" and depth > 0:
            return 0
    return 0


def _csharp_enclosing_class(lines: list[str], before: int) -> str:
    """Qualified C# type name (Namespace.Outer+Inner) enclosing ``before``.

    Handles block and file-scoped namespaces, nested namespaces and nested
    type declarations.  It is a brace/structure pass, not a compiler: code
    generated by preprocessor directives or macros is not modelled and an
    unresolved type returns an empty string so the caller can ask for manual
    review instead of probing a wrong class.
    """
    text = _clear("\n".join(lines[:max(0, min(before, len(lines)))]))
    text = _CSHARP_LITERALS.sub(lambda match: " " * len(match.group(0)), text)
    stack: list[tuple[str, str]] = []
    pending: tuple[str, str] | None = None
    file_namespace = ""
    for match in _CSHARP_TOKEN.finditer(text):
        if match.group("namespace") is not None:
            pending = ("namespace", match.group("ns").replace(" ", ""))
        elif match.group("type_name") is not None:
            name = match.group("type_name")
            arity = _csharp_generic_arity(text, match.end())
            pending = ("type", f"{name}`{arity}" if arity else name)
        elif match.group("open") is not None:
            stack.append(pending if pending is not None else ("block", ""))
            pending = None
        elif match.group("close") is not None:
            if stack:
                stack.pop()
            pending = None
        elif match.group("semi") is not None:
            if pending is not None and pending[0] == "namespace":
                file_namespace = pending[1]
            pending = None
    namespaces: list[str] = []
    types: list[str] = []
    if file_namespace:
        namespaces.extend(part for part in file_namespace.split(".") if part)
    for kind, name in stack:
        if kind == "namespace":
            namespaces.extend(part for part in name.split(".") if part)
        elif kind == "type":
            types.append(name)
    if not types:
        return ""
    type_name = "+".join(types) if len(types) > 1 else types[0]
    return ".".join([*namespaces, type_name]) if namespaces else type_name


@_engine_generated
def csharp_program(test: Any, root: str) -> dict:
    compiler = _csharp_compiler()
    if compiler is None:
        raise ToolchainMissing("unsupported: для языка csharp нет компилятора csc/mcs/mono-csc")
    _check("mono", "csharp")
    lines = _target_lines(root, test)
    patched = _instrument(lines, test.line, test.names,
                          lambda name: f'__PqrProbe.Observe("{name}", {name});')
    cls = _csharp_enclosing_class(lines, test.line)
    if not cls:
        raise TargetUnresolved(
            f"inconclusive: не удалось однозначно определить класс C# для метода {test.function}")
    if "`" in cls:
        raise TargetUnresolved(
            f"inconclusive: generic-класс C# {cls} требует аргументы типа, проверка невозможна")
    params = _csharp_params(lines, test.function, test.line)
    args = ", ".join(_csharp_literal(kind) for _, kind in params)
    property_id, variable = _probe_property(test)
    probe = (_CSHARP_PROBE.replace("__PQR_PROPERTY_LITERAL__", _quote(property_id))
             .replace("__PQR_VARIABLE_LITERAL__", _quote(variable))
             .replace("__PQR_TARGET_LITERAL__", _quote(test.function)))
    driver = (_CSHARP_DRIVER.replace("TARGET_CLASS", f'"{cls}"')
              .replace("TARGET_FUNCTION", f'"{test.function}"')
              .replace("ARG_COUNT", str(len(params)))
              .replace("ARGS", args)
              .replace("CALL_COUNT", str(CALLS)))
    return {
        "files": {"Probe.cs": probe + "\n" + driver,
                  "Target.cs": "".join(patched)},
        "commands": [
            {"argv": [compiler, "-nologo", "-main:__PqrDriver", "-out:probe.exe",
                      "Probe.cs", "Target.cs"], "phase": "build"},
            {"argv": ["mono", "probe.exe"], "phase": "run"},
        ],
    }
