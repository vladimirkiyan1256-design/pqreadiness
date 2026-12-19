"""Generated tests for compiled and JIT languages (master specification §6.3–§6.4, §7.5).

Each language gets the same treatment as the Python probe: a copy of the
target file is instrumented on the sink line, a small driver calls the target
function twice with synthesised arguments and records SHA-256 digests of the
tracked variables (never the values themselves).  The generated program is
built and run inside the §6.4 bubblewrap sandbox through
``harness.run_program`` — nothing runs on the host.

The digest is SHA-256 (64 hex chars) over the language's own value
representation (Go ``%#v``, Java ``String.valueOf``/``Arrays``, JS
``JSON.stringify``, Rust ``{:?}``, raw bytes for C/C++).  Equality between
the two calls decides ``reproduced``/``not-reproduced``, so a collision must
not be feasible; the digest also keeps secrets out of reports.

Arguments are zero-like values typed from the target function's own signature.
A signature or type the generator cannot understand makes the program fail to
build and the test reports ``error``, never a finding — the same contract as
the Python synthesizer.  Only single-file functions can be reached: a target
that cannot compile alone reports the compiler error, not a negative result.

When the language's toolchain is missing, the runner reports ``unsupported``
with the missing compiler's name.
"""
from __future__ import annotations

import re
import shutil
import subprocess
from typing import Any

CALLS = 2


class ToolchainMissing(RuntimeError):
    """The language's compiler/interpreter is not installed on this host."""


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


def _clear(text: str) -> str:
    return re.sub(r"//.*|/\*.*?\*/", "", text, flags=re.S)


TOOLCHAINS = {
    "python": (),
    "go": ("go",),
    "java": ("javac", "java"),
    "javascript": ("node",),
    "rust": ("rustc",),
    "c": ("gcc",),
    "c++": ("g++",),
    "csharp": ("csc", "mono"),
}


def _compiler_works(binary: str, path: str) -> bool:
    try:
        done = subprocess.run([path, "--version"], capture_output=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return False
    return done.returncode == 0


def toolchain_available(language: str) -> bool:
    """True when every binary the language runner invokes is usable."""
    required = TOOLCHAINS.get(language)
    if required is None:
        return False
    found = [shutil.which(binary) for binary in required]
    if not all(found):
        return False
    if language == "rust":
        return _compiler_works("rustc", found[0])
    return True


def _check(binary: str, language: str) -> str:
    found = shutil.which(binary)
    if not found:
        raise ToolchainMissing(f"unsupported: для языка {language} нет компилятора {binary}")
    if binary == "rustc" and not _compiler_works(binary, found):
        raise ToolchainMissing(
            f"unsupported: для языка {language} компилятор {binary} не работает")
    return found


def _quote(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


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
)

var __pqrCalls [][][2]string
var __pqrCurrent [][2]string
var __pqrReached bool
var __pqrError string

func __pqrSha256(text string) string {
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

func __pqrCall() {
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
\tfor i := 0; i < CALL_COUNT; i++ {
\t\t__pqrCurrent = nil
\t\t__pqrCall()
\t}
\toutcome := "ok"
\tdetail := ""
\tif !__pqrReached && __pqrError != "" {
\t\toutcome = "error"
\t\tdetail = __pqrError
\t} else if !__pqrReached {
\t\toutcome = "not-reached"
\t}
\tpayload := map[string]interface{}{
\t\t"outcome": outcome, "detail": detail, "reached": __pqrReached,
\t\t"calls": __pqrCalls, "error": __pqrError,
\t}
\tdata, _ := json.Marshal(payload)
\t_ = os.WriteFile(os.Getenv("PQR_TEST_RESULT"), data, 0644)
\tos.Exit(0)
}

func main() {}
"""


def go_program(test: Any, root: str) -> dict:
    _check("go", "go")
    lines = _target_lines(root, test)
    patched = _instrument(lines, test.line, test.names,
                          lambda name: f"__pqrObserve({_quote(name)}, {name})")
    source = re.sub(r"^(\s*package\s+)\w+", r"\1main", "".join(patched), count=1, flags=re.M)
    params = _go_params(lines, test.function, test.line)
    args = ", ".join(_go_literal(kind) for _, kind in params)
    helper = (_GO_HELPER.replace("TARGET_FUNCTION", test.function)
              .replace("CALL_ARGS", args)
              .replace("CALL_COUNT", str(CALLS)))
    return {
        "files": {"main.go": source, "pqr_probe.go": helper},
        "commands": [
            {"argv": ["go", "build", "-o", "probe", "."], "phase": "build"},
            {"argv": ["./probe"], "phase": "run"},
        ],
    }


# ------------------------------------------------------------------- Java ----

_JAVA_PROBE = """PACKAGE
import java.io.*;
import java.lang.reflect.*;
import java.nio.file.*;
import java.util.*;

public class __PqrProbe {
    public static final List<String[]> current = new ArrayList<>();
    public static final List<List<String[]>> calls = new ArrayList<>();
    public static boolean reached = false;
    public static String error = "";

    public static String sha256(String text) {
        try {
            byte[] digest = java.security.MessageDigest.getInstance("SHA-256")
                .digest(text.getBytes(java.nio.charset.StandardCharsets.UTF_8));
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
        String[] pair = new String[]{name, sha256(render(value))};
        for (String[] item : current) {
            if (item[0].equals(pair[0]) && item[1].equals(pair[1])) return;
        }
        current.add(pair);
    }

    public static void reset() {
        current.clear();
        calls.add(current);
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
        String outcome = "ok", detail = "";
        if (!reached && !error.isEmpty()) { outcome = "error"; detail = error; }
        else if (!reached) { outcome = "not-reached"; }
        StringBuilder json = new StringBuilder();
        json.append("{\\"outcome\\":\\"").append(outcome)
            .append("\\",\\"detail\\":\\"").append(escape(detail))
            .append("\\",\\"reached\\":").append(reached)
            .append(",\\"error\\":\\"").append(escape(error))
            .append("\\",\\"calls\\":[");
        for (int i = 0; i < calls.size(); i++) {
            if (i > 0) json.append(',');
            json.append('[');
            List<String[]> call = calls.get(i);
            for (int j = 0; j < call.size(); j++) {
                if (j > 0) json.append(',');
                json.append("[\\"").append(escape(call.get(j)[0]))
                    .append("\\",\\"").append(escape(call.get(j)[1])).append("\\"]");
            }
            json.append(']');
        }
        json.append("]}");
        try {
            Files.writeString(Paths.get(System.getenv("PQR_TEST_RESULT")), json.toString());
        } catch (IOException exc) {
            throw new RuntimeException(exc);
        }
    }
}
"""

_JAVA_DRIVER = """PACKAGE
import java.lang.reflect.*;

public class __PqrDriver {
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
                    __PqrProbe.error = cause.getClass().getSimpleName() + ": "
                        + String.valueOf(cause.getMessage());
                }
            }
        } catch (Throwable exc) {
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
    probe = _JAVA_PROBE.replace("PACKAGE", package_line)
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
            {"argv": ["javac", "-nowarn", "-d", "classes", *files], "phase": "build"},
            {"argv": ["java", "-cp", "classes", main_class], "phase": "run"},
        ],
    }


# ------------------------------------------------------------- JavaScript ----

_JS_HELPER = """var __pqrCalls = [];
var __pqrCurrent = [];
var __pqrReached = false;
var __pqrError = "";
var __pqrCrypto = require("crypto");
function __pqrSha256(text) {
  return __pqrCrypto.createHash("sha256").update(String(text), "utf8").digest("hex");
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
require("fs").writeFileSync(process.env.PQR_TEST_RESULT, JSON.stringify({
  outcome: __outcome, detail: __detail, reached: __pqrReached,
  calls: __pqrCalls, error: __pqrError
}));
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


def javascript_program(test: Any, root: str) -> dict:
    _check("node", "javascript")
    lines = _target_lines(root, test)
    patched = _instrument(lines, test.line, test.names,
                          lambda name: f"__pqrObserve({_quote(name)}, {name});")
    params = _js_params(lines, test.function, test.line)
    args = ", ".join(_js_literal(test.args.get(name)) for name in params)
    driver = (_JS_DRIVER.replace("TARGET_CALL", f"{test.function}({args});")
              .replace("CALL_COUNT", str(CALLS)))
    source = _JS_HELPER + "".join(patched) + "\n" + driver
    return {
        "files": {"probe.js": source},
        "commands": [{"argv": ["node", "probe.js"], "phase": "run"}],
    }


# ------------------------------------------------------------------- Rust ----

_RUST_HELPER = """use std::io::Write;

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
    let pair = (name.to_string(), __pqr_sha256(&format!("{:?}", value)));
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
    let mut json = format!(
        "{{\\"outcome\\":\\"{}\\",\\"detail\\":\\"{}\\",\\"reached\\":{},\\"error\\":\\"{}\\",\\"calls\\":[",
        outcome, __pqr_escape(&detail), reached, __pqr_escape(&error));
    let calls = __PQR_CALLS.lock().unwrap().clone();
    let mut rendered = Vec::new();
    for call in calls {
        let pairs: Vec<String> = call.iter()
            .map(|(name, digest)| format!("[\\"{}\\",\\"{}\\"]",
                                           __pqr_escape(name), __pqr_escape(digest)))
            .collect();
        rendered.push(format!("[{}]", pairs.join(",")));
    }
    json.push_str(&rendered.join(","));
    json.push_str("]}");
    let path = std::env::var("PQR_TEST_RESULT").unwrap_or_default();
    if let Ok(mut file) = std::fs::File::create(path) {
        let _ = file.write_all(json.as_bytes());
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


def rust_program(test: Any, root: str) -> dict:
    _check("rustc", "rust")
    lines = _target_lines(root, test)
    patched = _instrument(lines, test.line, test.names,
                          lambda name: f"__pqr_observe({_quote(name)}, &{name});")
    source = "".join(patched)
    source = re.sub(r"\bfn\s+main\s*\(", "fn __pqr_original_main(", source, count=1)
    params = _rust_params(lines, test.function, test.line)
    args = ", ".join(_rust_literal(kind) for _, kind in params)
    helper = (_RUST_HELPER.replace("TARGET_CALL", f"{test.function}({args})")
              .replace("CALL_COUNT", str(CALLS)))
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

#define __PQR_MAX_CALLS 64
#define __PQR_MAX_PAIRS 16
#define __PQR_NAME_LEN 64

static int __pqr_reached = 0;
static char __pqr_error[256] = "";
static int __pqr_call_count = 0;
static int __pqr_call_len[__PQR_MAX_CALLS];
static char __pqr_call_digest[__PQR_MAX_CALLS][__PQR_MAX_PAIRS][65];
static char __pqr_call_name[__PQR_MAX_CALLS][__PQR_MAX_PAIRS][__PQR_NAME_LEN];

static int __pqr_current_len = 0;
static char __pqr_current_digest[__PQR_MAX_PAIRS][65];
static char __pqr_current_name[__PQR_MAX_PAIRS][__PQR_NAME_LEN];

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
    __pqr_sha256((const unsigned char *) value, size, digest);
    for (int i = 0; i < __pqr_current_len; i++) {
        if (strncmp(__pqr_current_name[i], name, __PQR_NAME_LEN - 1) == 0
                && strcmp(__pqr_current_digest[i], digest) == 0) return;
    }
    if (__pqr_current_len < __PQR_MAX_PAIRS) {
        snprintf(__pqr_current_name[__pqr_current_len], __PQR_NAME_LEN, "%s", name);
        memcpy(__pqr_current_digest[__pqr_current_len], digest, 65);
        __pqr_current_len++;
    }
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
    const char *path = getenv("PQR_TEST_RESULT");
    if (!path) return;
    FILE *file = fopen(path, "w");
    if (!file) return;
    char detail[512];
    __pqr_escape(__pqr_error, detail, 512);
    const char *outcome = __pqr_reached ? "ok" : (__pqr_error[0] ? "error" : "not-reached");
    fprintf(file, "{\\"outcome\\":\\"%s\\",\\"detail\\":\\"%s\\",\\"reached\\":%s,"
                   "\\"error\\":\\"%s\\",\\"calls\\":[",
            outcome, __pqr_reached ? "" : detail,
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
    fputs("]}", file);
    fclose(file);
}
"""

_C_MAIN = """
int main(void) {
    for (int i = 0; i < CALL_COUNT; i++) {
        __pqr_current_len = 0;
        CALL_LINE;
        if (__pqr_call_count < __PQR_MAX_CALLS) {
            int n = __pqr_current_len;
            __pqr_call_len[__pqr_call_count] = n;
            for (int j = 0; j < n; j++) {
                memcpy(__pqr_call_digest[__pqr_call_count][j], __pqr_current_digest[j], 65);
                memcpy(__pqr_call_name[__pqr_call_count][j], __pqr_current_name[j],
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


def _c_program(test: Any, root: str, language: str, compiler: str) -> dict:
    _check(compiler, language)
    lines = _target_lines(root, test)
    patched = _instrument(lines, test.line, test.names,
                          lambda name: f"__pqr_observe({_quote(name)}, &({name}), sizeof({name}));")
    source = "".join(patched)
    if re.search(r"\bint\s+main\s*\(", source):
        source = re.sub(r"\bint\s+main\s*\(", "int __pqr_original_main(", source, count=1)
    params = _c_params(lines, test.function, test.line)
    args = ", ".join(_c_literal(kind) for _, kind in params)
    main = (_C_MAIN.replace("CALL_LINE", f"{test.function}({args});")
            .replace("CALL_COUNT", str(CALLS)))
    filename = "probe.cpp" if language == "c++" else "probe.c"
    return {
        "files": {filename: _C_HELPER + "\n" + source + "\n" + main},
        "commands": [
            {"argv": [compiler, "-w", "-o", "probe", filename], "phase": "build"},
            {"argv": ["./probe"], "phase": "run"},
        ],
    }


def c_program(test: Any, root: str) -> dict:
    return _c_program(test, root, "c", "gcc")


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
    public static bool reached = false;
    public static string error = "";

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
        string[] pair = new string[] { name, Sha256(Render(value)) };
        foreach (string[] item in current) {
            if (item[0] == pair[0] && item[1] == pair[1]) return;
        }
        current.Add(pair);
    }

    public static void Reset() {
        current.Clear();
        calls.Add(current);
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
        string outcome = "ok", detail = "";
        if (!reached && error.Length > 0) { outcome = "error"; detail = error; }
        else if (!reached) { outcome = "not-reached"; }
        var json = new StringBuilder();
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
        File.WriteAllText(Environment.GetEnvironmentVariable("PQR_TEST_RESULT"),
                          json.ToString());
    }
}
"""

_CSHARP_DRIVER = """
public static class __PqrDriver {
    public static void Main() {
        try {
            Type target = null;
            foreach (Type candidate in typeof(__PqrDriver).Assembly.GetTypes()) {
                if (candidate.Name == TARGET_CLASS) { target = candidate; break; }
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


def _csharp_enclosing_class(lines: list[str], before: int) -> str:
    depth = 0
    name = ""
    for index in range(min(before, len(lines))):
        text = _clear(lines[index])
        for match in re.finditer(r"\b(?:class|struct|record)\s+([A-Za-z_]\w*)", text):
            if depth == 0:
                name = match.group(1)
        depth += text.count("{") - text.count("}")
    return name or "Target"


def csharp_program(test: Any, root: str) -> dict:
    _check("csc", "csharp")
    _check("mono", "csharp")
    lines = _target_lines(root, test)
    patched = _instrument(lines, test.line, test.names,
                          lambda name: f'__PqrProbe.Observe("{name}", {name});')
    cls = _csharp_enclosing_class(lines, test.line)
    params = _csharp_params(lines, test.function, test.line)
    args = ", ".join(_csharp_literal(kind) for _, kind in params)
    driver = (_CSHARP_DRIVER.replace("TARGET_CLASS", f'"{cls}"')
              .replace("TARGET_FUNCTION", f'"{test.function}"')
              .replace("ARG_COUNT", str(len(params)))
              .replace("ARGS", args)
              .replace("CALL_COUNT", str(CALLS)))
    return {
        "files": {"Probe.cs": _CSHARP_PROBE + "\n" + driver,
                  "Target.cs": "".join(patched)},
        "commands": [
            {"argv": ["csc", "-nologo", "-main:__PqrDriver", "-out:probe.exe",
                      "Probe.cs", "Target.cs"], "phase": "build"},
            {"argv": ["mono", "probe.exe"], "phase": "run"},
        ],
    }
