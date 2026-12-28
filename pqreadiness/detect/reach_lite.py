"""Reachability for non-C sources.

`reach.analyze` builds a real call graph, but only for C: it needs includes,
prototypes, function pointers and a ctypes model of the types. For Go, Rust,
Java/Kotlin/C#, JS/TS and Python the scanner has none of that, so an
`AUDIT_KEYS` finding used to arrive with no reachability at all.

This module answers a smaller question honestly: which function encloses the
call, is that function an external entry point, and does the call line use its
parameters? "reachable" here means "sits in an exported function", not "a path
from outside was found" — the reason string says so, and a non-exported
function stays "unknown" instead of claiming there is no path.
"""

from __future__ import annotations

import re
from bisect import bisect_left
from dataclasses import dataclass
from pathlib import Path

_IDENT = re.compile(r"[A-Za-z_$][\w$]*")

_GO = re.compile(r"(?m)^func\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)\s*\(([^)]*)\)")
_RUST = re.compile(r"(?m)^[ \t]*(pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+([A-Za-z_]\w*)\s*(?:<[^>]*>)?\s*\(([^)]*)\)")
_JAVA = re.compile(
    r"(?m)^[ \t]*(?:(public|protected|private|internal)\s+)?"
    r"(?:static\s+|final\s+|synchronized\s+|abstract\s+|virtual\s+|override\s+|async\s+)*"
    r"[\w<>\[\],.?]+\s+([A-Za-z_]\w*)\s*\(([^)]*)\)\s*\{"
)
_JS = re.compile(
    r"(?m)^[ \t]*(export\s+)?(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(([^)]*)\)\s*\{"
    r"|^[ \t]*(export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?(?:function\s*)?\(([^)]*)\)\s*=>\s*\{"
)
_PY = re.compile(
    r"(?m)^([ \t]*)(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(([^)]*)\)"
    r"(?:\s*->\s*[^:\n]+)?\s*:"
)

_KEYWORDS = {"if", "for", "while", "switch", "catch", "try", "synchronized", "return", "new", "else", "do"}

LANGUAGES = {
    "go": "go",
    "rs": "rust",
    "java": "jvm", "kt": "jvm", "kts": "jvm", "scala": "jvm", "cs": "jvm",
    "js": "js", "jsx": "js", "ts": "js", "tsx": "js",
    "py": "python",
}


@dataclass(frozen=True)
class Function:
    name: str
    params: frozenset[str]
    first_line: int
    last_line: int
    exported: bool


@dataclass(frozen=True)
class FileFunctions:
    functions: tuple[Function, ...]
    text: str = ""

    def at(self, line: int | None) -> Function | None:
        if not line:
            return None
        inside = [f for f in self.functions if f.first_line <= line <= f.last_line]
        return max(inside, key=lambda f: f.first_line, default=None)


class Lite:
    def __init__(self, files: dict[str, FileFunctions]) -> None:
        self.files = files

    def classify(self, location: str, line: int | None) -> tuple[str, str, bool]:
        """("reachable"|"unknown", entry name, call line uses parameters)."""
        info = self.files.get(location)
        function = info.at(line) if info else None
        if function is None:
            return "unknown", "", False
        if not function.exported:
            return "unknown", function.name, False
        used = set(_IDENT.findall(_line_text(info, line))) if line else set()
        return "reachable", function.name, bool(function.params & used)

    def unknown_reason(self, location: str, line: int | None) -> str:
        info = self.files.get(location)
        function = info.at(line) if info else None
        if function is None:
            return "no enclosing function found"
        if not function.exported:
            return f"enclosing function {function.name} is not exported"
        return ""


def _line_text(info: FileFunctions, line: int | None) -> str:
    if not line:
        return ""
    lines = info.text.splitlines()
    return lines[line - 1] if 0 < line <= len(lines) else ""


def _newlines(text: str) -> tuple[int, ...]:
    return tuple(index for index, char in enumerate(text) if char == "\n")


def _line_of(newlines: tuple[int, ...], pos: int) -> int:
    return bisect_left(newlines, pos) + 1


def _brace_body(text: str, open_index: int, newlines: tuple[int, ...]) -> int:
    depth = 0
    for pos in range(open_index, len(text)):
        char = text[pos]
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return _line_of(newlines, pos)
    return len(newlines) + 1


def _python_body(text: str, match: re.Match[str], newlines: tuple[int, ...]) -> int:
    indent = len(match.group(1).expandtabs())
    start_line = _line_of(newlines, match.end())
    lines = text.splitlines()
    last = start_line
    for number in range(start_line, len(lines)):  # lines[number] is line number+1
        candidate = lines[number]
        if not candidate.strip():
            continue
        if len(candidate) - len(candidate.lstrip()) <= indent:
            break
        last = number + 1
    return last


def _params(raw: str, language: str) -> frozenset[str]:
    names = set()
    for part in raw.split(","):
        part = part.split("=")[0].strip()
        if not part:
            continue
        tokens = _IDENT.findall(part)
        if not tokens:
            continue
        if language == "go":
            names.add(tokens[0])            # seed []byte — name first
        elif ":" in part:
            names.add(tokens[0])            # iv: &[u8] — name before the colon
        else:
            names.add(tokens[-1])           # String alg, byte[] data — name last
    return frozenset(names)


def _go_functions(text: str) -> list[Function]:
    found = []
    newlines = _newlines(text)
    for match in _GO.finditer(text):
        name = match.group(1)
        if name in _KEYWORDS:
            continue
        brace = text.find("{", match.end())
        if brace < 0:
            continue
        found.append(Function(name, _params(match.group(2), "go"),
                              _line_of(newlines, match.start()),
                              _brace_body(text, brace, newlines), name[:1].isupper()))
    return found


def _rust_functions(text: str) -> list[Function]:
    found = []
    newlines = _newlines(text)
    for match in _RUST.finditer(text):
        brace = text.find("{", match.end())
        if brace < 0:
            continue
        found.append(Function(match.group(2), _params(match.group(3), "rust"),
                              _line_of(newlines, match.start()),
                              _brace_body(text, brace, newlines), bool(match.group(1))))
    return found


def _jvm_functions(text: str) -> list[Function]:
    found = []
    newlines = _newlines(text)
    for match in _JAVA.finditer(text):
        name = match.group(2)
        if name in _KEYWORDS:
            continue
        found.append(Function(name, _params(match.group(3), "jvm"),
                              _line_of(newlines, match.start()),
                              _brace_body(text, match.end() - 1, newlines),
                              (match.group(1) or "") in {"public", "protected"}))
    return found


def _js_functions(text: str) -> list[Function]:
    found = []
    newlines = _newlines(text)
    for match in _JS.finditer(text):
        if match.group(2):
            name, params, exported = match.group(2), match.group(3), bool(match.group(1))
        else:
            name, params, exported = match.group(5), match.group(6), bool(match.group(4))
        found.append(Function(name, _params(params, "js"),
                              _line_of(newlines, match.start()),
                              _brace_body(text, match.end() - 1, newlines), exported))
    return found


def _python_functions(text: str) -> list[Function]:
    found = []
    newlines = _newlines(text)
    for match in _PY.finditer(text):
        name = match.group(2)
        found.append(Function(name, _params(match.group(3), "python"),
                              _line_of(newlines, match.start()),
                              _python_body(text, match, newlines),
                              not name.startswith("_")))
    return found


_PARSERS = {
    "go": _go_functions,
    "rust": _rust_functions,
    "jvm": _jvm_functions,
    "js": _js_functions,
    "python": _python_functions,
}


def analyze(base: Path, files: list[str]) -> Lite:
    parsed: dict[str, FileFunctions] = {}
    for relative in files:
        language = LANGUAGES.get(Path(relative).suffix.lower().lstrip("."))
        if not language:
            continue
        try:
            text = (base / relative).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        functions = sorted(_PARSERS[language](text), key=lambda f: f.first_line)
        parsed[relative] = FileFunctions(tuple(functions), text)
    return Lite(parsed)
