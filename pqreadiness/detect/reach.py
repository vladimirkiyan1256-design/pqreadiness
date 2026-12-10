"""Reachability and taint for C sources.

A misuse rule says "this call looks wrong". That is only actionable when the
call can be reached from outside the module and its arguments come from there.
This module builds what the report needs to say so honestly:

- the call graph between functions defined under the scanned root;
- the entry points: functions declared in a project header, or marked extern;
- the taint set: variables that carry an entry point's parameters, propagated
  through assignments and call arguments to a fixed point.

The analysis is deliberately conservative. When it cannot place a line inside
a function it answers "unknown" rather than guessing, and a finding with no
path keeps its advisory value instead of being dropped.
"""
from __future__ import annotations

import re
from collections import defaultdict, deque
from dataclasses import dataclass, field
from pathlib import Path

AUDIT_KEYS = {"bls-unchecked-point", "bls-unchecked-scalar", "constant-time-compare",
              "unchecked-allocation", "batch-verification"}

COMMENT_RE = re.compile(
    r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|//[^\n]*|/\*.*?\*/', re.S)
FUNC_RE = re.compile(
    r"(?m)^[ \t]*(?!(?:if|for|while|switch|return|else|do)\b)"
    r"(?:static[ \t]+|extern[ \t]+|inline[ \t]+|const[ \t]+|unsigned[ \t]+|signed[ \t]+|"
    r"struct[ \t]+\w+[ \t]+|enum[ \t]+\w+[ \t]+|long[ \t]+|short[ \t]+|"
    r"__attribute__\s*\(\((?:[^)]*)\)\)[ \t]*)*"
    r"[A-Za-z_][\w \t\*:]*?\b([A-Za-z_]\w*(?:::[A-Za-z_]\w*)*)\s*\(([^;{}]*)\)\s*\{")
BLOCK_RE = re.compile(
    r"\b(?:class|struct|namespace)\s+([A-Za-z_]\w*)\s*(?::[^{;]*)?\{")
PROTO_RE = re.compile(
    r"(?m)^[ \t]*(?!typedef\b)(?:extern[ \t]+|static[ \t]+|inline[ \t]+|const[ \t]+)*"
    r"[A-Za-z_][\w \t\*]*?\b([A-Za-z_]\w*)\s*\(([^;{}]*)\)\s*;")
CALL_RE = re.compile(r"\b([A-Za-z_]\w*(?:::[A-Za-z_]\w*)*)\s*\(")
ASSIGN_RE = re.compile(
    r"(?m)(?<![=!<>+\-*/])\b([A-Za-z_]\w*(?:(?:\.|->)\w+|\[[^\]]*\])*)"
    r"\s*=(?!=)\s*([^;{}\n]+)")
IDENT_RE = re.compile(r"[A-Za-z_]\w*")
KEYWORDS = {"if", "for", "while", "switch", "return", "sizeof", "else", "do",
            "defined", "case", "goto"}


@dataclass
class Function:
    name: str
    path: str
    line: int
    body_line: int
    end_line: int
    params: list[str]
    body: str
    calls: list[tuple[str, str]] = field(default_factory=list)  # (callee, args text)
    assignments: list[tuple[str, str]] = field(default_factory=list)
    static: bool = False
    bindings: list[str] = field(default_factory=list)  # `handler = parse_point`


Node = tuple[str, int]  # (path, line): a static helper is not the one in another file


def _node(function: Function) -> Node:
    return function.path, function.line


def _blank(match: re.Match) -> str:
    return "".join("\n" if char == "\n" else " " for char in match.group(0))


def clean(text: str) -> str:
    """Comments and literals blanked, newlines kept so line numbers survive."""
    return COMMENT_RE.sub(_blank, text)


def _line_of(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def _brace_body(text: str, start: int) -> tuple[str, int]:
    depth = 0
    for position in range(start, len(text)):
        char = text[position]
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return text[start:position + 1], _line_of(text, position)
    return text[start:], _line_of(text, len(text))


def split_args(text: str) -> list[str]:
    args, depth, current = [], 0, []
    for char in text:
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
        if char == "," and depth == 0:
            args.append("".join(current).strip())
            current = []
            continue
        current.append(char)
    if "".join(current).strip():
        args.append("".join(current).strip())
    return args


def param_name(declaration: str) -> str | None:
    names = IDENT_RE.findall(declaration)
    if not names or names == ["void"]:
        return None
    return names[-1]


def _call_args(body: str, start: int) -> str:
    depth = 0
    for position in range(start, len(body)):
        char = body[position]
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth == 0:
                return body[start + 1:position]
    return ""


def _brace_span(text: str, start: int) -> tuple[int, int]:
    depth = 0
    for position in range(start, len(text)):
        char = text[position]
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return start, position
    return start, len(text)


def parse_file(path: str, text: str) -> list[Function]:
    return _parse(clean(text), path, 0, "")


def _parse(source: str, path: str, line_offset: int, prefix: str) -> list[Function]:
    """Functions at this level; class and namespace bodies are parsed as scopes.

    A method defined inside `class Codec { ... }` is named `Codec::decode`, so
    two classes that both define `decode` stay two nodes.
    """
    blocks = []
    for match in BLOCK_RE.finditer(source):
        open_at, close_at = _brace_span(source, match.end() - 1)
        blocks.append((match.start(), open_at, close_at, match.group(1)))

    def inside_block(position: int) -> bool:
        return any(start <= position <= close for start, _open, close, _name in blocks)

    functions: list[Function] = []
    for match in FUNC_RE.finditer(source):
        if inside_block(match.start()):
            continue
        name = match.group(1)
        if name in KEYWORDS:
            continue
        body_start = match.end() - 1
        body, end_line = _brace_body(source, body_start)
        params = [param_name(part) for part in split_args(match.group(2))]
        declaration = match.group(0)
        qualified = f"{prefix}{name}"
        function = Function(name=qualified, path=path,
                            line=line_offset + _line_of(source, match.start()),
                            body_line=line_offset + _line_of(source, body_start),
                            end_line=line_offset + end_line,
                            params=[p for p in params if p], body=body,
                            static=bool(re.search(r"\bstatic\b", declaration)))
        for call in CALL_RE.finditer(body):
            callee = call.group(1)
            if callee in KEYWORDS or callee in (name, qualified):
                continue
            if call.start() > 0 and body[call.start() - 1] == "#":
                continue
            function.calls.append((callee, _call_args(body, call.end() - 1)))
        function.assignments = [(m.group(1), m.group(2))
                                for m in ASSIGN_RE.finditer(body)]
        # `handler = parse_point;` or `.parse = &parse_point;` registers a
        # callback: whoever installs it makes the target potentially called.
        for _left, right in function.assignments:
            tokens = IDENT_RE.findall(right)
            if len(tokens) == 1 and right.strip().lstrip("&").strip() == tokens[0]:
                function.bindings.append(tokens[0])
        functions.append(function)

    for _start, open_at, close_at, name in blocks:
        inner = source[open_at + 1:close_at]
        inner_offset = line_offset + _line_of(source, open_at) - 1
        functions += _parse(inner, path, inner_offset, f"{prefix}{name}::")
    return functions


def prototypes(text: str) -> set[str]:
    return {match.group(1) for match in PROTO_RE.finditer(clean(text))}


@dataclass
class Reachability:
    functions: dict[str, list[Function]]
    entries: set[Node]
    callers: dict[Node, set[Node]]
    tainted: dict[Node, set[str]]
    files: list[str]
    names: dict[Node, str] = field(default_factory=dict)

    def function_at(self, path: str, line: int | None) -> Function | None:
        if line is None:
            return None
        for functions in self.functions.values():
            for function in functions:
                if (function.path == path
                        and function.line <= line <= function.end_line):
                    return function
        return None

    def entry_for(self, node: Node) -> str:
        """Nearest reachable entry point: walk callers until one is an entry."""
        seen, queue = {node}, deque([node])
        while queue:
            current = queue.popleft()
            if current in self.entries:
                return self.names.get(current, "")
            for caller in self.callers.get(current, ()):
                if caller not in seen:
                    seen.add(caller)
                    queue.append(caller)
        return ""

    def classify(self, path: str, line: int | None) -> tuple[str, str, bool]:
        """("reachable"|"unreachable"|"unknown", entry name, arguments tainted)."""
        function = self.function_at(path, line)
        if function is None:
            return "unknown", "", False
        node = _node(function)
        entry = self.entry_for(node)
        verdict = "reachable" if entry else "unreachable"
        tainted = bool(self.tainted.get(node) & set(_line_vars(function, line)))
        return verdict, entry, tainted


def _line_vars(function: Function, line: int) -> list[str]:
    offset = line - function.body_line
    lines = function.body.splitlines()
    if 0 <= offset < len(lines):
        return IDENT_RE.findall(lines[offset])
    return []


def analyze(base: Path, files: list[str]) -> Reachability | None:
    """Build the graph for the given C sources (paths relative to ``base``)."""
    definitions: dict[str, list[Function]] = defaultdict(list)
    header_protos: set[str] = set()
    parsed_files = []
    for relative in files:
        path = base / relative
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        parsed_files.append(relative)
        if relative.endswith((".h", ".hpp")):
            header_protos |= prototypes(text)
        for function in parse_file(relative, text):
            definitions[function.name].append(function)
    if not parsed_files:
        return None

    by_node = {_node(function): function
               for functions in definitions.values() for function in functions}
    names = {node: function.name for node, function in by_node.items()}

    callers: dict[Node, set[Node]] = defaultdict(set)
    for name, functions in definitions.items():
        for function in functions:
            targets = [callee for callee, _args in function.calls] + function.bindings
            for callee in targets:
                for target in resolve(definitions, function.path, callee):
                    callers[_node(target)].add(_node(function))

    entries = {node for node, function in by_node.items()
               if function.name in header_protos and not function.static}
    tainted: dict[Node, set[str]] = defaultdict(set)
    for node in entries:
        tainted[node] |= set(by_node[node].params)
    _propagate(definitions, tainted)
    return Reachability(dict(definitions), entries, dict(callers), dict(tainted),
                        parsed_files, names)


def resolve(definitions: dict[str, list[Function]], caller_path: str,
            callee: str) -> list[Function]:
    """Callees a call from ``caller_path`` can bind to.

    A definition in the same file wins; otherwise only functions with external
    linkage count, so two static helpers that share a name in different files
    stay two separate nodes.
    """
    candidates = definitions.get(callee, [])
    if not candidates:
        # `obj.decode()` names the method without its class: match the tail.
        candidates = [function for name, functions in definitions.items()
                      if name.endswith("::" + callee) for function in functions]
    local = [function for function in candidates if function.path == caller_path]
    if local:
        return local
    return [function for function in candidates if not function.static]


def _propagate(definitions: dict[str, list[Function]],
               tainted: dict[Node, set[str]], rounds: int = 32) -> None:
    for _ in range(rounds):
        changed = False
        for name, functions in definitions.items():
            for function in functions:
                known = tainted.setdefault(_node(function), set())
                for left, right in function.assignments:
                    if known and known & set(IDENT_RE.findall(right)) and left not in known:
                        known.add(left)
                        changed = True
                for callee, args in function.calls:
                    if not known:
                        break
                    for target in resolve(definitions, function.path, callee):
                        node = _node(target)
                        for index, arg in enumerate(split_args(args)):
                            if index >= len(target.params):
                                break
                            if (known & set(IDENT_RE.findall(arg))
                                    and target.params[index] not in tainted.setdefault(node, set())):
                                tainted[node].add(target.params[index])
                                changed = True
        if not changed:
            return
