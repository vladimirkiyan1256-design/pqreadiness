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

from . import ctypes as ctypes_env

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
INCLUDE_RE = re.compile(r'(?m)^[ \t]*#[ \t]*include[ \t]*[<"]([^>"]+)[>"]')
COMMENT_ONLY_RE = re.compile(r"//[^\n]*|/\*.*?\*/", re.S)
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
    callback_calls: list[tuple[str, str | None]] = field(default_factory=list)
    callback_offsets: list[int] = field(default_factory=list)
    callback_stores: list[tuple[str, str]] = field(default_factory=list)
    callback_params: list[tuple[str, str]] = field(default_factory=list)
    indirect: bool = False  # a call through a field we could not type
    # Which object each callback call may run on, parallel to `callback_calls`.
    callback_instances: list[list[str]] = field(default_factory=list)
    # (object, callback type key, function) for a store into one object.
    callback_instance_stores: list[tuple[str, str, str]] = field(default_factory=list)
    instance_env: dict[str, set[str]] = field(default_factory=dict)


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


def parse_file(path: str, text: str,
               types: ctypes_env.Types | None = None,
               own: ctypes_env.Types | None = None) -> list[Function]:
    """Functions of one file; `types` adds the headers the file includes."""
    cleaned = clean(text)
    local = ctypes_env.parse_types(cleaned) if own is None else own
    if types is not None:
        local = ctypes_env.merge(types, local)
    return _parse(cleaned, path, 0, "", local)


def _parse(source: str, path: str, line_offset: int, prefix: str,
           types: ctypes_env.Types | None = None) -> list[Function]:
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
        if types is not None:
            scope = ctypes_env.function_scope(path, function.line)
            flow = ctypes_env.analyse_body(types, body, match.group(2), scope)
            function.callback_calls = flow.calls
            function.callback_offsets = flow.offsets
            function.callback_stores = flow.stores
            function.callback_params = flow.param_stores
            function.callback_instances = flow.call_instances
            function.callback_instance_stores = flow.instance_stores
            function.instance_env = flow.instances
            function.indirect = bool(flow.unresolved)
            pinned = {target for _key, target in flow.calls if target}
            function.bindings = [name for name in function.bindings
                                 if name not in pinned]
        functions.append(function)

    for _start, open_at, close_at, name in blocks:
        inner = source[open_at + 1:close_at]
        inner_offset = line_offset + _line_of(source, open_at) - 1
        functions += _parse(inner, path, inner_offset, f"{prefix}{name}::", types)
    return functions


def prototypes(text: str) -> dict[str, set[int | None]]:
    """Declared functions of a header: name -> the arities declared for it."""
    found: dict[str, set[int | None]] = defaultdict(set)
    for match in PROTO_RE.finditer(clean(text)):
        found[match.group(1)].add(ctypes_env.arity(match.group(2)))
    return dict(found)


def includes(text: str) -> set[str]:
    """Headers named by `#include`, by basename so `../x/api.h` still matches."""
    return {Path(name).name
            for name in INCLUDE_RE.findall(COMMENT_ONLY_RE.sub("", text))}


@dataclass
class Reachability:
    functions: dict[str, list[Function]]
    entries: set[Node]
    callers: dict[Node, set[Node]]
    tainted: dict[Node, set[str]]
    files: list[str]
    names: dict[Node, str] = field(default_factory=dict)
    undecided: set[Node] = field(default_factory=set)
    callback_targets: dict[str, set[str]] = field(default_factory=dict)
    site_targets: dict[tuple[str, int], set[str]] = field(default_factory=dict)
    unknown_reasons: dict[Node, str] = field(default_factory=dict)

    def unknown_reason(self, path: str, line: int | None) -> str:
        """Why a place is undecided: "callback", "field" or ""."""
        function = self.function_at(path, line)
        if function is None:
            return ""
        return self.unknown_reasons.get(_node(function), "")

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
        if entry:
            verdict = "reachable"
        elif node in self.undecided:
            # An indirect call through an untyped field can reach anything:
            # "no path found" would be a claim the analysis cannot make.
            verdict = "unknown"
        else:
            verdict = "unreachable"
        tainted = bool(self.tainted.get(node) & set(_line_vars(function, line)))
        return verdict, entry, tainted


def _line_vars(function: Function, line: int) -> list[str]:
    offset = line - function.body_line
    lines = function.body.splitlines()
    if 0 <= offset < len(lines):
        return IDENT_RE.findall(lines[offset])
    return []


def analyze(base: Path, files: list[str],
            callback_edges: bool = True) -> Reachability | None:
    """Build the graph for the given C sources (paths relative to ``base``).

    `callback_edges=False` builds the plain call graph, which is how the
    benchmark measures what the callback analysis adds.
    """
    definitions: dict[str, list[Function]] = defaultdict(list)
    header_protos: dict[str, dict[str, set[int | None]]] = {}
    file_includes: dict[str, set[str]] = {}
    file_types: dict[str, ctypes_env.Types] = {}
    every_proto: dict[str, set[int | None]] = defaultdict(set)
    table_stores: list[tuple[str, str]] = []
    texts: dict[str, str] = {}
    for relative in files:
        try:
            texts[relative] = (base / relative).read_text(encoding="utf-8",
                                                          errors="replace")
        except OSError:
            continue
    parsed_files = list(texts)
    if not parsed_files:
        return None

    by_name: dict[str, list[str]] = defaultdict(list)
    for relative in parsed_files:
        by_name[Path(relative).name].append(relative)
    for relative, text in texts.items():
        file_includes[relative] = {path for name in includes(text)
                                   for path in by_name.get(name, ())}
    for relative, text in texts.items():
        file_types[relative] = ctypes_env.parse_types(clean(text))
    closures = {relative: _header_closure(relative, file_includes)
                for relative in parsed_files}
    for relative, text in texts.items():
        if relative.endswith((".h", ".hpp", ".hh", ".hxx")):
            declared = prototypes(text)
            header_protos[relative] = declared
            for name, arities in declared.items():
                every_proto[name] |= arities
        inherited = [file_types[name] for name in closures[relative]
                     if name in file_types and name != relative]
        local_types = file_types[relative]
        types = ctypes_env.merge(*inherited) if inherited else ctypes_env.Types()
        table_stores.extend(ctypes_env.parse_tables(
            ctypes_env.merge(local_types, *inherited), clean(text)))
        for function in parse_file(relative, text, types,
                                   own=local_types):
            definitions[function.name].append(function)

    by_node = {_node(function): function
               for functions in definitions.values() for function in functions}
    names = {node: function.name for node, function in by_node.items()}

    # Where each callback type is stored: the fallback for a call site whose
    # own body never assigned it (the installer is somewhere else). An
    # installer that only forwards a parameter is resolved at its call site,
    # where the concrete function is visible.
    type_impls: dict[str, set[str]] = defaultdict(set)
    for key, target in table_stores:
        type_impls[key].add(target)
    for function in by_node.values():
        for type_key, target in function.callback_stores:
            type_impls[type_key].add(target)
    # The same stores keyed by the object they were written into: a call
    # through `ctx->f_recv` then names the function installed in `ctx`, not
    # every function of the field's type. An installer call is applied to the
    # object its argument names, so `set_bio(&ctx, net_recv)` marks `ctx`.
    instance_impls: dict[tuple[str, str], set[str]] = defaultdict(set)
    for function in by_node.values():
        for instance, type_key, target in function.callback_instance_stores:
            instance_impls[(instance, type_key)].add(target)
    for functions in definitions.values():
        for function in functions:
            for callee, args in function.calls:
                for target in resolve(definitions, function.path, callee):
                    if not target.callback_params:
                        continue
                    passed = split_args(args)
                    for name, type_key in target.callback_params:
                        if name not in target.params:
                            continue
                        index = target.params.index(name)
                        if index >= len(passed):
                            continue
                        argument = ctypes_env.argument_function(passed[index])
                        if argument:
                            type_impls[type_key].add(argument)
                            for instance in ctypes_env.instances_of(
                                    passed[index], function.instance_env):
                                instance_impls[(instance, type_key)].add(argument)

    for field, targets in _parameter_objects(definitions, instance_impls).items():
        instance_impls[field] |= targets

    callers: dict[Node, set[Node]] = defaultdict(set)

    def link(function: Function, callee: str, arity: int | None = None) -> None:
        for target in resolve(definitions, function.path, callee, arity):
            callers[_node(target)].add(_node(function))

    site_targets: dict[tuple[str, int], set[str]] = {}
    for name, functions in definitions.items():
        for function in functions:
            for callee, args in function.calls:
                link(function, callee, len(split_args(args)))
            for callee in function.bindings:
                link(function, callee)
            for index, (type_key, target) in enumerate(function.callback_calls):
                offset = (function.callback_offsets[index]
                          if index < len(function.callback_offsets) else 0)
                line = function.body_line + function.body.count("\n", 0, offset)
                if target:
                    targets = {target}
                else:
                    instances = (function.callback_instances[index]
                                 if index < len(function.callback_instances) else [])
                    targets = _narrowed(type_key, instances, instance_impls,
                                        type_impls)
                site_targets.setdefault((function.path, line), set()).update(targets)
                if callback_edges:
                    for callee in targets:
                        link(function, callee)

    entries = {node for node, function in by_node.items()
               if not function.static and _declared_here(
                   function, closures[function.path], header_protos, every_proto)}
    tainted: dict[Node, set[str]] = defaultdict(set)
    for node in entries:
        tainted[node] |= set(by_node[node].params)
    _propagate(definitions, tainted)
    unknown_reasons: dict[Node, str] = {}
    for node, function in by_node.items():
        if function.indirect:
            unknown_reasons[node] = "field"
        elif _targets_unknown(function, type_impls):
            unknown_reasons[node] = "callback"
    undecided = set(unknown_reasons)
    return Reachability(dict(definitions), entries, dict(callers), dict(tainted),
                        parsed_files, names, undecided, dict(type_impls),
                        site_targets, unknown_reasons)


def _parameter_objects(definitions: dict[str, list[Function]],
                       instance_impls: dict[tuple[str, str], set[str]],
                       rounds: int = 4) -> dict[tuple[str, str], set[str]]:
    """Callbacks that run on a parameter, from the function's call sites.

    Two flows meet at a parameter: what each caller had installed in the
    object it passes (so a call through the parameter runs it), and what the
    callee installs through the parameter (so the caller's object gets it).
    Wrappers that hand their own parameter on need a few rounds.
    """
    links: dict[str, set[str]] = defaultdict(set)
    for functions in definitions.values():
        for function in functions:
            for callee, args in function.calls:
                for target in resolve(definitions, function.path, callee):
                    if not target.params:
                        continue
                    passed = split_args(args)
                    if len(passed) != len(target.params):
                        continue
                    inner = ctypes_env.function_scope(target.path, target.line)
                    for name, argument in zip(target.params, passed):
                        found = ctypes_env.instances_of(argument,
                                                        function.instance_env)
                        if found:
                            links[ctypes_env.param_token(inner, name)] |= found
    own: dict[str, dict[str, set[str]]] = defaultdict(dict)
    for (instance, type_key), targets in instance_impls.items():
        own[instance].setdefault(type_key, set()).update(targets)
    reached: dict[tuple[str, str], set[str]] = defaultdict(set)
    for _ in range(rounds):
        changed = False
        for token, objects in links.items():
            for obj in objects:
                for type_key, targets in list(own.get(token, {}).items()):
                    if targets - own[obj].setdefault(type_key, set()):
                        own[obj][type_key] |= targets
                        changed = True
        for token, objects in links.items():
            for obj in objects:
                for type_key, targets in own.get(obj, {}).items():
                    if targets - reached[(token, type_key)]:
                        reached[(token, type_key)] |= targets
                        changed = True
        if not changed:
            break
    merged: dict[tuple[str, str], set[str]] = {}
    for instance, fields in own.items():
        for type_key, targets in fields.items():
            merged[(instance, type_key)] = set(targets)
    for field, targets in reached.items():
        merged[field] = merged.get(field, set()) | targets
    return merged


def _narrowed(type_key: str, instances: list[str],
              instance_impls: dict[tuple[str, str], set[str]],
              type_impls: dict[str, set[str]]) -> set[str]:
    """Targets of one call site, narrowed by the objects it may run on.

    Narrowing needs every object the expression may name to have a known
    install. An object wired up outside the scanned sources keeps every
    implementation of the type: narrower would be a guess, and a missed target
    is worse than an extra one.
    """
    if not instances:
        return type_impls.get(type_key, set())
    chosen: set[str] = set()
    for instance in instances:
        found = instance_impls.get((instance, type_key))
        if not found:
            return type_impls.get(type_key, set())
        chosen |= found
    return chosen


def _targets_unknown(function: Function, type_impls: dict[str, set[str]]) -> bool:
    """Does this body call a callback type nothing here implements?

    An empty implementation set is not evidence that the call never runs: the
    installer may live outside the scanned sources, so the call site cannot
    support an "unreachable" claim.
    """
    return any(target is None and not type_impls.get(type_key)
               for type_key, target in function.callback_calls)


def _header_closure(path: str, file_includes: dict[str, set[str]],
                    seen: set[str] | None = None) -> list[str]:
    """Headers one file pulls in, following headers that include headers."""
    seen = set() if seen is None else seen
    collected = []
    for name in file_includes.get(path, ()):
        if name in seen:
            continue
        seen.add(name)
        if name in file_includes:
            collected.append(name)
            collected.extend(_header_closure(name, file_includes, seen))
    return collected


def _declared_here(function: Function, headers: list[str],
                   header_protos: dict[str, dict[str, set[int | None]]],
                   every_proto: dict[str, set[int | None]]) -> bool:
    """Is this definition prototyped in a header its own file includes?

    Include lines tie a definition to the header that declares it. A file that
    includes no project header (or a header outside the scanned root) falls
    back to any parsed header, which is what the analysis did before.
    """
    protos: dict[str, set[int | None]] = {}
    for name in headers:
        protos.update(header_protos.get(name, {}))
    if not protos:
        protos = every_proto
    arities = protos.get(function.name)
    if not arities:
        return False
    known = {arity for arity in arities if arity is not None}
    return not known or len(function.params) in known


def _method_index(definitions: dict[str, list[Function]]) -> dict[str, list[Function]]:
    """Method name -> functions declared as `Class::name`, built once per analysis.

    The fallback below used to `endswith` every definition name on every call
    without a local match: 100k calls over 2k definitions cost 29 s on liboqs.
    """
    entry = _SUFFIX_CACHE.get(id(definitions))
    if entry is not None and entry[0] is definitions:
        return entry[1]
    index: dict[str, list[Function]] = {}
    for name, functions in definitions.items():
        if "::" in name:
            index.setdefault(name.rsplit("::", 1)[1], []).extend(functions)
    _SUFFIX_CACHE.clear()
    _SUFFIX_CACHE[id(definitions)] = (definitions, index)
    return index


_SUFFIX_CACHE: dict[int, tuple[dict, dict[str, list[Function]]]] = {}


def resolve(definitions: dict[str, list[Function]], caller_path: str,
            callee: str, arity: int | None = None) -> list[Function]:
    """Callees a call from ``caller_path`` can bind to.

    A definition in the same file wins; otherwise only functions with external
    linkage count, so two static helpers that share a name in different files
    stay two separate nodes. When several external definitions share the name,
    the number of arguments the call passes picks the one that fits; a
    variadic or `(void)` signature never narrows anything.
    """
    candidates = definitions.get(callee, [])
    if not candidates:
        # `obj.decode()` names the method without its class: match the tail.
        candidates = _method_index(definitions).get(callee, [])
    if not candidates:
        return []
    local = [function for function in candidates if function.path == caller_path]
    if local:
        candidates = local
    else:
        candidates = [function for function in candidates if not function.static]
    if arity is not None and len(candidates) > 1:
        fitting = [function for function in candidates
                   if len(function.params) == arity]
        if fitting:
            return fitting
    return candidates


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
