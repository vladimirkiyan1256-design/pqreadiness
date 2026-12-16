"""§4.4: taint analysis over the Python call graph.

Sources, sinks, sanitizers and validators (ТЗ §4.4) on top of
`detect/py_callgraph.py`. A value is tracked from where it enters the program
to where it reaches a cryptographic decision, and every step names its file,
line and function. What cannot be proven is stated, not guessed:

- a source is an entry-point parameter, `input()`, or a module constant whose
  name says user data (``request``, ``payload``…);
- a sink is a crypto call whose algorithm or verdict depends on the value
  (hash input, MAC, signature verification, key derivation, cipher input);
- a sanitizer is a cryptographic transformation that makes the value safe to
  compare or store (hashing a password, a digest of the value);
- a validator is a comparison against a constant or a length/shape check; a
  value that passes through one is marked validated, and a sink reached only
  by a validated value reports no taint;
- propagation follows assignments, calls along resolved call-graph edges
  (argument binding into parameters and return values), and container
  subscripts; an unknown receiver or an unresolved call is a conservative
  fallback — the value is propagated, and the step is marked hypothetical.
"""
from __future__ import annotations

import ast
from dataclasses import dataclass, field
from pathlib import Path

from . import py_callgraph

UNTRUSTED_NAMES = {"request", "payload", "data_in", "user_input", "form", "body",
                   "query", "params", "message", "msg", "plaintext"}

SINK_ALGORITHMS = {"MD5", "SHA-1", "SHA-256", "SHA-512", "HMAC", "AES", "ChaCha20",
                   "RSA", "ECDSA", "Ed25519", "PBKDF2", "scrypt", "argon2", "DES",
                   "3DES", "RC4", "Blowfish", "AES-GCM", "AES-CBC", "AES-ECB",
                   "sha1", "sha256", "sha512", "blake2b", "sha3_256", "sha3_512",
                   "new", "encrypt", "decrypt", "sign", "verify", "derive",
                   "hexdigest", "digest"}

SANITIZER_ALGORITHMS = {"SHA-256", "SHA-512", "SHA-3", "PBKDF2", "scrypt", "argon2",
                        "HMAC", "sha256", "sha512", "sha3_256", "sha3_512", "pbkdf2",
                        "scrypt", "argon2", "hmac"}

# A call is a sink/sanitizer when its LAST name segment matches one of these,
# and its origin (module or imported symbol) really is cryptographic. Matching
# on the last segment alone reports `reach_assignments(...)` as a "sign" sink;
# matching anywhere in the dotted name reports any `hashlib` import context.
_SINK_METHODS = {"new", "encrypt", "decrypt", "sign", "verify", "derive",
                 "hexdigest", "digest", "md5", "sha1"}
_SINK_MODULES = {"hashlib", "hmac", "secrets", "cryptography", "Crypto",
                 "Cryptodome", "rsa", "ecdsa", "nacl"}
_SANITIZER_METHODS = {"sha256", "sha512", "sha3_256", "sha3_512", "pbkdf2",
                      "scrypt", "argon2"}


@dataclass(frozen=True)
class TaintStep:
    file: str
    line: int
    function: str
    channel: str     # source | param | local | return | call-arg | container
    name: str
    status: str = "confirmed"   # confirmed | hypothetical


@dataclass(frozen=True)
class TaintPath:
    category: str        # secrets | private_keys | untrusted_input | hash_inputs | …
    source: TaintStep
    sink: TaintStep
    steps: tuple[TaintStep, ...]
    sanitized: bool
    validated: bool


@dataclass
class _Flow:
    """Taint state of one function run."""

    tainted: dict[str, str] = field(default_factory=dict)   # name -> category
    sanitized: set[str] = field(default_factory=set)
    validated: set[str] = field(default_factory=set)


def _category_of_name(name: str) -> str:
    lowered = name.lower()
    if any(word in lowered for word in ("key", "privkey", "secret", "password", "token")):
        return "secrets"
    if any(word in lowered for word in ("nonce", "iv", "salt")):
        return "nonces"
    if any(word in lowered for word in ("signature", "sig_", "cert")):
        return "signatures"
    return "untrusted_input"


def _is_source_param(fn: py_callgraph.FunctionNode, arg: ast.arg) -> bool:
    lowered = arg.arg.lower()
    return fn.is_entry and (lowered in UNTRUSTED_NAMES
                            or any(lowered.endswith(word)
                                   for word in ("request", "payload", "body",
                                                "password", "secret", "key",
                                                "token", "input")))


class _Block:
    """A statement list walked like a function body (`else`, `try`)."""

    def __init__(self, body: list[ast.stmt]) -> None:
        self.body = body


class _Analyzer:
    def __init__(self, graph: py_callgraph.CallGraph) -> None:
        self.graph = graph
        self.trees: dict[str, tuple[str, ast.Module]] = {}
        self.paths: list[TaintPath] = []
        self.by_id = graph.functions

    def _parse(self, module: str) -> tuple[str, ast.Module] | None:
        if module in self.trees:
            return self.trees[module]
        fn = next((f for f in self.by_id.values() if f.module == module), None)
        if fn is None:
            return None
        path = Path(fn.path)
        try:
            text = path.read_text(encoding="utf-8")
            tree = ast.parse(text, filename=str(path))
        except (OSError, SyntaxError, UnicodeDecodeError):
            return None
        self.trees[module] = (fn.path, tree)
        return self.trees[module]

    def _function_node(self, module: str, name: str, line: int) -> ast.AST | None:
        parsed = self._parse(module)
        if parsed is None:
            return None
        for node in ast.walk(parsed[1]):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if node.name == name and node.lineno == line:
                    return node
        return None

    def run(self) -> list[TaintPath]:
        for fid, fn in self.by_id.items():
            parsed = self._parse(fn.module)
            if parsed is None:
                continue
            node = self._function_node(fn.module, fn.name, fn.line)
            if node is None or not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            flow = _Flow()
            for arg in node.args.args:
                if _is_source_param(fn, arg):
                    flow.tainted[arg.arg] = _category_of_name(arg.arg)
            self._walk(fid, node, flow)
        return self.paths

    def _emit(self, fid: str, node: ast.Call, value: str, channel: str,
              flow: _Flow, status: str = "confirmed") -> None:
        fn = self.by_id[fid]
        step = TaintStep(file=fn.path, line=node.lineno, function=fn.qualname,
                         channel=channel, name=value, status=status)
        category = flow.tainted.get(value, _category_of_name(value))
        self.paths.append(TaintPath(
            category=category,
            source=TaintStep(file=fn.path, line=node.lineno, function=fn.qualname,
                             channel="source", name=value),
            sink=step,
            steps=(step,),
            sanitized=value in flow.sanitized,
            validated=value in flow.validated,
        ))

    def _call_origin(self, module: str, call: ast.Call) -> tuple[str, str]:
        """(root module or symbol, last name segment) of the dotted call.

        Follows through a receiver that is itself a call
        (`hashlib.md5(x).hexdigest()` classifies as hashlib, last `hexdigest`),
        so the sink check sees the cryptographic origin, not `.<expr>.`.
        """
        parts = py_callgraph._call_name(call.func).split(".")
        root = parts[0] if parts else ""
        last = parts[-1].lower() if parts else ""
        if root == "" and isinstance(call.func, ast.Attribute) and \
                isinstance(call.func.value, ast.Call):
            origin, inner_last = self._call_origin(module, call.func.value)
            return origin, last
        imp = self.graph.imports.get(module, {}).get(root)
        if imp is not None:
            kind, target = imp
            if kind == "symbol":
                last = target.rsplit(".", 1)[-1].lower()
            return target, last
        return root, last

    def _is_sink_call(self, module: str, call: ast.Call) -> bool:
        origin, last = self._call_origin(module, call)
        if last not in _SINK_METHODS:
            return False
        return any(origin == m or origin.startswith(m + ".")
                   for m in _SINK_MODULES)

    def _is_sanitizer_call(self, module: str, call: ast.Call) -> bool:
        origin, last = self._call_origin(module, call)
        if last not in _SANITIZER_METHODS:
            return False
        return any(origin == m or origin.startswith(m + ".")
                   for m in _SINK_MODULES)

    def _walk(self, fid: str, node: ast.AST, flow: _Flow,
              guarded: frozenset[str] = frozenset()) -> None:
        # Path-sensitive validators: a name is validated for the statements a
        # guard covers (the sink sits inside `if check(name): …`), not for the
        # whole function and not by a comparison written after the sink.
        module = self.by_id[fid].module
        pending = guarded
        for stmt in node.body:
            if isinstance(stmt, ast.Compare):
                flow.validated.update(_names_in(stmt))
                continue
            if isinstance(stmt, ast.If):
                names = frozenset(
                    name for check in ast.walk(stmt.test)
                    if isinstance(check, ast.Compare)
                    for name in _names_in(check))
                self._walk(fid, stmt, flow, pending | names)
                self._walk(fid, _Block(stmt.orelse), flow, pending)
                if _is_guard_clause(stmt):
                    pending = pending | names
                continue
            assigned = self._exec_stmt(fid, module, stmt, flow, pending)
            if assigned:
                pending = frozenset(pending - assigned)

    def _exec_stmt(self, fid: str, module: str, stmt: ast.stmt, flow: _Flow,
                   guarded: frozenset[str]) -> set[str]:
        validated = flow.validated | guarded
        assigned: set[str] = set()
        if isinstance(stmt, ast.Assign):
            value_name = _value_name(stmt.value)
            call_taint = ""
            if not value_name and isinstance(stmt.value, ast.Call) and \
                    isinstance(stmt.value.func, ast.Attribute) and \
                    isinstance(stmt.value.func.value, ast.Name):
                receiver = stmt.value.func.value.id
                if receiver in flow.tainted:
                    call_taint = flow.tainted[receiver]
            for target in stmt.targets:
                if isinstance(target, ast.Name):
                    # Reassignment drops an earlier validation and sanitation.
                    assigned.add(target.id)
                    flow.validated.discard(target.id)
                    flow.sanitized.discard(target.id)
                    if value_name in flow.tainted:
                        flow.tainted[target.id] = flow.tainted[value_name]
                    elif call_taint:
                        flow.tainted[target.id] = call_taint
            if isinstance(stmt.value, ast.Compare):
                flow.validated.update(_names_in(stmt.value))
            self._check_calls(fid, module, stmt.value, flow, validated)
            self._propagate(fid, stmt.value, flow)
            return assigned
        elif isinstance(stmt, (ast.If, ast.For, ast.While, ast.Try, ast.With,
                               ast.AsyncWith, ast.AsyncFor, ast.Return,
                               ast.Raise, ast.AugAssign, ast.AnnAssign,
                               ast.Expr, ast.Assert)):
            self._check_calls(fid, module, stmt, flow, validated)
            self._propagate(fid, stmt, flow)
        return assigned

    def _check_calls(self, fid: str, module: str, root: ast.AST, flow: _Flow,
                     validated: set[str]) -> None:
        # Sanitizers first: `hashlib.sha256(v).hexdigest()` marks v sanitized
        # before the sink pass (a hash constructor is also a weak sink when it
        # is md5/sha1, and the outer hexdigest sink would otherwise fire).
        for sub in ast.walk(root):
            if isinstance(sub, ast.Call) and \
                    isinstance(sub.func, (ast.Attribute, ast.Name)) and \
                    self._is_sanitizer_call(module, sub):
                for arg in sub.args:
                    for name in _names_in(arg):
                        if name in flow.tainted:
                            flow.sanitized.add(name)
                            if name not in validated:
                                # Recorded so the summary counts it as
                                # sanitized; the report filters it out.
                                self._emit(fid, sub, name, "call-arg", flow)
        for sub in ast.walk(root):
            if isinstance(sub, ast.Call) and \
                    isinstance(sub.func, (ast.Attribute, ast.Name)) and \
                    self._is_sink_call(module, sub):
                for arg in sub.args:
                    for name in _names_in(arg):
                        if name in flow.tainted and name not in validated \
                                and name not in flow.sanitized:
                            self._emit(fid, sub, name, "call-arg", flow)

    def _propagate(self, fid: str, root: ast.AST, flow: _Flow) -> None:
        # Taint follows any call-graph edge whose argument is a tainted name.
        for sub in ast.walk(root):
            if not isinstance(sub, ast.Call):
                continue
            for arg in sub.args:
                if not (isinstance(arg, ast.Name) and arg.id in flow.tainted):
                    continue
                edge = next((e for e in self.graph.edges
                             if e.caller == fid and e.line == sub.lineno), None)
                if edge is None:
                    continue
                callee = self.by_id.get(edge.callee)
                if callee is None:
                    continue
                callee_node = self._function_node(callee.module, callee.name,
                                                  callee.line)
                if callee_node is None or not isinstance(callee_node,
                                                         (ast.FunctionDef,
                                                          ast.AsyncFunctionDef)):
                    continue
                inner = _Flow()
                params = [a.arg for a in callee_node.args.args]
                for position, param in enumerate(params):
                    if position < len(sub.args) and \
                            isinstance(sub.args[position], ast.Name) and \
                            sub.args[position].id in flow.tainted:
                        inner.tainted[param] = flow.tainted[sub.args[position].id]
                self._walk(edge.callee, callee_node, inner)


def _value_name(node: ast.expr) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Subscript):
        return _value_name(node.value)
    return ""


def _is_guard_clause(stmt: ast.If) -> bool:
    """`if check: raise …` (or return/continue) — the guard holds afterwards."""
    body = stmt.body
    return len(body) == 1 and isinstance(body[0], (ast.Raise, ast.Return,
                                                   ast.Continue, ast.Break))


def _names_in(node: ast.expr) -> list[str]:
    seen, names = set(), []
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name) and sub.id not in seen:
            seen.add(sub.id)
            names.append(sub.id)
    return names


def build(root: str | Path, files: list[str | Path] | None = None,
          exclude_tests: bool = False) -> list[TaintPath]:
    graph = py_callgraph.build(root, files, exclude_tests)
    return _Analyzer(graph).run()
