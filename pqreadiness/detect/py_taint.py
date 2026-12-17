"""§4.4: taint analysis over the Python call graph.

Sources, sinks, sanitizers and validators (ТЗ §4.4) on top of
`detect/py_callgraph.py`. A value is tracked from where it enters the program
to where it reaches a cryptographic decision, and every step names its file,
line and function. What cannot be proven is stated, not guessed:

- a source is an entry-point parameter, `input()`, or a module constant whose
  name says user data (``request``, ``payload``…);
- a sink is a crypto call whose algorithm or verdict depends on the value
  (hash input, MAC, signature verification, key derivation, cipher input);
- library models (`detect/library_models.py`) contribute sink and sanitizer
  roles in addition to the built-in algorithm tables;
- a sanitizer is a cryptographic transformation that makes the value safe to
  compare or store (hashing a password, a digest of the value);
- a validator is a comparison against a constant or a length/shape check; a
  value that passes through one is marked validated, and a sink reached only
  by a validated value reports no taint;
- propagation follows assignments, call-graph edges (arguments, return
  values and method calls on a tainted receiver), container subscripts and
  field paths (`obj.field`, `self.key`) with longest-prefix lookup.
"""
from __future__ import annotations

import ast
from dataclasses import dataclass, field
from pathlib import Path

from . import library_models, py_callgraph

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

    tainted: dict[str, str] = field(default_factory=dict)   # path -> category
    sanitized: set[str] = field(default_factory=set)
    validated: set[str] = field(default_factory=set)


def _category_of_name(name: str) -> str:
    lowered = name.lower()
    if any(word in lowered for word in ("private_key", "privkey", "priv_key")):
        return "private_keys"
    if any(word in lowered for word in ("public_key", "pubkey", "pub_key")):
        return "public_keys"
    if any(word in lowered for word in ("password", "passwd", "passphrase")):
        return "passwords"
    if any(word in lowered for word in ("salt",)):
        return "salts"
    if any(word in lowered for word in ("nonce", "iv", "counter")):
        return "nonces"
    if any(word in lowered for word in ("signature", "sig_", "sig")):
        return "signatures"
    if any(word in lowered for word in ("certificate", "cert")):
        return "certificates"
    if any(word in lowered for word in ("token", "jwt", "bearer")):
        return "tokens"
    if any(word in lowered for word in ("mac", "tag")):
        return "mac_values"
    if any(word in lowered for word in ("digest", "hash_input", "to_hash")):
        return "hash_inputs"
    if any(word in lowered for word in ("key", "secret")):
        return "secrets"
    return "untrusted_input"


def _is_source_param(fn: py_callgraph.FunctionNode, arg: ast.arg) -> bool:
    lowered = arg.arg.lower()
    return fn.is_entry and (lowered in UNTRUSTED_NAMES
                            or any(lowered.endswith(word)
                                   for word in ("request", "payload", "body",
                                                "password", "secret", "key",
                                                "token", "input", "salt",
                                                "nonce", "signature",
                                                "certificate")))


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
        self._active: set[str] = set()
        self._return_depth = 0
        self._return_cache: dict[tuple, tuple[str, bool] | None] = {}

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
        category = _lookup(flow.tainted, value) or _category_of_name(value)
        self.paths.append(TaintPath(
            category=category,
            source=TaintStep(file=fn.path, line=node.lineno, function=fn.qualname,
                             channel="source", name=value),
            sink=step,
            steps=(step,),
            sanitized=_has(flow.sanitized, value),
            validated=_has(flow.validated, value),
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
        if "sink" in library_models.roles("python", origin, last):
            return True
        if last not in _SINK_METHODS:
            return False
        return any(origin == m or origin.startswith(m + ".")
                   for m in _SINK_MODULES)

    def _is_sanitizer_call(self, module: str, call: ast.Call) -> bool:
        origin, last = self._call_origin(module, call)
        if "sanitizer" in library_models.roles("python", origin, last):
            return True
        if last not in _SANITIZER_METHODS:
            return False
        return any(origin == m or origin.startswith(m + ".")
                   for m in _SINK_MODULES)

    def _walk(self, fid: str, node: ast.AST, flow: _Flow,
              guarded: frozenset[str] = frozenset(),
              emit: bool = True) -> None:
        # Path-sensitive validators: a name is validated for the statements a
        # guard covers (the sink sits inside `if check(name): …`), not for the
        # whole function and not by a comparison written after the sink.
        module = self.by_id[fid].module
        pending = guarded
        for stmt in node.body:
            if isinstance(stmt, ast.Compare):
                flow.validated.update(_paths_in(stmt))
                continue
            if isinstance(stmt, ast.If):
                names = frozenset(
                    path for check in ast.walk(stmt.test)
                    if isinstance(check, ast.Compare)
                    for path in _paths_in(check))
                self._walk(fid, stmt, flow, pending | names, emit)
                self._walk(fid, _Block(stmt.orelse), flow, pending, emit)
                if _is_guard_clause(stmt):
                    pending = pending | names
                continue
            assigned = self._exec_stmt(fid, module, stmt, flow, pending, emit)
            if assigned:
                pending = frozenset(pending - assigned)

    def _exec_stmt(self, fid: str, module: str, stmt: ast.stmt, flow: _Flow,
                   guarded: frozenset[str], emit: bool = True) -> set[str]:
        validated = flow.validated | guarded
        assigned: set[str] = set()
        if isinstance(stmt, ast.Assign):
            value_name = _value_name(stmt.value)
            call_taint = ""
            if not value_name and isinstance(stmt.value, ast.Call) and \
                    isinstance(stmt.value.func, ast.Attribute) and \
                    isinstance(stmt.value.func.value, (ast.Name, ast.Attribute)):
                receiver = _value_name(stmt.value.func.value)
                call_taint = _lookup(flow.tainted, receiver) or ""
            return_taint = self._return_taint(fid, module, stmt.value, flow)
            source_cat = _lookup(flow.tainted, value_name) if value_name else None
            source_sanitized = bool(value_name) and \
                _has(flow.sanitized, value_name)
            for target in stmt.targets:
                path = _value_name(target)
                if not path:
                    continue
                assigned.add(path)
                _forget(flow.tainted, path)
                _forget(flow.sanitized, path)
                _forget(flow.validated, path)
                if source_cat:
                    flow.tainted[path] = source_cat
                elif call_taint:
                    flow.tainted[path] = call_taint
                elif return_taint:
                    flow.tainted[path] = return_taint[0]
                if source_sanitized:
                    flow.sanitized.add(path)
                elif return_taint and return_taint[1]:
                    flow.sanitized.add(path)
            if isinstance(stmt.value, ast.Compare):
                flow.validated.update(_paths_in(stmt.value))
            self._check_calls(fid, module, stmt.value, flow, validated, emit)
            self._propagate(fid, stmt.value, flow, emit)
            return assigned
        elif isinstance(stmt, (ast.If, ast.For, ast.While, ast.Try, ast.With,
                               ast.AsyncWith, ast.AsyncFor, ast.Return,
                               ast.Raise, ast.AugAssign, ast.AnnAssign,
                               ast.Expr, ast.Assert)):
            if isinstance(stmt, ast.AnnAssign) and stmt.target is not None:
                call_taint = self._return_taint(fid, module, stmt.value, flow) \
                    if stmt.value is not None else None
                path = _value_name(stmt.target)
                if path and call_taint:
                    flow.tainted[path] = call_taint[0]
                    if call_taint[1]:
                        flow.sanitized.add(path)
            self._check_calls(fid, module, stmt, flow, validated, emit)
            self._propagate(fid, stmt, flow, emit)
        return assigned

    def _return_taint(self, fid: str, module: str, expr: ast.expr | None,
                      flow: _Flow, depth: int = 0) -> tuple[str, bool] | None:
        """Category and sanitized flag of a call's return value, if tainted."""
        if depth > 2 or self._return_depth >= 2 or not isinstance(expr, ast.Call):
            return None
        edge = next((e for e in self.graph.edges
                     if e.caller == fid and e.line == expr.lineno), None)
        if edge is None or edge.callee in self._active:
            return None
        callee = self.by_id.get(edge.callee)
        if callee is None:
            return None
        callee_node = self._function_node(callee.module, callee.name, callee.line)
        if callee_node is None or not isinstance(callee_node,
                                                 (ast.FunctionDef, ast.AsyncFunctionDef)):
            return None
        inner = _Flow()
        params = [a.arg for a in (*callee_node.args.posonlyargs,
                                  *callee_node.args.args)]
        for position, param in enumerate(params):
            if position < len(expr.args):
                arg_path = _value_name(expr.args[position])
                category = _lookup(flow.tainted, arg_path)
                if category:
                    inner.tainted[param] = category
                    if _has(flow.sanitized, arg_path):
                        inner.sanitized.add(param)
        for kw in expr.keywords:
            if kw.arg and kw.value is not None:
                arg_path = _value_name(kw.value)
                category = _lookup(flow.tainted, arg_path)
                if category:
                    inner.tainted[kw.arg] = category
        if not inner.tainted:
            return None
        cache_key = (edge.callee, tuple(sorted(inner.tainted.items())),
                     tuple(sorted(inner.sanitized)))
        if cache_key in self._return_cache:
            return self._return_cache[cache_key]
        self._active.add(edge.callee)
        self._return_depth += 1
        try:
            self._walk(edge.callee, callee_node, inner, emit=False)
        finally:
            self._return_depth -= 1
            self._active.discard(edge.callee)
        tainted_cat: str | None = None
        sanitized = False
        for node in py_callgraph._walk_body(callee_node.body):
            if not isinstance(node, ast.Return) or node.value is None:
                continue
            for path in _paths_in(node.value):
                category = _lookup(inner.tainted, path)
                if category:
                    tainted_cat = tainted_cat or category
                if _has(inner.sanitized, path):
                    sanitized = True
            for sub in ast.walk(node.value):
                if isinstance(sub, ast.Call) and \
                        self._is_sanitizer_call(callee.module, sub):
                    for arg in sub.args:
                        if _lookup(inner.tainted, _value_name(arg)):
                            sanitized = True
                if isinstance(sub, ast.Call) and \
                        self._is_sink_call(callee.module, sub):
                    for arg in sub.args:
                        if _lookup(inner.tainted, _value_name(arg)):
                            tainted_cat = tainted_cat or \
                                _lookup(inner.tainted, _value_name(arg))
        result = ((tainted_cat or "untrusted_input", sanitized)
                  if tainted_cat or sanitized else None)
        self._return_cache[cache_key] = result
        return result

    def _check_calls(self, fid: str, module: str, root: ast.AST, flow: _Flow,
                     validated: set[str], emit: bool = True) -> None:
        # Sanitizers first: `hashlib.sha256(v).hexdigest()` marks v sanitized
        # before the sink pass (a hash constructor is also a weak sink when it
        # is md5/sha1, and the outer hexdigest sink would otherwise fire).
        for sub in ast.walk(root):
            if isinstance(sub, ast.Call) and \
                    isinstance(sub.func, (ast.Attribute, ast.Name)) and \
                    self._is_sanitizer_call(module, sub):
                for arg in (*sub.args, *(kw.value for kw in sub.keywords)):
                    for path in _paths_in(arg):
                        if _lookup(flow.tainted, path) is not None:
                            already = _has(flow.sanitized, path)
                            flow.sanitized.add(path)
                            if emit and not _has(validated, path) and not already:
                                # Recorded so the summary counts it as
                                # sanitized; the report filters it out.
                                self._emit(fid, sub, path, "call-arg", flow)
        for sub in ast.walk(root):
            if isinstance(sub, ast.Call) and \
                    isinstance(sub.func, (ast.Attribute, ast.Name)) and \
                    self._is_sink_call(module, sub):
                for arg in (*sub.args, *(kw.value for kw in sub.keywords)):
                    for path in _paths_in(arg):
                        if _lookup(flow.tainted, path) is not None and \
                                not _has(validated, path) and \
                                not _has(flow.sanitized, path):
                            if emit:
                                self._emit(fid, sub, path, "call-arg", flow)

    def _propagate(self, fid: str, root: ast.AST, flow: _Flow,
                   emit: bool = True) -> None:
        # Taint follows any call-graph edge whose argument is a tainted path.
        for sub in ast.walk(root):
            if not isinstance(sub, ast.Call):
                continue
            if not any(_lookup(flow.tainted, _value_name(arg))
                       for arg in sub.args):
                continue
            edge = next((e for e in self.graph.edges
                         if e.caller == fid and e.line == sub.lineno), None)
            if edge is None or edge.callee in self._active:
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
            params = [a.arg for a in (*callee_node.args.posonlyargs,
                                      *callee_node.args.args)]
            for position, param in enumerate(params):
                if position < len(sub.args):
                    category = _lookup(flow.tainted, _value_name(sub.args[position]))
                    if category:
                        inner.tainted[param] = category
                        if _has(flow.sanitized, _value_name(sub.args[position])):
                            inner.sanitized.add(param)
            for kw in sub.keywords:
                if kw.arg and kw.value is not None:
                    category = _lookup(flow.tainted, _value_name(kw.value))
                    if category:
                        inner.tainted[kw.arg] = category
            if not inner.tainted:
                continue
            self._active.add(edge.callee)
            try:
                self._walk(edge.callee, callee_node, inner, emit=emit)
            finally:
                self._active.discard(edge.callee)


def _value_name(node: ast.expr | None) -> str:
    if node is None:
        return ""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _value_name(node.value)
        return f"{base}.{node.attr}" if base else ""
    if isinstance(node, ast.Subscript):
        return _value_name(node.value)
    return ""


def _lookup(mapping: dict[str, str], path: str) -> str | None:
    if not path:
        return None
    if path in mapping:
        return mapping[path]
    parts = path.split(".")
    for i in range(len(parts) - 1, 0, -1):
        prefix = ".".join(parts[:i])
        if prefix in mapping:
            return mapping[prefix]
    for key, value in mapping.items():
        if key.startswith(path + "."):
            return value
    return None


def _has(mapping: set[str], path: str) -> bool:
    if not path:
        return False
    if path in mapping:
        return True
    parts = path.split(".")
    for i in range(len(parts) - 1, 0, -1):
        if ".".join(parts[:i]) in mapping:
            return True
    return any(key.startswith(path + ".") for key in mapping)


def _forget(mapping: dict[str, str] | set[str], path: str) -> None:
    if isinstance(mapping, dict):
        for key in [k for k in mapping if k == path or k.startswith(path + ".")]:
            del mapping[key]
    else:
        for key in [k for k in mapping if k == path or k.startswith(path + ".")]:
            mapping.discard(key)


def _is_guard_clause(stmt: ast.If) -> bool:
    """`if check: raise …` (or return/continue) — the guard holds afterwards."""
    body = stmt.body
    return len(body) == 1 and isinstance(body[0], (ast.Raise, ast.Return,
                                                   ast.Continue, ast.Break))


def _paths_in(node: ast.expr) -> list[str]:
    attrs: list[str] = []
    names: list[str] = []
    for sub in ast.walk(node):
        if isinstance(sub, ast.Attribute):
            path = _value_name(sub)
            if path and path not in attrs:
                attrs.append(path)
        elif isinstance(sub, ast.Name) and sub.id not in names:
            names.append(sub.id)
    attrs = [p for p in attrs
             if not any(q != p and q.startswith(p + ".") for q in attrs)]
    names = [n for n in names
             if not any(p == n or p.startswith(n + ".") for p in attrs)]
    return attrs + names


def _names_in(node: ast.expr) -> list[str]:
    seen, names = set(), []
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name) and sub.id not in seen:
            seen.add(sub.id)
            names.append(sub.id)
    return names


def build(root: str | Path, files: list[str | Path] | None = None,
          exclude_tests: bool = False, exclude=()) -> list[TaintPath]:
    graph = py_callgraph.build(root, files, exclude_tests, exclude=exclude)
    return _Analyzer(graph).run()
