"""§4.3: interprocedural call graph for Python sources.

The graph resolves what can be proven from the AST of the scanned Python
files and says so when it cannot:

- direct calls to project functions, including nested ones;
- cross-module calls through `import` / `from ... import ...`;
- method calls on `self`, through a constructor assignment (`c = C()`), and
  virtual calls when several classes define the same method;
- constructors (`C()` -> `C.__init__`);
- wrapper chains (ordinary edges; reachability follows them);
- callbacks passed as arguments (edges marked uncertain, because whether the
  callee invokes them is not checked);
- dynamic dispatch on an unknown receiver is recorded as unresolved with a
  reason instead of a guessed edge.

Only Python has this graph. C has its own call graph in `detect/reach.py`;
the other front ends are function-level reachability (see
`docs/ast-frontends.md`) and are not given a call graph here.
"""
from __future__ import annotations

import ast
from dataclasses import dataclass, field
from pathlib import Path

from .. import excludes
from . import python_ast
from .source import looks_like_test

SKIP_DIRS = {".git", ".venv", "__pycache__", "node_modules", "build", ".pytest_cache",
             "dist", "pqreadiness-out", "oss-reports"}


@dataclass
class FunctionNode:
    id: str
    module: str
    name: str
    qualname: str
    path: str
    line: int
    end_line: int
    class_name: str | None = None
    nested_in: str | None = None

    @property
    def is_entry(self) -> bool:
        return not self.name.startswith("_")


@dataclass
class Edge:
    caller: str
    callee: str
    line: int
    kind: str
    certain: bool = True


@dataclass
class UnresolvedCall:
    caller: str
    line: int
    target: str
    reason: str


@dataclass
class CryptoCall:
    caller: str | None
    line: int
    label: str
    snippet: str
    path: str


@dataclass
class CallGraph:
    functions: dict[str, FunctionNode] = field(default_factory=dict)
    edges: list[Edge] = field(default_factory=list)
    unresolved: list[UnresolvedCall] = field(default_factory=list)
    crypto_calls: list[CryptoCall] = field(default_factory=list)
    # module name -> local name -> ("module" | "symbol", target), for sink
    # classification by qualified origin rather than a bare method name.
    imports: dict[str, dict[str, tuple[str, str]]] = field(default_factory=dict)

    def callers(self, callee: str, include_uncertain: bool = False) -> list[Edge]:
        return [e for e in self.edges if e.callee == callee
                and (e.certain or include_uncertain)]

    def reachable_from_entries(self, include_uncertain: bool = False) -> set[str]:
        graph: dict[str, list[str]] = {}
        for edge in self.edges:
            if edge.certain or include_uncertain:
                graph.setdefault(edge.caller, []).append(edge.callee)
        seen: set[str] = set()
        stack = [f.id for f in self.functions.values() if f.is_entry]
        while stack:
            node = stack.pop()
            if node in seen:
                continue
            seen.add(node)
            stack.extend(graph.get(node, ()))
        return seen

    def crypto_callers(self, label: str) -> list[CryptoCall]:
        return [c for c in self.crypto_calls if c.label == label]


def _module_name(root: Path, path: Path) -> str:
    rel = path.relative_to(root).with_suffix("")
    parts = list(rel.parts)
    if parts and parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts) or path.stem


def _call_name(node: ast.expr) -> str:
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return ".<expr>." + ".".join(reversed(parts))


def _walk_body(nodes: list[ast.stmt]):
    """Yield nodes of this function only, not its nested defs or classes."""
    stack = list(reversed(nodes))
    while stack:
        node = stack.pop()
        yield node
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        if isinstance(node, ast.Lambda):
            continue
        stack.extend(reversed(list(ast.iter_child_nodes(node))))


class _FileInfo:
    def __init__(self, module: str, path: str, tree: ast.Module) -> None:
        self.module = module
        self.path = path
        self.tree = tree
        self.imports: dict[str, tuple[str, str]] = {}
        self.functions: dict[str, list[FunctionNode]] = {}
        self.classes: dict[str, dict[str, FunctionNode]] = {}
        self.class_bases: dict[str, list[str]] = {}


def _collect_imports(info: _FileInfo) -> None:
    for node in _walk_body(info.tree.body):
        if isinstance(node, ast.Import):
            for alias in node.names:
                local = alias.asname or alias.name.split(".")[0]
                info.imports[local] = ("module", alias.name if alias.asname else local)
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            if node.level > 1:
                package = info.module.split(".")[:-(node.level)]
                module = ".".join(package + ([module] if module else []))
            elif node.level == 1:
                package = info.module.split(".")[:-1]
                module = ".".join(package + ([module] if module else []))
            for alias in node.names:
                if alias.name == "*":
                    continue
                local = alias.asname or alias.name
                info.imports[local] = ("symbol", f"{module}.{alias.name}")


def build(root: str | Path, files: list[str | Path] | None = None,
          exclude_tests: bool = False, exclude=()) -> CallGraph:
    root_path = Path(root).resolve()
    if files is None:
        candidates = []
        for path in sorted(root_path.rglob("*.py")):
            rel = path.relative_to(root_path)
            if any(part in SKIP_DIRS for part in rel.parts):
                continue
            candidates.append(path)
    else:
        candidates = [Path(f) if Path(f).is_absolute() else root_path / f for f in files]
    scoped = []
    for path in candidates:
        try:
            rel = str(path.resolve().relative_to(root_path))
        except ValueError:
            rel = str(path)
        if excludes.matches(rel, exclude):
            continue
        if exclude_tests and looks_like_test(rel):
            continue
        scoped.append(path)
    candidates = scoped

    graph = CallGraph()
    infos: dict[str, _FileInfo] = {}
    trees: dict[str, tuple[str, str]] = {}
    for path in candidates:
        if path.suffix != ".py" or not path.exists():
            continue
        try:
            text = path.read_text(encoding="utf-8")
            tree = ast.parse(text, filename=str(path))
        except (OSError, SyntaxError, UnicodeDecodeError):
            continue
        module = _module_name(root_path, path.resolve())
        info = _FileInfo(module, str(path), tree)
        _collect_imports(info)
        infos[module] = info
        trees[module] = (str(path), text)
        _index_defs(info, graph)

    for info in infos.values():
        _link_edges(info, infos, graph)
    _tag_crypto(infos, trees, graph)
    graph.imports = {info.module: info.imports for info in infos.values()}
    return graph


def _index_defs(info: _FileInfo, graph: CallGraph) -> None:
    def add(node: ast.FunctionDef | ast.AsyncFunctionDef, qualname: str,
            class_name: str | None, nested_in: str | None) -> str:
        fid = f"{info.module}:{qualname}"
        fn = FunctionNode(
            id=fid, module=info.module, name=node.name, qualname=qualname,
            path=info.path, line=node.lineno,
            end_line=getattr(node, "end_lineno", node.lineno),
            class_name=class_name, nested_in=nested_in,
        )
        graph.functions[fid] = fn
        info.functions.setdefault(node.name, []).append(fn)
        for child in _walk_body(node.body):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                add(child, f"{qualname}.{child.name}", class_name, fid)
        return fid

    for node in info.tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            add(node, node.name, None, None)
        elif isinstance(node, ast.ClassDef):
            methods = info.classes.setdefault(node.name, {})
            info.class_bases[node.name] = [b.id for b in node.bases if isinstance(b, ast.Name)]
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    fid = add(item, f"{node.name}.{item.name}", node.name, None)
                    methods[item.name] = graph.functions[fid]
    info.functions = {name: [f for f in items
                             if f.class_name is None and f.nested_in is None]
                      for name, items in info.functions.items()}
    info.functions = {name: items for name, items in info.functions.items() if items}


def _resolve_symbol(info: _FileInfo, infos: dict[str, _FileInfo], name: str) -> str | None:
    imp = info.imports.get(name)
    if imp is not None:
        kind, target = imp
        if kind == "symbol":
            module, _, symbol = target.rpartition(".")
            other = infos.get(module)
            if other and symbol in other.functions:
                return other.functions[symbol][0].id
            if other and symbol in other.classes and "__init__" in other.classes[symbol]:
                return other.classes[symbol]["__init__"].id
        else:
            other = infos.get(target)
            if other and name in other.functions:
                return other.functions[name][0].id
        return None
    local = info.functions.get(name)
    if local:
        return local[0].id
    if name in info.classes and "__init__" in info.classes[name]:
        return info.classes[name]["__init__"].id
    return None


def _method_target(info: _FileInfo, class_name: str, method: str) -> FunctionNode | None:
    methods = info.classes.get(class_name)
    if methods and method in methods:
        return methods[method]
    for base in info.class_bases.get(class_name, []):
        found = _method_target(info, base, method)
        if found:
            return found
    return None


def _find_function(tree: ast.Module, name: str, line: int) -> ast.AST | None:
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if node.name == name and node.lineno == line:
                return node
    return None


def _link_edges(info: _FileInfo, infos: dict[str, _FileInfo], graph: CallGraph) -> None:
    for fid, fn in list(graph.functions.items()):
        if fn.module != info.module:
            continue
        tree_node = _find_function(info.tree, fn.name, fn.line)
        if tree_node is None:
            continue
        local_types: dict[str, tuple[_FileInfo, str]] = {}

        def class_for(ctor: str) -> tuple[_FileInfo, str] | None:
            if ctor in info.classes:
                return info, ctor
            imp = info.imports.get(ctor)
            if imp and imp[0] == "symbol":
                module, _, symbol = imp[1].rpartition(".")
                other = infos.get(module)
                if other and symbol in other.classes:
                    return other, symbol
            if "." in ctor:
                head, _, tail = ctor.partition(".")
                imp = info.imports.get(head)
                if imp and imp[0] == "module":
                    other = infos.get(imp[1])
                    if other and tail in other.classes:
                        return other, tail
            return None

        nested = {f.name: f for f in graph.functions.values() if f.nested_in == fid}
        for stmt in _walk_body(tree_node.body):
            if isinstance(stmt, ast.Assign) and isinstance(stmt.value, ast.Call):
                ctor = _call_name(stmt.value.func)
                found_class = class_for(ctor)
                for target in stmt.targets:
                    if isinstance(target, ast.Name) and found_class:
                        local_types[target.id] = found_class
        for stmt in _walk_body(tree_node.body):
            if not isinstance(stmt, ast.Call):
                continue
            callee_name = _call_name(stmt.func)
            line = stmt.lineno
            resolved: str | None = None
            resolved_many: list[str] = []
            kind = "direct"
            certain = True
            if "." not in callee_name and not callee_name.startswith(".<expr>."):
                if callee_name in nested:
                    resolved, kind = nested[callee_name].id, "direct"
                elif callee_name in info.classes:
                    init = info.classes[callee_name].get("__init__")
                    if init:
                        resolved, kind = init.id, "constructor"
                else:
                    imported_class = class_for(callee_name)
                    resolved = _resolve_symbol(info, infos, callee_name)
                    if resolved:
                        if imported_class and \
                                resolved == imported_class[0].classes[
                                    imported_class[1]].get("__init__", FunctionNode(
                                        "", "", "", "", "", 0, 0)).id:
                            kind = "constructor"
                        elif resolved.startswith(f"{info.module}:"):
                            kind = "direct"
                        else:
                            kind = "cross-module"
            else:
                parts = callee_name.split(".")
                head = parts[0]
                if isinstance(stmt.func, ast.Attribute) and \
                        isinstance(stmt.func.value, ast.Call) and \
                        isinstance(stmt.func.value.func, ast.Name) and \
                        stmt.func.value.func.id == "super" and \
                        isinstance(stmt.func, ast.Attribute):
                    method = stmt.func.attr
                    super_args = stmt.func.value.args
                    if super_args and isinstance(super_args[0], ast.Name):
                        bases = [super_args[0].id]
                    else:
                        bases = info.class_bases.get(fn.class_name or "", [])
                    for base in bases:
                        found = _method_target(info, base, method)
                        if found:
                            resolved, kind = found.id, "method"
                            break
                    if resolved is None:
                        graph.unresolved.append(UnresolvedCall(
                            fid, line, callee_name,
                            f"super() method {method} not found on a known base"))
                        continue
                elif len(parts) == 2 and head == "self" and fn.class_name:
                    found = _method_target(info, fn.class_name, parts[1])
                    if found:
                        resolved, kind = found.id, "method"
                    else:
                        candidates = sorted({
                            m[parts[1]].id for m in info.classes.values()
                            if parts[1] in m})
                        if candidates:
                            resolved_many, kind, certain = candidates, "virtual", False
                        else:
                            graph.unresolved.append(UnresolvedCall(
                                fid, line, callee_name,
                                "method not defined on the class; dispatch depends on a subclass"))
                            continue
                elif len(parts) == 2 and head in local_types:
                    owner, class_name = local_types[head]
                    found = _method_target(owner, class_name, parts[1])
                    if found:
                        resolved, kind = found.id, "method"
                    else:
                        graph.unresolved.append(UnresolvedCall(
                            fid, line, callee_name,
                            f"method {parts[1]} not found on {class_name}"))
                        continue
                elif len(parts) == 2 and head in info.imports:
                    imp = info.imports[head]
                    if imp[0] == "module":
                        other = infos.get(imp[1])
                        if other and parts[1] in other.functions:
                            resolved, kind = other.functions[parts[1]][0].id, "cross-module"
                        elif other and parts[1] in other.classes and \
                                "__init__" in other.classes[parts[1]]:
                            resolved, kind = other.classes[parts[1]]["__init__"].id, "constructor"
                    elif imp[0] == "symbol":
                        module, _, symbol = imp[1].rpartition(".")
                        other = infos.get(module)
                        if other and symbol in other.classes and \
                                parts[1] in other.classes[symbol]:
                            resolved, kind = other.classes[symbol][parts[1]].id, \
                                "method"
                if resolved is None and not resolved_many and \
                        not callee_name.startswith(".<expr>."):
                    if any(part not in {"self"} and part not in info.imports
                           and part not in local_types for part in parts[:-1]):
                        graph.unresolved.append(UnresolvedCall(
                            fid, line, callee_name,
                            "receiver type is unknown; dynamic dispatch is not guessed"))
                        continue
            if resolved:
                graph.edges.append(Edge(fid, resolved, line, kind, certain))
            for candidate in resolved_many:
                graph.edges.append(Edge(fid, candidate, line, kind, certain))
            for arg in (*stmt.args, *(kw.value for kw in stmt.keywords)):
                if isinstance(arg, ast.Name):
                    target = nested.get(arg.id)
                    target_id = target.id if target else _resolve_symbol(info, infos, arg.id)
                    if target_id and target_id != resolved:
                        graph.edges.append(Edge(fid, target_id, line, "callback", False))


def _tag_crypto(infos: dict[str, _FileInfo], trees: dict[str, tuple[str, str]],
                graph: CallGraph) -> None:
    for module, (path, text) in trees.items():
        try:
            hits = python_ast.scan_python(path, text)
        except SyntaxError:
            continue
        nodes = [f for f in graph.functions.values() if f.module == module]
        for info, line, snippet in hits:
            owner = None
            for fn in nodes:
                if fn.line <= line <= fn.end_line:
                    if owner is None or fn.line >= owner.line:
                        owner = fn
            graph.crypto_calls.append(CryptoCall(
                caller=owner.id if owner else None, line=line,
                label=info.label, snippet=snippet, path=path))
