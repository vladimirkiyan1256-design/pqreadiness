"""§4.5: state analysis for Python crypto scenarios.

Gradual, scenario-by-scenario state checks (ТЗ §4.5 says not to build a
universal static analyser at once). Four states are modelled:

- nonce counter: a function that starts a local counter from a fixed literal
  and feeds it to a cipher restarts the same nonce on every call;
- RNG state: a deterministic `random.seed(constant)` before a value generated
  with `random` that is named like a key, nonce or token;
- cipher context: the same context variable initialised twice in one function
  drops the state of the first initialisation;
- verification state: a verification result stored in a variable that is
  overwritten before it is ever read, so the checked outcome never reaches
  the decision.

What static analysis cannot decide is stated, not guessed: a counter passed
in as a parameter, a rotation policy held in configuration, and ordering
between threads are outside these checks, so a quiet result is not evidence
that the state is correct at run time.
"""
from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from pathlib import Path

from .py_callgraph import SKIP_DIRS

_COUNTER_NAME = re.compile(r"(?i)(nonce|counter|ctr|seq|iv)")
_FIXED_INTS = {0, 1}
_CIPHER_CALL = re.compile(
    r"(?i)(encrypt|decrypt|cipher|aes|chacha|gcm|cbc|ctr|ocb|seal|update|new)")
_RNG_GENERATORS = {"randbytes", "getrandbits", "randint", "randrange", "choice",
                   "choices", "random", "uniform", "shuffle"}
_CONTEXT_CTOR = re.compile(
    r"(?i)(cipher|aes\.new|sslcontext|fernet|chacha|encryptor|decryptor|"
    r"createcipher|createdecipher|context\s*\()")
_VERIFY_CALL = re.compile(
    r"(?i)(verify|checksignature|check_signature|verify_tag|isvalidsignature|"
    r"compare_digest|timingsafeequal|constanttimecompare)")


@dataclass(frozen=True)
class StateFinding:
    rule: str
    file: str
    line: int
    function: str | None
    message: str
    certainty: str = "confirmed"   # confirmed | possible


def _call_name(node: ast.expr) -> str:
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return ".".join(reversed(parts))


def _args_of(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
    names = {a.arg for a in (*fn.args.posonlyargs, *fn.args.args, *fn.args.kwonlyargs)}
    if fn.args.vararg:
        names.add(fn.args.vararg.arg)
    if fn.args.kwarg:
        names.add(fn.args.kwarg.arg)
    return names


def _walk_local(node: ast.AST):
    stack = list(reversed(getattr(node, "body", [node])))
    while stack:
        cur = stack.pop()
        yield cur
        if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        if isinstance(cur, ast.Lambda):
            continue
        stack.extend(reversed(list(ast.iter_child_nodes(cur))))


def _check_counter(fn, path: str, fid: str) -> list[StateFinding]:
    params = _args_of(fn)
    counters: list[tuple[str, int]] = []
    for stmt in _walk_local(fn):
        if isinstance(stmt, ast.Assign) and isinstance(stmt.value, ast.Constant) \
                and stmt.value.value in _FIXED_INTS:
            for target in stmt.targets:
                if isinstance(target, ast.Name) and target.id not in params \
                        and _COUNTER_NAME.search(target.id):
                    counters.append((target.id, stmt.lineno))
    found: list[StateFinding] = []
    if not counters:
        return found
    names = {c for c, _ in counters}
    used: set[str] = set()
    for stmt in _walk_local(fn):
        if not isinstance(stmt, ast.Call):
            continue
        if not _CIPHER_CALL.search(_call_name(stmt.func)):
            continue
        arg_nodes: list[ast.expr] = [
            *stmt.args, *(kw.value for kw in stmt.keywords)]
        while arg_nodes:
            arg = arg_nodes.pop()
            for sub in ast.walk(arg):
                if isinstance(sub, ast.Name) and sub.id in names:
                    used.add(sub.id)
    for name, line in counters:
        if name in used:
            found.append(StateFinding(
                rule="nonce-counter-restart", file=path, line=line, function=fid,
                message=f"счётчик {name!r} начинается с фиксированного значения "
                        f"внутри функции и попадает в шифр: каждый вызов "
                        f"повторяет один и тот же nonce",
            ))
    return found


def _check_rng(tree: ast.Module, path: str) -> list[StateFinding]:
    uses_random = False
    seeds: list[ast.Call] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = _call_name(node.func)
        if name in {"random.seed", "seed"} or name.endswith(".seed"):
            seeds.append(node)
        elif isinstance(node.func, ast.Attribute) and node.func.attr in _RNG_GENERATORS:
            uses_random = True
    found: list[StateFinding] = []
    if not uses_random:
        return found
    for node in seeds:
        if node.args and isinstance(node.args[0], ast.Constant):
            found.append(StateFinding(
                rule="rng-reseeded-deterministic", file=path, line=node.lineno,
                function=None,
                message="детерминированный seed перед генерацией значений "
                        "через random; состояние RNG воспроизводимо",
            ))
    return found


def _check_context(fn, path: str, fid: str) -> list[StateFinding]:
    seen: dict[str, int] = {}
    found: list[StateFinding] = []
    for stmt in _walk_local(fn):
        if isinstance(stmt, ast.Assign) and isinstance(stmt.value, ast.Call):
            called = _call_name(stmt.value.func)
            if not _CONTEXT_CTOR.search(called):
                continue
            for target in stmt.targets:
                if isinstance(target, ast.Name):
                    if target.id in seen:
                        found.append(StateFinding(
                            rule="cipher-context-reinitialized", file=path,
                            line=stmt.lineno, function=fid,
                            message=f"контекст {target.id!r} инициализирован "
                                    f"повторно после строки {seen[target.id]}: "
                                    f"состояние первой инициализации потеряно",
                        ))
                    seen[target.id] = stmt.lineno
    return found


def _check_verification(fn, path: str, fid: str) -> list[StateFinding]:
    positions: dict[str, list[tuple[int, str]]] = {}
    for stmt in _walk_local(fn):
        if isinstance(stmt, ast.Assign) and isinstance(stmt.value, ast.Call) \
                and _VERIFY_CALL.search(_call_name(stmt.value.func)):
            for target in stmt.targets:
                if isinstance(target, ast.Name):
                    positions.setdefault(target.id, []).append((stmt.lineno, "verify"))
        elif isinstance(stmt, ast.Assign):
            for target in stmt.targets:
                if isinstance(target, ast.Name):
                    positions.setdefault(target.id, []).append((stmt.lineno, "assign"))
    loads: dict[str, list[int]] = {}
    for stmt in ast.walk(fn):
        if isinstance(stmt, ast.Name) and isinstance(stmt.ctx, ast.Load):
            loads.setdefault(stmt.id, []).append(stmt.lineno)
    found: list[StateFinding] = []
    for name, events in positions.items():
        events.sort()
        verify_lines = [line for line, kind in events if kind == "verify"]
        if not verify_lines:
            continue
        first = verify_lines[0]
        later = [line for line, kind in events if kind == "assign" and line > first]
        if not later:
            continue
        second = min(later)
        if not any(first < line < second for line in loads.get(name, [])):
            found.append(StateFinding(
                rule="verification-state-overwritten", file=path, line=second,
                function=fid,
                message=f"результат проверки {name!r} (строка {first}) перезаписан "
                        f"до чтения: итог проверки не влияет на решение",
            ))
    return found


def analyze_file(path: Path, module_name: str) -> list[StateFinding]:
    try:
        text = path.read_text(encoding="utf-8")
        tree = ast.parse(text, filename=str(path))
    except (OSError, SyntaxError, UnicodeDecodeError):
        return []
    found = _check_rng(tree, str(path))
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            fid = f"{module_name}:{node.name}"
            found += _check_counter(node, str(path), fid)
            found += _check_context(node, str(path), fid)
            found += _check_verification(node, str(path), fid)
    return found


def build(root: str | Path, files: list[str | Path] | None = None,
          exclude_tests: bool = False) -> list[StateFinding]:
    root_path = Path(root).resolve()
    if files is None:
        candidates = [p for p in sorted(root_path.rglob("*.py"))
                      if not any(part in SKIP_DIRS for part in p.relative_to(root_path).parts)
                      and not (exclude_tests and ("tests" in p.relative_to(root_path).parts
                                                  or p.name.startswith("test_")))]
    else:
        candidates = [Path(f) if Path(f).is_absolute() else root_path / f for f in files]
    found: list[StateFinding] = []
    for path in candidates:
        if path.suffix != ".py" or not path.exists():
            continue
        rel = path.resolve().relative_to(root_path).with_suffix("")
        module = ".".join(rel.parts) or path.stem
        found += analyze_file(path.resolve(), module)
    found.sort(key=lambda f: (f.file, f.line, f.rule))
    return found
