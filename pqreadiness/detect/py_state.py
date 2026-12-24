"""§4.5: state analysis for Python crypto scenarios.

Gradual, scenario-by-scenario state checks (ТЗ §4.5 says not to build a
universal static analyser at once). Seven states are modelled:

- nonce counter: a function that starts a local counter from a fixed literal
  and feeds it to a cipher restarts the same nonce on every call;
- RNG state: a deterministic `random.seed(constant)` before a value generated
  with `random` that is named like a key, nonce or token;
- cipher context: the same context variable initialised twice in one function
  drops the state of the first initialisation;
- verification state: a verification result stored in a variable that is
  overwritten before it is ever read, so the checked outcome never reaches
  the decision;
- key lifecycle: a key-named variable holds a literal secret used in a
  cryptographic call, or a freshly generated key is overwritten before it is
  read;
- TLS configuration: certificate/hostname verification disabled, or a weak
  TLS/SSL protocol configured on a context or request;
- session state: an insecure session-cookie flag (Secure/HttpOnly disabled or
  SameSite=None) set in configuration.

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

from .. import excludes
from .py_callgraph import SKIP_DIRS
from .source import looks_like_test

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


_KEY_NAME = re.compile(r"(?i)(key|secret|privkey|private_key|token)")
_PUBLIC_KEY_NAME = re.compile(r"(?i)(public|pub_|pubkey|verify|_id\b)")
_KEY_GENERATOR = re.compile(
    r"(?i)(urandom|token_bytes|token_hex|get_random_bytes|generate_key|"
    r"random_bytes|new_key|genkey|generate_)")
_TLS_VERIFY_CONST = re.compile(
    r"(?i)(CERT_?NONE|verify_?none)")
_WEAK_PROTOCOL = re.compile(
    r"(?i)^(ssl\.)?(PROTOCOL_SSLv2|PROTOCOL_SSLv3|PROTOCOL_TLSv1|PROTOCOL_TLSv1_1|"
    r"TLSVersion\.(SSLv3|TLSv1|TLSv1_1)|version\.(SSLv3|TLSv1|TLSv1_1))$")
_SESSION_KEYS = {
    "session_cookie_secure": "Secure",
    "session_cookie_httponly": "HttpOnly",
    "session_cookie_samesite": "SameSite",
}


def _literal_secret(node: ast.expr) -> bool:
    return isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)) \
        and len(node.value) >= 8


def _crypto_call_uses(node: ast.AST, names: set[str]) -> bool:
    for sub in ast.walk(node):
        if isinstance(sub, ast.Call) and _CIPHER_CALL.search(_call_name(sub.func)):
            arg_nodes: list[ast.expr] = [*sub.args,
                                         *(kw.value for kw in sub.keywords)]
            while arg_nodes:
                arg = arg_nodes.pop()
                for inner in ast.walk(arg):
                    if isinstance(inner, ast.Name) and inner.id in names:
                        return True
    return False


def _check_key_lifecycle(scope: ast.AST, path: str,
                         fid: str | None) -> list[StateFinding]:
    params = _args_of(scope) if isinstance(
        scope, (ast.FunctionDef, ast.AsyncFunctionDef)) else set()
    literals: dict[str, int] = {}
    generated: dict[str, int] = {}
    found: list[StateFinding] = []
    for stmt in _walk_local(scope):
        if not isinstance(stmt, ast.Assign):
            continue
        for target in stmt.targets:
            if not isinstance(target, ast.Name):
                continue
            name = target.id
            if name in params or _PUBLIC_KEY_NAME.search(name) or \
                    not _KEY_NAME.search(name):
                continue
            if isinstance(stmt.value, ast.Call) and \
                    _KEY_GENERATOR.search(_call_name(stmt.value.func)):
                generated[name] = stmt.lineno
                literals.pop(name, None)
            elif name in generated:
                found.append(StateFinding(
                    rule="key-lifecycle-overwritten", file=path,
                    line=stmt.lineno, function=fid,
                    message=f"ключ {name!r}, сгенерированный в строке "
                            f"{generated[name]}, перезаписан до использования",
                ))
                generated.pop(name, None)
            elif _literal_secret(stmt.value):
                literals[name] = stmt.lineno
    for name, line in literals.items():
        if _crypto_call_uses(scope, {name}):
            found.append(StateFinding(
                rule="key-lifecycle-static-secret", file=path, line=line,
                function=fid,
                message=f"секретный ключ {name!r} задан литералом и "
                        f"передаётся в криптографический вызов",
            ))
    return found


def _check_tls(tree: ast.AST, path: str, fid: str | None,
               scope: ast.AST | None = None) -> list[StateFinding]:
    found: list[StateFinding] = []
    nodes = list(_walk_local(scope)) if scope is not None else list(ast.walk(tree))
    for stmt in nodes:
        if isinstance(stmt, ast.Assign):
            for target in stmt.targets:
                attr = target.attr if isinstance(target, ast.Attribute) else (
                    target.id if isinstance(target, ast.Name) else "")
                lowered = attr.lower()
                value = stmt.value
                if lowered == "verify_mode" and (
                        _TLS_VERIFY_CONST.search(_call_name(value)) or
                        (isinstance(value, ast.Constant) and value.value == 0)):
                    found.append(StateFinding(
                        rule="tls-verification-disabled", file=path,
                        line=stmt.lineno, function=fid,
                        message="verify_mode выставлен в значение CERT_"
                                "NONE: сертификат сервера не проверяется",
                    ))
                elif lowered == "check_hostname" and \
                        isinstance(value, ast.Constant) and value.value is False:
                    found.append(StateFinding(
                        rule="tls-verification-disabled", file=path,
                        line=stmt.lineno, function=fid,
                        message="проверка имени хоста отключена: "
                                "серверу можно подставить любой сертификат",
                    ))
                elif lowered == "minimum_version" and \
                        _WEAK_PROTOCOL.search(_call_name(value) or
                                              (value.value if isinstance(value, ast.Constant)
                                               and isinstance(value.value, str) else "")):
                    found.append(StateFinding(
                        rule="tls-weak-protocol-configured", file=path,
                        line=stmt.lineno, function=fid,
                        message="минимальная версия TLS ниже TLS 1.2",
                    ))
                elif lowered == "protocol" and \
                        _WEAK_PROTOCOL.search(_call_name(value)):
                    found.append(StateFinding(
                        rule="tls-weak-protocol-configured", file=path,
                        line=stmt.lineno, function=fid,
                        message="настроен устаревший протокол SSL/TLS",
                    ))
        elif isinstance(stmt, ast.Call):
            name = _call_name(stmt.func)
            lowered = name.lower()
            if any(kw.arg == "verify" and isinstance(kw.value, ast.Constant)
                   and kw.value.value is False for kw in stmt.keywords):
                found.append(StateFinding(
                    rule="tls-verification-disabled", file=path,
                    line=stmt.lineno, function=fid,
                    message=f"вызов {name} отключает проверку "
                            f"TLS-подписи сервера"
                ))
            if "_create_unverified" + "_context" in name:
                found.append(StateFinding(
                    rule="tls-verification-disabled", file=path,
                    line=stmt.lineno, function=fid,
                    message="создан TLS-контекст без проверки сертификата",
                ))
            if any(isinstance(arg, (ast.Name, ast.Attribute)) and
                   _WEAK_PROTOCOL.search(_call_name(arg))
                   for arg in stmt.args):
                found.append(StateFinding(
                    rule="tls-weak-protocol-configured", file=path,
                    line=stmt.lineno, function=fid,
                    message=f"вызов {name} использует устаревший протокол SSL/TLS",
                ))
    return found


def _session_key(node: ast.expr | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        key = node.value.lower()
        if key in _SESSION_KEYS:
            return key
        cleaned = key.replace("-", "_")
        if cleaned in _SESSION_KEYS:
            return cleaned
    return None


def _check_session(tree: ast.AST, path: str, fid: str | None,
                   scope: ast.AST | None = None) -> list[StateFinding]:
    found: list[StateFinding] = []
    nodes = list(_walk_local(scope)) if scope is not None else list(ast.walk(tree))
    for stmt in nodes:
        entries: list[tuple[str, ast.expr, int]] = []
        if isinstance(stmt, ast.Assign):
            for target in stmt.targets:
                if isinstance(target, ast.Attribute):
                    key = target.attr.lower()
                    if key in _SESSION_KEYS:
                        entries.append((key, stmt.value, stmt.lineno))
                elif isinstance(target, ast.Subscript):
                    key = _session_key(target.slice)
                    if key:
                        entries.append((key, stmt.value, stmt.lineno))
        elif isinstance(stmt, ast.Call):
            for kw in stmt.keywords:
                if kw.arg and kw.arg.lower() in _SESSION_KEYS:
                    entries.append((kw.arg.lower(), kw.value, stmt.lineno))
        for key, value, line in entries:
            flag = _SESSION_KEYS[key]
            insecure = (key == "session_cookie_samesite" and
                        isinstance(value, ast.Constant) and
                        isinstance(value.value, str) and
                        value.value.lower() == "none") or (
                        key != "session_cookie_samesite" and
                        isinstance(value, ast.Constant) and value.value is False)
            if insecure:
                found.append(StateFinding(
                    rule="session-state-cookie-insecure", file=path, line=line,
                    function=fid,
                    message=f"флаг сессионной cookie {flag} небезопасен "
                            f"({key} = {getattr(value, 'value', value)!r})",
                ))
    return found


def analyze_file(path: Path, module_name: str) -> list[StateFinding]:
    try:
        text = path.read_text(encoding="utf-8")
        tree = ast.parse(text, filename=str(path))
    except (OSError, SyntaxError, UnicodeDecodeError):
        return []
    found = _check_rng(tree, str(path))
    found += _check_tls(tree, str(path), None)
    found += _check_session(tree, str(path), None)
    found += _check_key_lifecycle(tree, str(path), None)
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            fid = f"{module_name}:{node.name}"
            found += _check_counter(node, str(path), fid)
            found += _check_context(node, str(path), fid)
            found += _check_verification(node, str(path), fid)
            found += _check_key_lifecycle(node, str(path), fid)
    return found


def build(root: str | Path, files: list[str | Path] | None = None,
          exclude_tests: bool = False, exclude=()) -> list[StateFinding]:
    root_path = Path(root).resolve()
    if files is None:
        candidates = [p for p in sorted(root_path.rglob("*.py"))
                      if not any(part in SKIP_DIRS
                                 for part in p.relative_to(root_path).parts)]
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
    found: list[StateFinding] = []
    for path in candidates:
        if path.suffix != ".py" or not path.exists():
            continue
        rel = path.resolve().relative_to(root_path).with_suffix("")
        module = ".".join(rel.parts) or path.stem
        found += analyze_file(path.resolve(), module)
    found.sort(key=lambda f: (f.file, f.line, f.rule))
    return found
