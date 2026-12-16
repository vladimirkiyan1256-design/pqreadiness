from __future__ import annotations

import ast

from .. import registry
from ..models import AlgorithmInfo

HASH_CALLS = {"md5", "sha1", "sha256", "sha512", "sha3_256", "blake2b", "sha224",
              "sha384", "sha3_512", "new"}

CURVES = {
    "SECP192R1": "P-192",
    "SECP224R1": "P-224",
    "SECP256R1": "P-256",
    "SECP384R1": "P-384",
    "SECP521R1": "P-521",
    "SECP256K1": "secp256k1",
}

PROTOCOL_ATTRS = {
    "PROTOCOL_SSLv3": "sslv3",
    "PROTOCOL_TLSv1": "tlsv1.0",
    "PROTOCOL_TLSv1_1": "tlsv1.1",
    "PROTOCOL_TLSv1_2": "tlsv1.2",
}


class _Imports:
    """Import aliases of one scope; `resolve` falls back to the enclosing scope.

    Python binds an import to the scope that declares it, so a `from hashlib
    import sha1 as digest` inside one function says nothing about `digest` used
    in another. A flat module-wide table leaked local imports onto the whole file
    and produced hash findings for calls that import something else entirely.
    """

    def __init__(self, parent: "_Imports | None" = None, is_class: bool = False) -> None:
        self.aliases: dict[str, str | None] = {}
        self.parent = parent
        self.is_class = is_class

    def visit(self, node: ast.AST) -> None:
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.asname:
                    self.aliases[alias.asname] = alias.name
                else:
                    root = alias.name.split(".")[0]
                    self.aliases[root] = root
        elif isinstance(node, ast.ImportFrom) and node.module:
            for alias in node.names:
                local = alias.asname or alias.name
                self.aliases[local] = f"{node.module}.{alias.name}"

    def resolve(self, node: ast.AST) -> str | None:
        if isinstance(node, ast.Name):
            return self._name(node.id)
        if isinstance(node, ast.Attribute):
            base = self.resolve(node.value)
            return f"{base}.{node.attr}" if base else None
        return None

    def _name(self, name: str) -> str | None:
        """Resolve a name through the scopes that Python actually searches.

        A class body is not a lexical parent of its methods: `class A: import
        hashlib` binds `hashlib` in the class namespace only, so
        `hashlib.md5()` inside a method is a different (unbound) name unless
        module scope binds it too. The class body itself still sees its own
        imports. A name that is not bound anywhere stays as written (it may be
        a module the file imports in a way this walker does not model).
        """
        scope: _Imports | None = self
        first = True
        skipped_class = False
        while scope is not None:
            if name in scope.aliases:
                if scope.is_class and not first:
                    skipped_class = True
                else:
                    return scope.aliases[name]
            scope = scope.parent
            first = False
        return None if skipped_class else name


def _scope_imports(body: list[ast.stmt], parent: "_Imports | None",
                   is_class: bool = False) -> "_Imports":
    """Imports and simple name aliases declared directly in this scope.

    `digest = hashlib.md5` binds `digest` for the rest of the scope just like an
    import does. A name is only treated as an alias when every assignment to it
    in the scope resolves to the same library target; a reassignment or a
    computed value blocks it, so a call through a variable is never guessed.
    """
    imports = _Imports(parent, is_class)
    nodes: list[ast.AST] = []
    stack = list(reversed(body))
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            continue
        nodes.append(node)
        stack.extend(reversed(list(ast.iter_child_nodes(node))))
    for node in nodes:
        imports.visit(node)
    assigned: dict[str, list[ast.expr | None]] = {}
    for node in nodes:
        if isinstance(node, ast.Assign):
            targets, value = node.targets, node.value
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            targets, value = [node.target], node.value
        elif isinstance(node, (ast.AugAssign, ast.NamedExpr)):
            if isinstance(node.target, ast.Name):
                assigned.setdefault(node.target.id, []).append(None)
            continue
        else:
            continue
        for target in targets:
            if isinstance(target, ast.Name):
                assigned.setdefault(target.id, []).append(value)
            else:
                for inner in ast.walk(target):
                    if isinstance(inner, ast.Name):
                        assigned.setdefault(inner.id, []).append(None)
    pending = {name: values for name, values in assigned.items()
               if name not in imports.aliases}
    changed = True
    while changed:
        changed = False
        for name in list(pending):
            values = pending[name]
            if not values or any(value is None for value in values):
                del pending[name]
                continue
            resolved = {imports.resolve(value) for value in values}
            if len(resolved) == 1:
                target = next(iter(resolved))
                if target is not None:
                    imports.aliases[name] = target
                    del pending[name]
                    changed = True
                else:
                    del pending[name]
    return imports


def _walk_scope(node: ast.AST, imports: "_Imports", handle, visit) -> None:
    """Visit every expression of a scope with the imports that are in force.

    A `def` or `class` nested inside opens its own import scope: it may import
    a different `digest` than the enclosing function does.
    """
    for statement in ast.iter_child_nodes(node):
        if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            visit(statement, imports)
        else:
            handle(statement, imports)
            _walk_scope(statement, imports, handle, visit)


def _walk_imports(tree: ast.Module, handle) -> None:
    """Walk the tree carrying import scopes: module, each function, each class."""
    imports = _scope_imports(tree.body, None)

    def visit(node: ast.AST, scope: _Imports) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for extra in (*node.decorator_list, node.args, node.returns):
                if extra is not None:
                    _walk_scope(extra, scope, handle, visit)
            params = _Imports(scope)
            for arg in (*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs):
                params.aliases[arg.arg] = None
            if node.args.vararg:
                params.aliases[node.args.vararg.arg] = None
            if node.args.kwarg:
                params.aliases[node.args.kwarg.arg] = None
            inner = _scope_imports(node.body, params)
            for statement in node.body:
                visit_statement(statement, inner)
            return
        if isinstance(node, ast.ClassDef):
            for extra in (*node.decorator_list, *node.bases):
                _walk_scope(extra, scope, handle, visit)
            inner = _scope_imports(node.body, scope, is_class=True)
            for statement in node.body:
                visit_statement(statement, inner)
            return
        handle(node, scope)
        _walk_scope(node, scope, handle, visit)

    def visit_statement(statement: ast.AST, scope: _Imports) -> None:
        # A def or class in the body opens its own scope; everything else is
        # handled here with the scope that is in force.
        if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            visit(statement, scope)
        else:
            handle(statement, scope)
            _walk_scope(statement, scope, handle, visit)

    for statement in tree.body:
        visit(statement, imports)


def _string_arg(call: ast.Call, index: int = 0) -> str | None:
    if len(call.args) > index and isinstance(call.args[index], ast.Constant):
        value = call.args[index].value
        return value.lower() if isinstance(value, str) else None
    return None


def _kwarg(call: ast.Call, name: str) -> ast.expr | None:
    for keyword in call.keywords:
        if keyword.arg == name:
            return keyword.value
    return None


def _kwarg_int(call: ast.Call, names: tuple[str, ...]) -> int | None:
    for name in names:
        value = _kwarg(call, name)
        if isinstance(value, ast.Constant) and isinstance(value.value, int):
            return value.value
    return None


def _positional_int(call: ast.Call, index: int) -> int | None:
    if len(call.args) > index and isinstance(call.args[index], ast.Constant):
        value = call.args[index].value
        return value if isinstance(value, int) else None
    return None


def _hash_asset(name: str) -> list[AlgorithmInfo]:
    mapping = {
        "md5": "md5",
        "sha1": "sha1",
        "sha224": "sha256",
        "sha256": "sha256",
        "sha384": "sha384",
        "sha512": "sha512",
        "sha3_256": "sha3",
        "sha3_512": "sha3",
        "blake2b": "blake2",
    }
    key = mapping.get(name)
    asset = registry.lookup(key) if key else None
    return [asset] if asset else []


def _cipher_asset(dotted: str, call: ast.Call) -> list[AlgorithmInfo]:
    module = dotted.split(".")[-2].lower() if dotted.count(".") >= 1 else ""
    assets: list[AlgorithmInfo] = []
    if module in {"des", "des3", "desede", "tripledes"}:
        assets.append(registry.lookup("3des" if module != "des" else "des"))
    elif module in {"arc4", "rc4"}:
        assets.append(registry.lookup("rc4"))
    elif module == "blowfish":
        assets.append(registry.lookup("blowfish"))
    elif module == "aes":
        assets.append(registry.lookup("aes"))
        mode = _kwarg(call, "mode")
        mode_attrs = [mode.attr.upper() for mode in [mode] if isinstance(mode, ast.Attribute)]
        mode_attrs += [
            arg.attr.upper() for arg in call.args if isinstance(arg, ast.Attribute)
        ]
        if "MODE_ECB" in mode_attrs:
            assets.append(registry.parameterized("aes", None, "AES-ECB"))
    elif module == "chacha20":
        assets.append(registry.lookup("chacha20"))
    return [asset for asset in assets if asset]


def _rule_call(dotted: str, call: ast.Call, source: ast.AST) -> list[AlgorithmInfo]:
    tail = dotted.rsplit(".", 1)[-1]
    lowered = dotted.lower()

    if "hashlib" in lowered and tail in HASH_CALLS:
        if tail == "new":
            name = _string_arg(call)
            return _hash_asset(name) if name else []
        return _hash_asset(tail)

    if lowered.endswith("rsa.generate_private_key") or "cryptography" in lowered and tail == "generate_private_key" and "rsa" in lowered:
        bits = _kwarg_int(call, ("key_size", "public_exponent_size"))
        return [registry.rsa_info(bits)]

    if lowered.endswith("rsa.generate") or ".publickey.rsa.generate" in lowered:
        bits = _kwarg_int(call, ("bits", "key_size")) or _positional_int(call, 0)
        return [registry.rsa_info(bits)]

    if tail == "ECDSA" and (lowered.startswith("ec.") or "cryptography" in lowered):
        return [registry.ec_info(None, signing=True)]

    if tail == "exchange" and _ecdh_receiver(dotted):
        return [registry.ec_info(None)]

    if tail == "generate_private_key" and ("ec" in lowered or "elliptic" in lowered):
        curve = None
        if call.args:
            arg = call.args[0]
            curve = CURVES.get(getattr(arg, "func", None) and getattr(arg.func, "attr", ""), None)
        found = [registry.ec_key_info(curve)]
        weak = registry.ec_weak_curve(curve)
        if weak is not None:
            found.append(weak)
        return found

    if "x25519" in lowered:
        return [registry.lookup("x25519")]
    if "x448" in lowered:
        return [registry.lookup("x448")]
    if "ed25519" in lowered:
        return [registry.lookup("ed25519")]
    if "ed448" in lowered:
        return [registry.lookup("ed448")]
    if lowered.endswith("dsa.generate_private_key") or lowered.endswith("dsa.generate"):
        return [registry.lookup("dsa")]

    if tail == "new" and ("cipher" in lowered or "crypto.cipher" in lowered):
        return _cipher_asset(dotted, call)

    if "crypto.hash" in lowered and tail == "new":
        module = dotted.split(".")[-2].lower()
        return _hash_asset(module)

    # Post-quantum libraries: `pqcrypto.kem.ml_kem_768.generate_keypair`,
    # `oqs.KeyEncapsulation("ML-KEM-768")`.
    if "pqcrypto" in lowered or lowered.startswith("oqs.") or ".oqs." in lowered:
        info = registry.pqc_info(lowered)
        if info:
            return [info]
        if tail in {"KeyEncapsulation", "Signature", "KeyPair"}:
            name = _string_arg(call)
            found = registry.pqc_info(name) if name else None
            if found:
                return [found]

    return []


_LIBCRYPTO_BASE = {"_lib", "lib", "libcrypto", "ffi", "_ffi"}


def _ecdh_receiver(dotted: str) -> bool:
    """`private_key.exchange(...)`: the EC counterpart of a local name is a key object."""
    receiver = dotted.rsplit(".", 1)[0].rsplit(".", 1)[-1].lower()
    return "key" in receiver or receiver in {"peer", "ephemeral"}


def _libcrypto_symbol(dotted: str) -> list[AlgorithmInfo]:
    """Символ libcrypto в cffi-обёртке: `_lib.RSA_new`, `_lib.EVP_PKEY_EC`."""
    base, _, symbol = dotted.rpartition(".")
    if base.rsplit(".", 1)[-1] not in _LIBCRYPTO_BASE:
        return []
    key = None
    if symbol.startswith("EVP_PKEY_"):
        key = {"RSA": "rsa", "EC": "ecdsa", "DSA": "dsa", "DH": "dh"}.get(
            symbol[len("EVP_PKEY_"):]
        )
    elif symbol.startswith("RSA_"):
        key = "rsa"
    elif symbol.startswith("DSA_"):
        key = "dsa"
    elif symbol.startswith("EC_KEY_"):
        key = "ecdsa"
    info = registry.lookup(key) if key else None
    return [info] if info else []


def _flag_false(call: ast.Call, name: str) -> bool:
    value = _kwarg(call, name)
    return isinstance(value, ast.Constant) and value.value is False


def _downgraded(info: AlgorithmInfo) -> AlgorithmInfo:
    from dataclasses import replace
    return replace(info, severity="info",
                   note=(info.note + " Call is marked usedforsecurity=False, so it is not protecting security.").strip())


def _py_ecc_assets(module: str) -> list[AlgorithmInfo]:
    lowered = module.lower()
    if not (lowered == "py_ecc" or lowered.startswith("py_ecc.")):
        return []
    key = "bls12-381" if "bls" in lowered else "bn254" if any(
        token in lowered for token in ("bn128", "bn254", "alt_bn128")) else ""
    asset = registry.lookup(key) if key else None
    return [asset] if asset else []


def scan_python(path: str, text: str) -> list[tuple[AlgorithmInfo, int, str]]:
    tree = ast.parse(text, filename=path)

    lines = text.splitlines()
    hits: list[tuple[AlgorithmInfo, int, str]] = []

    def emit(info: AlgorithmInfo | None, node: ast.AST) -> None:
        if info is None:
            return
        line = getattr(node, "lineno", 1)
        snippet = lines[line - 1].strip()[:160] if line - 1 < len(lines) else ""
        hits.append((info, line, snippet))

    def handle(node: ast.AST, imports: _Imports) -> None:
        if isinstance(node, ast.ImportFrom) and node.module:
            for info in _py_ecc_assets(node.module):
                emit(info, node)
        if isinstance(node, ast.Import):
            for alias in node.names:
                for info in _py_ecc_assets(alias.name):
                    emit(info, node)
        if isinstance(node, ast.Call):
            dotted = imports.resolve(node.func)
            if dotted:
                downgrade = _flag_false(node, "usedforsecurity")
                found = _rule_call(dotted, node, node)
                if not found and "py_ecc" in dotted.lower():
                    found = _py_ecc_assets(dotted)
                for info in found:
                    emit(_downgraded(info) if downgrade else info, node)
        if isinstance(node, ast.Attribute):
            dotted = imports.resolve(node)
            if dotted and dotted.startswith("ssl.") and node.attr in PROTOCOL_ATTRS:
                key = PROTOCOL_ATTRS[node.attr]
                info = registry.lookup(key)
                if info:
                    emit(info, node)
            if dotted:
                for info in _libcrypto_symbol(dotted):
                    emit(info, node)
        if isinstance(node, ast.keyword) and node.arg == "algorithm":
            if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                token = node.value.value.lower()
                if token.startswith("rs"):
                    emit(registry.lookup("rsa"), node)
                elif token.startswith("es"):
                    emit(registry.lookup("ecdsa"), node)

    _walk_imports(tree, handle)
    return hits
