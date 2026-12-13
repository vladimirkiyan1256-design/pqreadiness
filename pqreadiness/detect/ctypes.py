"""Type and flow environment for callback calls in C sources.

A misuse rule fires on a call. When the callee is a function pointer reached
through a struct field or an array element, the report should name the function
that actually runs there: after `o->parse = parse_point` the call
`o->parse(data)` runs `parse_point`, not every function ever stored in a field
called `parse`.

This module recovers just enough C typing to answer that:

- typedef chains (`typedef struct S T;`, `typedef int (*Fn)(void);`);
- struct fields declared as function pointers;
- variable types inside one function, honouring pointer casts;
- the order of assignments and calls inside one function body.

When the type or the assignment is not visible the caller falls back to every
implementation stored in that field type, and when even the type is unknown the
call keeps no callback edge at all — never a guess.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

IDENT = r"[A-Za-z_]\w*"
IDENT_RE = re.compile(IDENT)

TYPEDEF_FNPTR = re.compile(
    r"typedef\s+[^;{}]*?\(\s*\*\s*(%s)\s*\)\s*\(([^;{}]*)\)\s*;" % IDENT)
TYPEDEF_FUNCTION_TYPE = re.compile(
    r"typedef\s+[^;{}()]*?\b(%s)\s*\(([^;{}]*)\)\s*;" % IDENT)
TYPEDEF_STRUCT_ALIAS = re.compile(
    r"typedef\s+struct\s+(%s)\s+(%s)\s*;" % (IDENT, IDENT))
TYPEDEF_ALIAS = re.compile(r"typedef\s+(%s)\s+(%s)\s*;" % (IDENT, IDENT))
ANON_STRUCT = re.compile(r"typedef\s+struct\s*\{([^{}]*)\}\s*(%s)\s*;" % IDENT, re.S)
STRUCT_HEAD = re.compile(r"\bstruct\s*(%s)?\s*\{" % IDENT)
STRUCT_TAIL = re.compile(r"\s*(%s)\s*;" % IDENT)
FIELD_FNPTR = re.compile(
    r"[^;{}]*?\(\s*\*\s*(%s)\s*\)\s*\(([^;{}\n]*)\)\s*;" % IDENT)
FIELD_DECL = re.compile(r"\b(%s)\s*\**\s*([A-Za-z_]\w*(?:\s*\(\s*[A-Za-z_]\w*\s*\))?)\s*;"
                        % IDENT)
POINTER_CAST = re.compile(
    r"\(\s*(?:const\s+)?(?:struct\s+|union\s+)?(%s)\s*\*+\s*\)" % IDENT)

KEYWORDS = {"struct", "union", "enum", "const", "void"}
_MISSING = object()


def _split(text: str) -> list[str]:
    parts, depth, current = [], 0, []
    for char in text:
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
        if char == "," and depth == 0:
            parts.append("".join(current).strip())
            current = []
            continue
        current.append(char)
    tail = "".join(current).strip()
    if tail:
        parts.append(tail)
    return parts


def _param_name(declaration: str) -> str | None:
    names = [name for name in IDENT_RE.findall(declaration) if name not in KEYWORDS]
    return names[-1] if names else None


def arity(params: str) -> int | None:
    """How many arguments a declaration takes; None when the text does not say."""
    parts = [part for part in _split(params) if part]
    if not parts:
        return None
    if any("..." in part for part in parts):
        return None
    if all(_param_name(part) is None for part in parts):
        return 0  # `(void)`
    return len(parts)


@dataclass
class Types:
    aliases: dict[str, str] = field(default_factory=dict)
    fnptrs: dict[str, int | None] = field(default_factory=dict)
    fields: dict[tuple[str, str], int | None] = field(default_factory=dict)
    structs: set[str] = field(default_factory=set)
    # Fields in declaration order, each as (name, arity for a function
    # pointer, _MISSING otherwise). None means the body could not be read
    # field for field, so positional initializers cannot be mapped onto it.
    layouts: dict[str, list[tuple[str, object]] | None] = field(default_factory=dict)
    # File-scope variables (descriptor tables, handlers): name -> type name.
    globals: dict[str, str] = field(default_factory=dict)
    # Cached token probe (see `declaration_names`): a body without any of these
    # tokens cannot declare a struct, a typedef or a function pointer.
    _probe: frozenset[str] | None = field(default=None, repr=False, compare=False)

    def declaration_names(self) -> frozenset[str]:
        """Identifiers a declaration can start with: known types and `struct`."""
        if self._probe is None:
            self._probe = (frozenset(self.aliases) | frozenset(self.fnptrs)
                           | frozenset(self.structs) | {"struct"})
        return self._probe

    def canonical(self, name: str) -> str:
        """Follow `typedef A B;` chains to the struct name at the end."""
        seen = set()
        while name in self.aliases and name not in seen:
            seen.add(name)
            name = self.aliases[name]
        return name

    def is_fnptr(self, name: str) -> bool:
        return self.fnptr_arity(name) is not _MISSING

    def fnptr_arity(self, name: str):
        seen = set()
        while name in self.aliases and name not in seen:
            seen.add(name)
            name = self.aliases[name]
        return self.fnptrs.get(name, _MISSING)

    def field_type(self, struct: str, name: str) -> str | None:
        """`struct.field` key when the field holds a function pointer."""
        key = (self.canonical(struct), name)
        if key in self.fields:
            return "%s.%s" % key
        return None


DESIGNATED = re.compile(r"\.\s*(%s)\s*=\s*&?\s*(%s)\b" % (IDENT, IDENT))
TABLE_START = re.compile(
    r"\b(?:static\s+|const\s+|volatile\s+)*"
    r"(%s|struct\s+%s)\s*(%s)\s*(?:\[[^\]]*\])?\s*=\s*\{" % (IDENT, IDENT, IDENT))


def parse_tables(types: Types, text: str) -> list[tuple[str, str]]:
    """Callbacks installed by an initializer: `.parse = parse_point`.

    Descriptor tables are how C crypto libraries wire themselves up, and they
    are written at file scope where no function body exists to walk. Each pair
    is (callback type key, function name).
    """
    found: list[tuple[str, str]] = []
    for match in TABLE_START.finditer(text):
        kind = types.canonical(match.group(1).replace("struct ", "").strip())
        if kind not in types.structs and not types.is_fnptr(kind):
            continue
        start = match.end() - 1
        depth = 0
        for position in range(start, len(text)):
            char = text[position]
            if char == "{":
                depth += 1
            elif char == "}":
                depth -= 1
                if depth == 0:
                    # Conditional blocks pick entries at build time; every
                    # branch may be compiled, so the directives are dropped
                    # and all entries are kept.
                    body = strip_directives(text[start + 1:position])
                    if kind not in types.structs:
                        if types.is_fnptr(kind):
                            _fnptr_array(kind, body, found)
                        break
                    for field in DESIGNATED.finditer(body):
                        key = types.field_type(kind, field.group(1))
                        if key:
                            found.append((key, field.group(2)))
                    if not DESIGNATED.search(body):
                        _positional(types, kind, body, found)
                    break
    return found


def _fnptr_array(kind: str, body: str,
                 found: list[tuple[str, str]]) -> None:
    """`static import_fn imports[] = {import_rsa, import_ec}`: every entry.

    The array element is the callback slot, so each function in the list is an
    implementation of that type.
    """
    for piece in _split(body):
        text = piece.strip()
        if text.startswith("["):
            close = text.find("]")
            if close < 0 or not text[close + 1:].lstrip().startswith("="):
                continue
            text = text[close + 1:].lstrip()[1:].strip()
        for _ in range(3):
            if not text.startswith("("):
                break
            close = _matching_paren(text)
            if close < 0:
                break
            text = text[close + 1:].strip()
        if text in {"NULL", "nullptr", "0"}:
            continue
        target = re.fullmatch(r"&?\s*(%s)" % IDENT, text)
        if target:
            found.append((kind, target.group(1)))


def strip_directives(text: str) -> str:
    """Drop preprocessor lines so table elements keep their declared order.

    Nothing is removed but the directives: every branch may be compiled, so
    each entry stays and the union is what the analysis reports.
    """
    return "\n".join(line for line in text.splitlines()
                     if not line.lstrip().startswith("#"))


def _positional(types: Types, kind: str, body: str,
                found: list[tuple[str, str]], depth: int = 0) -> None:
    """Read an initializer that gives the fields in declared order."""
    layout = types.layouts.get(kind)
    if not layout or depth > 4:
        return
    for position, piece in enumerate(_split(body)):
        text = piece.strip()
        if not text:
            continue
        if position >= len(layout):
            return
        name, expected = layout[position]
        if text.startswith("{"):
            _positional(types, kind, text[1:-1].strip(), found, depth + 1)
            continue
        if expected is _MISSING:
            continue
        if text in {"NULL", "nullptr", "0", "false", "true"}:
            continue
        target = re.fullmatch(r"&?\s*(%s)" % IDENT, text)
        if target:
            found.append(("%s.%s" % (kind, name), target.group(1)))


def _field_name(text: str) -> str:
    """`MBEDTLS_PRIVATE(f_recv)` names the field it forwards to."""
    wrapped = re.fullmatch(r"[A-Za-z_]\w*\s*\(\s*([A-Za-z_]\w*)\s*\)", text)
    return wrapped.group(1) if wrapped else text


FIELD_PTR = re.compile(r"\(\s*\*\s*(%s)\s*\)\s*\(([^;{}]*)\)" % IDENT)


def _statements(body: str) -> list[str]:
    """Split a struct body on the `;` that ends each field declaration."""
    parts, depth, current = [], 0, []
    for char in body:
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
        if char == ";" and depth == 0:
            parts.append("".join(current))
            current = []
            continue
        current.append(char)
    tail = "".join(current).strip()
    if tail:
        parts.append(tail)
    return parts


def _declared(text: str) -> tuple[str, str | None] | None:
    """Name of one declarator and the type word in front of it."""
    piece = re.sub(r"\[[^\]]*\]\s*$", "", text.strip())
    names = [name for name in IDENT_RE.findall(piece) if name not in KEYWORDS]
    if not names:
        return None
    return names[-1], (names[-2] if len(names) > 1 else None)


def _fields_in_order(types: Types, body: str):
    """Every field of a struct in declaration order, or None when unsure.

    Positional initializers are only meaningful when the whole body reads
    plainly: a preprocessor branch, a nested aggregate, a bitfield or a
    statement this parser cannot name makes the order unknowable, and the
    initializer is then ignored instead of being mapped onto a wrong field.
    """
    layout: list[tuple[str, object]] = []
    for statement in _statements(body):
        text = statement.strip()
        if not text:
            continue
        if "#" in text or "{" in text or "}" in text or ":" in text:
            return None
        parts = _split(text)
        kind: str | None = None
        for position, piece in enumerate(parts):
            if "=" in piece:
                return None
            pointer = FIELD_PTR.search(piece)
            if pointer:
                layout.append((pointer.group(1), arity(pointer.group(2))))
                continue
            declared = _declared(piece)
            if declared is None:
                return None
            name, type_name = declared
            if type_name:
                kind = type_name
            elif position:
                type_name = kind
            layout.append((name, types.fnptr_arity(type_name)
                           if type_name and types.is_fnptr(type_name) else _MISSING))
    return layout


def _add_fields(types: Types, tag: str, body: str) -> None:
    for match in FIELD_FNPTR.finditer(body):
        types.fields[(tag, match.group(1))] = arity(match.group(2))
    for match in FIELD_DECL.finditer(body):
        kind, name = match.group(1), _field_name(match.group(2))
        if types.is_fnptr(kind):
            types.fields[(tag, name)] = types.fnptr_arity(kind)
    types.layouts[tag] = layout = _fields_in_order(types, body)
    for name, expected in layout or ():
        if expected is not _MISSING:
            types.fields.setdefault((tag, name), expected)


def merge(*tables: Types) -> Types:
    """Combine type tables, keeping a name only when every source agrees on it.

    A typedef that means one thing in one header and something else in another
    stays unresolved instead of guessing: `storage_type` then returns None and
    the call is reported as undecided rather than pinned to the wrong function.
    """
    combined = Types()
    for attribute in ("aliases", "fnptrs"):
        values: dict[str, set] = {}
        for table in tables:
            for key, value in getattr(table, attribute).items():
                values.setdefault(key, set()).add(value)
        setattr(combined, attribute,
                {key: next(iter(found)) for key, found in values.items()
                 if len(found) == 1})
    fields: dict[tuple[str, str], set] = {}
    for table in tables:
        for key, value in table.fields.items():
            fields.setdefault(key, set()).add(value)
    combined.fields = {key: next(iter(found)) for key, found in fields.items()}
    layouts: dict[str, set] = {}
    for table in tables:
        for key, value in table.layouts.items():
            layouts.setdefault(key, set()).add(
                None if value is None else tuple(value))
    combined.layouts = {key: (None if next(iter(found)) is None
                              else list(next(iter(found))))
                        for key, found in layouts.items() if len(found) == 1}
    for table in tables:
        combined.structs |= table.structs
    globals_found: dict[str, set] = {}
    for table in tables:
        for name, kind in table.globals.items():
            globals_found.setdefault(name, set()).add(kind)
    combined.globals = {name: next(iter(kinds))
                        for name, kinds in globals_found.items() if len(kinds) == 1}
    return combined


def struct_bodies(text: str):
    """(tag, body, end) for every brace-balanced `struct ... { ... }`."""
    for match in STRUCT_HEAD.finditer(text):
        start = match.end() - 1
        depth = 0
        for position in range(start, len(text)):
            char = text[position]
            if char == "{":
                depth += 1
            elif char == "}":
                depth -= 1
                if depth == 0:
                    yield match.group(1), text[start + 1:position], position
                    break


def _discard_conflicts(found: dict[str, set]):
    """A name declared with two different meanings stays unresolved."""
    return {key: next(iter(values)) for key, values in found.items()
            if len(values) == 1}


def parse_types(text: str) -> Types:
    """Collect typedefs and function-pointer struct fields of one source file."""
    types = Types()
    fnptrs: dict[str, set] = {}
    aliases: dict[str, set] = {}
    for match in TYPEDEF_FNPTR.finditer(text):
        fnptrs.setdefault(match.group(1), set()).add(arity(match.group(2)))
    for match in TYPEDEF_FUNCTION_TYPE.finditer(text):
        if "(*" in match.group(0):
            # `typedef int (*f)(void)` is a pointer, read by TYPEDEF_FNPTR
            # above; here the leading `(` would otherwise make `int` the name.
            continue
        fnptrs.setdefault(match.group(1), set()).add(arity(match.group(2)))
    types.fnptrs = _discard_conflicts(fnptrs)
    types._probe = None
    for match in TYPEDEF_STRUCT_ALIAS.finditer(text):
        aliases.setdefault(match.group(2), set()).add(match.group(1))
        types.structs.add(match.group(1))
    for match in TYPEDEF_ALIAS.finditer(text):
        base, alias = match.group(1), match.group(2)
        if base in KEYWORDS:
            continue
        aliases.setdefault(alias, set()).add(base)
    types.aliases = _discard_conflicts(aliases)
    for tag, body, end in struct_bodies(text):
        if tag is None:
            named = STRUCT_TAIL.match(text, end + 1)
            if not named:
                continue
            tag = named.group(1)
        types.structs.add(tag)
        _add_fields(types, tag, body)
    globals_found: dict[str, set] = {}
    for name, kind in declarations(types, text).items():
        globals_found.setdefault(name, set()).add(kind)
    types.globals = {name: next(iter(kinds)) for name, kinds in globals_found.items()
                     if len(kinds) == 1}
    return types


STRUCT_VAR = re.compile(
    r"\bstruct\s+(%s)\s*(\*+)?\s*(%s)\s*(?:\[[^\]]*\])?\s*(?=[;=,)]|$)"
    % (IDENT, IDENT))
TYPEDEF_VAR = re.compile(
    r"\b(%s)\s*(\*+)?\s*(%s)\s*(?:\[[^\]]*\])?\s*(?=[;=,)]|$)" % (IDENT, IDENT))


def declarations(types: Types, text: str) -> dict[str, str]:
    """Locals, parameters and file-scope variables: name -> type name."""
    probe = types.declaration_names()
    if probe.isdisjoint(IDENT_RE.findall(text)):
        # No known type name and no `struct` keyword: nothing can be declared.
        return {}
    found: dict[str, str] = {}
    for match in TYPEDEF_VAR.finditer(text):
        name, variable = match.group(1), match.group(3)
        if name in types.aliases or types.is_fnptr(name):
            found[variable] = types.canonical(name) if name in types.aliases else name
        elif name in types.structs:
            # `typedef struct {...} blst_p1;` names the struct itself; such a
            # local is the one `reach` must follow, so it is declared here.
            found[variable] = types.canonical(name)
    for match in STRUCT_VAR.finditer(text):
        struct, variable = match.group(1), match.group(3)
        found[variable] = types.canonical(struct)
    return found


def _matching_paren(text: str) -> int:
    depth = 0
    for position, char in enumerate(text):
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth == 0:
                return position
    return -1


def normalise(expr: str, types: Types) -> tuple[str | None, str | None]:
    """Storage key of an expression and the struct a pointer cast named.

    `((struct ops *)ctx)->parse` → ("ctx.parse", "ops");
    `table[0]` → ("table[0]", None); `o.parse` → ("o.parse", None).
    """
    text = expr.strip()
    pieces = re.split(r"->|\.", text)
    head, tail = pieces[0], pieces[1:]
    cast = None
    match = POINTER_CAST.search(head)
    if match and match.group(1) not in KEYWORDS:
        cast = match.group(1)
    without_index = re.sub(r"\[[^\]]*\]", "", head)
    identifiers = [name for name in IDENT_RE.findall(without_index)
                   if name not in KEYWORDS]
    if not identifiers:
        return None, cast
    base = identifiers[-1]
    index = re.search(r"\[\s*([^\]]*?)\s*\]", head)
    key = base + ("[%s]" % index.group(1).replace(" ", "") if index else "")
    for piece in tail:
        name = re.match(r"\s*(%s)(?:\s*\(\s*(%s)\s*\))?" % (IDENT, IDENT), piece)
        if not name:
            return None, cast
        key += "." + (name.group(2) or name.group(1))
    return key, cast


def rhs_target(text: str, types: Types) -> str | None:
    """The function an assignment stores, when it stores one directly."""
    value = text.strip()
    for _ in range(3):
        value = value.strip()
        if value.startswith("("):
            close = _matching_paren(value)
            if close > 0 and "*" in value[:close]:
                value = value[close + 1:]
                continue
            break
    value = value.lstrip("&").strip()
    return value if IDENT_RE.fullmatch(value) else None


def function_scope(path: str, line: int) -> str:
    """Name one function body for instance tokens: two `ssl` are not one object."""
    return "%s:%d" % (path, line)


def param_token(scope: str, name: str) -> str:
    return "p#%s#%s" % (scope, name)


def _token(kind: str, scope: str, name: str) -> str:
    return "%s#%s#%s" % (kind, scope, name)


def base_key(key: str) -> str:
    """`table[0].parse` → `table`: the storage that holds the object."""
    return re.sub(r"\[[^\]]*\]$", "", key.split(".")[0])


def instances_of(text: str, env: dict[str, set[str]]) -> set[str]:
    """Objects an argument expression may name: `&ctx`, `ctx`, `(T *)ctx`."""
    value = text.strip()
    for _ in range(3):
        if not value.startswith("("):
            break
        close = _matching_paren(value)
        if close < 0:
            break
        value = value[close + 1:].strip()
    value = value.lstrip("&").strip()
    if not IDENT_RE.fullmatch(value):
        return set()
    return set(env.get(value, ()))


def _instance_rhs(text: str, env: dict[str, set[str]]) -> set[str]:
    """Objects an assignment copies from, when it names one directly."""
    value = text.strip()
    for _ in range(3):
        if not value.startswith("("):
            break
        close = _matching_paren(value)
        if close < 0 or "*" not in value[:close]:
            break
        value = value[close + 1:].strip()
    value = value.lstrip("&").strip()
    if not IDENT_RE.fullmatch(value):
        return set()
    return set(env.get(value, ()))


def storage_type(key: str, variables: dict[str, str], types: Types) -> str | None:
    """The callback type a storage key holds, or None when it is not one.

    A function pointer typedef (or a function-pointer struct field) is what a
    callback call goes through, so only those keys can carry one.
    """
    base, _, rest = key.partition(".")
    base = re.sub(r"\[[^\]]*\]$", "", base)
    kind = variables.get(base)
    if kind is None:
        return None
    if not rest:
        return kind if types.is_fnptr(kind) else None
    if "." in rest:
        return None
    return types.field_type(kind, rest)


@dataclass
class Flow:
    """What one function body does with callbacks."""

    calls: list[tuple[str, str | None]] = field(default_factory=list)
    offsets: list[int] = field(default_factory=list)
    stores: list[tuple[str, str]] = field(default_factory=list)
    param_stores: list[tuple[str, str]] = field(default_factory=list)
    unresolved: list[str] = field(default_factory=list)
    # Objects of struct type the body knows about (local, parameter, global).
    instances: dict[str, set[str]] = field(default_factory=dict)
    # Objects each callback call may run on, parallel to `calls`.
    call_instances: list[list[str]] = field(default_factory=list)
    # (object, callback type key, function) for a store into one object.
    instance_stores: list[tuple[str, str, str]] = field(default_factory=list)


def argument_function(text: str) -> str | None:
    """The function a call passes in an argument: `net_recv`, `&net_recv`.

    Constants such as `NULL` are not functions a callback can reach.
    """
    value = rhs_target(text, Types())
    return None if value is None or value.isupper() else value


def analyse_body(types: Types, body: str, params: str = "",
                 scope: str = "") -> Flow:
    """Ordered pass over one body: assignments bind, calls consume.

    A call through a storage key that was assigned earlier in the same body is
    pinned to that function. A call through a key without a local assignment
    keeps `None` as its target, and the caller decides the fallback.

    ``scope`` names this body in instance tokens, so two functions that both
    have a variable called `ssl` do not become one object.
    """
    variables = dict(types.globals)
    variables.update(declarations(types, body))
    variables.update(declarations(types, params))
    param_names = {_param_name(part) for part in _split(params)}
    param_names.discard(None)
    scope = scope or "<body>"
    instances: dict[str, set[str]] = {}
    for name, kind in variables.items():
        if kind not in types.structs:
            continue
        # A file-scope object and a local of the same name are told apart by
        # the body that uses them; two functions' `codec` are not one object.
        if name in param_names:
            instances[name] = {param_token(scope, name)}
        else:
            instances[name] = {_token("l", scope, name)}
    flow = Flow()
    bindings: dict[str, str | None] = {}
    events: list[tuple[int, str, object]] = []
    for match in reach_assignments(body):
        events.append((match.start(), "assign", (match.group(1), match.group(2))))
    for match in declared_initialisers(body):
        if match.group(1) in instances:
            events.append((match.start(), "assign",
                           (match.group(1), match.group(2))))
    for call_position, expression in callback_calls(body):
        events.append((call_position, "call", expression))
    events.sort(key=lambda item: item[0])
    for _position, kind, payload in events:
        if kind == "assign":
            left, right = payload
            key, cast = normalise(left, types)
            if key is None:
                continue
            if cast:
                base = re.sub(r"\[[^\]]*\]$", "", key.split(".")[0])
                variables[base] = types.canonical(cast)
            if base_key(key) in instances and "." not in key and "[" not in key:
                # `a = b;` and `a = &b;` make `a` the object `b` names. A
                # pointer that already names something keeps both objects.
                copied = _instance_rhs(right, instances)
                if copied:
                    own = instances.get(key, set())
                    if len(own) <= 1:
                        instances[key] = copied
                    else:
                        own.update(copied)
            kind_name = storage_type(key, variables, types)
            if kind_name is None:
                continue
            target = rhs_target(right, types)
            if target is None:
                copied, _ = normalise(right, types)
                target = bindings.get(copied) if copied else None
            if target in param_names:
                # The installer only forwards a callback it was handed: which
                # function runs there is decided at the installer's call site.
                flow.param_stores.append((target, kind_name))
                bindings[key] = None
                continue
            bindings[key] = target
            if target:
                flow.stores.append((kind_name, target))
                if "." in key:
                    for instance in instances.get(base_key(key), ()):
                        flow.instance_stores.append((instance, kind_name, target))
            continue
        key, cast = normalise(payload, types)
        if key is None:
            continue
        if cast:
            base = re.sub(r"\[[^\]]*\]$", "", key.split(".")[0])
            variables[base] = types.canonical(cast)
        kind_name = storage_type(key, variables, types)
        if kind_name is None:
            # A member call we cannot type: the storage may or may not hold a
            # function pointer, so this call site is neither in nor out.
            if "." in key or "[" in key:
                flow.unresolved.append(key)
            continue
        flow.calls.append((kind_name, bindings.get(key)))
        flow.offsets.append(_position)
        flow.call_instances.append(sorted(instances.get(base_key(key), ())))
    flow.instances = instances
    return flow


FIELD = r"[A-Za-z_]\w*(?:\s*\(\s*[A-Za-z_]\w*\s*\))?"
ASSIGN = re.compile(
    r"(?m)(?<![=!<>+\-*/])\b([A-Za-z_]\w*(?:(?:\.|->)\s*%s|\[[^\]]*\])*)"
    r"\s*=(?!=)\s*([^;{}\n]+)" % FIELD)
CALL_OPEN = re.compile(r"(?<=[A-Za-z0-9_)\]])[ \t]*\(")
_TAIL_STOPS = frozenset(";{},=\n")
MACRO_FIELD_ACCESS = re.compile(r"(?:->|\.)\s*[A-Z][A-Z0-9_]*$")


def callee_expression(tail: str) -> str:
    """The callee text before a `(`, without any earlier call it follows.

    `return g(x->f` → `x->f`, while `((struct ops *)ctx)->parse` is kept whole:
    a pointer cast at the front belongs to this callee, not to a previous call.
    The scan is right-to-left and single-pass; a regex for the same suffix
    backtracks catastrophically on long C lines.
    """
    text = tail.rstrip()
    index = len(text)
    while index > 0:
        char = text[index - 1]
        if char.isalnum() or char == "_":
            while index > 0 and (text[index - 1].isalnum() or text[index - 1] == "_"):
                index -= 1
        elif char == ")":
            depth, probe = 0, index - 1
            while probe >= 0:
                if text[probe] == ")":
                    depth += 1
                elif text[probe] == "(":
                    depth -= 1
                    if depth == 0:
                        break
                probe -= 1
            if probe < 0:
                break
            index = probe
        elif char == "]":
            probe = text.rfind("[", 0, index)
            if probe < 0:
                break
            index = probe
        elif char == ">" and text[index - 2:index] == "->":
            index -= 2
        elif char == ".":
            index -= 1
        elif char in " \t":
            probe = index
            while probe > 0 and text[probe - 1] in " \t":
                probe -= 1
            if probe == 0:
                break
            # `return o.parse` is two words; `struct ops *` inside a cast group
            # is scanned as one parenthesis and never reaches this branch.
            if (text[probe - 1].isalnum() or text[probe - 1] == "_") and \
                    (text[index].isalnum() or text[index] == "_"):
                break
            index = probe
        else:
            break
    return re.sub(r"\s+", "", text[index:])


def reach_assignments(body: str):
    return ASSIGN.finditer(body)


DECL_INIT = re.compile(
    r"(?m)^[ \t]*(?:static\s+|const\s+)*(?:struct\s+\w+|\w+(?:\s*\*)?)"
    r"\s*\*?\s*(\w+)\s*=\s*(&\s*\w+|\w+)\s*;")


def declared_initialisers(body: str):
    """`struct codec *codec = &fast;` is an assignment ASSIGN skips.

    A pointer declared with an object names that object from the declaration
    on, so instance tracking has to see it in source order.
    """
    return DECL_INIT.finditer(body)


def callback_calls(body: str):
    """Calls whose callee is a member or element expression, not a plain name.

    The expression is whatever text sits before the `(`, back to the last
    statement break — `((struct ops *)ctx)->parse` included, casts and all.

    The tail is found with a cursor that only moves forward: slicing the whole
    prefix for every call was quadratic, and a 7 MB generated C++ file took
    minutes instead of seconds.
    """
    cursor = 0
    for match in CALL_OPEN.finditer(body):
        start = match.start()
        stop = cursor
        index = start - 1
        while index >= cursor:
            if body[index] in _TAIL_STOPS:
                stop = index + 1
                break
            index -= 1
        cursor = stop
        tail = body[stop:start]
        if not tail:
            continue
        expression = callee_expression(tail)
        if MACRO_FIELD_ACCESS.search(expression):
            # `conf->MBEDTLS_PRIVATE(endpoint)` is a field read: this `(` opens
            # the macro, and the callee is the macro name, not a member. A real
            # call through the field adds one more `(` after the closing one.
            continue
        if expression and ("." in expression or "->" in expression or "[" in expression):
            yield match.start(), expression
