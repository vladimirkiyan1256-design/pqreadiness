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
TYPEDEF_STRUCT_ALIAS = re.compile(
    r"typedef\s+struct\s+(%s)\s+(%s)\s*;" % (IDENT, IDENT))
TYPEDEF_ALIAS = re.compile(r"typedef\s+(%s)\s+(%s)\s*;" % (IDENT, IDENT))
ANON_STRUCT = re.compile(r"typedef\s+struct\s*\{([^{}]*)\}\s*(%s)\s*;" % IDENT, re.S)
STRUCT_DEF = re.compile(r"struct\s+(%s)\s*\{([^{}]*)\}" % IDENT, re.S)
FIELD_FNPTR = re.compile(
    r"[^;{}]*?\(\s*\*\s*(%s)\s*\)\s*\(([^;{}\n]*)\)\s*;" % IDENT)
FIELD_TYPEDEF = re.compile(r"\b(%s)\s+(%s)\s*;" % (IDENT, IDENT))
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


def _add_fields(types: Types, tag: str, body: str) -> None:
    for match in FIELD_FNPTR.finditer(body):
        types.fields[(tag, match.group(1))] = arity(match.group(2))
    for match in FIELD_TYPEDEF.finditer(body):
        kind, name = match.group(1), match.group(2)
        if types.is_fnptr(kind):
            types.fields[(tag, name)] = types.fnptr_arity(kind)


def parse_types(text: str) -> Types:
    """Collect typedefs and function-pointer struct fields of one source file."""
    types = Types()
    for match in TYPEDEF_FNPTR.finditer(text):
        types.fnptrs[match.group(1)] = arity(match.group(2))
    for match in TYPEDEF_STRUCT_ALIAS.finditer(text):
        types.aliases[match.group(2)] = match.group(1)
        types.structs.add(match.group(1))
    for match in TYPEDEF_ALIAS.finditer(text):
        base, alias = match.group(1), match.group(2)
        if base in KEYWORDS or alias in types.aliases:
            continue
        types.aliases[alias] = base
    for match in STRUCT_DEF.finditer(text):
        _add_fields(types, match.group(1), match.group(2))
    for match in ANON_STRUCT.finditer(text):
        name = match.group(2)
        types.structs.add(name)
        _add_fields(types, name, match.group(1))
    return types


STRUCT_VAR = re.compile(
    r"\bstruct\s+(%s)\s*(\*+)?\s*(%s)\s*(?:\[[^\]]*\])?\s*(?=[;=,)]|$)"
    % (IDENT, IDENT))
TYPEDEF_VAR = re.compile(
    r"\b(%s)\s*(\*+)?\s*(%s)\s*(?:\[[^\]]*\])?\s*(?=[;=,)]|$)" % (IDENT, IDENT))


def declarations(types: Types, text: str) -> dict[str, str]:
    """Locals, parameters and file-scope variables: name -> type name."""
    found: dict[str, str] = {}
    for match in TYPEDEF_VAR.finditer(text):
        name, variable = match.group(1), match.group(3)
        if name in types.aliases or types.is_fnptr(name):
            found[variable] = types.canonical(name) if name in types.aliases else name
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
    identifiers = [name for name in IDENT_RE.findall(head) if name not in KEYWORDS]
    if not identifiers:
        return None, cast
    base = identifiers[-1]
    index = re.search(r"\[\s*([^\]]*?)\s*\]", head)
    key = base + ("[%s]" % index.group(1).replace(" ", "") if index else "")
    for piece in tail:
        name = re.match(r"\s*(%s)" % IDENT, piece)
        if not name:
            return None, cast
        key += "." + name.group(1)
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
    stores: list[tuple[str, str]] = field(default_factory=list)


def analyse_body(types: Types, body: str, params: str = "") -> Flow:
    """Ordered pass over one body: assignments bind, calls consume.

    A call through a storage key that was assigned earlier in the same body is
    pinned to that function. A call through a key without a local assignment
    keeps `None` as its target, and the caller decides the fallback.
    """
    variables = declarations(types, body)
    variables.update(declarations(types, params))
    flow = Flow()
    bindings: dict[str, str | None] = {}
    events: list[tuple[int, str, object]] = []
    for match in reach_assignments(body):
        events.append((match.start(), "assign", (match.group(1), match.group(2))))
    for position, expression in callback_calls(body):
        events.append((position, "call", expression))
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
            kind_name = storage_type(key, variables, types)
            if kind_name is None:
                continue
            target = rhs_target(right, types)
            if target is None:
                copied, _ = normalise(right, types)
                target = bindings.get(copied) if copied else None
            bindings[key] = target
            if target:
                flow.stores.append((kind_name, target))
            continue
        key, cast = normalise(payload, types)
        if key is None:
            continue
        if cast:
            base = re.sub(r"\[[^\]]*\]$", "", key.split(".")[0])
            variables[base] = types.canonical(cast)
        kind_name = storage_type(key, variables, types)
        if kind_name is None:
            continue
        flow.calls.append((kind_name, bindings.get(key)))
    return flow


ASSIGN = re.compile(
    r"(?m)(?<![=!<>+\-*/])\b([A-Za-z_]\w*(?:(?:\.|->)\w+|\[[^\]]*\])*)"
    r"\s*=(?!=)\s*([^;{}\n]+)")
CALL_OPEN = re.compile(r"(?<=[A-Za-z0-9_)\]])[ \t]*\(")
EXPRESSION_TAIL = re.compile(r"[^;{},=\n]+$")


def reach_assignments(body: str):
    return ASSIGN.finditer(body)


def callback_calls(body: str):
    """Calls whose callee is a member or element expression, not a plain name.

    The expression is whatever text sits before the `(`, back to the last
    statement break — `((struct ops *)ctx)->parse` included, casts and all.
    """
    for match in CALL_OPEN.finditer(body):
        tail = EXPRESSION_TAIL.search(body[:match.start()])
        if not tail:
            continue
        expression = tail.group(0).strip()
        if expression and ("." in expression or "->" in expression or "[" in expression):
            yield match.start(), expression
