"""§4.2: what each language front end actually understands.

Every language the scanner accepts goes through one of a few front ends, and
each of them proves a different amount about the code. This module is the
single place where that is written down: which constructs a front end
resolves, and which it leaves as a conservative fallback. The document
`docs/ast-frontends.md` is generated from here and a test keeps the two in
step, so a claim about support cannot drift from what the code does.
"""

from __future__ import annotations

from dataclasses import dataclass

CAPABILITIES = (
    "imports",
    "aliases",
    "functions",
    "methods",
    "constructors",
    "locals",
    "scope_resolution",
    "arguments",
    "assignments",
    "returns",
    "branches",
    "loops",
    "exceptions",
    "library_calls",
    "wrappers",
    "callbacks",
    "call_graph",
    "field_sensitivity",
)


@dataclass(frozen=True)
class Frontend:
    id: str
    name: str
    parser: str
    extensions: tuple[str, ...]
    supported: tuple[str, ...]
    limits: tuple[str, ...]


FRONTENDS: tuple[Frontend, ...] = (
    Frontend(
        id="python",
        name="Python",
        parser="stdlib ast (detect/python_ast.py)",
        extensions=("py",),
        supported=(
            "imports", "aliases", "functions", "methods", "constructors",
            "locals", "scope_resolution", "arguments", "assignments",
            "returns", "branches", "loops", "exceptions", "library_calls",
            "wrappers", "callbacks", "call_graph", "field_sensitivity",
        ),
        limits=(
            "`from x import *` is not resolved: the names stay unbound.",
            "A wrapper is followed only while its body is in this file or the name is a plain alias; a returned function value is not tracked across calls.",
            "Lambda parameters are not treated as shadowing names, and `getattr`, `eval` and dynamic imports are not resolved.",
            "Decorators are parsed but not executed, so a decorator that replaces a function body is not followed.",
            "Only library symbols present in the rule table and `detect/library_models.py` are recognised as cryptographic calls; unknown wrappers stay unclassified.",
            "Field sensitivity covers attribute paths (`obj.field`) but not container keys (`d['k']`): a subscript inherits the taint of its container.",
        ),
    ),
    Frontend(
        id="c",
        name="C / C++",
        parser="brace parser and call graph (detect/reach.py)",
        extensions=("c", "h", "cc", "cpp", "hpp"),
        supported=("functions", "locals", "arguments", "assignments", "returns",
                   "branches", "loops", "wrappers", "callbacks", "call_graph"),
        limits=(
            "Not a full C AST: declarations are found with regular expressions over brace-balanced bodies.",
            "The preprocessor is not run, so macro-generated calls and conditional compilation are invisible.",
            "Includes are resolved only among project headers under the scan root.",
            "Method dispatch and templates are not modelled; a call through an untyped field is marked indirect.",
            "Exceptions do not exist as a language construct and are not analysed.",
        ),
    ),
    Frontend(
        id="go",
        name="Go",
        parser="function-level reach (detect/reach_lite.py, go parser)",
        extensions=("go",),
        supported=("functions", "arguments", "library_calls"),
        limits=(
            "No call graph: reachability means the call sits in an exported function and uses its parameters.",
            "Methods are recognised only by receiver syntax; interface dispatch is not resolved.",
            "Branches, loops, exceptions and returns are not modelled.",
            "Imports and aliases are not resolved.",
        ),
    ),
    Frontend(
        id="rust",
        name="Rust",
        parser="function-level reach (detect/reach_lite.py, rust parser)",
        extensions=("rs",),
        supported=("functions", "arguments", "library_calls"),
        limits=(
            "No call graph: reachability means the call sits in a `pub` function and uses its parameters.",
            "Trait objects and generic bounds are not resolved; dynamic dispatch stays unknown.",
            "Modules, `use` aliases and macro-generated code are not analysed.",
            "Branches, loops, errors and returns are not modelled.",
        ),
    ),
    Frontend(
        id="jvm",
        name="Java / Kotlin / Scala",
        parser="function-level reach (detect/reach_lite.py, jvm parser)",
        extensions=("java", "kt", "scala"),
        supported=("functions", "methods", "arguments", "library_calls"),
        limits=(
            "No call graph: reachability means the call sits in a public or protected method and uses its parameters.",
            "Virtual dispatch and interfaces are not resolved; the declared receiver is not typed.",
            "Annotations, generics and lambdas are not interpreted.",
            "Branches, loops, exceptions and returns are not modelled.",
        ),
    ),
    Frontend(
        id="js",
        name="JavaScript / TypeScript",
        parser="function-level reach (detect/reach_lite.py, js parser)",
        extensions=("js", "jsx", "ts", "tsx"),
        supported=("functions", "arguments", "library_calls"),
        limits=(
            "No call graph: reachability means the call sits in an exported function and uses its parameters.",
            "Dynamic dispatch, prototype mutation and `this` binding are not resolved.",
            "Module imports, re-exports and aliases are not followed across files.",
            "Branches, loops, exceptions and returns are not modelled.",
        ),
    ),
    Frontend(
        id="patterns",
        name="Pattern-only languages",
        parser="text patterns (detect/patterns.py)",
        extensions=("cs", "php", "pl", "rb", "sh", "sol", "swift"),
        supported=("library_calls",),
        limits=(
            "Matches names and argument shapes in the text; no scope, types or call graph exist.",
            "A finding stays informational and makes no reachability claim.",
            "User-defined wrappers and aliases are invisible to the patterns.",
            "Comments and strings are stripped before matching; macros and interpolation are not expanded.",
        ),
    ),
)

EXTENSION_FRONTEND = {
    ext: frontend.id for frontend in FRONTENDS for ext in frontend.extensions
}


def for_extension(extension: str) -> Frontend | None:
    name = EXTENSION_FRONTEND.get(extension.lstrip(".").lower())
    return next((f for f in FRONTENDS if f.id == name), None) if name else None


def render_markdown() -> str:
    lines = [
        "# AST-фронтенды и их ограничения (§4.2)",
        "",
        "Документ сгенерирован из кода: `python scripts/ast_frontends.py --write`.",
        "Тест `tests/test_ast_frontends.py` не даёт ему разойтись с `detect/ast_frontends.py`.",
        "",
        "Что фронтенд умеет — это то, что он реально доказывает на разобранном коде.",
        "Чего нет в списке возможностей, для того фронтенд отступает к консервативному",
        "ответу `unknown`, а не угадывает.",
    ]
    for frontend in FRONTENDS:
        lines += [
            "",
            f"## {frontend.name} ({', '.join(f'`{e}`' for e in frontend.extensions)})",
            "",
            f"Разбор: {frontend.parser}.",
            "",
            "Поддерживается: " + ", ".join(f"`{c}`" for c in frontend.supported) + ".",
            "",
            "Ограничения:",
        ]
        lines += [f"- {limit}" for limit in frontend.limits]
    lines += [
        "",
        "## Проверка соответствия",
        "",
        "Тест проверяет два свойства: каждое расширение из intake (`CODE_EXTENSIONS`)",
        "отнесено ровно к одному фронтенду, и у каждого фронтенда список ограничений",
        "не пуст, а возможности — подмножество общего словаря `CAPABILITIES`.",
        "",
    ]
    return "\n".join(lines)
