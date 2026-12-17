# AST-фронтенды и их ограничения (§4.2)

Документ сгенерирован из кода: `python scripts/ast_frontends.py --write`.
Тест `tests/test_ast_frontends.py` не даёт ему разойтись с `detect/ast_frontends.py`.

Что фронтенд умеет — это то, что он реально доказывает на разобранном коде.
Чего нет в списке возможностей, для того фронтенд отступает к консервативному
ответу `unknown`, а не угадывает.

## Python (`py`)

Разбор: stdlib ast (detect/python_ast.py).

Поддерживается: `imports`, `aliases`, `functions`, `methods`, `constructors`, `locals`, `scope_resolution`, `arguments`, `assignments`, `returns`, `branches`, `loops`, `exceptions`, `library_calls`, `wrappers`, `callbacks`, `call_graph`, `field_sensitivity`.

Ограничения:
- `from x import *` is not resolved: the names stay unbound.
- A wrapper is followed only while its body is in this file or the name is a plain alias; a returned function value is not tracked across calls.
- Lambda parameters are not treated as shadowing names, and `getattr`, `eval` and dynamic imports are not resolved.
- Decorators are parsed but not executed, so a decorator that replaces a function body is not followed.
- Only library symbols present in the rule table and `detect/library_models.py` are recognised as cryptographic calls; unknown wrappers stay unclassified.
- Field sensitivity covers attribute paths (`obj.field`) but not container keys (`d['k']`): a subscript inherits the taint of its container.

## C / C++ (`c`, `h`, `cc`, `cpp`, `hpp`)

Разбор: brace parser and call graph (detect/reach.py).

Поддерживается: `functions`, `locals`, `arguments`, `assignments`, `returns`, `branches`, `loops`, `wrappers`, `callbacks`, `call_graph`.

Ограничения:
- Not a full C AST: declarations are found with regular expressions over brace-balanced bodies.
- The preprocessor is not run, so macro-generated calls and conditional compilation are invisible.
- Includes are resolved only among project headers under the scan root.
- Method dispatch and templates are not modelled; a call through an untyped field is marked indirect.
- Exceptions do not exist as a language construct and are not analysed.

## Go (`go`)

Разбор: function-level reach (detect/reach_lite.py, go parser).

Поддерживается: `functions`, `arguments`, `library_calls`.

Ограничения:
- No call graph: reachability means the call sits in an exported function and uses its parameters.
- Methods are recognised only by receiver syntax; interface dispatch is not resolved.
- Branches, loops, exceptions and returns are not modelled.
- Imports and aliases are not resolved.

## Rust (`rs`)

Разбор: function-level reach (detect/reach_lite.py, rust parser).

Поддерживается: `functions`, `arguments`, `library_calls`.

Ограничения:
- No call graph: reachability means the call sits in a `pub` function and uses its parameters.
- Trait objects and generic bounds are not resolved; dynamic dispatch stays unknown.
- Modules, `use` aliases and macro-generated code are not analysed.
- Branches, loops, errors and returns are not modelled.

## Java / Kotlin / Scala (`java`, `kt`, `scala`)

Разбор: function-level reach (detect/reach_lite.py, jvm parser).

Поддерживается: `functions`, `methods`, `arguments`, `library_calls`.

Ограничения:
- No call graph: reachability means the call sits in a public or protected method and uses its parameters.
- Virtual dispatch and interfaces are not resolved; the declared receiver is not typed.
- Annotations, generics and lambdas are not interpreted.
- Branches, loops, exceptions and returns are not modelled.

## JavaScript / TypeScript (`js`, `jsx`, `ts`, `tsx`)

Разбор: function-level reach (detect/reach_lite.py, js parser).

Поддерживается: `functions`, `arguments`, `library_calls`.

Ограничения:
- No call graph: reachability means the call sits in an exported function and uses its parameters.
- Dynamic dispatch, prototype mutation and `this` binding are not resolved.
- Module imports, re-exports and aliases are not followed across files.
- Branches, loops, exceptions and returns are not modelled.

## Pattern-only languages (`cs`, `php`, `pl`, `rb`, `sh`, `sol`, `swift`)

Разбор: text patterns (detect/patterns.py).

Поддерживается: `library_calls`.

Ограничения:
- Matches names and argument shapes in the text; no scope, types or call graph exist.
- A finding stays informational and makes no reachability claim.
- User-defined wrappers and aliases are invisible to the patterns.
- Comments and strings are stripped before matching; macros and interpolation are not expanded.

## Проверка соответствия

Тест проверяет два свойства: каждое расширение из intake (`CODE_EXTENSIONS`)
отнесено ровно к одному фронтенду, и у каждого фронтенда список ограничений
не пуст, а возможности — подмножество общего словаря `CAPABILITIES`.
