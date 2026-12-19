# Языковые уровни поддержки (§4.6)

Документ сгенерирован из кода: `python scripts/language_coverage.py --write`.
Тест `tests/test_language_tiers.py` не даёт ему разойтись с реализацией.

Тир — это то, что анализатор доказывает, а не то, что он видит по расширению:

- **Tier 1** — разбор с областями видимости и межфункциональный анализ: call graph,
  источники входа, taint от параметров. Недостоверный ответ помечается `unknown`,
  а не выдаётся за доказанный.
- **Tier 2** — функция разбирается, достижимость считается только «вызов внутри
  экспортируемой функции, аргументы — её параметры»; пути вызовов не заявляются.
- **Tier 3** — совпадение по имени в тексте; никаких заявлений о достижимости.

Всего расширений в intake: 22; правил в реестре: 102.
Распределение: Tier 1 — 6 расширений, Tier 2 — 11, Tier 3 — 5.

| Расширение | Тир | Что покрыто |
| --- | --- | --- |
| `c` | 1 | C front end: brace parser, call graph, extern taint |
| `cc` | 1 | C front end: brace parser, call graph, extern taint |
| `cpp` | 1 | C front end: brace parser, call graph, extern taint |
| `cs` | 3 | Pattern rules only (name match, no scope) |
| `go` | 2 | Function-level reach (`reach_lite`, go parser) |
| `h` | 1 | C front end: brace parser, call graph, extern taint |
| `hpp` | 1 | C front end: brace parser, call graph, extern taint |
| `java` | 2 | Function-level reach (`reach_lite`, jvm parser) |
| `js` | 2 | Function-level reach (`reach_lite`, js parser) |
| `jsx` | 2 | Function-level reach (`reach_lite`, js parser) |
| `kt` | 2 | Function-level reach (`reach_lite`, jvm parser) |
| `php` | 3 | Pattern rules only (name match, no scope) |
| `pl` | 3 | Pattern rules only (name match, no scope) |
| `py` | 1 | Python AST: scope, alias resolution, intra-module taint |
| `rb` | 3 | Pattern rules only (name match, no scope) |
| `rs` | 2 | Function-level reach (`reach_lite`, rust parser) |
| `scala` | 2 | Function-level reach (`reach_lite`, jvm parser) |
| `sh` | 3 | Pattern rules only (name match, no scope) |
| `sol` | 3 | Pattern rules only (name match, no scope) |
| `swift` | 3 | Pattern rules only (name match, no scope) |
| `ts` | 2 | Function-level reach (`reach_lite`, js parser) |
| `tsx` | 2 | Function-level reach (`reach_lite`, js parser) |

## Что это значит на практике

- **Tier 1** (`c, cc, cpp, h, hpp`, `py`). Для C/C++ — `detect/reach.py`:
  символы из проектных заголовков и `extern` считаются точками входа, taint идёт от
  их параметров до вызова; для Python — `detect/python_ast.py` и `detect/reach_lite.py`
  с разбором `def`/`class`/импортов и аннотаций возврата.
- **Tier 2** (`go`, `java`, `js`, `jsx`, `kt`, `kts`, `rs`, `scala`, `ts`, `tsx`). `reach_lite` отвечает
  только на вопрос «лежит ли вызов в экспортируемой функции и использует ли её
  параметры»; приватная объемлющая функция даёт `unknown` с причиной.
- **Tier 3** (остальные 5). Правила ищут имена примитивов и шаблоны аргументов
  в тексте; находка остаётся информационной, а вывод о достижимости не делается.

Замечено расхождение: `C_EXTENSIONS` содержит `cxx`, но intake (`CODE_EXTENSIONS` зовёт сканер только по своим расширениям) такие файлы не перечисляет — C++-файл с расширением `cxx` будет пропущен. Это записано как открытый пункт, а не считается покрытием.

## Языки с собственными правилами

- Solidity: 3 правил (`sol-*`) — целочисленная арифметика, `ecrecover`,
  delegatecall, случайность; разбор — по тексту, Tier 3.
- JWT (Python/Go/Java/JS): 3 правила — проверка подписи, алгоритм из
  заголовка, `kid`; язык определяется по тексту, поэтому тир наследуется от файла.

## Предлагаемый порядок работ

Оценка по четырём критериям ТЗ: реальное использование в криптографических проектах,
существующая реализация, доступность tooling, возможность качественного теста.

1. **C/C++ и Python** — Tier 1 уже есть; для Python реализованы field-sensitive
   taint, возврат taint через вызовы, sanitizer-модель и library models
   (§5.4); для C/C++ межпроцедурный taint (call graph reach.py есть) —
   следующий шаг.
2. **Rust** — доминирует в zk-корпусе (`oss-reports/zk/*`: risc0, sp1, zkevm-circuits,
   zksync-era); tooling доступен, тесты — на реальных крейтах. Цель: поднять до
   Tier 1 через межмодульный граф (§7.2).
3. **Go** — второй по частоте в том же корпусе; `reach_lite` уже есть.
4. **Java/Kotlin/Scala** — JVM-парсер есть; нужен тест-корпус из реальных проектов.
5. **JS/TS** — парсер есть, но динамическая диспетчеризация не моделируется; остаётся
   Tier 2 с явной оговоркой.
6. **Tier 3** (`cs`, `php`, `rb`, `swift`, `pl`, `sh`, `sol`) — правила по тексту;
   поднимать только при появлении реального запроса и тест-корпуса.

Не объявлять язык Tier 1 по одному расширению файла: тир повышается вместе с
парсером, тестами и честной пометкой ограничений в отчёте.

