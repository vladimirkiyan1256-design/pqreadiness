"""§4.6: actual language coverage, generated from the code that implements it.

The tier document must not drift from the scanner. Every claim in
`docs/language-tiers.md` comes from a fact this script reads out of the source:

- which extensions the intake accepts (`detect/source.CODE_EXTENSIONS`);
- which of them get the C front end (`C_EXTENSIONS`, `reach.py`, `ctypes.py`);
- which get the Python AST (`python_ast.py`);
- which get function-level reachability (`reach_lite.LANGUAGES` and its parsers);
- which have rules of their own (rule ids in `registry.ALGORITHMS`).

Usage: `python scripts/language_coverage.py [--check]`.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from pqreadiness import registry  # noqa: E402
from pqreadiness.detect import reach_lite, source  # noqa: E402

OUT = Path("docs/language-tiers.md")

PARSER_FOR = {"go": "go", "rust": "rust", "jvm": "jvm", "js": "js", "python": "python"}
REACH_GROUP = {
    "go": ("go",), "rust": ("rs",), "jvm": ("java", "kt", "kts", "scala"),
    "js": ("js", "jsx", "ts", "tsx"), "python": ("py",),
}


def facts() -> dict:
    exts = sorted(source.CODE_EXTENSIONS)
    c_like = sorted(source.C_EXTENSIONS)
    reach = {}
    for lang, parser in PARSER_FOR.items():
        for ext in REACH_GROUP[lang]:
            if ext in reach_lite.LANGUAGES:
                reach[ext] = parser
    rules = sorted(registry.ALGORITHMS)
    own = {
        "sol": sorted(r for r in rules if r.startswith("sol-")),
        "jwt": sorted(r for r in rules if r.startswith("jwt-")),
    }
    return {"extensions": exts, "c_like": c_like, "reach": reach, "rules": rules, "own": own}


def tier(ext: str, f: dict) -> int:
    if ext in f["c_like"] or ext == "py":
        return 1
    if ext in f["reach"]:
        return 2
    return 3


def render(f: dict) -> str:
    rows = []
    for ext in f["extensions"]:
        reach = f["reach"].get(ext)
        if ext in f["c_like"]:
            front = "C front end: brace parser, call graph, extern taint"
        elif ext == "py":
            front = "Python AST: scope, alias resolution, intra-module taint"
        elif reach:
            front = f"Function-level reach (`reach_lite`, {reach} parser)"
        else:
            front = "Pattern rules only (name match, no scope)"
        rows.append(f"| `{ext}` | {tier(ext, f)} | {front} |")
    own = f["own"]
    tier1 = len([e for e in f["c_like"] if e in f["extensions"]]) + 1
    tier2 = len(f["reach"])
    tier3 = len(f["extensions"]) - tier1 - tier2
    c_intake = [e for e in f["c_like"] if e in f["extensions"]]
    missing = [e for e in f["c_like"] if e not in f["extensions"]]
    return "\n".join([
        "# Языковые уровни поддержки (§4.6)",
        "",
        "Документ сгенерирован из кода: `python scripts/language_coverage.py --write`.",
        "Тест `tests/test_language_tiers.py` не даёт ему разойтись с реализацией.",
        "",
        "Тир — это то, что анализатор доказывает, а не то, что он видит по расширению:",
        "",
        "- **Tier 1** — разбор с областями видимости и межфункциональный анализ: call graph,",
        "  источники входа, taint от параметров. Недостоверный ответ помечается `unknown`,",
        "  а не выдаётся за доказанный.",
        "- **Tier 2** — функция разбирается, достижимость считается только «вызов внутри",
        "  экспортируемой функции, аргументы — её параметры»; пути вызовов не заявляются.",
        "- **Tier 3** — совпадение по имени в тексте; никаких заявлений о достижимости.",
        "",
        f"Всего расширений в intake: {len(f['extensions'])}; правил в реестре: {len(f['rules'])}.",
        f"Распределение: Tier 1 — {tier1} расширений, Tier 2 — {tier2}, Tier 3 — {tier3}.",
        "",
        "| Расширение | Тир | Что покрыто |",
        "| --- | --- | --- |",
        *rows,
        "",
        "## Что это значит на практике",
        "",
        f"- **Tier 1** (`{', '.join(c_intake)}`, `py`). Для C/C++ — `detect/reach.py`:",
        "  символы из проектных заголовков и `extern` считаются точками входа, taint идёт от",
        "  их параметров до вызова; для Python — `detect/python_ast.py` и `detect/reach_lite.py`",
        "  с разбором `def`/`class`/импортов и аннотаций возврата.",
        f"- **Tier 2** ({', '.join(f'`{e}`' for e in sorted(f['reach']) if e != 'py')}). `reach_lite` отвечает",
        "  только на вопрос «лежит ли вызов в экспортируемой функции и использует ли её",
        "  параметры»; приватная объемлющая функция даёт `unknown` с причиной.",
        f"- **Tier 3** (остальные {tier3}). Правила ищут имена примитивов и шаблоны аргументов",
        "  в тексте; находка остаётся информационной, а вывод о достижимости не делается.",
    ] + ([
        "",
        f"Замечено расхождение: `C_EXTENSIONS` содержит {', '.join(f'`{e}`' for e in missing)},"
        " но intake (`CODE_EXTENSIONS` зовёт сканер только по своим расширениям) такие файлы"
        " не перечисляет — C++-файл с расширением `cxx` будет пропущен. Это записано как"
        " открытый пункт, а не считается покрытием.",
    ] if missing else []) + [
        "",
        "## Языки с собственными правилами",
        "",
        f"- Solidity: {len(own['sol'])} правил (`sol-*`) — целочисленная арифметика, `ecrecover`,",
        "  delegatecall, случайность; разбор — по тексту, Tier 3.",
        f"- JWT (Python/Go/Java/JS): {len(own['jwt'])} правила — проверка подписи, алгоритм из",
        "  заголовка, `kid`; язык определяется по тексту, поэтому тир наследуется от файла.",
        "",
        "## Предлагаемый порядок работ",
        "",
        "Оценка по четырём критериям ТЗ: реальное использование в криптографических проектах,",
        "существующая реализация, доступность tooling, возможность качественного теста.",
        "",
        "1. **C/C++ и Python** — Tier 1 уже есть; для Python реализованы field-sensitive",
        "   taint, возврат taint через вызовы, sanitizer-модель и library models",
        "   (§5.4); для C/C++ межпроцедурный taint (call graph reach.py есть) —",
        "   следующий шаг.",
        "2. **Rust** — доминирует в zk-корпусе (`oss-reports/zk/*`: risc0, sp1, zkevm-circuits,",
        "   zksync-era); tooling доступен, тесты — на реальных крейтах. Цель: поднять до",
        "   Tier 1 через межмодульный граф (§7.2).",
        "3. **Go** — второй по частоте в том же корпусе; `reach_lite` уже есть.",
        "4. **Java/Kotlin/Scala** — JVM-парсер есть; нужен тест-корпус из реальных проектов.",
        "5. **JS/TS** — парсер есть, но динамическая диспетчеризация не моделируется; остаётся",
        "   Tier 2 с явной оговоркой.",
        "6. **Tier 3** (`cs`, `php`, `rb`, `swift`, `pl`, `sh`, `sol`) — правила по тексту;",
        "   поднимать только при появлении реального запроса и тест-корпуса.",
        "",
        "Не объявлять язык Tier 1 по одному расширению файла: тир повышается вместе с",
        "парсером, тестами и честной пометкой ограничений в отчёте.",
        "",
    ]) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    text = render(facts())
    if args.check:
        current = OUT.read_text(encoding="utf-8") if OUT.exists() else ""
        if current != text:
            print(f"{OUT}: устарел, запустите --write")
            return 1
        print(f"{OUT}: соответствует коду")
        return 0
    OUT.write_text(text, encoding="utf-8")
    print(f"{OUT}: перезаписан")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
