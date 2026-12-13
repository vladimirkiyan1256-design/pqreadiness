#!/usr/bin/env python3
"""Audit the text blocks of the structured crypto corpus.

Docling разбирает таблицы и псевдокод из PDF в перевёрнутые строки вида
") 0 ( 4 H = c3d2e1f0", а формулы — в куски LaTeX внутри абзаца. Аудит
`audit_corpus_formulas.py` такие куски не видит: он смотрит только блоки
`formula`. Этот скрипт проверяет блоки `para`/`text` и держит базу уже
известных порч, поэтому падает только на новой — корпус не может стать хуже.

Правила выбраны по живому корпусу: оба срабатывают ровно на порче и ни на
чём другом (на 1142 документах — 5 блоков `nist-fips-180-4`).

Usage:
    python3 scripts/audit_corpus_text.py                 # сравнить с базой
    python3 scripts/audit_corpus_text.py --update-baseline
"""

from __future__ import annotations

import argparse
import gzip
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CORPUS = ROOT / "data" / "crypto-corpus" / "corpus-v2.jsonl.gz"
DEFAULT_BASELINE = ROOT / "data" / "crypto-corpus" / "text-broken.json"

# ячейки таблицы, прочитанные справа налево: "(CCID) 2 (" в обычной прозе
# встречается один раз, порча — плотной серией.
_REVERSED_CELL = re.compile(r"\)\s*\d\s*\(")
# формульные пробелы LaTeX внутри абзаца: "6 7 \, 4 \, 5"; "1\,000" в PDF о
# числе жертв — один раз, порча идёт серией.
_LATEX_SPACE = re.compile(r"\\[,;]")
# уравнения, разобранные справа налево: "T a a b b ROTL c c d d e W K ...".
# Признак — удвоенные односимвольные переменные ("a a b b c c") рядом с
# операторами; hex-дампы дают пары цифр, а не букв. На 44 PDF-документах
# правило срабатывает ровно на шести блоках nist-fips-180-4 и ни на чём
# больше, а на исправленном псевдокоде — ни разу. Известный пропуск: блок,
# где после переворота все переменные различны ("a b c d"), правило не ловит;
# ослаблять порог по операторам нельзя — начинают срабатывать hex-дампы RFC
# (rfc-2268/2991/3713) и перевёрстанные заголовки. Пропуск зафиксирован
# тестом tests/test_audit_corpus_text.py::test_reversed_math_without_doubled_letters_is_a_known_gap.
_DOUBLED_LETTER = re.compile(r"\b([A-Za-z]{1,2}) \1\b")
_OPERATORS = {"=", "==", "+", "⊕", "∧", "∑", "∈", "≡"}
_MIN_REVERSED = 2
_MIN_LATEX_SPACE = 3
_MIN_DOUBLED_LETTERS = 2
_MIN_OPERATORS = 3


def problem(text: str, fmt: str | None = None) -> str | None:
    """Причина, по которой абзац нельзя показывать, или None."""
    if len(_REVERSED_CELL.findall(text)) >= _MIN_REVERSED:
        return "обратный порядок ячеек таблицы"
    if len(_LATEX_SPACE.findall(text)) >= _MIN_LATEX_SPACE:
        return "формульная разметка внутри текста"
    if fmt == "docling":
        operators = sum(1 for token in re.findall(r"\S+", text) if token in _OPERATORS)
        if operators >= _MIN_OPERATORS and \
                len(_DOUBLED_LETTER.findall(text)) >= _MIN_DOUBLED_LETTERS:
            return "уравнения в обратном порядке"
    return None


def collect(corpus_path: Path) -> list[dict]:
    found: list[dict] = []
    with gzip.open(corpus_path, "rt", encoding="utf-8") as handle:
        for line in handle:
            if not line.strip():
                continue
            doc = json.loads(line)
            for section in doc.get("sections", []):
                for block in section.get("blocks", []):
                    if block.get("type") not in {"para", "text"}:
                        continue
                    text = block.get("text", "")
                    reason = problem(text, doc.get("format"))
                    if reason:
                        found.append({
                            "doc": doc["id"],
                            "text": text,
                            "reason": reason,
                        })
    return found


def key(entry: dict) -> str:
    return f"{entry['doc']}|{entry['text']}"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--corpus", type=Path, default=DEFAULT_CORPUS)
    parser.add_argument("--baseline", type=Path, default=DEFAULT_BASELINE)
    parser.add_argument("--update-baseline", action="store_true")
    args = parser.parse_args(argv)
    if not args.corpus.exists():
        print(f"нет корпуса: {args.corpus}", file=sys.stderr)
        return 2
    broken = collect(args.corpus)
    if args.update_baseline:
        args.baseline.parent.mkdir(parents=True, exist_ok=True)
        known = [{"doc": item["doc"], "text": item["text"], "reason": item["reason"]}
                 for item in broken]
        args.baseline.write_text(json.dumps(known, ensure_ascii=False, indent=1) + "\n",
                                 encoding="utf-8")
        print(f"{args.baseline}: {len(known)} известных испорченных блоков")
        return 0
    known: list[dict] = []
    if args.baseline.exists():
        known = json.loads(args.baseline.read_text(encoding="utf-8"))
    broken_keys = {key(item) for item in broken}
    known_keys = {key(item) for item in known}
    new = [item for item in broken if key(item) not in known_keys]
    fixed = [item for item in known if key(item) not in broken_keys]
    print(f"испорченных блоков: {len(broken)} (в базе {len(known)}, новых {len(new)}, снято {len(fixed)})")
    for item in new:
        print(f"  новая: {item['doc']} — {item['reason']}: {item['text'][:120]}")
    return 1 if new else 0


if __name__ == "__main__":
    raise SystemExit(main())
