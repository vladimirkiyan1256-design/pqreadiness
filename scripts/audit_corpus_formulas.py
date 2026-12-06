#!/usr/bin/env python3
"""Audit the formulas of the structured crypto corpus.

Docling renders formulas to LaTeX. On complex layouts it sometimes emits
truncated or unbalanced LaTeX, and a consumer that renders such a formula
shows garbage. This script checks every formula structurally and keeps a
baseline of the ones already known to be broken: the audit fails only when a
new formula breaks, so the corpus cannot get worse.

Usage:
    python3 scripts/audit_corpus_formulas.py                # сравнить с базой
    python3 scripts/audit_corpus_formulas.py --update-baseline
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
DEFAULT_BASELINE = ROOT / "data" / "crypto-corpus" / "formulas-broken.json"


_ESCAPED_BRACE = re.compile(r"\\[{}]")
# скрипт, который начинается с самого себя: s^{^{\prime}}, S_{_{A}} — артефакт Docling.
# Вложенный индекс вида x_{a_{b}} валиден и сюда не попадает.
_HIDDEN_SCRIPT = re.compile(r"\\[_^]")
_NESTED_SCRIPT = re.compile(r"([_^])(?:\s*\{\s*\1|\1)")


def balanced(latex: str) -> bool:
    depth = 0
    for char in _ESCAPED_BRACE.sub("", latex):
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth < 0:
                return False
    return depth == 0


def problem(latex: str) -> str | None:
    """Причина, по которой формулу нельзя показывать, или None."""
    text = (latex or "").strip()
    if not text:
        return "пустая"
    if text.endswith("\\begin{array} {") or text.endswith("{"):
        return "обрезана"
    if not balanced(text):
        return "несбалансированные скобки"
    if "??" in text or "□□" in text:
        return "нераспознанные символы"
    if _NESTED_SCRIPT.search(_HIDDEN_SCRIPT.sub("", _ESCAPED_BRACE.sub("", text))):
        return "двойная степень или индекс"
    if len(re.sub(r"\\[a-z]+|\s", "", text)) < 3:
        return "почти пустая"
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
                    if block.get("type") != "formula":
                        continue
                    latex = block.get("latex", "")
                    reason = problem(latex)
                    if reason:
                        found.append(
                            {
                                "doc": doc["id"],
                                "section": section.get("heading", ""),
                                "latex": latex,
                                "reason": reason,
                            }
                        )
    return found


def key(entry: dict) -> str:
    return f"{entry['doc']}|{entry['latex']}"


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
        known = [{"doc": item["doc"], "latex": item["latex"], "reason": item["reason"]} for item in broken]
        args.baseline.write_text(json.dumps(known, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
        print(f"{args.baseline}: {len(known)} известных битых формул")
        return 0
    known: list[dict] = []
    if args.baseline.exists():
        known = json.loads(args.baseline.read_text(encoding="utf-8"))
    known_keys = {key(item) for item in known}
    new = [item for item in broken if key(item) not in known_keys]
    fixed = [item for item in known if key(item) not in {key(other) for other in broken}]
    print(f"битых формул: {len(broken)} (в базе {len(known)}, новых {len(new)}, снято {len(fixed)})")
    for item in new:
        print(f"  новая: {item['doc']} — {item['reason']}: {item['latex'][:120]}")
    return 1 if new else 0


if __name__ == "__main__":
    raise SystemExit(main())
