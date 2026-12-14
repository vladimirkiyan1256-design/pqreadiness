"""Переразметка тем по уже собранному корпусу — без сети и без пересборки.

Лексика тем живёт в `collect_crypto_corpus.TOPICS`. Когда она расширяется,
старые документы остаются с прежними темами, и поиск по новым темам молчит,
хотя текст в корпусе есть. Этот скрипт пересчитывает `topics` у каждого
документа по сохранённому тексту и переписывает корпус, `index.csv` и
`stats-v2.json`.

    python3 retag_corpus.py [--dry-run]
"""

from __future__ import annotations

import argparse
import csv
import gzip
import json
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from build_crypto_corpus_v2 import write_stats  # noqa: E402
from collect_crypto_corpus import topics_of  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
CORPUS = ROOT / "data" / "crypto-corpus" / "corpus-v2.jsonl.gz"
RFC_ONLY = ROOT / "data" / "crypto-corpus" / "corpus-v2.rfc.jsonl.gz"
INDEX = ROOT / "data" / "crypto-corpus" / "index.csv"
STATS = ROOT / "data" / "crypto-corpus" / "stats-v2.json"


def read_corpus(path: Path) -> list[dict]:
    with gzip.open(path, "rt", encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def write_corpus(path: Path, docs: list[dict]) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    with gzip.open(tmp, "wt", encoding="utf-8") as handle:
        for doc in docs:
            handle.write(json.dumps(doc, ensure_ascii=False) + "\n")
    tmp.replace(path)


def retag(docs: list[dict]) -> Counter:
    before: Counter = Counter()
    for doc in docs:
        before.update(doc.get("topics") or [])
        doc["topics"] = topics_of((doc.get("title") or "") + "\n" + (doc.get("text") or ""))
    return before


def write_index(path: Path, docs: list[dict]) -> None:
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["id", "kind", "source", "title", "url", "chars", "topics"])
        for doc in docs:
            writer.writerow([doc.get("id", ""), doc.get("kind", ""), doc.get("source", ""),
                             doc.get("title", ""), doc.get("url", ""),
                             doc.get("chars", ""), ",".join(doc.get("topics") or [])])


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--corpus", nargs="*", default=[str(CORPUS), str(RFC_ONLY)])
    parser.add_argument("--index", default=str(INDEX))
    parser.add_argument("--stats", default=str(STATS))
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    for raw in args.corpus:
        path = Path(raw)
        if not path.exists():
            print(f"skip {path.name}: нет файла", file=sys.stderr)
            continue
        docs = read_corpus(path)
        before = retag(docs)
        after: Counter = Counter()
        for doc in docs:
            after.update(doc.get("topics") or [])
        gained = {t: after[t] - before[t] for t in after if after[t] > before[t]}
        lost = {t: before[t] - after[t] for t in before if after[t] < before[t]}
        print(f"{path.name}: {len(docs)} документов, тем было {len(before)}, стало {len(after)}")
        if gained:
            print("  появились/прибавили: " + ", ".join(f"{t}+{n}" for t, n in sorted(gained.items())))
        if lost:
            print("  потеряли: " + ", ".join(f"{t}-{n}" for t, n in sorted(lost.items())))
        if args.dry_run:
            continue
        write_corpus(path, docs)
        if path.name != CORPUS.name:
            print(f"  записан {path.name}")
            continue
        write_index(Path(args.index), docs)
        write_stats(Path(args.stats), docs)
        print(f"  записаны {path.name}, {Path(args.index).name}, {Path(args.stats).name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
