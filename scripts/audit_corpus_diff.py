#!/usr/bin/env python3
"""Strict diff audit: every source word, in order, against the corpus text.

The word-set audit (audit_crypto_corpus.py) answers "did a word disappear
anywhere". This one answers the harder question the reader asks: was the text
carried over *as it stands* — same words, same order, no dropped line, no
letter changed inside a word.

For each document it fetches the source again, strips the furniture the
builder deliberately does not carry (RFC boilerplate, page headers, TOC), and
aligns the two token streams with difflib. Every opcode is classified:

  deleted   source tokens with no counterpart — a dropped line or paragraph;
  replaced  a source run replaced by a different doc run. If the two runs are
            close character by character, that is a corrupted word (lost or
            changed letter) and is reported separately as "letter-level";
  inserted  doc tokens with no source counterpart — duplicated text, table
            serialisation or PDF extraction noise.

    python3 audit_corpus_diff.py [--corpus PATH] [--index PATH] [--limit N]
                                 [--ids RFC-6151 ...] [--workers N] [--json OUT]

Exit code 1 when a document loses more than --max-deleted share of its tokens
or carries a letter-level defect above --max-lettered.
"""
from __future__ import annotations

import argparse
import csv
import difflib
import gzip
import json
import re
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from audit_crypto_corpus import fetch, source_text, strip_furniture  # noqa: E402

TOKEN = re.compile(r"[0-9A-Za-zА-Яа-яЁё]+")
# Page furniture of a plain-text RFC that repeats on every page.
PAGE_HEADER = re.compile(
    r"^(?:RFC \d+\s+\S.*\s+\d{4}|[A-Z][\w .,'&()-]*\s+\[Page \d+\]|"
    r"[A-Z][\w .,'&()-]*\s+Standards Track\s+\[Page \d+\])\s*$")
NUMBERED = re.compile(r"^\d+(?:\.\d+)*\.?\s")


def clean_source(text: str) -> str:
    """Source text without the furniture the builder never carries."""
    text = text.replace("\f", "\n")
    lines = []
    for line in text.splitlines():
        if PAGE_HEADER.match(line.strip()):
            continue
        lines.append(line)
    joined = "\n".join(lines)
    # de-hyphenate line-broken words
    joined = re.sub(r"(\w)-\n(\w)", r"\1\2", joined)
    return strip_furniture(joined)


def tokens(text: str) -> list[str]:
    return TOKEN.findall(text)


def _similar(a: str, b: str) -> float:
    return difflib.SequenceMatcher(None, a, b, autojunk=False).ratio()


def letter_defects(source_run: list[str], doc_run: list[str], limit: int = 8) -> list[dict]:
    """Word pairs that differ by a letter or two (lost/changed character)."""
    out = []
    for a, b in zip(source_run, doc_run):
        if a == b:
            continue
        if a.isdigit() and b.isdigit():
            continue
        if abs(len(a) - len(b)) > 3:
            continue
        ratio = _similar(a, b)
        if ratio >= 0.8:
            out.append({"source": a, "doc": b, "ratio": round(ratio, 2)})
            if len(out) >= limit:
                break
    return out


def audit_doc(doc: dict, row: dict, max_samples: int = 6,
              letter_limit: int = 8) -> dict:
    try:
        raw = source_text(row)
    except Exception as exc:  # noqa: BLE001
        return {"id": doc["id"], "status": f"source error: {exc}"}
    src = tokens(clean_source(raw))
    body = doc.get("text", "") or ""
    got = tokens(body)
    if not src:
        return {"id": doc["id"], "status": "no source tokens"}

    # autojunk must stay off: on long homogeneous prose it drops the popular
    # words that anchor the alignment and the whole document reads as deleted.
    matcher = difflib.SequenceMatcher(None, src, got, autojunk=False)
    deleted = replaced = inserted = 0
    deleted_runs: list[dict] = []
    lettered: list[dict] = []
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "delete":
            n = i2 - i1
            deleted += n
            if len(deleted_runs) < max_samples:
                deleted_runs.append({"words": n, "text": " ".join(src[i1:i2])[:240]})
        elif tag == "replace":
            replaced += max(i2 - i1, j2 - j1)
            if len(deleted_runs) < max_samples:
                deleted_runs.append({"words": i2 - i1, "text": " ".join(src[i1:i2])[:240],
                                     "became": " ".join(got[j1:j2])[:240]})
            lettered.extend(letter_defects(src[i1:i2], got[j1:j2], limit=letter_limit))
        elif tag == "insert":
            inserted += j2 - j1

    letters = sum(1 for _ in lettered)
    total = len(src)
    # Сравнивать хвост можно, только если источник не короче документа:
    # прокси-фетч отдаёт усечённую страницу, и её конец — не конец RFC.
    tail_common = len(set(got[-12:]) & set(src[-12:]))
    tail_checked = len(got) <= len(src) / 0.9 and tail_common >= 4
    return {
        "id": doc["id"],
        "status": "ok",
        "src_tokens": total,
        "doc_tokens": len(got),
        "deleted": deleted,
        "replaced": replaced,
        "inserted": inserted,
        "deleted_share": round(deleted / total, 5),
        "lettered": letters,
        "deleted_samples": deleted_runs,
        "letter_samples": lettered[:8],
        "letter_all": lettered if len(lettered) > 8 else [],
        "tail_checked": tail_checked,
        "tail_doc": " ".join(got[-12:]) if tail_checked else "",
        "tail_src": " ".join(src[-12:]) if tail_checked else "",
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--corpus", default="data/crypto-corpus/corpus-v2.jsonl.gz")
    parser.add_argument("--index", default="data/crypto-corpus/index.csv")
    parser.add_argument("--limit", type=int, default=0)
    parser.add_argument("--ids", nargs="*", default=[])
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--json", default="")
    parser.add_argument("--max-deleted", type=float, default=0.01)
    parser.add_argument("--max-lettered", type=int, default=3)
    parser.add_argument("--full", action="store_true",
                        help="keep every deleted run and letter pair, not just samples")
    args = parser.parse_args()

    rows = {row["id"]: row for row in csv.DictReader(open(args.index, encoding="utf-8"))}
    docs = [json.loads(line) for line in gzip.open(args.corpus, "rt", encoding="utf-8")]
    if args.ids:
        wanted = {wanted.lower() for wanted in args.ids}
        docs = [d for d in docs if d["id"].lower() in wanted]
    docs = [d for d in docs if d["id"] in rows]
    if args.limit:
        docs = docs[:args.limit]

    results = []
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        sample_cap = 10**6 if args.full else 6
        letter_cap = 10**6 if args.full else 8
        for result in pool.map(
            lambda d: audit_doc(d, rows[d["id"]], max_samples=sample_cap,
                                letter_limit=letter_cap),
            docs,
        ):
            results.append(result)

    ok = [r for r in results if r.get("status") == "ok"]
    failed = [r for r in results if r.get("status") != "ok"]
    ok.sort(key=lambda r: (-r["deleted_share"], -r["lettered"]))
    bad = [r for r in ok if r["deleted_share"] > args.max_deleted
           or r["lettered"] > args.max_lettered]
    total_src = sum(r["src_tokens"] for r in ok)
    total_del = sum(r["deleted"] for r in ok)
    summary = {
        "documents": len(results),
        "audited": len(ok),
        "source_errors": failed[:10],
        "deleted_total": total_del,
        "deleted_share": round(total_del / total_src, 6) if total_src else None,
        "lettered_total": sum(r["lettered"] for r in ok),
        "over_threshold": len(bad),
        "tail_checked": sum(1 for r in ok if r.get("tail_checked")),
        "tail_skipped_short_source": sum(1 for r in ok if not r.get("tail_checked")),
        "tail_mismatch": sum(
            1 for r in ok if r.get("tail_checked") and r["tail_doc"] != r["tail_src"]
        ),
        "worst": ok[:20],
    }
    print(json.dumps(summary, ensure_ascii=False, indent=1))
    if args.json:
        Path(args.json).write_text(json.dumps(results, ensure_ascii=False, indent=1),
                                   encoding="utf-8")
    return 0 if not bad and not failed else 1


if __name__ == "__main__":
    raise SystemExit(main())
