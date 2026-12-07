#!/usr/bin/env python3
"""Paragraph audit: every source paragraph must have a counterpart in the document.

The strict diff audit (audit_corpus_diff.py) compares tokens in order.  For
RFCXML documents that is the wrong question: the builder puts the author block
right after the abstract, drops the table of contents and the section numbers,
and renders citations as "RFC 2119" where the .txt prints "[RFC2119]".  The
in-order diff then reports thousands of "deleted" words that are really layout.

This audit asks what matters for citations: is every paragraph of the source
present in the document, whatever the order and formatting?  A paragraph counts
as present when some document paragraph is at least --min-similarity close to
it (difflib on word tokens).  Table of contents blocks and RFC boilerplate are
skipped, because the builder drops them on purpose.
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

from audit_corpus_diff import clean_source  # noqa: E402
from audit_crypto_corpus import source_text  # noqa: E402

TOKEN = re.compile(r"[0-9a-zа-яё]+")
PARA_BREAK = re.compile(r"\n\s*\n")
LINE_NUMBER = re.compile(r"^\s*\d+(?:\.\d+)*\.?\s")
LINE_ENDS_NUMBER = re.compile(r"\d+(?:\.\d+)*\.?\s*$")
BOILER = re.compile(
    r"^(This is an Internet Standards Track|This memo documents an Internet Best Current|"
    r"This document is subject to BCP|Copyright \(|All rights reserved|"
    r"Internet Engineering Task Force|Request for Comments|ISSN|DOI|"
    r"This Internet-Draft|The list of current Internet|"
    r"This document may not be modified|"
    r"This document specifies an Internet standards track)",
    re.I,
)


def paragraphs(text: str) -> list[str]:
    return [p.strip() for p in PARA_BREAK.split(text or "") if p.strip()]


def word_tokens(text: str) -> list[str]:
    return TOKEN.findall(text.lower())


def is_toc(block: str) -> bool:
    lines = [line for line in block.split("\n") if line.strip()]
    if len(lines) < 3:
        return False
    hits = sum(
        1 for line in lines if LINE_NUMBER.match(line) and LINE_ENDS_NUMBER.search(line)
    )
    return hits >= max(3, len(lines) // 2)


def best_similarity(src: list[str], candidates: list[list[str]]) -> float:
    best = 0.0
    for cand in candidates:
        if not cand:
            continue
        set_ratio = len(set(src) & set(cand)) / max(1, len(set(src) | set(cand)))
        if set_ratio <= best:
            continue
        matcher = difflib.SequenceMatcher(None, src, cand, autojunk=False)
        if matcher.quick_ratio() <= best:
            continue
        best = max(best, matcher.ratio())
        if best >= 0.95:
            break
    return best


def audit_doc(doc: dict, row: dict, min_similarity: float, max_samples: int = 6) -> dict:
    try:
        source = clean_source(source_text(row))
    except Exception as exc:  # noqa: BLE001 - the source, not the corpus, is at fault
        return {"id": doc["id"], "status": f"source error: {exc}"}

    doc_paragraphs = paragraphs(doc.get("text", ""))
    doc_tokens = [word_tokens(p) for p in doc_paragraphs]
    postings: dict[str, list[int]] = {}
    for index, toks in enumerate(doc_tokens):
        for token in set(toks):
            postings.setdefault(token, []).append(index)

    checked = 0
    matched = 0
    missing: list[str] = []
    for block in paragraphs(source):
        if BOILER.match(block) or is_toc(block):
            continue
        toks = word_tokens(block)
        if len(toks) < 6:
            continue
        checked += 1
        rarest = min(set(toks), key=lambda t: len(postings.get(t, ())))
        candidates = [doc_tokens[i] for i in postings.get(rarest, ())]
        score = best_similarity(toks, candidates) if candidates else 0.0
        if score >= min_similarity:
            matched += 1
        elif len(missing) < max_samples:
            missing.append(" ".join(block.split())[:220])

    return {
        "id": doc["id"],
        "status": "ok",
        "format": doc.get("format"),
        "paragraphs": checked,
        "matched": matched,
        "missing": checked - matched,
        "coverage": round(matched / checked, 4) if checked else 1.0,
        "missing_samples": missing,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--corpus", default="data/crypto-corpus/corpus-v2.jsonl.gz")
    parser.add_argument("--index", default="data/crypto-corpus/index.csv")
    parser.add_argument("--limit", type=int, default=0)
    parser.add_argument("--ids", nargs="*", default=[])
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--json", default="")
    parser.add_argument("--min-similarity", type=float, default=0.6)
    parser.add_argument("--min-coverage", type=float, default=1.0)
    args = parser.parse_args()

    rows = {row["id"]: row for row in csv.DictReader(open(args.index, encoding="utf-8"))}
    docs = [json.loads(line) for line in gzip.open(args.corpus, "rt", encoding="utf-8")]
    if args.ids:
        wanted = {value.lower() for value in args.ids}
        docs = [d for d in docs if d["id"].lower() in wanted]
    docs = [d for d in docs if d["id"] in rows]
    if args.limit:
        docs = docs[: args.limit]

    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        results = list(
            pool.map(
                lambda d: audit_doc(d, rows[d["id"]], args.min_similarity),
                docs,
            )
        )

    ok = [r for r in results if r.get("status") == "ok"]
    failed = [r for r in results if r.get("status") != "ok"]
    ok.sort(key=lambda r: (r["coverage"], -r["missing"]))
    bad = [r for r in ok if r["coverage"] < args.min_coverage]
    total = sum(r["paragraphs"] for r in ok)
    missing_total = sum(r["missing"] for r in ok)
    summary = {
        "documents": len(results),
        "audited": len(ok),
        "source_errors": failed[:10],
        "paragraphs": total,
        "missing": missing_total,
        "coverage": round((total - missing_total) / total, 5) if total else None,
        "over_threshold": len(bad),
        "worst": ok[:20],
    }
    print(json.dumps(summary, ensure_ascii=False, indent=1))
    if args.json:
        Path(args.json).write_text(
            json.dumps(results, ensure_ascii=False, indent=1), encoding="utf-8"
        )
    return 0 if not bad and not failed else 1


if __name__ == "__main__":
    raise SystemExit(main())
