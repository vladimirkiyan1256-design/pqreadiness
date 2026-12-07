#!/usr/bin/env python3
"""Word audit: no unique word of the source may be missing from the document.

The strict diff audit (audit_corpus_diff.py) compares tokens in order and the
paragraph audit (audit_corpus_paras.py) matches paragraphs; both are noisy for
RFCXML documents, whose layout differs from the published .txt (authors moved
to the front, table of contents and section numbers dropped, citations printed
as "RFC 2119" instead of "[RFC2119]").

This audit keeps only the signal: the set of unique words.  A word of the
source that never occurs in the document is either a parser loss or a wording
the .txt has and the XML does not ("Appendix A" is written out by the RFC
editor, while the XML cross-reference carries no such text).  When the XML the
document was built from is reachable, the audit splits the two: a missing word
that the raw XML does not contain is a rendition difference, everything else is
a real loss candidate and must be looked at.
"""

from __future__ import annotations

import argparse
import csv
import gzip
import json
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import xml.etree.ElementTree as ET

sys.path.insert(0, str(Path(__file__).resolve().parent))

from audit_corpus_diff import clean_source  # noqa: E402
from audit_corpus_paras import BOILER, is_toc, paragraphs, word_tokens  # noqa: E402
from audit_crypto_corpus import fetch, source_text  # noqa: E402


def xml_tokens(row: dict) -> set[str] | None:
    """Words of the RFCXML the document was built from, or None if not an RFCXML doc."""
    url = row.get("url", "")
    if not url.endswith(".txt"):
        return None
    xml_url = url[:-4] + ".xml"
    try:
        raw = fetch(xml_url)
    except Exception:  # noqa: BLE001 - no XML for this RFC, or it is unreachable
        return None
    try:
        root = ET.fromstring(raw)
    except ET.ParseError:
        return set(word_tokens(raw.decode("utf-8", "replace")))
    return set(word_tokens(" ".join(root.itertext())))


def audit_doc(doc: dict, row: dict, max_samples: int = 12) -> dict:
    try:
        source = clean_source(source_text(row))
    except Exception as exc:  # noqa: BLE001 - the source, not the corpus, is at fault
        return {"id": doc["id"], "status": f"source error: {exc}"}

    kept = [block for block in paragraphs(source) if not is_toc(block) and not BOILER.match(block)]
    source_words = set(word_tokens(" \n\n ".join(kept)))
    doc_words = set(word_tokens(doc.get("text", "")))
    missing = sorted(source_words - doc_words)
    if not missing:
        return {"id": doc["id"], "status": "ok", "format": doc.get("format"),
                "source_words": len(source_words), "missing": [], "real": [], "rendition": []}
    raw_xml = xml_tokens(row)
    if raw_xml is None:
        real, rendition = missing, []
    else:
        real = [w for w in missing if w in raw_xml]
        rendition = [w for w in missing if w not in raw_xml]
    return {"id": doc["id"], "status": "ok", "format": doc.get("format"),
            "source_words": len(source_words), "missing": missing,
            "real": real, "rendition": rendition, "real_samples": real[:max_samples]}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--corpus", default="data/crypto-corpus/corpus-v2.jsonl.gz")
    parser.add_argument("--index", default="data/crypto-corpus/index.csv")
    parser.add_argument("--limit", type=int, default=0)
    parser.add_argument("--ids", nargs="*", default=[])
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--json", default="")
    args = parser.parse_args()

    rows = {row["id"]: row for row in csv.DictReader(open(args.index, encoding="utf-8"))}
    docs = [json.loads(line) for line in gzip.open(args.corpus, "rt", encoding="utf-8")]
    if args.ids:
        wanted = {value.lower() for value in args.ids}
        docs = [doc for doc in docs if doc["id"].lower() in wanted]
    docs = [doc for doc in docs if doc["id"] in rows]
    if args.limit:
        docs = docs[: args.limit]

    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        results = list(pool.map(lambda d: audit_doc(d, rows[d["id"]]), docs))

    ok = [r for r in results if r.get("status") == "ok"]
    failed = [r for r in results if r.get("status") != "ok"]
    with_real = sorted((r for r in ok if r["real"]), key=lambda r: -len(r["real"]))
    summary = {
        "documents": len(results),
        "audited": len(ok),
        "source_errors": failed[:10],
        "words": sum(r["source_words"] for r in ok),
        "documents_with_missing": sum(1 for r in ok if r["missing"]),
        "missing_words": sum(len(r["missing"]) for r in ok),
        "rendition_words": sum(len(r["rendition"]) for r in ok),
        "real_loss_words": sum(len(r["real"]) for r in ok),
        "documents_with_real_loss": len(with_real),
        "worst": [{"id": r["id"], "format": r["format"], "real": r["real"][:12]}
                  for r in with_real[:20]],
    }
    print(json.dumps(summary, ensure_ascii=False, indent=1))
    if args.json:
        Path(args.json).write_text(json.dumps(results, ensure_ascii=False, indent=1), encoding="utf-8")
    return 0 if not with_real and not failed else 1


if __name__ == "__main__":
    raise SystemExit(main())
