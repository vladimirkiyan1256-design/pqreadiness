#!/usr/bin/env python3
"""Check that the structured corpus kept every document's text.

For each document in corpus-v2.jsonl.gz the script re-reads the source
(the RFC plain-text rendering, or the PDF's embedded text layer via pypdf)
and measures how much of it survived:

  recall   share of distinct source words (3+ chars, lowercase) present in the
           document's flat "text" — catches dropped paragraphs, xref text,
           table rows and truncation;
  headings share of source section headings found among the document headings.

    python3 audit_crypto_corpus.py [--corpus PATH] [--index PATH] [--limit N]

Exit code 1 when any document is below --min-recall (default 0.90).
"""
from __future__ import annotations

import argparse
import csv
import gzip
import html
import json
import re
import sys
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

UA = "pqreadiness-corpus/2.0 (audit)"
WORD = re.compile(r"[a-zа-я0-9]{3,}", re.IGNORECASE)
HEADING = re.compile(r"^(\d+(?:\.\d+)*)\.?\s+\S")


def cached(url: str) -> bytes | None:
    """Text the collector already downloaded for this URL, if it kept it."""
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from pqreadiness.collect import PageCache

    page = PageCache(ttl_days=0).get(url)
    if page is None or not page.text.strip():
        return None
    return page.text.encode("utf-8")


def machine_fetch(url: str) -> bytes:
    """Сеть рабочего пространства хост не пускает — страницу берём машиной instabox."""
    import os

    if not os.environ.get("INSTABOX_SH_API_TOKEN"):
        raise RuntimeError("host недоступен напрямую, машины instabox нет")
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from collect_crypto_extra import (  # noqa: PLC0415
        BROWSER_UA, UA as CORPUS_UA, Machine, _looks_blocked)

    machine = Machine(os.environ.get("PQR_MACHINE", ""))
    for ua in (UA, CORPUS_UA, BROWSER_UA):
        bodies = machine.fetch_many([url], ua=ua)
        if url in bodies and not _looks_blocked(bodies[url]):
            return bodies[url]
    raise RuntimeError("машина не отдала страницу")


def fetch(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            return response.read()
    except Exception:  # noqa: BLE001 - offline audit runs from the page cache
        body = cached(url)
        if body is not None:
            return body
        return machine_fetch(url)


def visible_html(text: str) -> str:
    """What a reader sees on an HTML page: no markup, scripts or styles."""
    head = text[:2000].lower()
    if "<html" not in head and "<!doctype html" not in head:
        return text
    text = re.sub(r"<!--.*?-->", " ", text, flags=re.S)
    text = re.sub(r"<(script|style|noscript)\b[^>]*>.*?</\1>", " ", text,
                  flags=re.S | re.IGNORECASE)
    text = re.sub(r"<[^>]+>", "\n", text)
    return html.unescape(text)


def source_text(row: dict) -> str:
    if row["kind"] == "rfc":
        return fetch(row["url"]).decode("utf-8", "replace")
    path = Path("/data/home/pdf-cache") / f"{row['id']}.pdf"
    body = path.read_bytes() if path.exists() else fetch(row["url"])
    if not body.startswith(b"%PDF"):
        return visible_html(body.decode("utf-8", "replace"))
    import io

    import pypdf

    reader = pypdf.PdfReader(io.BytesIO(body))
    return "\n".join(page.extract_text() or "" for page in reader.pages)


FURNITURE = re.compile(
    r"(status of this memo|full copyright statement|copyright notice|"
    r"this document is subject to bcp 78|ietf trust|all rights reserved|"
    r"internet engineering task force \(ietf\)|request for comments:|"
    r"this document is a product of the internet|simplified bsd license|"
    r"information about the current status of this document|"
    r"not an internet standards track specification|internet official protocol standards|"
    r"internet-drafts are draft documents|shadow directories|approved for publication)",
    re.IGNORECASE)
TOC_ENTRY = re.compile(r"^\s*\d+(\.\d+)*\.?\s+\S.*\.{2,}\s*\d+\s*$")


def strip_furniture(text: str) -> str:
    """Drop table-of-contents blocks and the boilerplate every RFC repeats."""
    paragraphs = text.split("\n\n")
    kept: list[str] = []
    for paragraph in paragraphs:
        lines = [line for line in paragraph.splitlines() if line.strip()]
        if not lines:
            continue
        # Boilerplate and a TOC are short blocks. A PDF's text layer often
        # arrives as one giant paragraph, and judging the whole document by a
        # "Table of Contents" line inside it dropped seven NIST/BSI PDFs.
        short = len(paragraph) <= 800
        if short and (any(line.strip().lower() == "table of contents" for line in lines)
                      or all(TOC_ENTRY.match(line) for line in lines)
                      or FURNITURE.search(paragraph[:400])):
            continue
        if not short:
            lines = [line for line in lines
                     if line.strip().lower() != "table of contents"
                     and not TOC_ENTRY.match(line)]
        kept.append("\n".join(lines))
    return "\n\n".join(kept)


def words(text: str) -> set[str]:
    return {word.lower() for word in WORD.findall(text)}


def audit(row: dict, doc: dict) -> dict:
    try:
        src = source_text(row)
    except Exception as exc:  # noqa: BLE001
        return {"id": row["id"], "status": f"source error: {exc}"}
    src_words = words(src)
    doc_words = words(doc.get("text", ""))
    body_words = words(strip_furniture(src))
    if not src_words:
        return {"id": row["id"], "status": "no source words"}
    missing = src_words - doc_words
    headings_src = [line[2:].strip() for line in src.splitlines()
                    if HEADING.match(line) and not line.startswith((" ", "\t"))]
    have = " ".join(section["heading"] for section in doc.get("sections", [])).lower()
    headings_missing = [h for h in headings_src if h.lower()[:40] not in have]
    body_missing = body_words - doc_words
    return {
        "id": row["id"],
        "status": "ok",
        "recall": round(1 - len(missing) / len(src_words), 4),
        "recall_body": round(1 - len(body_missing) / len(body_words), 4) if body_words else None,
        "words_missing": len(missing),
        "sample_missing": sorted(missing)[:12],
        "headings_src": len(headings_src),
        "headings_missing": len(headings_missing),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--corpus", default="data/crypto-corpus/corpus-v2.jsonl.gz")
    parser.add_argument("--index", default="data/crypto-corpus/index.csv")
    parser.add_argument("--limit", type=int, default=0)
    parser.add_argument("--min-recall", type=float, default=0.90)
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--json", default="")
    parser.add_argument("--state", default="data/crypto-corpus/audit-state.json")
    parser.add_argument("--changed-only", action="store_true",
                        help="audit only documents whose sha256 changed since the previous run")
    args = parser.parse_args()

    rows = list(csv.DictReader(open(args.index, encoding="utf-8")))
    docs = {json.loads(line)["id"]: json.loads(line)
            for line in gzip.open(args.corpus, "rt", encoding="utf-8")}
    rows = [row for row in rows if row["id"] in docs]
    if args.limit:
        rows = rows[:args.limit]

    state: dict[str, str] = {}
    if args.changed_only:
        state_path = Path(args.state)
        if state_path.exists():
            state = json.loads(state_path.read_text(encoding="utf-8"))
        before = len(rows)
        rows = [row for row in rows if state.get(row["id"]) != docs[row["id"]].get("sha256")]
        print(f"changed: {len(rows)} из {before}", file=sys.stderr)
        if not rows:
            print(json.dumps({"changed": 0, "audited": 0, "below_threshold": 0,
                              "source_errors": []}, ensure_ascii=False))
            return 0

    results = []
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        for result in pool.map(lambda row: audit(row, docs[row["id"]]), rows):
            results.append(result)

    ok = [r for r in results if r.get("status") == "ok"]
    failed = [r for r in results if r.get("status") != "ok"]
    ok.sort(key=lambda r: (r["recall_body"] if r["recall_body"] is not None else r["recall"]))
    low = [r for r in ok if (r["recall_body"] if r["recall_body"] is not None else r["recall"])
           < args.min_recall]
    summary = {
        "documents": len(results),
        "changed": len(rows) if args.changed_only else len(results),
        "audited": len(ok),
        "source_errors": failed[:10],
        "below_threshold": len(low),
        "mean_recall": round(sum(r["recall"] for r in ok) / len(ok), 4) if ok else None,
        "mean_recall_body": round(sum(r["recall_body"] for r in ok
                                      if r["recall_body"] is not None)
                                  / max(1, sum(1 for r in ok if r["recall_body"] is not None)), 4),
        "worst": ok[:15],
        "worst_headings": sorted(ok, key=lambda r: -r["headings_missing"])[:10],
    }
    print(json.dumps(summary, indent=1, ensure_ascii=False))
    if args.changed_only:
        for result in results:
            if result.get("status") == "ok":
                state[result["id"]] = docs[result["id"]].get("sha256")
        state_path.parent.mkdir(parents=True, exist_ok=True)
        state_path.write_text(json.dumps(state, ensure_ascii=False, indent=1) + "\n",
                              encoding="utf-8")
    if args.json:
        Path(args.json).write_text(json.dumps(results, ensure_ascii=False, indent=1))
    return 0 if not low and not failed else 1


if __name__ == "__main__":
    raise SystemExit(main())
