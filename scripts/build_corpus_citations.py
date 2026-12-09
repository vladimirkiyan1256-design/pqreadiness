#!/usr/bin/env python3
"""Build the citation index of the crypto corpus.

The full corpus is 40 MB of JSON, and a scan only ever needs one sentence per
finding. This script keeps the sentences that talk about algorithms, together
with the document title, the section heading and the URL, so that
`pqreadiness.corpus` can answer "what does the standard say about this?" in
under a second instead of streaming the whole corpus for every run.

Input:  data/crypto-corpus/corpus-v2.jsonl.gz
Output: data/crypto-corpus/citations-v2.json.gz

Usage: python3 scripts/build_corpus_citations.py [--corpus PATH] [--out PATH]
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CORPUS = ROOT / "data" / "crypto-corpus" / "corpus-v2.jsonl.gz"
DEFAULT_OUT = ROOT / "data" / "crypto-corpus" / "citations-v2.json.gz"

# A sentence is kept when it names an algorithm, a mode, a key size or a
# normative rule: anything that can back an explanation of a finding.
CRYPTO = re.compile(
    r"\b(md5|sha-?1\b|sha-?2\d*|sha-?3|sha-?512|sha-?384|sha-?256|des\b|3des|triple[- ]des|"
    r"rc2|rc4|aes|ecb|cbc|ctr|gcm|ccm|rsa|ecdsa|eddsa|dsa\b|diffie|ecdh|dh\b|"
    r"tls|ssl|hmac|pbkdf|argon|bcrypt|scrypt|elliptic|curve|"
    r"key\s+(?:length|size)|1024|2048|3072|4096|10240|"
    r"ml-?kem|ml-?dsa|slh-?dsa|kyber|dilithium|sphincs|falcon|pqc|post-quantum|quantum|"
    r"deprecat|forbid|disallow|shall not|must not|no longer|not approved|prohibit)",
    re.IGNORECASE,
)
SENTENCE = re.compile(r"(?<=[.!?])(?=[)\"']?\s+[A-Z0-9(\"'])")
SPACES = re.compile(r"\s+")
MAX_SENTENCES = 6
MAX_SENTENCE_CHARS = 400
BOILERPLATE = re.compile(
    r"^(status of this memo|copyright|full copyright|table of contents|contents|"
    r"authors?'? addresses?|acknowledg|references|normative references|"
    r"informative references|index)$",
    re.IGNORECASE,
)
# "6.2 Informative References" is the same boilerplate as "Informative References".
NUMBERING = re.compile(r"^(?:appendix\s+)?[0-9A-Z]{1,3}(?:[.\-][0-9A-Z]{1,3})*\.?\s+", re.IGNORECASE)
# Capped so that one bad section cannot dominate the index.
MAX_SECTION_CHARS = 20000
# Advisory and changelog pages are kept in the corpus for the CVE layer but
# never quoted as a source of weakness: they say an attack is "not believed
# likely", which reads as an endorsement next to a finding.
ADVISORY_DOCS = frozenset({"openssl-changes", "openssl-vulnerabilities"})


def block_text(block: dict) -> str:
    kind = block.get("type")
    if kind == "para":
        return block.get("text", "")
    if kind == "formula":
        return f" {block.get('latex', '')} "
    if kind == "list":
        return " ".join(str(item) for item in block.get("items", []))
    if kind == "deflist":
        return " ".join(
            f"{item.get('term', '')}: {item.get('definition', '')}"
            for item in block.get("items", [])
        )
    if kind == "table":
        return " ".join(" | ".join(str(cell) for cell in row) for row in block.get("rows", []))
    return block.get("text", "")


def section_sentences(section: dict) -> list[str]:
    heading = (section.get("heading") or "").strip()
    if heading and BOILERPLATE.match(NUMBERING.sub("", heading).strip()):
        return []
    text = " ".join(block_text(block) for block in section.get("blocks", []))
    text = SPACES.sub(" ", text).strip()[:MAX_SECTION_CHARS]
    if not text:
        return []
    kept: list[str] = []
    for sentence in SENTENCE.split(text):
        sentence = sentence.strip()
        # «algorithm.) SHA-256 …»: закрывающая скобка принадлежит прошлому предложению
        while sentence[:1] in (")", '"', "'"):
            sentence = sentence[1:].strip()
        if not CRYPTO.search(sentence):
            continue
        # Строка таблицы («Bits of Security | RSA or DH | ...») — не цитата,
        # как и перечисление cipher suites.
        if sentence.count(" | ") >= 2:
            continue
        if sentence.count("TLS_") >= 3 or sentence.count("_WITH_") >= 2:
            continue
        if len(sentence) > MAX_SENTENCE_CHARS:
            sentence = sentence[:MAX_SENTENCE_CHARS].rsplit(" ", 1)[0] + "…"
        kept.append(sentence)
        if len(kept) >= MAX_SENTENCES:
            break
    return kept


def build(corpus_path: Path) -> dict:
    digest = hashlib.sha256(corpus_path.read_bytes()).hexdigest()[:16]
    docs: dict[str, dict] = {}
    sections: list[list] = []
    with gzip.open(corpus_path, "rt", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            doc = json.loads(line)
            doc_id = doc["id"]
            docs[doc_id] = {
                "title": doc.get("title") or doc_id,
                "url": doc.get("url") or "",
                "kind": doc.get("kind") or "",
                "source": doc.get("source") or "",
            }
            if doc_id in ADVISORY_DOCS:
                continue
            for section in doc.get("sections", []):
                sentences = section_sentences(section)
                if not sentences:
                    continue
                sections.append(
                    [
                        doc_id,
                        (section.get("heading") or "").strip(),
                        section.get("level") or 0,
                        sentences,
                    ]
                )
    return {
        "version": 2,
        "corpus_sha": digest,
        "documents": len(docs),
        "sections": len(sections),
        "docs": docs,
        "index": sections,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--corpus", type=Path, default=DEFAULT_CORPUS)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    args = parser.parse_args(argv)
    if not args.corpus.exists():
        print(f"нет корпуса: {args.corpus}", file=sys.stderr)
        return 2
    payload = build(args.corpus)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with gzip.open(args.out, "wt", encoding="utf-8") as handle:
        json.dump(payload, handle, ensure_ascii=False, separators=(",", ":"))
    size = args.out.stat().st_size
    print(
        f"{args.out}: {payload['sections']} разделов из {payload['documents']} документов, "
        f"{size / 1024:.0f} КБ"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
