import csv
import gzip
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

from collect_crypto_corpus import TOPIC_RES, topics_of  # noqa: E402

CORPUS = ROOT / "data" / "crypto-corpus" / "corpus-v2.jsonl.gz"
INDEX = ROOT / "data" / "crypto-corpus" / "index.csv"


def _docs():
    with gzip.open(CORPUS, "rt", encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                yield json.loads(line)


def test_lexicon_covers_the_modern_algorithms():
    for topic in ("eddsa", "x25519", "pqc-kem", "pqc-sign", "ssh", "kerberos",
                  "gost", "sm", "cnsa", "fips140", "crypto-agility", "side-channel"):
        assert topic in TOPIC_RES, topic


def test_corpus_topics_are_all_in_the_lexicon():
    unknown = set()
    for doc in _docs():
        unknown.update(t for t in doc.get("topics") or [] if t not in TOPIC_RES)
    assert not unknown, sorted(unknown)


def test_index_and_corpus_agree_on_topics():
    with open(INDEX, newline="", encoding="utf-8") as handle:
        rows = {row["id"]: row["topics"] for row in csv.DictReader(handle)}
    mismatch = [doc["id"] for doc in _docs()
                if rows.get(doc["id"], ",".join(doc.get("topics") or []))
                != ",".join(doc.get("topics") or [])]
    assert not mismatch, mismatch[:5]


def test_retagging_is_idempotent():
    doc = next(d for d in _docs() if d.get("text"))
    again = topics_of((doc.get("title") or "") + "\n" + (doc.get("text") or ""))
    assert again == (doc.get("topics") or [])
