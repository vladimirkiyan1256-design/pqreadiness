"""Offline snapshot of the crypto CVE ranges shipped with the scanner.

The CI gate runs without the bank dataset, so nothing was ever matched against
a CVE range there. This module keeps a small, versioned extract of the dataset
records that name a product and state a machine-readable range, so a manifest
version can still be checked offline. The snapshot is rebuilt from the dataset
with ``pqreadiness dataset DIR --snapshot`` and carries its own provenance.
"""
from __future__ import annotations

import csv
import gzip
import json
import re
import sqlite3
from datetime import date
from pathlib import Path

from . import versions
from .bankdata import Ref, _number, _ref, _truthy

# Full NVD extract (440k CVEs, KEV and EPSS) built by scripts/fetch_nvd.py.
SNAPSHOT = Path(__file__).with_name("data") / "cve-nvd-full.json.gz"
# The older curated crypto extract, kept for --cve-base curated.
CURATED = Path(__file__).with_name("data") / "cve-ranges.json.gz"
FULL = SNAPSHOT
SCHEMA = 2
TEXT_LIMIT = 600
_SENTENCE = re.compile(r"(?<=[.;!?])\s+")


def available(path: Path | None = None) -> bool:
    return (path or SNAPSHOT).is_file()


def _range_text(title: str, description: str) -> str:
    """Only the sentences that state a range: the rest of the prose is not needed."""
    kept = []
    for sentence in _SENTENCE.split(" ".join(filter(None, (title, description)))):
        if sentence.strip() and versions.has_range(sentence):
            kept.append(sentence.strip())
    return " ".join(kept)[:TEXT_LIMIT]


def _from_csv(root: Path) -> list[tuple[str, dict[str, str]]]:
    rows: list[tuple[str, dict[str, str]]] = []
    for path in sorted(root.glob("bankfin-*.csv")):
        kind = path.name[len("bankfin-"):].split("-")[0]
        with path.open(newline="", encoding="utf-8", errors="replace") as handle:
            for row in csv.DictReader(handle):
                rows.append((kind, row))
    return rows


def _from_sqlite(root: Path) -> list[tuple[str, dict[str, str]]]:
    rows: list[tuple[str, dict[str, str]]] = []
    for path in sorted(root.glob("*.db")):
        try:
            con = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        except sqlite3.Error:
            continue
        con.row_factory = sqlite3.Row
        try:
            for row in con.execute("select * from records"):
                rows.append((row["record_type"], dict(row)))
        except sqlite3.Error:
            continue
        finally:
            con.close()
    return rows


def build(roots, *, generated: str | None = None) -> dict:
    """Extract every crypto record that states a version range for a named product.

    ``roots`` is a dataset directory or a list of them: the bank dataset ships
    as several archives, and a layer may live in any of them.
    """
    if isinstance(roots, (str, Path)):
        roots = [roots]
    directories = []
    for item in roots:
        root = Path(item).expanduser()
        if root.is_dir() and (root / "data").is_dir():
            root = root / "data"
        if not root.is_dir():
            raise FileNotFoundError(f"dataset directory not found: {root}")
        directories.append(root)
    records: dict[str, dict] = {}
    for root in directories:
        for kind, row in _from_csv(root) + _from_sqlite(root):
            ref = _ref(kind, row)
            if ref is None or not ref.topics:
                continue
            if not ref.product and not ref.vendor:
                continue
            title = row.get("title") or row.get("summary") or ""
            stated = _range_text(title, row.get("description") or "")
            if not stated:
                continue
            records.setdefault(ref.id, {
                "id": ref.id,
                "kind": ref.kind,
                "title": ref.title,
                "vendor": ref.vendor,
                "product": ref.product,
                "severity": ref.severity,
                "cvss": ref.score,
                "date": ref.date,
                "url": ref.url,
                "kev": ref.kev,
                "range": stated,
            })
    ordered = [records[key] for key in sorted(records)]
    names = sorted({root.parent.name if root.name == "data" else root.name
                    for root in directories})
    return {
        "schema": SCHEMA,
        "generated": generated or date.today().isoformat(),
        "source": ", ".join(names),
        "count": len(ordered),
        "records": ordered,
    }


def write(roots, path: Path | None = None, **kwargs) -> dict:
    """Build the snapshot from a dataset and store it gzipped, with a fixed mtime."""
    document = build(roots, **kwargs)
    path = Path(path or SNAPSHOT)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(document, ensure_ascii=False, sort_keys=True,
                         separators=(",", ":")).encode()
    with path.open("wb") as raw:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as handle:
            handle.write(payload)
    return document


_META_CACHE: dict[str, tuple[int, int, dict]] = {}
_META_BYTES = 1 << 18


def describe(path: Path | None = None) -> dict:
    """The snapshot's own provenance, without its record list.

    Parsing the shipped full extract costs seconds and hundreds of megabytes,
    and every report format asks for the same numbers, so the answer is kept
    for as long as the file on disk is unchanged.
    """
    target = Path(path or SNAPSHOT)
    try:
        stat = target.stat()
    except OSError:
        _META_CACHE.pop(str(target), None)
        return {"count": 0}
    key = str(target)
    entry = _META_CACHE.get(key)
    if entry is None or entry[0] != stat.st_mtime_ns or entry[1] != stat.st_size:
        document = _document(target)
        cached = {name: value for name, value in document.items() if name != "records"}
        _META_CACHE[key] = (stat.st_mtime_ns, stat.st_size, cached)
    else:
        cached = entry[2]
    return dict(cached)


def generated_date(path: Path | None = None) -> str:
    """The date the snapshot was built, read from the head of the file.

    ``write`` sorts the keys, so the metadata sits before the 400k records; a
    report only needs this one field to date its base and must not parse the
    whole extract to get it.
    """
    target = Path(path or SNAPSHOT)
    if not target.is_file():
        return ""
    try:
        with gzip.open(target, "rt", encoding="utf-8") as handle:
            head = handle.read(_META_BYTES)
    except (OSError, EOFError, UnicodeDecodeError):
        return ""
    cut = head.find('"records"')
    if cut >= 0:
        head = head[:cut]
    found = re.search(r'"generated"\s*:\s*"([^"]*)"', head)
    if found:
        return found.group(1)
    return str(describe(target).get("generated") or "")


def load(path: Path | None = None) -> list[Ref]:
    """The snapshot records as refs the version matcher already understands."""
    document = _document(path)
    refs: list[Ref] = []
    for record in document.get("records", []):
        if not isinstance(record, dict) or not record.get("id"):
            continue
        refs.append(Ref(
            id=str(record["id"]),
            kind=str(record.get("kind") or "cve"),
            title=str(record.get("title") or ""),
            vendor=str(record.get("vendor") or ""),
            product=str(record.get("product") or ""),
            severity=str(record.get("severity") or "").lower(),
            score=_number(record.get("cvss")),
            date=str(record.get("date") or ""),
            url=str(record.get("url") or ""),
            kev=_truthy(record.get("kev")),
            description=str(record.get("range") or ""),
            bounds=tuple(bound for bound in (record.get("ranges") or ())
                         if isinstance(bound, dict)),
            epss=_number(record.get("epss")),
            eco=str(record.get("eco") or ""),
        ))
    return refs


_DOCUMENT_CACHE: dict[str, tuple[int, int, dict]] = {}


def _document(path: Path | None = None) -> dict:
    path = Path(path or SNAPSHOT)
    key = str(path)
    try:
        stat = path.stat()
    except OSError:
        _DOCUMENT_CACHE.pop(key, None)
        return {"count": 0, "records": []}
    if not path.is_file():
        _DOCUMENT_CACHE.pop(key, None)
        return {"count": 0, "records": []}
    entry = _DOCUMENT_CACHE.get(key)
    if entry is not None and entry[0] == stat.st_mtime_ns and entry[1] == stat.st_size:
        return entry[2]
    with gzip.open(path, "rt", encoding="utf-8") as handle:
        document = json.load(handle)
    if not isinstance(document, dict):
        raise ValueError(f"snapshot is not a JSON object: {path}")
    _DOCUMENT_CACHE[key] = (stat.st_mtime_ns, stat.st_size, document)
    return document
