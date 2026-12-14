from __future__ import annotations

import csv
import hashlib
import json
import os
import re
import sqlite3
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from . import versions
from .models import CryptoAsset

# Weaknesses that describe cryptography itself rather than the software around it.
CRYPTO_CWES = {
    "CWE-295",  # improper certificate validation
    "CWE-320", "CWE-321", "CWE-322", "CWE-323", "CWE-324", "CWE-325",  # key management
    "CWE-326",  # inadequate encryption strength
    "CWE-327",  # broken or risky cryptographic algorithm
    "CWE-328",  # reversible one-way hash
    "CWE-338",  # weak PRNG
    "CWE-347",  # improper signature verification
    "CWE-780",  # RSA without OAEP
    "CWE-916",  # weak password hashing
}

# topic -> (label, patterns over product/description/title, CWE classes)
TOPICS = {
    "md5": ("MD5", [r"\bmd5\b"], []),
    "sha1": ("SHA-1", [r"\bsha-?1\b"], []),
    "tls1": ("TLS 1.0/1.1, SSL", [r"\btls\s*1\.[01]\b", r"\btlsv1\b", r"\bsslv[23]\b",
                                  r"\bssl\s*[23]\b"], []),
    "weak-key": ("слабый размер ключа", [r"\b(?:512|768|1024)[- ]?bit"], ["CWE-326"]),
    "certificate": ("сертификаты и цепочки доверия", [r"x\.509"], ["CWE-295"]),
    "des": ("DES/3DES", [
        r"\b3des\b", r"triple[ -]des",
        r"\bdes[ -](?:cbc|ecb|ede|cfb|ofb|based|encryption|cipher)\b",
        r"\bdes\b(?=(?:\W+\w+){0,4}\W+(?:encryption|cipher|crypt|key|algorithm|modes?)\b)",
        r"\bdes\b[^.]{0,20}\band\b[^.]{0,10}triple",
        r"(?:encryption|cipher|crypt|algorithm)\b[^.]{0,40}\bdes\b",
    ], []),
    "rc4": ("RC4", [r"(?<![\w-])rc4\b(?!-)", r"\barc4\b", r"\brc4[- ]cipher", r"arcfour"], []),
}

TOPIC_RES = {
    topic: [re.compile(pattern, re.IGNORECASE) for pattern in patterns]
    for topic, (_, patterns, _) in TOPICS.items()
}

LAYER_FILES = (
    "bankfin-cve-", "bankfin-kev-", "bankfin-incidents-", "bankfin-regulators-",
    "bankfin-ghsa-", "bankfin-osv-", "bankfin-exploit-", "bankfin-bdu-", "bankfin-jvn-",
    "bankfin-msrc-cve-", "bankfin-f5-", "bankfin-fortinet-", "bankfin-cisco-",
    "bankfin-paynet-", "bankfin-defi-", "bankfin-attack-", "bankfin-detect-", "bankfin-h1-",
)

KIND_RU = {
    "cve": "CVE", "kev": "CISA KEV", "incident": "инцидент", "regulator": "регулятор",
    "ghsa": "GHSA", "osv": "OSV", "exploit": "эксплойт", "bdu": "БДУ ФСТЭК",
    "jvn": "JVN", "msrc": "MSRC", "f5": "F5", "fortinet": "Fortinet",
    "cisco": "Cisco", "paynet": "платёжные сети", "defi": "DeFi", "attack": "ATT&CK",
    "detect": "правило детекта", "h1": "HackerOne", "vt": "VirusTotal",
    "mb": "MalwareBazaar", "otx": "AlienVault OTX", "abusech": "abuse.ch",
    "research": "исследование", "report": "отчёт", "dag": "DAG-граф",
    "git": "git-зависимость",
}

# record_type in the SQLite layer -> the kind used by the CSV layers
SQLITE_KINDS = {"msrc_cve": "msrc"}

CWE_RE = re.compile(r"CWE-\d{1,4}", re.IGNORECASE)

DB_FILES = ("bankfin.db",)

IOC_KINDS = {"otx", "mb", "vt", "abusech"}


@dataclass(frozen=True)
class Ref:
    id: str
    kind: str
    title: str
    vendor: str
    product: str
    severity: str
    score: float | None
    date: str
    url: str
    kev: bool
    topics: tuple[str, ...] = field(default=(), repr=False, compare=False)
    description: str = ""
    bounds: tuple[dict, ...] = field(default=(), repr=False, compare=False)
    eco: str = field(default="", compare=False)
    epss: float | None = field(default=None, compare=False)

    def _order(self) -> tuple:
        return (-int(self.kev), -(self.score or 0.0), self.date)

    def as_dict(self) -> dict:
        return {
            "id": self.id, "kind": self.kind, "title": self.title, "vendor": self.vendor,
            "product": self.product, "severity": self.severity, "score": self.score,
            "date": self.date, "url": self.url, "kev": self.kev, "topics": list(self.topics),
            "description": self.description, "bounds": list(self.bounds),
            "epss": self.epss, "eco": self.eco,
        }


@dataclass
class FindingContext:
    where: str
    label: str
    topic: str
    total: int
    kev: int
    refs: list[Ref]
    places: list[str] = field(default_factory=list)
    scope: str = "runtime"


def _number(value: str | None) -> float | None:
    try:
        return float(value) if value not in (None, "", "None") else None
    except (TypeError, ValueError):
        return None


def _truthy(value: str | None) -> bool:
    return str(value).strip().lower() in {"1", "true", "yes"}


def _clip(text: str, limit: int = 160) -> str:
    text = " ".join((text or "").split())
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


def _topics(text: str) -> tuple[str, ...]:
    lowered = text.lower()
    found = []
    for topic, (_, _, cwes) in TOPICS.items():
        if any(pattern.search(text) for pattern in TOPIC_RES[topic]):
            found.append(topic)
        elif any(cwe.lower() in lowered for cwe in cwes):
            found.append(topic)
    return tuple(found)


HASH_TAG_RE = re.compile(r"filehash[-_:]?(?:md5|sha-?1|sha-?256)\b", re.IGNORECASE)
HEX_RE = re.compile(r"\b[0-9a-f]{32,64}\b", re.IGNORECASE)
HASH_NAME_RE = re.compile(r"\b(?:md5|sha-?1)\b", re.IGNORECASE)
USE_VERB_RE = re.compile(
    r"\b(?:hash(?:es|ed|ing)?|digest(?:s|ed)?|sign(?:s|ed|ing|ature)?|verif(?:y|ies|ied)|"
    r"encrypt(?:s|ed|ion)?|authenticat(?:es|ed|ion)?)\b", re.IGNORECASE)


def _clean_for_topics(text: str) -> str:
    """A file-hash tag or a hex digest says nothing about a weak algorithm in use."""
    kept = []
    for segment in re.split(r"(?<=[.;!?])\s+", text):
        had_digest = bool(HEX_RE.search(segment) or HASH_TAG_RE.search(segment))
        cleaned = HEX_RE.sub(" ", HASH_TAG_RE.sub(" ", segment))
        if had_digest or not USE_VERB_RE.search(cleaned):
            cleaned = HASH_NAME_RE.sub(" ", cleaned)
        kept.append(cleaned)
    return " ".join(kept)


def _ref(kind: str, row: dict[str, str], pages=None, keep_ranges: bool = False) -> Ref | None:
    rid = (row.get("id") or row.get("cve") or "").strip()
    if not rid:
        return None
    title = row.get("title") or row.get("summary") or row.get("description") or ""
    product = (row.get("product") or "").strip()
    vendor = (row.get("vendor") or "").strip()
    if vendor and title.lower().startswith(vendor.lower()):
        title = title[len(vendor):].lstrip(" -:—") or title
    url = (row.get("url") or row.get("source_url") or "").strip()
    text = " ".join((title, row.get("description") or "", product, vendor,
                     row.get("cwe") or "", _page_text(pages, url)))
    if kind in IOC_KINDS:
        # malware/indicator layers: only prose about the weakness counts,
        # hash tags and digests do not
        prose = _clean_for_topics(row.get("description") or "")
        cwe_text = row.get("cwe") or ""
        topics = _topics(" ".join((cwe_text, prose)))
    else:
        topics = _topics(text)
    if not topics and not (keep_ranges and product and versions.affected(
            " ".join((title, row.get("description") or "")), "0")):
        return None
    return Ref(
        id=rid,
        kind=kind,
        title=_clip(title),
        vendor=vendor,
        product=product,
        severity=(row.get("severity") or "").strip().lower(),
        score=_number(row.get("cvss") or row.get("score")),
        date=(row.get("date") or row.get("published") or "").strip()[:10],
        url=url,
        kev=_truthy(row.get("kev")) or kind == "kev",
        topics=topics,
        description=_clip(row.get("description") or "", 400),
    )


def _page_text(pages, url: str, limit: int = 20_000) -> str:
    if pages is None or not url:
        return ""
    return pages.text(url)[:limit]


class PageLookup:
    """Memoised access to cached page texts, so a layer scan does not re-read the disk."""

    def __init__(self, cache) -> None:
        self.cache = cache
        self._seen: dict[str, str] = {}

    def text(self, url: str) -> str:
        if url not in self._seen:
            self._seen[url] = self.cache.text(url) if url else ""
        return self._seen[url]

    def version(self) -> str:
        return self.cache.version()


def _cache_dir() -> Path:
    custom = os.environ.get("PQREADINESS_CACHE")
    base = Path(custom) if custom else Path.home() / ".cache"
    return base / "pqreadiness"


def _sqlite_refs(path: Path, pages=None, kinds: dict[str, int] | None = None) -> list[Ref]:
    """Layers shipped as one SQLite table: record_type selects the kind."""
    refs: list[Ref] = []
    uri = f"file:{path}?mode=ro"
    con = sqlite3.connect(uri, uri=True)
    con.row_factory = sqlite3.Row
    try:
        names = {row[0] for row in con.execute(
            "select name from sqlite_master where type='table'")}
        if "records" not in names:
            return refs
        for row in con.execute("select * from records"):
            kind = SQLITE_KINDS.get(row["record_type"], row["record_type"])
            if kinds is not None:
                kinds[kind] = kinds.get(kind, 0) + 1
            text = " ".join(str(row[column] or "") for column in row.keys())
            cwes = sorted({match.upper() for match in CWE_RE.findall(text)})
            data = {
                "id": row["id"], "title": row["title"], "vendor": row["vendor"],
                "product": row["product"], "severity": row["severity"],
                "score": row["score"], "date": row["date_iso"] or row["date"],
                "url": row["url"], "description": row["description"],
                "cwe": " ".join(cwes),
            }
            ref = _ref(kind, data, pages if kind != "cve" else None)
            if ref is not None:
                refs.append(ref)
    finally:
        con.close()
    return refs


class BankDataset:
    """Banking-sector threat data: CVEs with CWE/KEV flags, incidents, regulators, advisories."""

    VERSION = 8

    def __init__(self, root: Path, refs: list[Ref], files: list[str], pages_version: str = "",
                 kinds: dict[str, int] | None = None, db_paths: list[Path] | None = None):
        self.root = root
        self.refs = refs
        self.files = files
        self.pages_version = pages_version
        self.kinds = kinds or {}
        self.db_paths = list(db_paths or [])

    @classmethod
    def open(cls, path: str | Path, pages=None) -> "BankDataset":
        root = Path(path).expanduser()
        if root.is_dir() and (root / "data").is_dir():
            root = root / "data"
        if not root.is_dir():
            raise FileNotFoundError(f"dataset directory not found: {root}")
        files = sorted(
            candidate for prefix in LAYER_FILES
            for candidate in root.glob(prefix + "*.csv")
        )
        dbs = sorted(path for name in DB_FILES for path in [root / name] if path.exists())
        if not files and not dbs:
            raise FileNotFoundError(f"no bankfin-*.csv layers or {'/'.join(DB_FILES)} under {root}")
        pages_version = pages.version() if pages is not None else ""
        cache = cls._cache_path(root, files + dbs, pages_version)
        if cache is not None and cache.exists():
            try:
                payload = json.loads(cache.read_text(encoding="utf-8"))
                refs = [Ref(**{**item, "topics": tuple(item["topics"])})
                        for item in payload["refs"]]
                return cls(root, refs, [item.name for item in files + dbs], pages_version,
                           payload.get("kinds"), dbs)
            except (ValueError, KeyError, TypeError):
                pass
        refs: dict[str, Ref] = {}
        kinds: dict[str, int] = {}
        for path_ in files:
            kind = path_.name.split("-")[1]
            lookup = pages if (pages is not None and kind != "cve") else None
            with path_.open(newline="", encoding="utf-8") as handle:
                for row in csv.DictReader(handle):
                    kinds[kind] = kinds.get(kind, 0) + 1
                    ref = _ref(kind, row, lookup, keep_ranges=True)
                    if ref is not None and ref.id not in refs:
                        refs[ref.id] = ref
        for path_ in dbs:
            for ref in _sqlite_refs(path_, pages, kinds):
                if ref.id not in refs:
                    refs[ref.id] = ref
        dataset = cls(root, list(refs.values()),
                      [path_.name for path_ in files] + [path_.name for path_ in dbs],
                      pages_version, kinds, dbs)
        cls._write_cache(cache, dataset)
        return dataset

    @classmethod
    def _cache_path(cls, root: Path, files: list[Path], pages_version: str = "") -> Path | None:
        try:
            digest = hashlib.sha1(usedforsecurity=False)
            digest.update(f"v{cls.VERSION}|{root}|pages:{pages_version}".encode())
            for item in files:
                stat = item.stat()
                digest.update(f"|{item.name}:{stat.st_size}:{stat.st_mtime_ns}".encode())
            return _cache_dir() / f"bankdata-{digest.hexdigest()[:16]}.json"
        except OSError:
            return None

    @classmethod
    def _write_cache(cls, cache: Path | None, dataset: "BankDataset") -> None:
        if cache is None:
            return
        try:
            cache.parent.mkdir(parents=True, exist_ok=True)
            handle = tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=cache.parent,
                                                 delete=False)
            with handle:
                json.dump({"refs": [ref.as_dict() for ref in dataset.refs],
                           "kinds": dataset.kinds}, handle)
            Path(handle.name).replace(cache)
        except OSError:
            pass

    def _db_product_refs(self, keys: set[str]) -> list[Ref]:
        """Every SQLite row whose product matches, including ones no topic matched.

        The topic index keeps only records that mention an algorithm; a CVE that
        names a version range but not the word "OpenSSL" would be missed there.
        """
        if not self.db_paths or not keys:
            return []
        found: list[Ref] = []
        for path in self.db_paths:
            try:
                con = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
            except sqlite3.Error:
                continue
            con.row_factory = sqlite3.Row
            try:
                for row in con.execute(
                        "select * from records where product is not null and product != ''"):
                    product_key = _norm_name(row["product"] or "")
                    if product_key not in keys and _norm_name(row["vendor"] or "") not in keys:
                        continue
                    kind = SQLITE_KINDS.get(row["record_type"], row["record_type"])
                    ref = _ref(kind, dict(row), keep_ranges=True)
                    if ref is not None and keys & _product_keys(ref):
                        found.append(ref)
            except sqlite3.Error:
                continue
            finally:
                con.close()
        return found

    def _matches(self, topic: str) -> list[Ref]:
        return sorted((ref for ref in self.refs if topic in ref.topics), key=Ref._order)

    def context(self, asset: CryptoAsset, *, limit: int = 3) -> FindingContext | None:
        topic = _topic_key(asset)
        if topic is None:
            return None
        refs = self._matches(topic)
        if not refs:
            return None
        return FindingContext(
            where=f"{asset.location}:{asset.line}" if asset.line else asset.location,
            label=TOPICS[topic][0],
            topic=topic,
            total=len(refs),
            kev=sum(1 for ref in refs if ref.kev),
            refs=refs[:limit],
        )

    def contexts(self, assets: list[CryptoAsset], *, limit: int = 3) -> list[FindingContext]:
        grouped: dict[str, list[str]] = {}
        for asset in assets:
            topic = _topic_key(asset)
            if topic is None:
                continue
            where = f"{asset.location}:{asset.line}" if asset.line else asset.location
            places = grouped.setdefault(topic, [])
            if where not in places:
                places.append(where)
        contexts = []
        for topic, places in grouped.items():
            refs = self._matches(topic)
            if not refs:
                continue
            contexts.append(FindingContext(
                where=places[0],
                places=places,
                label=TOPICS[topic][0],
                topic=topic,
                total=len(refs),
                kev=sum(1 for ref in refs if ref.kev),
                refs=refs[:limit],
            ))
        return contexts

    def version_findings(self, dependencies, *, max_products: int = 12):
        """Yield (dependency, ref) for every version inside a stated CVE range."""
        dep_keys = [(dep, _dependency_keys(dep.name, getattr(dep, "ecosystem", "")))
                    for dep in dependencies]
        all_keys = set().union(*(keys for _, keys in dep_keys)) if dep_keys else set()
        extra = self._db_product_refs(all_keys)
        return match_versions(list(self.refs) + extra, dependencies,
                              max_products=max_products)

    def version_contexts(self, dependencies, *, limit: int = 3,
                         max_products: int = 12) -> list[FindingContext]:
        """Dependency name + version against records naming that product.

        Only records whose stated range contains our version count as a hit;
        records with no stated range are left out rather than guessed at.
        """
        grouped: dict[tuple[str, str, str], FindingContext] = {}
        for dep, ref in self.version_findings(dependencies, max_products=max_products):
            key = (dep.name, dep.version, dep.location)
            ctx = grouped.get(key)
            if ctx is None:
                ctx = FindingContext(
                    where=dep.location,
                    places=[f"{dep.location}:{dep.line}" if dep.line else dep.location],
                    label=dep.label,
                    topic="version",
                    total=0,
                    kev=0,
                    refs=[],
                    scope=getattr(dep, "scope", "runtime"),
                )
                grouped[key] = ctx
            ctx.total += 1
            ctx.kev += int(ref.kev)
            if len(ctx.refs) < limit:
                ctx.refs.append(ref)
        return list(grouped.values())


def _product_keys(ref: Ref) -> set[str]:
    keys = set()
    for value in (ref.product, ref.vendor):
        key = _norm_name(value or "")
        if len(key) >= 3:
            keys.add(key)
    return keys


C_LIBRARY_PRODUCTS = {
    "openssl", "libressl", "boringssl", "mbedtls", "wolfssl", "gnutls",
    "libgcrypt", "libssh", "libssh2", "nss",
}
C_LIBRARY_SHADOWED_BY = {"cargo"}


def _dependency_keys(name: str, ecosystem: str = "") -> set[str]:
    """openssl, github.com/lib/pq -> pq, @scope/pkg -> pkg."""
    base = name.lower().strip()
    keys = {_norm_name(base)}
    tail = re.split(r"[/:]", base)[-1]
    keys.add(_norm_name(tail))
    if tail.startswith("python-"):
        keys.add(_norm_name(tail[len("python-"):]))
    if ecosystem in C_LIBRARY_SHADOWED_BY:
        # The `openssl` crate is a binding, not the OpenSSL C library: their
        # versions live in different numbering and CVE ranges do not apply.
        keys -= C_LIBRARY_PRODUCTS
    return {key for key in keys if len(key) >= 3}


def _norm_name(value: str) -> str:
    return re.sub(r"[^a-z0-9]", "", value.lower())


def _version_hit(ref: Ref, version: str):
    if ref.bounds:
        explicit = versions.in_bounds(version, ref.bounds)
        if explicit is not None:
            return explicit
    text = ref.description or ref.title or ""
    return versions.affected(text, version)


def match_versions(refs, dependencies, *, max_products: int = 12):
    """(dependency, ref) pairs whose stated range contains the dependency version.

    Shared by the dataset index and the offline snapshot, so both answer the
    same way for the same records.
    """
    dep_keys = [(dep, _dependency_keys(dep.name, getattr(dep, "ecosystem", "")))
                for dep in dependencies]
    index = None
    if len(refs) > 5000:  # a full NVD snapshot: bucket by product once, not per dependency
        index = {}
        for ref in refs:
            for key in _product_keys(ref):
                index.setdefault(key, []).append(ref)
    found = []
    for dep, keys in dep_keys:
        seen: set[str] = set()
        hits = []
        if index is not None:
            candidates = {id(ref): ref for key in keys for ref in index.get(key, ())}.values()
        else:
            candidates = refs
        for ref in candidates:
            if ref.id in seen or not (keys & _product_keys(ref)):
                continue
            ref_eco = (ref.eco or "").lower()
            dep_eco = (getattr(dep, "ecosystem", "") or "").lower()
            if ref_eco and dep_eco and ref_eco != dep_eco:
                continue  # same product name in another ecosystem: npm semver vs cargo semver
            if ref_eco and ref_eco != "c" and not dep_eco:
                continue  # the package ecosystem is unknown: do not guess
            if _version_hit(ref, dep.version) is True:
                seen.add(ref.id)
                hits.append(ref)
        hits.sort(key=lambda ref: (-int(ref.kev), -(ref.score or 0.0), ref.date))
        found.extend((dep, ref) for ref in hits)
        if len({dep.name for dep, _ in found}) >= max_products:
            break
    return found


def _topic_key(asset: CryptoAsset) -> str | None:
    key = asset.algorithm.key
    label = asset.algorithm.label
    if key == "md5":
        return "md5"
    if key in {"sha1", "hmac-sha1", "pbkdf2-sha1"}:
        return "sha1"
    if label.startswith("TLS 1.0") or label.startswith("TLS 1.1") or label.startswith("SSL"):
        return "tls1"
    if asset.surface == "certificate":
        return "certificate"
    if key == "rsa":
        digits = "".join(char for char in label[4:] if char.isdigit())
        return "weak-key" if digits and int(digits) < 2048 else None
    if key in {"des", "3des"}:
        return "des"
    if key == "rc4":
        return "rc4"
    return None
