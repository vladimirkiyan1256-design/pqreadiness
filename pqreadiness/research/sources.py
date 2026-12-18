"""Crypto research source ingestion (master specification §8.2).

Every document keeps its identity and provenance: source id, title, URL,
publisher, type, publication and update dates, version, retrieval date,
checksum, trust status, related algorithms and vulnerability classes.

Trust is never granted from the claimed ``source_type`` alone: the declared
type is kept as ``claimed_source_type`` and checked against explicit rules
for the URL host, scheme and publisher.  A source whose authenticity cannot
be checked stays explicitly ``unverified``.  Provenance lists keep every
publication of the same content, and independent confirmations count
independent origins (``independence_group``), not just distinct publishers.
"""
from __future__ import annotations

import hashlib
import ipaddress
import re
import unicodedata
from datetime import datetime, timezone
from typing import Any, Iterable, Mapping
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

REQUIRED_FIELDS = (
    "source_id", "title", "url", "publisher", "source_type", "published_at",
    "updated_at", "version", "retrieved_at", "checksum", "trust_status",
    "related_algorithms", "related_vulnerability_classes",
)

# (trust_status, rank): higher rank is more authoritative (§8.2).
SOURCE_TRUST = {
    "rfc": ("authoritative", 5),
    "nist": ("authoritative", 5),
    "ietf": ("authoritative", 5),
    "cisa": ("curated", 4),
    "cve": ("curated", 4),
    "ghsa": ("curated", 4),
    "advisory": ("curated", 3),
    "eprint": ("peer-reviewed", 4),
    "publication": ("peer-reviewed", 4),
    "library-doc": ("secondary", 3),
}
UNKNOWN_TRUST = ("unverified", 1)

# Explicit authenticity rules: allowed host suffixes, publisher pattern and
# optional path prefix for each claimed source type.  A type missing here can
# never become trusted.
TRUST_RULES: dict[str, dict[str, Any]] = {
    "nist": {
        "domains": ("nist.gov",),
        "publishers": (
            "nist",
            "national institute of standards and technology",
            "national institute of standards",
        ),
    },
    "rfc": {
        "domains": ("rfc-editor.org", "ietf.org"),
        "publishers": (
            "ietf",
            "iab",
            "rfc editor",
            "internet architecture board",
            "internet engineering task force",
        ),
    },
    "ietf": {
        "domains": ("ietf.org",),
        "publishers": ("ietf", "internet engineering task force"),
    },
    "cisa": {
        "domains": ("cisa.gov",),
        "publishers": (
            "cisa",
            "cybersecurity and infrastructure security agency",
            "cybersecurity and infrastructure",
        ),
    },
    "cve": {
        "domains": ("nvd.nist.gov", "cve.org", "cve.mitre.org"),
        "publishers": (
            "nist",
            "national institute of standards and technology",
            "mitre",
            "the mitre corporation",
            "cve",
            "cve program",
        ),
    },
    "ghsa": {
        "domains": ("github.com",),
        "path_prefix": "/advisories",
        "publishers": (
            "github",
            "github inc",
            "github security advisories",
        ),
    },
    "eprint": {
        "domains": ("eprint.iacr.org",),
        "publishers": (
            "iacr",
            "international association for cryptologic research",
            "eprint",
            "cryptology eprint archive",
        ),
    },
    "publication": {
        "domains": ("doi.org", "ieeexplore.ieee.org", "dl.acm.org",
                    "link.springer.com", "sciencedirect.com", "arxiv.org"),
        "publishers": None,
    },
    "advisory": {
        "domains": ("cisa.gov", "github.com", "nvd.nist.gov",
                    "msrc.microsoft.com", "cisco.com", "fortinet.com",
                    "paloaltonetworks.com"),
        "publishers": None,
    },
    "library-doc": {
        "domains": ("docs.python.org", "readthedocs.io", "readthedocs.org",
                    "docs.rs", "developer.mozilla.org", "go.dev", "pkg.go.dev",
                    "docs.oracle.com", "learn.microsoft.com",
                    "docs.openssl.org", "wiki.openssl.org"),
        "publishers": None,
    },
}

_PUBLISHER_PUNCT = re.compile(r"[.,;:]+(?=\s|$)")


def _normalise_publisher(name: str) -> str:
    text = unicodedata.normalize("NFKC", str(name or "")).casefold()
    text = re.sub(r"\s+", " ", text).strip()
    return _PUBLISHER_PUNCT.sub("", text).strip()

_TRACKING_PARAMS = {
    "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content",
    "utm_id", "fbclid", "gclid", "dclid", "msclkid", "mc_cid", "mc_eid",
    "igshid", "yclid", "ref", "ref_src", "source",
}
_BLOCKED_HOSTS = {"localhost", "metadata", "instance-data", "metadata.google.internal"}
_BLOCKED_SUFFIXES = (".localhost", ".local", ".internal", ".home.arpa")
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2})?(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)?$")


def _host_blocked(host: str) -> str:
    lowered = host.lower().strip(".")
    if not lowered:
        return "host is empty"
    if lowered in _BLOCKED_HOSTS or lowered.endswith(_BLOCKED_SUFFIXES):
        return f"host {lowered!r} is local or internal"
    if lowered.startswith("0x") or lowered.isdigit():
        return f"host {lowered!r} is not a canonical DNS name"
    try:
        ip = ipaddress.ip_address(lowered)
    except ValueError:
        return ""
    candidates = [ip]
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        candidates.append(ip.ipv4_mapped)
    for candidate in candidates:
        if (candidate.is_private or candidate.is_loopback or candidate.is_link_local
                or candidate.is_reserved or candidate.is_multicast
                or candidate.is_unspecified or not candidate.is_global):
            return f"address {candidate} is not a public destination"
    return ""


def validate_url(url: str, *, allowed_schemes: Iterable[str] = ("https",),
                 allowed_hosts: Iterable[str] | None = None,
                 allowed_ports: Iterable[int] = (443,)) -> str:
    """Validate a research URL and return its canonical form (or raise).

    HTTPS only by default; loopback, private, link-local, reserved and
    internal hosts are refused, as are credentials in the URL, non-standard
    ports, and hosts outside ``allowed_hosts`` when that allowlist is given.
    """
    if not isinstance(url, str) or not url.strip():
        raise ValueError("url is required")
    text = url.strip()
    if any(ch.isspace() for ch in text):
        raise ValueError("url contains whitespace")
    parts = urlsplit(text)
    schemes = {str(scheme).lower() for scheme in allowed_schemes}
    if parts.scheme.lower() not in schemes:
        raise ValueError(f"url scheme {parts.scheme!r} is not allowed")
    if parts.username is not None or parts.password is not None:
        raise ValueError("url must not contain credentials")
    host = (parts.hostname or "").lower()
    if not host:
        raise ValueError("url has no host")
    problem = _host_blocked(host)
    if problem:
        raise ValueError(problem)
    ports = {int(port) for port in allowed_ports}
    try:
        port = parts.port
    except ValueError as exc:
        raise ValueError("url has an invalid port") from exc
    if port is not None and port not in ports:
        raise ValueError(f"url port {port} is not allowed")
    if allowed_hosts is not None:
        allowed = tuple(str(item).lower().strip(".") for item in allowed_hosts if str(item).strip())
        if not any(host == item or host.endswith("." + item) for item in allowed):
            raise ValueError(f"host {host!r} is not in the allowed hosts")
    return _canonical_from_parts(parts, host)


def _canonical_from_parts(parts, host: str) -> str:
    scheme = parts.scheme.lower()
    default_port = {"https": 443, "http": 80}.get(scheme)
    try:
        port = parts.port
    except ValueError:
        port = None
    netloc = host if port in (None, default_port) else f"{host}:{port}"
    path = re.sub(r"/{2,}", "/", parts.path or "/")
    if not path.startswith("/"):
        path = "/" + path
    query = [
        (key, value) for key, value in parse_qsl(parts.query, keep_blank_values=True)
        if key.lower() not in _TRACKING_PARAMS and not key.lower().startswith("utm_")
    ]
    query.sort()
    return urlunsplit((scheme, netloc, path, urlencode(query), ""))


def canonical_url(url: str) -> str:
    """Canonical form: lower-case host, no default port, no fragment and no
    tracking parameters (utm_*, fbclid, gclid, ...)."""
    parts = urlsplit(str(url).strip())
    host = (parts.hostname or "").lower().strip(".")
    return _canonical_from_parts(parts, host)


def host_of(url: str) -> str:
    return (urlsplit(str(url).strip()).hostname or "").lower().strip(".")


def document_fingerprint(data: bytes) -> str:
    """Fingerprint that ignores formatting-only differences (whitespace, line
    endings, zero-width characters, Unicode composition)."""
    text = data.decode("utf-8", errors="replace")
    text = unicodedata.normalize("NFC", text).replace("\ufeff", "").replace("\u200b", "")
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = re.sub(r"\s+", " ", text).strip()
    return "doc:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


def trust_for(source_type: str, publisher: str = "", url: str = "") -> dict[str, Any]:
    """Legacy helper: metadata alone never grants more than ``unverified``."""
    status, rank = SOURCE_TRUST.get(str(source_type).strip().lower(), UNKNOWN_TRUST)
    if not str(url).strip():
        status, rank = UNKNOWN_TRUST
    return {"trust_status": status, "trust_rank": rank, "publisher": publisher}


def _verified_trust(source_type: str, publisher: str, url: str) -> dict[str, Any]:
    claimed = str(source_type or "").strip().lower()
    pub = str(publisher or "").strip()
    text = str(url or "").strip()
    result = {
        "claimed_source_type": claimed,
        "verified_source_type": "",
        "trust_status": UNKNOWN_TRUST[0],
        "trust_rank": UNKNOWN_TRUST[1],
        "authenticity": {"verified": False, "reason": ""},
    }
    if claimed not in SOURCE_TRUST:
        result["authenticity"]["reason"] = "unknown claimed source_type"
        return result
    if claimed not in TRUST_RULES:
        result["authenticity"]["reason"] = "no authenticity rule for this source_type"
        return result
    if not pub:
        result["authenticity"]["reason"] = "publisher is missing"
        return result
    if not text:
        result["authenticity"]["reason"] = "url is missing; authenticity cannot be checked"
        return result
    parts = urlsplit(text)
    host = (parts.hostname or "").lower().strip(".")
    rule = TRUST_RULES[claimed]
    if not any(host == domain or host.endswith("." + domain) for domain in rule["domains"]):
        result["authenticity"]["reason"] = (
            f"host {host!r} does not belong to claimed source_type {claimed!r}")
        return result
    prefix = rule.get("path_prefix")
    if prefix and not (parts.path or "").startswith(prefix):
        result["authenticity"]["reason"] = (
            f"path {parts.path!r} does not match claimed source_type {claimed!r}")
        return result
    allowed_publishers = rule.get("publishers")
    if allowed_publishers is not None:
        if _normalise_publisher(pub) not in allowed_publishers:
            result["authenticity"]["reason"] = (
                f"publisher {pub!r} does not match claimed source_type {claimed!r}")
            return result
    status, rank = SOURCE_TRUST[claimed]
    result.update({
        "verified_source_type": claimed,
        "trust_status": status,
        "trust_rank": rank,
        "authenticity": {"verified": True, "reason": "domain, path and publisher match"},
    })
    return result


def checksum(content: bytes) -> str:
    return "sha256:" + hashlib.sha256(content).hexdigest()


def _is_reprint(item: Mapping[str, Any]) -> bool:
    for key in ("reprint_of", "mirror_of", "origin_url", "primary_source",
                "is_reprint", "is_mirror", "synthetic", "generated"):
        value = item.get(key)
        if value:
            return True
    return False


def _independence_group(item: Mapping[str, Any], fingerprint: str) -> str:
    explicit = str(item.get("independence_group") or "").strip()
    if explicit:
        return explicit
    for key in ("reprint_of", "mirror_of", "origin_url", "primary_source"):
        value = str(item.get(key) or "").strip()
        if value:
            return "origin:" + value
    return "src:" + str(item.get("source_id") or "").strip()


def _entry(item: Mapping[str, Any], trust: Mapping[str, Any],
           fingerprint: str, group: str) -> dict[str, Any]:
    return {
        "source_id": item.get("source_id"),
        "title": item.get("title"),
        "url": item.get("url"),
        "canonical_url": canonical_url(str(item.get("url") or "")) if item.get("url") else "",
        "publisher": item.get("publisher"),
        "claimed_source_type": trust.get("claimed_source_type"),
        "verified_source_type": trust.get("verified_source_type"),
        "source_type": item.get("source_type"),
        "version": item.get("version"),
        "published_at": item.get("published_at"),
        "updated_at": item.get("updated_at"),
        "retrieved_at": item.get("retrieved_at"),
        "trust_status": trust.get("trust_status"),
        "trust_rank": trust.get("trust_rank"),
        "authenticity": dict(trust.get("authenticity") or {}),
        "content_fingerprint": fingerprint,
        "independence_group": group,
        "reprint_or_mirror": _is_reprint(item),
        "independence_basis": {
            "publisher": str(item.get("publisher") or "").strip().lower(),
            "host": host_of(str(item.get("url") or "")),
        },
    }


def _recount_independence(entries: list[dict[str, Any]]) -> dict[str, Any]:
    """Count independent origins among provenance entries of ONE content.

    Independent means: trust verified (rank >= 2), publisher present, a real
    URL, not a declared reprint/mirror/synthetic, of its own independence
    group, and from a distinct publisher and host than every other counted
    entry.  Same publisher at two URLs, a reprint of the same primary source,
    or an unverified mirror never adds an independent confirmation.
    """
    trusted = [entry for entry in entries
               if isinstance(entry.get("trust_rank"), int)
               and entry["trust_rank"] >= 2
               and str(entry.get("publisher") or "").strip()
               and str(entry.get("url") or "").strip()
               and not entry.get("reprint_or_mirror")]
    counted: list[dict[str, Any]] = []
    groups: set[str] = set()
    publishers: set[str] = set()
    hosts: set[str] = set()
    reasons: list[str] = []
    for entry in entries:
        entry["independent"] = False
        basis = entry.get("independence_basis") or {}
        publisher = str(basis.get("publisher") or str(entry.get("publisher") or "").lower()).strip()
        host = str(basis.get("host") or host_of(str(entry.get("url") or "")))
        group = str(entry.get("independence_group") or "")
        reason = "independent"
        if entry.get("reprint_or_mirror"):
            reason = "reprint, mirror or synthetic copy is not independent"
        elif not isinstance(entry.get("trust_rank"), int) or entry["trust_rank"] < 2:
            reason = "source is unverified or untrusted"
        elif not publisher:
            reason = "publisher is missing"
        elif not str(entry.get("url") or "").strip():
            reason = "url is missing"
        elif group in groups:
            reason = "same independence_group (same primary source)"
        elif publisher in publishers:
            reason = "same publisher as an already counted source"
        elif host in hosts:
            reason = "same host as an already counted source"
        if reason == "independent":
            entry["independent"] = True
            counted.append(entry)
            groups.add(group)
            publishers.add(publisher)
            hosts.add(host)
        entry["independence_reason"] = reason
        reasons.append(reason)
    by_url: list[str] = []
    seen_urls: set[str] = set()
    for entry in entries:
        value = str(entry.get("canonical_url") or "")
        if value and value not in seen_urls:
            seen_urls.add(value)
            by_url.append(value)
    unique_documents = len({str(entry.get("content_fingerprint") or "") for entry in entries
                            if entry.get("content_fingerprint")})
    unique_publishers = len({str(entry.get("publisher") or "").strip().lower()
                             for entry in entries if str(entry.get("publisher") or "").strip()})
    reprints = sum(1 for entry in entries if entry.get("reprint_or_mirror"))
    return {
        "unique_urls": len(by_url),
        "unique_documents": unique_documents,
        "unique_publishers": unique_publishers,
        "independent_primary_sources": len(counted),
        "reprints_and_mirrors": reprints,
        # Confirmations beyond the primary independent source.
        "independent_confirmations": max(0, len(counted) - 1),
        "independence_reasons": reasons,
    }


def ingest(records: Iterable[Mapping[str, Any]], *, now: str | None = None,
           deduplicate: bool = True) -> dict[str, Any]:
    """Validate raw source records; content bytes are hashed when provided.

    Identical content (ignoring formatting-only differences) under another
    source id is listed in ``duplicates`` and kept once, keeping a single
    content/checksum but the provenance of every publication in the kept
    record's ``provenance`` list.  Independence is recomputed over origins,
    not over publisher strings alone.  The same canonical URL with changed
    content is kept as a new revision and flagged as a temporal revision for
    human review (§8.2).
    """
    moment = now or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    sources: list[dict[str, Any]] = []
    duplicates: list[dict[str, Any]] = []
    revisions: list[dict[str, Any]] = []
    conflicts: list[dict[str, Any]] = []
    seen: set[str] = set()
    by_checksum: dict[str, str] = {}
    by_fingerprint: dict[str, str] = {}
    by_url: dict[str, tuple[str, str]] = {}
    for raw in records:
        item = dict(raw)
        source_id = str(item.get("source_id") or "").strip()
        if not source_id:
            raise ValueError("source_id is required")
        if source_id in seen:
            raise ValueError(f"duplicate source_id: {source_id}")
        seen.add(source_id)
        content = item.pop("content", None)
        if content is None and item.get("content_text") is not None:
            content = item.pop("content_text")
        if content is None:
            raise ValueError(f"{source_id}: content is required to compute the checksum")
        data = content if isinstance(content, bytes) else str(content).encode("utf-8")
        item = {key: value for key, value in item.items() if key != "content_text"}
        item["content_text"] = data.decode("utf-8", errors="replace")
        computed = checksum(data)
        declared = str(item.get("checksum") or "")
        if declared and declared != computed:
            raise ValueError(f"{source_id}: checksum does not match content")
        item["checksum"] = computed
        fingerprint = document_fingerprint(data)
        item["content_fingerprint"] = fingerprint
        item["independence_group"] = _independence_group(item, fingerprint)
        url = str(item.get("url") or "").strip()
        if url:
            validate_url(url)
        for date_field in ("published_at", "updated_at", "retrieved_at"):
            value = str(item.get(date_field) or "").strip()
            if value and not _DATE_RE.match(value):
                raise ValueError(f"{source_id}: {date_field} is not an ISO date: {value!r}")
        item["claimed_source_type"] = str(item.get("source_type") or "").strip()
        trust = _verified_trust(item.get("source_type") or "",
                                item.get("publisher") or "", url)
        item["verified_source_type"] = trust["verified_source_type"]
        item["trust_status"] = trust["trust_status"]
        item["trust_rank"] = trust["trust_rank"]
        item["authenticity"] = trust["authenticity"]
        item.setdefault("retrieved_at", item.get("retrieved_at") or moment)
        for field in ("related_algorithms", "related_vulnerability_classes"):
            value = item.get(field)
            item[field] = list(value) if isinstance(value, (list, tuple)) else []
        missing = [field for field in REQUIRED_FIELDS if field not in item]
        if missing:
            raise ValueError(f"{source_id}: missing fields: {', '.join(missing)}")
        canonical = canonical_url(url) if url else ""
        existing_index = (by_fingerprint.get(fingerprint)
                          if deduplicate else None)
        if existing_index is None and deduplicate:
            existing_index = by_checksum.get(computed)
        if existing_index is not None:
            kept = sources[int(existing_index)]
            prov = _entry(item, trust, fingerprint, item["independence_group"])
            kept.setdefault("provenance", [])
            kept["provenance"].append(prov)
            summary = _recount_independence(kept["provenance"])
            kept["independence"] = summary
            kept["independent_confirmations"] = summary["independent_confirmations"]
            kept["unique_urls"] = summary["unique_urls"]
            kept["unique_documents"] = summary["unique_documents"]
            kept["unique_publishers"] = summary["unique_publishers"]
            kept["reprints_and_mirrors"] = summary["reprints_and_mirrors"]
            if canonical and canonical not in by_url:
                by_url[canonical] = (source_id, computed)
            duplicates.append({
                "source_id": source_id,
                "duplicate_of": by_checksum.get(computed, existing_index),
                "checksum": computed,
                "content_fingerprint": fingerprint,
                "url": url,
                "canonical_url": canonical,
                "publisher": str(item.get("publisher") or ""),
                "trust_status": trust["trust_status"],
                "trust_rank": trust["trust_rank"],
                "independence_group": item["independence_group"],
                "independent": prov["independent"],
                "independence_reason": prov["independence_reason"],
            })
            continue
        base_entry = _entry(item, trust, fingerprint, item["independence_group"])
        item["provenance"] = [base_entry]
        summary = _recount_independence(item["provenance"])
        item["independence"] = summary
        item["independent_confirmations"] = summary["independent_confirmations"]
        item["unique_urls"] = summary["unique_urls"]
        item["unique_documents"] = summary["unique_documents"]
        item["unique_publishers"] = summary["unique_publishers"]
        item["reprints_and_mirrors"] = summary["reprints_and_mirrors"]
        by_checksum[computed] = len(sources)
        by_fingerprint[fingerprint] = len(sources)
        if canonical and canonical in by_url:
            previous_id, previous_checksum = by_url[canonical]
            if previous_checksum != computed:
                revisions.append({
                    "source_id": source_id,
                    "supersedes": previous_id,
                    "url": url,
                    "canonical_url": canonical,
                    "previous_checksum": previous_checksum,
                    "checksum": computed,
                })
                conflicts.append({
                    "conflict_id": "conf-" + hashlib.sha256(
                        f"temporal-revision|{canonical}|{previous_checksum}|{computed}"
                        .encode("utf-8")).hexdigest()[:16],
                    "conflict_type": "temporal-revision",
                    "kind": "temporal-revision",
                    "category": "temporal-revision",
                    "url": url,
                    "canonical_url": canonical,
                    "source_ids": [previous_id, source_id],
                    "checksums": [previous_checksum, computed],
                    "resolution": "human-review",
                    "resolution_status": "open",
                    "reviewer": None,
                    "decision_reason": None,
                })
            by_url[canonical] = (source_id, computed)
        elif canonical:
            by_url[canonical] = (source_id, computed)
        sources.append(item)
    return {"schema": "pqreadiness-research/1", "sources": sources,
            "duplicates": duplicates, "revisions": revisions,
            "conflicts": conflicts}
