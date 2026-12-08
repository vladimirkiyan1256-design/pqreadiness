"""Build the offline CVE snapshot from the full NVD 2.0 feeds.

    .venv/bin/python scripts/fetch_nvd.py --out pqreadiness/data/cve-ranges.json.gz

Every NVD year feed is downloaded once into a cache, then each CVE is reduced to
what the version matcher needs: the CPE product and the version bounds NVD
publishes (versionStartIncluding and friends), the CVSS base score, the CISA KEV
flag and the EPSS score. CVEs with no published bounds keep their prose range
when the description states one, so the text matcher still covers them.
"""

from __future__ import annotations

import argparse
import gzip
import io
import json
import re
import sys
import urllib.request
from datetime import date
from pathlib import Path

FEED = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{year}.json.gz"
KEV_URLS = (
    "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json",
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
)
EPSS_URL = "https://epss.cyentia.com/epss_scores-current.csv.gz"
UA = "pqreadiness-corpus/1.0 (+https://github.com/)"
BOUND_KEYS = ("versionStartIncluding", "versionStartExcluding",
              "versionEndIncluding", "versionEndExcluding")
SHORT = ("si", "se", "ei", "ee")


def fetch(url: str, target: Path, *, refresh: bool = False) -> bytes:
    if target.is_file() and not refresh:
        return target.read_bytes()
    target.parent.mkdir(parents=True, exist_ok=True)
    request = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(request, timeout=180) as response:
        body = response.read()
    target.write_bytes(body)
    return body


def year_feed(year: int, cache: Path, *, refresh: bool = False) -> dict | None:
    target = cache / f"nvdcve-2.0-{year}.json.gz"
    try:
        body = fetch(FEED.format(year=year), target, refresh=refresh)
    except Exception as exc:  # noqa: BLE001 - a missing year is not fatal
        print(f"{year}: пропущен ({exc})", file=sys.stderr)
        return None
    return json.loads(gzip.decompress(body).decode("utf-8"))


def kev_ids(cache: Path) -> set[str]:
    for url in KEV_URLS:
        try:
            body = fetch(url, cache / "kev.json")
            return {str(item["cveID"]) for item in json.loads(body)["vulnerabilities"]}
        except Exception as exc:  # noqa: BLE001 - try the next mirror
            print(f"KEV {url}: {exc}", file=sys.stderr)
    return set()


def epss_scores(cache: Path) -> dict[str, float]:
    try:
        body = fetch(EPSS_URL, cache / "epss.csv.gz")
    except Exception as exc:  # noqa: BLE001 - scores only rank findings
        print(f"EPSS: {exc}", file=sys.stderr)
        return {}
    scores: dict[str, float] = {}
    with gzip.open(io.BytesIO(body), "rt", encoding="utf-8") as handle:
        for line in handle:
            if line.startswith("#") or line.startswith("cve,"):
                continue
            parts = line.rstrip("\n").split(",")
            if len(parts) >= 2:
                try:
                    scores[parts[0]] = float(parts[1])
                except ValueError:
                    continue
    return scores


def cpe_product(criteria: str) -> tuple[str, str] | None:
    parts = criteria.split(":")
    if len(parts) < 5 or parts[2] not in {"a", "o", "h"}:
        return None
    vendor, product = parts[3], parts[4]
    if product in {"*", "-"}:
        return None
    return vendor, product


def score_of(cve: dict) -> tuple[float | None, str]:
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        for metric in cve.get("metrics", {}).get(key, []):
            data = metric.get("cvssData") or {}
            score = data.get("baseScore")
            if score is None:
                continue
            severity = (data.get("baseSeverity") or metric.get("baseSeverity") or "").lower()
            return float(score), severity
    return None, ""


ECO_RULES = (
    ("rust", r"\bfor Rust\b|Rust crate|\bcrate for Rust\b|rustsec|RustCrypto"),
    ("npm", r"\bnpm\b|Node\.js package|npmjs"),
    ("pypi", r"\bPyPI\b|Python package|for Python|Python-RSA"),
    ("go", r"\bGo module\b|Go package|Golang"),
    ("maven", r"\bMaven\b|Java package|for Java"),
    ("rubygems", r"Ruby gem|RubyGems|for Ruby"),
    ("perl", r"\bPerl\b"),
    ("php", r"\bPHP\b"),
)
ECO_VENDORS = {
    "npmjs": "npm", "python": "pypi", "pyca": "pypi", "golang": "go",
    "rustcrypto": "rust", "rubygems": "rubygems",
}


def eco_of(vendor: str, title: str) -> str:
    """Which package ecosystem the CVE talks about, as far as NVD says.

    The CPE vendor and the description sentence name it often enough to keep a
    name match from crossing ecosystems (crate rsa vs RSA Netwitness). Anything
    the sentence and the vendor do not pin down is treated as a C system
    library, so it cannot match a package-manager dependency.
    """
    for eco, pattern in ECO_RULES:
        if re.search(pattern, title or "", re.IGNORECASE):
            return eco
    lowered = (vendor or "").lower()
    for marker, eco in ECO_VENDORS.items():
        if marker in lowered:
            return eco
    return "c"


def summary(text: str, limit: int = 180) -> str:
    text = " ".join((text or "").split())
    sentence = re.split(r"(?<=[.!?])\s", text, maxsplit=1)[0]
    return sentence[:limit]


def bounds_of(cve: dict) -> dict[tuple[str, str], list[dict]]:
    """Every vulnerable CPE product of the CVE, with the bounds it publishes.

    A product with an empty list still tells the matcher which package the CVE
    is about, so its prose range can be used instead.
    """
    grouped: dict[tuple[str, str], list[dict]] = {}
    for config in cve.get("configurations") or []:
        for node in config.get("nodes") or []:
            for match in node.get("cpeMatch") or []:
                if not match.get("vulnerable"):
                    continue
                product = cpe_product(str(match.get("criteria") or ""))
                if product is None:
                    continue
                bound = {short: match[key] for key, short in zip(BOUND_KEYS, SHORT) if match.get(key)}
                slot = grouped.setdefault(product, [])
                if bound:
                    slot.append(bound)
    return grouped


def build(years: list[int], cache: Path, *, refresh: bool = False) -> dict:
    kev = kev_ids(cache)
    epss = epss_scores(cache)
    records: list[dict] = []
    stats = {"cve": 0, "with_bounds": 0, "with_text": 0, "kev": 0, "skipped": 0}
    for year in years:
        document = year_feed(year, cache, refresh=refresh)
        if not document:
            continue
        for item in document.get("vulnerabilities", []):
            cve = item.get("cve") or {}
            cid = cve.get("id")
            if not cid:
                continue
            stats["cve"] += 1
            description = next((d.get("value") for d in cve.get("descriptions", [])
                                if d.get("lang") == "en"), "")
            score, severity = score_of(cve)
            common = {
                "id": cid,
                "date": str(cve.get("published") or "")[:10],
                "cvss": score,
                "severity": severity,
                "kev": cid in kev,
                "epss": epss.get(cid),
                "url": f"https://nvd.nist.gov/vuln/detail/{cid}",
                "title": summary(description),
            }
            if cid in kev:
                stats["kev"] += 1
            from pqreadiness import versions  # local import keeps the script standalone

            snippet = description[:400]
            prose = bool(snippet) and versions.has_range(snippet)
            grouped = bounds_of(cve)
            if grouped and any(grouped.values()):
                stats["with_bounds"] += 1
            elif prose:
                stats["with_text"] += 1
            else:
                stats["skipped"] += 1
            for (vendor, product), bounds in grouped.items():
                record = {**common, "vendor": vendor, "product": product,
                          "eco": eco_of(vendor, common["title"])}
                if bounds:
                    record["ranges"] = bounds
                elif prose:
                    record["range"] = snippet
                else:
                    continue
                records.append(record)
    records.sort(key=lambda record: (record["id"], record.get("product", "")))
    document = {
        "schema": 2,
        "generated": date.today().isoformat(),
        "source": "NVD CVE 2.0 feeds, CISA KEV, EPSS",
        "count": len(records),
        "cves": stats["cve"],
        "stats": stats,
        "kev_catalog": len(kev),
        "epss_scores": len(epss),
        "records": records,
    }
    return document


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default="pqreadiness/data/cve-ranges.json.gz")
    parser.add_argument("--cache", default="~/.cache/pqreadiness/nvd")
    parser.add_argument("--years", default="")
    parser.add_argument("--refresh", action="store_true")
    args = parser.parse_args()
    cache = Path(args.cache).expanduser()
    if args.years:
        years = [int(part) for part in args.years.split(",") if part.strip()]
    else:
        years = list(range(2002, date.today().year + 1))
    document = build(years, cache, refresh=args.refresh)
    target = Path(args.out)
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(document, ensure_ascii=False, sort_keys=True,
                         separators=(",", ":")).encode()
    with target.open("wb") as raw:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as handle:
            handle.write(payload)
    print(json.dumps({key: value for key, value in document.items() if key != "records"},
                     ensure_ascii=False))
    print(f"{target}: {target.stat().st_size / 1048576:.1f} МБ")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
