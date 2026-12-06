"""Build the offline OSV extract that `pqreadiness.ecosystems` reads.

    .venv/bin/python scripts/fetch_osv.py                   # every ecosystem
    .venv/bin/python scripts/fetch_osv.py --ecosystems crates.io PyPI
    .venv/bin/python scripts/fetch_osv.py --cache /tmp/osv --out /tmp/osv-index

One archive per ecosystem comes from osv.dev's public bucket. Records are
flattened to what a version match needs: id, summary, severity, CVSS score,
version ranges and the versions named explicitly. Withdrawn records are
dropped, because they no longer apply to anyone.
"""
from __future__ import annotations

import argparse
import gzip
import json
import math
import re
import sys
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from pqreadiness import ecosystems  # noqa: E402

BUCKET = "https://osv-vulnerabilities.storage.googleapis.com"
SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "moderate": 2, "low": 1, "info": 0}


def fetch(ecosystem: str, cache: Path) -> Path:
    """Download the ecosystem archive once and keep it, so rebuilds are cheap."""
    cache.mkdir(parents=True, exist_ok=True)
    path = cache / f"{ecosystem}.zip"
    if path.is_file() and path.stat().st_size:
        return path
    url = f"{BUCKET}/{ecosystem}/all.zip"
    print(f"  downloading {url}", flush=True)
    with urllib.request.urlopen(url, timeout=900) as response, path.open("wb") as handle:
        while chunk := response.read(1 << 20):
            handle.write(chunk)
    return path


def cvss3_base(vector: str) -> float | None:
    """CVSS v3.0/v3.1 base score from its vector, per the specification."""
    if not vector.startswith("CVSS:3"):
        return None
    metrics = dict(part.split(":", 1) for part in vector.split("/")[1:] if ":" in part)
    try:
        scope = metrics["S"]
        av = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[metrics["AV"]]
        ac = {"L": 0.77, "H": 0.44}[metrics["AC"]]
        pr = ({"N": 0.85, "L": 0.68, "H": 0.5} if scope == "C"
              else {"N": 0.85, "L": 0.62, "H": 0.27})[metrics["PR"]]
        ui = {"N": 0.85, "R": 0.62}[metrics["UI"]]
        weight = {"H": 0.56, "L": 0.22, "N": 0.0}
        conf, integ, avail = (weight[metrics[key]] for key in ("C", "I", "A"))
    except KeyError:
        return None
    iss = 1 - (1 - conf) * (1 - integ) * (1 - avail)
    if scope == "C":
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss
    exploitability = 8.22 * av * ac * pr * ui
    if impact <= 0:
        return 0.0
    raw = min((1.08 if scope == "C" else 1.0) * (impact + exploitability), 10.0)
    return math.ceil(raw * 10) / 10


def severity_of(record: dict) -> tuple[str, float | None]:
    """(severity, CVSS score) from whatever the record carries."""
    scores = []
    for entry in record.get("severity") or ():
        score = cvss3_base(str(entry.get("score", "")))
        if score is not None:
            scores.append(score)
    cvss = max(scores) if scores else None
    stated = str((record.get("database_specific") or {}).get("severity") or "").lower()
    if stated in SEVERITY_RANK:
        severity = "medium" if stated == "moderate" else stated
        stated_score = {"critical": 9.5, "high": 8.0, "medium": 5.5, "low": 3.0, "info": 0.0}
        return severity, cvss if cvss is not None else stated_score[severity]
    if cvss is None:
        return "medium", None
    if cvss >= 9.0:
        return "critical", cvss
    if cvss >= 7.0:
        return "high", cvss
    if cvss >= 4.0:
        return "medium", cvss
    return "low", cvss


def ranges_of(affected: dict) -> list[list[list[str]]]:
    """The version windows of one affected block, as [event, value] pairs."""
    out = []
    for entry in affected.get("ranges") or ():
        events = [[kind, str(value)] for event in entry.get("events") or ()
                  for kind, value in event.items()]
        if events:
            out.append(events)
    return out


def merge_aliases(items: list[dict]) -> list[dict]:
    """One advisory per vulnerability: GHSA, PYSEC and CVE rows are the same issue.

    Records are joined when their ids and aliases intersect. The representative
    keeps every alias, so a report citing CVE-2023-38325 can still be traced to
    the GHSA record it came from.
    """
    clusters: list[dict] = []
    for item in items:
        ids = {item["id"], *item["aliases"]}
        merged = [cluster for cluster in clusters if cluster["ids"] & ids]
        if not merged:
            clusters.append({"ids": set(ids), "records": [item]})
            continue
        target = merged[0]
        target["ids"] |= ids
        target["records"].append(item)
        for other in merged[1:]:
            target["ids"] |= other["ids"]
            target["records"] += other["records"]
            clusters.remove(other)
    out = []
    for cluster in clusters:
        records = sorted(cluster["records"], key=_preference)
        chosen = dict(records[0])
        # An issue is best cited by its CVE number; the registry ids stay as aliases.
        cves = sorted(ident for ident in cluster["ids"] if ident.startswith("CVE-"))
        if cves:
            chosen["id"] = cves[0]
        chosen["url"] = f"https://osv.dev/vulnerability/{chosen['id']}"
        chosen["aliases"] = sorted(cluster["ids"] - {chosen["id"]})
        out.append(chosen)
    return out


def _preference(item: dict) -> tuple:
    """Prefer a CVE id, then GHSA, then anything; then the informative record."""
    prefix = item["id"].split("-", 1)[0]
    rank = {"CVE": 0, "GHSA": 1, "PYSEC": 2, "RUSTSEC": 3}.get(prefix, 4)
    return (rank, item.get("cvss") is None, not item.get("ranges"), item["id"])



def build(ecosystem: str, archive: Path) -> dict:
    packages: dict[str, list[dict]] = {}
    modified = ""
    count = 0
    with zipfile.ZipFile(archive) as bundle:
        for name in bundle.namelist():
            if not name.endswith(".json"):
                continue
            try:
                record = json.loads(bundle.read(name))
            except (ValueError, KeyError):
                continue
            if record.get("withdrawn"):
                continue
            modified = max(modified, str(record.get("modified") or ""))
            for affected in record.get("affected") or ():
                package = affected.get("package") or {}
                if package.get("ecosystem") != ecosystem or not package.get("name"):
                    continue
                # "unmaintained" and similar notices carry a version range but
                # are not a vulnerability of that version; they stay out.
                if (affected.get("database_specific") or {}).get("informational"):
                    continue
                ranges = ranges_of(affected)
                versions = [str(item) for item in affected.get("versions") or ()]
                if not ranges and not versions:
                    continue
                severity, cvss = severity_of(record)
                key = ecosystems.normalize(package["name"], ecosystem)
                packages.setdefault(key, []).append({
                    "id": record.get("id", ""),
                    "aliases": [str(alias) for alias in record.get("aliases") or ()],
                    "summary": (record.get("summary") or record.get("details") or "")[:300],
                    "severity": severity,
                    "cvss": cvss,
                    "url": f"https://osv.dev/vulnerability/{record.get('id', '')}",
                    "published": str(record.get("published") or "")[:10],
                    "ranges": ranges,
                    "versions": versions,
                })
                count += 1
    # One record can name the same package twice; keep the first of each id.
    for key, items in packages.items():
        seen, unique = set(), []
        for item in items:
            if item["id"] in seen:
                continue
            seen.add(item["id"])
            unique.append(item)
        packages[key] = merge_aliases(unique)
    return {
        "ecosystem": ecosystem,
        "source": f"{BUCKET}/{ecosystem}/all.zip",
        "generated": datetime.now(timezone.utc).date().isoformat(),
        "upstream": modified[:19],
        "count": sum(len(items) for items in packages.values()),
        "packages": packages,
    }


def write(document: dict, out: Path) -> Path:
    out.mkdir(parents=True, exist_ok=True)
    path = out / f"{document['ecosystem']}.json.gz"
    payload = json.dumps(document, ensure_ascii=False, separators=(",", ":")).encode()
    with path.open("wb") as handle, gzip.GzipFile(fileobj=handle, mode="wb", mtime=0) as zipped:
        zipped.write(payload)
    return path


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ecosystems", nargs="+", default=list(ecosystems.ECOSYSTEMS),
                        choices=list(ecosystems.ECOSYSTEMS))
    parser.add_argument("--cache", type=Path, default=Path.home() / ".cache" / "pqreadiness" / "osv")
    parser.add_argument("--out", type=Path, default=ecosystems.DATA_DIR)
    args = parser.parse_args(argv)

    for ecosystem in args.ecosystems:
        archive = fetch(ecosystem, args.cache)
        document = build(ecosystem, archive)
        path = write(document, args.out)
        size = path.stat().st_size / 1048576
        print(f"{ecosystem:12} {document['count']:6} advisories, "
              f"{len(document['packages']):6} packages -> {path.name} ({size:.1f} MB)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
