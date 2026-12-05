import csv
import json
from dataclasses import dataclass

from pqreadiness.bankdata import Ref
from pqreadiness.cli import main
from pqreadiness.memory import Memory, topic_for


@dataclass(frozen=True)
class StubFinding:
    algorithm: str
    surface: str
    location: str
    line: int | None
    severity: str


def finding(algorithm="MD5", surface="source", location="app.py", line=6,
            severity="high") -> StubFinding:
    return StubFinding(algorithm, surface, location, line, severity)


def ref(record_id, *, vendor="acme", product="legacy-gateway", topics=("md5",),
        kev=False, score=7.5) -> Ref:
    return Ref(id=record_id, kind="cve", title=f"{record_id} legacy crypto",
               vendor=vendor, product=product, severity="high", score=score,
               date="2024-01-02", url=f"https://nvd.nist.gov/vuln/detail/{record_id}",
               kev=kev, topics=tuple(topics))


def test_dataset_records_become_vendor_and_topic_nodes(tmp_path):
    with Memory(tmp_path / "m.sqlite3") as memory:
        counts = memory.remember_records([
            ref("CVE-2024-0001"),
            ref("CVE-2024-0002", topics=("md5", "sha1"), kev=True),
            ref("CVE-2024-0003", vendor="other", topics=("tls1",)),
        ], created="2026-01-01T00:00:00Z")
        assert counts["records"] == 3
        assert counts["vendors"] == 2
        assert counts["kev"] == 1

        vendors = memory.vendors(min_records=2)
        assert [item.vendor for item in vendors] == ["acme"]
        assert vendors[0].records == 2
        assert vendors[0].kev == 1
        assert ("MD5", 2) in vendors[0].topics


def test_repeated_import_does_not_duplicate_edges(tmp_path):
    refs = [ref("CVE-2024-0001"), ref("CVE-2024-0002")]
    with Memory(tmp_path / "m.sqlite3") as memory:
        memory.remember_records(refs, created="2026-01-01T00:00:00Z")
        first = memory.vendors(min_records=2)[0].records
        memory.remember_records(refs, created="2026-02-01T00:00:00Z")
        assert memory.vendors(min_records=2)[0].records == first == 2


def test_vendor_filter_follows_open_findings(tmp_path):
    with Memory(tmp_path / "m.sqlite3") as memory:
        memory.remember_records([
            ref("CVE-2024-0001"), ref("CVE-2024-0002"),
            ref("CVE-2024-0003", vendor="other", topics=("tls1",)),
            ref("CVE-2024-0004", vendor="other", topics=("tls1",)),
        ], created="2026-01-01T00:00:00Z")
        memory.remember_scan("s1", "app.py", [finding("MD5")], created="2026-01-01T00:00:00Z")

        assert memory.open_topics() == ["MD5"]
        vendors = memory.vendors(min_records=2, topics=memory.open_topics())
        assert [item.vendor for item in vendors] == ["acme"]


def test_algorithm_maps_to_dataset_topic():
    assert topic_for("MD5", "source") == "md5"
    assert topic_for("SHA-1", "source") == "sha1"
    assert topic_for("TLS 1.0", "tls") == "tls1"
    assert topic_for("3DES", "source") == "des"
    assert topic_for("RSA-1024", "source") == "weak-key"
    assert topic_for("AES-256-GCM", "source") is None


def test_memory_cli_links_dataset_and_lists_vendors(tmp_path, capsys):
    header = ["cve", "published", "year", "category", "sector_reach", "severity", "cvss",
              "cwe", "kev", "epss", "epss_percentile", "poc", "msf", "nuclei", "sigma",
              "yara", "elastic", "msrc_exploited", "vendor", "product", "description", "url",
              "in_prev_report"]

    def row(cve, kev, description):
        values = dict.fromkeys(header, "0")
        values.update({"cve": cve, "published": "2024-01-02", "year": "2024",
                       "category": "financial", "sector_reach": "direct",
                       "severity": "HIGH", "cvss": "7.5", "cwe": "CWE-327", "kev": kev,
                       "vendor": "acme", "product": "gateway", "description": description,
                       "url": f"https://nvd.nist.gov/vuln/detail/{cve}"})
        return [values[name] for name in header]

    rows = [
        row("CVE-2024-0101", "0", "gateway hashes passwords with MD5"),
        row("CVE-2024-0102", "1", "gateway still accepts MD5 signatures"),
    ]
    data = tmp_path / "extracted" / "data"
    data.mkdir(parents=True)
    with (data / "bankfin-cve-2024-2026.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(header)
        writer.writerows(rows)

    code = main(["memory", "--workdir", str(tmp_path / "work"),
                 "--dataset", str(tmp_path / "extracted"), "--vendors", "--json"])
    assert code == 0
    report = json.loads(capsys.readouterr().out)
    assert report["linked"]["records"] == 2
    assert [item["vendor"].lower() for item in report["vendors"]] == ["acme"]
    assert report["vendors"][0]["records"] == 2


def test_memory_cli_narrows_vendors_to_target_topics(tmp_path, capsys):
    db = tmp_path / "work" / "memory.sqlite3"
    db.parent.mkdir()
    with Memory(db) as memory:
        memory.remember_records([
            ref("CVE-2024-0001"), ref("CVE-2024-0002"),
            ref("CVE-2024-0003", vendor="other", topics=("tls1",)),
            ref("CVE-2024-0004", vendor="other", topics=("tls1",)),
        ], created="2026-01-01T00:00:00Z")
        memory.remember_scan("s1", "app.py", [finding("TLS 1.0", surface="tls")],
                             created="2026-01-01T00:00:00Z")

    code = main(["memory", "--workdir", str(tmp_path / "work"), "--target", "app.py",
                 "--vendors", "--json"])
    assert code == 0
    report = json.loads(capsys.readouterr().out)
    assert [item["vendor"].lower() for item in report["vendors"]] == ["other"]
