import csv
from pathlib import Path

import pytest

from pqreadiness import registry
from pqreadiness.bankdata import BankDataset
from pqreadiness.cli import write_outputs
from pqreadiness.models import CryptoAsset, ScanResult
from pqreadiness.report import to_html, to_markdown
from pqreadiness.score import score

CVE_HEADER = ["cve", "published", "year", "category", "sector_reach", "severity", "cvss",
              "cwe", "kev", "epss", "epss_percentile", "poc", "msf", "nuclei", "sigma",
              "yara", "elastic", "msrc_exploited", "vendor", "product", "description", "url",
              "in_prev_report"]


def row(cve, severity, cvss, cwe, kev, vendor, product, description):
    return [cve, "2024-01-02", "2024", "financial", "direct", severity, cvss, cwe, kev,
            "0", "0", "0", "0", "0", "0", "0", "0", "0", vendor, product, description,
            f"https://nvd.nist.gov/vuln/detail/{cve}", "0"]


def write_csv(path: Path, header: list, rows: list) -> None:
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(header)
        writer.writerows(rows)


@pytest.fixture
def dataset_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("PQREADINESS_CACHE", str(tmp_path / "cache"))
    data = tmp_path / "extracted" / "data"
    data.mkdir(parents=True)
    write_csv(data / "bankfin-cve-2024-2026.csv", CVE_HEADER, [
        row("CVE-2024-0001", "HIGH", "7.5", "CWE-327", "1", "acme", "legacy-gateway",
            "Legacy gateway hashes customer passwords with MD5"),
        row("CVE-2024-0002", "MEDIUM", "5.9", "CWE-326", "0", "acme", "bank-core",
            "Bank core uses RSA with a 1024 bit key for session keys"),
        row("CVE-2024-0003", "MEDIUM", "4.3", "CWE-79", "0", "acme", "portal",
            "Cross-site scripting in the customer portal"),
    ])
    return tmp_path / "extracted"


def asset(key, line=1, evidence="x", location="app.py", **parameter):
    if parameter:
        info = registry.parameterized(key, parameter["bits"], parameter["label"])
    else:
        info = registry.lookup(key)
    return CryptoAsset(info, "source", location, line, evidence)


def test_md5_finding_links_to_md5_cve(dataset_dir):
    dataset = BankDataset.open(dataset_dir)
    ctx = dataset.context(asset("md5"))
    assert ctx.topic == "md5"
    assert ctx.label == "MD5"
    assert ctx.total == 1 and ctx.kev == 1
    assert ctx.refs[0].id == "CVE-2024-0001"
    assert ctx.refs[0].vendor == "acme"


def test_unrelated_weaknesses_are_not_indexed(dataset_dir):
    dataset = BankDataset.open(dataset_dir)
    assert all(ref.id != "CVE-2024-0003" for ref in dataset.refs)


def test_weak_rsa_key_maps_to_key_strength_cve(dataset_dir):
    dataset = BankDataset.open(dataset_dir)
    weak = dataset.context(asset("rsa", bits=1024, label="RSA-1024"))
    assert weak.topic == "weak-key"
    assert weak.refs[0].id == "CVE-2024-0002"
    assert dataset.context(asset("rsa", bits=2048, label="RSA-2048")) is None


def test_good_algorithms_get_no_context(dataset_dir):
    dataset = BankDataset.open(dataset_dir)
    assert dataset.context(asset("aes-256")) is None


def test_second_open_uses_cache(dataset_dir):
    first = BankDataset.open(dataset_dir)
    files = list((dataset_dir.parent / "cache" / "pqreadiness").glob("bankdata-*.json"))
    assert files, "index was not cached"
    second = BankDataset.open(dataset_dir)
    assert [ref.id for ref in second.refs] == [ref.id for ref in first.refs]
    assert second.context(asset("md5")).refs[0].id == "CVE-2024-0001"


def test_report_gets_external_section_only_with_dataset(dataset_dir):
    scan = ScanResult(scanned_files=1)
    scan.add(asset("md5", line=8, evidence="hashlib.md5(data)"))
    dataset = BankDataset.open(dataset_dir)
    context = dataset.contexts([asset("md5", line=8)])
    with_context = to_markdown(scan, score(scan), target="demo", context=context)
    without = to_markdown(scan, score(scan), target="demo")
    assert "## Внешний контекст: банковский датасет" in with_context
    assert "CVE-2024-0001" in with_context
    assert "Внешний контекст" not in without
    page = to_html(scan, score(scan), target="demo", context=context)
    assert "CVE-2024-0001" in page


def test_cli_writes_context_with_dataset(dataset_dir, tmp_path):
    scan = ScanResult(scanned_files=1)
    scan.add(asset("md5", line=8, evidence="hashlib.md5(data)"))
    written = write_outputs(scan, tmp_path / "out", "demo", dataset=str(dataset_dir))
    text = written["report.md"].read_text(encoding="utf-8")
    assert "CVE-2024-0001" in text


SQLITE_COLUMNS = ["record_type", "id", "date", "date_iso", "year", "category",
                  "sector_reach", "title", "vendor", "product", "score", "severity",
                  "url", "in_prev_report", "description"]


def write_db(path: Path, rows: list) -> None:
    import sqlite3

    con = sqlite3.connect(path)
    con.execute(f"create table records ({', '.join(SQLITE_COLUMNS)})")
    con.executemany(f"insert into records values ({', '.join('?' * len(SQLITE_COLUMNS))})",
                    rows)
    con.commit()
    con.close()


def db_row(record_type, rid, title, description, severity="high", score="7.5"):
    return [record_type, rid, "2025-06-01", "2025-06-01", "2025", "financial", "direct",
            title, "acme", "gateway", score, severity,
            f"https://example.test/{rid}", "0", description]


@pytest.fixture
def sqlite_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("PQREADINESS_CACHE", str(tmp_path / "cache"))
    data = tmp_path / "extracted" / "data"
    data.mkdir(parents=True)
    write_db(data / "bankfin.db", [
        db_row("cve", "CVE-2025-1000", "SHA-1 signature check bypassed",
               "Gateway accepts forged signatures because it verifies them with SHA-1"),
        db_row("msrc_cve", "CVE-2025-1001", "RSA padding issue in TLS stack",
               "TLS stack signs with a 1024-bit RSA key without constant-time checks"),
        db_row("otx", "OTX:FileHash-MD5:aa11", "Banking trojan sample",
               "MD5 aa11bb22cc33dd44ee55ff6677889900 shipped with the loader"),
        db_row("cve", "CVE-2025-1002", "Stored XSS in the portal",
               "Attacker-controlled markup is rendered without escaping"),
    ])
    return tmp_path / "extracted"


def test_sqlite_layer_is_read(sqlite_dir):
    dataset = BankDataset.open(sqlite_dir)
    ids = {ref.id for ref in dataset.refs}
    assert "CVE-2025-1000" in ids
    assert "CVE-2025-1001" in ids
    assert "CVE-2025-1002" not in ids
    assert dataset.files == ["bankfin.db"]
    ctx = dataset.context(asset("sha1"))
    assert ctx.refs[0].id == "CVE-2025-1000"


def test_hash_tags_do_not_make_an_ioc_record_relevant(sqlite_dir):
    dataset = BankDataset.open(sqlite_dir)
    assert all(ref.kind != "otx" for ref in dataset.refs)


def test_sqlite_and_csv_layers_merge(tmp_path, monkeypatch):
    monkeypatch.setenv("PQREADINESS_CACHE", str(tmp_path / "cache"))
    data = tmp_path / "extracted" / "data"
    data.mkdir(parents=True)
    write_db(data / "bankfin.db", [
        db_row("cve", "CVE-2025-1000", "SHA-1 signature check bypassed",
               "Gateway verifies forged signatures with SHA-1"),
    ])
    write_csv(data / "bankfin-kev-2025.csv", ["id", "title", "url"], [
        ["CVE-2025-1001", "MD5 in the legacy payment gateway", "https://example.test/k"],
    ])
    dataset = BankDataset.open(tmp_path / "extracted")
    assert {ref.id for ref in dataset.refs} == {"CVE-2025-1000", "CVE-2025-1001"}


def test_version_context_matches_only_stated_ranges(dataset_dir):
    from pqreadiness.manifests import Dependency

    write_csv(dataset_dir / "data" / "bankfin-cve-2016.csv", CVE_HEADER, [
        row("CVE-2016-0001", "HIGH", "7.5", "", "0", "openssl", "openssl",
            "OpenSSL before 1.1.0f mishandles a malformed certificate"),
        row("CVE-2016-0002", "HIGH", "7.5", "", "0", "openssl", "openssl",
            "OpenSSL allows remote attackers to reuse sessions"),
    ])
    dataset = BankDataset.open(dataset_dir)

    old = Dependency("openssl", "1.0.2", "pip", "requirements.txt", 3)
    new = Dependency("openssl", "1.1.1", "pip", "requirements.txt", 3)

    old_ctx = dataset.version_contexts([old])
    assert [ctx.label for ctx in old_ctx] == ["openssl 1.0.2"]
    assert [ref.id for ref in old_ctx[0].refs] == ["CVE-2016-0001"]
    assert old_ctx[0].places == ["requirements.txt:3"]

    assert dataset.version_contexts([new]) == []


def test_version_context_skips_unknown_products(dataset_dir):
    from pqreadiness.manifests import Dependency

    dataset = BankDataset.open(dataset_dir)
    assert dataset.version_contexts([Dependency("totally-unrelated", "1.0", "npm", "package.json")]) == []


def test_cargo_binding_is_not_the_c_library(dataset_dir):
    from pqreadiness.manifests import Dependency

    write_csv(dataset_dir / "data" / "bankfin-cve-2016.csv", CVE_HEADER, [
        row("CVE-2016-0001", "HIGH", "7.5", "", "0", "openssl", "openssl",
            "OpenSSL before 1.1.0f mishandles a malformed certificate"),
    ])
    dataset = BankDataset.open(dataset_dir)

    binding = Dependency("openssl", "0.10.82", "cargo", "Cargo.lock", 12)
    assert dataset.version_contexts([binding]) == []

    library = Dependency("openssl", "1.0.2", "native", "system", None)
    assert [ctx.label for ctx in dataset.version_contexts([library])] == ["openssl 1.0.2"]
