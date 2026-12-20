import csv
import gzip
import json
import os

import pytest

from pqreadiness import deps, snapshot
from pqreadiness.cli import main
from pqreadiness.manifests import Dependency
from pqreadiness.models import ScanResult

COLUMNS = ["id", "title", "description", "vendor", "product", "cvss", "severity", "url", "date"]

RANGED = {
    "id": "CVE-2020-1111",
    "title": "OpenSSL before 1.1.1k uses a weak MD5 digest",
    "description": "OpenSSL before 1.1.1k allows an attacker to forge a signature. "
                   "The library is also used elsewhere.",
    "vendor": "openssl",
    "product": "openssl",
    "cvss": "7.5",
    "severity": "high",
    "url": "https://nvd.nist.gov/vuln/detail/CVE-2020-1111",
    "date": "2020-03-01",
}

UNRANGED = {
    "id": "CVE-2020-2222",
    "title": "OpenSSL uses MD5 somewhere",
    "description": "A weak digest is used but no version is stated.",
    "vendor": "openssl",
    "product": "openssl",
    "cvss": "5.0",
    "severity": "medium",
    "url": "",
    "date": "2020-04-01",
}


def make_dataset(root, rows):
    data = root / "data"
    data.mkdir(parents=True)
    with (data / "bankfin-cve-2020-2026.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=COLUMNS)
        writer.writeheader()
        writer.writerows(rows)
    return root


def test_build_keeps_only_records_that_state_a_range(tmp_path):
    dataset = make_dataset(tmp_path, [RANGED, UNRANGED])
    document = snapshot.build(dataset, generated="2026-12-04")
    assert document["count"] == 1
    record = document["records"][0]
    assert record["id"] == "CVE-2020-1111"
    assert "before 1.1.1k" in record["range"]
    assert "used elsewhere" not in record["range"]


def test_write_is_deterministic_and_reads_back(tmp_path):
    dataset = make_dataset(tmp_path, [RANGED])
    first = tmp_path / "one.json.gz"
    second = tmp_path / "two.json.gz"
    snapshot.write(dataset, first, generated="2026-12-04")
    snapshot.write(dataset, second, generated="2026-12-04")
    assert first.read_bytes() == second.read_bytes()
    with gzip.open(first, "rt", encoding="utf-8") as handle:
        assert "CVE-2020-1111" in handle.read()
    refs = snapshot.load(first)
    assert [ref.id for ref in refs] == ["CVE-2020-1111"]
    assert refs[0].product == "openssl"
    assert refs[0].score == 7.5


def test_shipped_snapshot_is_consistent():
    meta = snapshot.describe()
    assert meta["schema"] == snapshot.SCHEMA
    refs = snapshot.load()
    assert refs and meta["count"] == len(refs)
    assert [ref.id for ref in refs] == sorted(ref.id for ref in refs)
    for ref in refs:
        if ref.bounds:
            for bound in ref.bounds:
                assert bound, f"{ref.id} has an empty bound"
                assert set(bound) <= {"si", "se", "ei", "ee"}, f"{ref.id} has an unknown key"
            continue
        assert ref.description.strip(), f"{ref.id} has no range text"
        assert snapshot.versions.has_range(ref.description), f"{ref.id} has no readable range"


def test_full_nvd_extract_ships_with_bounds_and_kev():
    assert snapshot.available(snapshot.FULL)
    meta = snapshot.describe(snapshot.FULL)
    assert meta["schema"] == 2
    assert meta["count"] > 400_000
    assert meta["stats"]["with_bounds"] > 180_000
    assert meta["kev_catalog"] > 1_000


def test_bounds_from_another_ecosystem_do_not_match(tmp_path, monkeypatch):
    built = tmp_path / "snapshot.json.gz"
    record = {
        "id": "CVE-2024-0002", "title": "npm semver ReDoS", "vendor": "npmjs",
        "product": "semver", "severity": "high", "cvss": 7.5, "date": "2024-01-02",
        "url": "https://nvd.nist.gov/vuln/detail/CVE-2024-0002", "kev": False,
        "ranges": [{"ee": "7.5.2"}], "eco": "npm",
    }
    with gzip.open(built, "wt", encoding="utf-8") as handle:
        json.dump({"schema": 2, "count": 1, "records": [record]}, handle)
    monkeypatch.setattr(snapshot, "SNAPSHOT", built)
    cargo = ScanResult(scanned_files=1)
    cargo.dependencies = [Dependency("semver", "1.0.28", "cargo", "Cargo.toml", 3)]
    npm = ScanResult(scanned_files=1)
    npm.dependencies = [Dependency("semver", "1.0.28", "npm", "package.json", 3)]

    assert [f.ref_id for f in deps.collect(cargo).findings if f.source == "cve"] == []
    ids = [f.ref_id for f in deps.collect(npm).findings if f.source == "cve"]
    assert ids == ["CVE-2024-0002"]


def test_explicit_bounds_decide_inside_and_outside_the_span(tmp_path, monkeypatch):
    built = tmp_path / "snapshot.json.gz"
    document = {
        "schema": 2,
        "count": 1,
        "records": [{
            "id": "CVE-2024-0001", "title": "openssl bug", "vendor": "openssl",
            "product": "openssl", "severity": "high", "cvss": 9.8, "date": "2024-01-02",
            "url": "https://nvd.nist.gov/vuln/detail/CVE-2024-0001", "kev": True,
            "ranges": [{"si": "1.0.0", "ee": "1.1.1k"}],
        }],
    }
    with gzip.open(built, "wt", encoding="utf-8") as handle:
        json.dump(document, handle)
    monkeypatch.setattr(snapshot, "SNAPSHOT", built)
    monkeypatch.setattr(snapshot, "SNAPSHOT", built)
    monkeypatch.setattr(snapshot, "SNAPSHOT", built)
    inside = ScanResult(scanned_files=1)
    inside.dependencies = [Dependency("openssl", "1.1.1j", "pypi", "requirements.txt", 1)]
    fixed = ScanResult(scanned_files=1)
    fixed.dependencies = [Dependency("openssl", "1.1.1k", "pypi", "requirements.txt", 1)]
    before_start = ScanResult(scanned_files=1)
    before_start.dependencies = [Dependency("openssl", "0.9.8", "pypi", "requirements.txt", 1)]

    hit = deps.collect(inside)
    miss = deps.collect(fixed)
    early = deps.collect(before_start)

    assert [finding.ref_id for finding in hit.findings] == ["CVE-2024-0001"]
    assert hit.findings[0].kev is True
    assert miss.findings == []
    assert early.findings == []


def test_offline_snapshot_matches_a_vulnerable_version(tmp_path, monkeypatch):
    built = tmp_path / "snapshot.json.gz"
    snapshot.write(make_dataset(tmp_path / "ds", [RANGED]), built, generated="2026-12-04")
    monkeypatch.setattr(snapshot, "SNAPSHOT", built)
    result = ScanResult(scanned_files=1)
    result.dependencies = [Dependency("openssl", "1.1.1j", "pypi", "requirements.txt", 1)]

    check = deps.collect(result)

    assert check.checked and check.source == "snapshot"
    assert [finding.ref_id for finding in check.findings] == ["CVE-2020-1111"]
    assert check.findings[0].level == "error"
    assert check.findings[0].location == "requirements.txt"


def test_offline_snapshot_clears_a_fixed_version(tmp_path, monkeypatch):
    built = tmp_path / "snapshot.json.gz"
    snapshot.write(make_dataset(tmp_path / "ds", [RANGED]), built, generated="2026-12-04")
    monkeypatch.setattr(snapshot, "SNAPSHOT", built)
    result = ScanResult(scanned_files=1)
    result.dependencies = [Dependency("openssl", "1.1.1k", "pypi", "requirements.txt", 1)]

    check = deps.collect(result)

    assert check.checked and check.source == "snapshot"
    assert check.findings == []


def test_offline_check_can_be_switched_off(tmp_path, monkeypatch):
    built = tmp_path / "snapshot.json.gz"
    snapshot.write(make_dataset(tmp_path / "ds", [RANGED]), built, generated="2026-12-04")
    monkeypatch.setattr(snapshot, "SNAPSHOT", built)
    result = ScanResult(scanned_files=1)
    result.dependencies = [Dependency("openssl", "1.1.1j", "pypi", "requirements.txt", 1)]

    check = deps.collect(result, offline=False)

    assert not check.checked and check.findings == []


def test_cli_writes_the_snapshot(tmp_path):
    dataset = make_dataset(tmp_path / "ds", [RANGED])
    target = tmp_path / "out" / "cve-ranges.json.gz"

    assert main(["dataset", str(dataset), "--snapshot", str(target)]) == 0
    assert target.is_file()
    assert [ref.id for ref in snapshot.load(target)] == ["CVE-2020-1111"]


def test_cli_without_dataset_checks_versions_against_the_snapshot(tmp_path, monkeypatch):
    built = tmp_path / "snapshot.json.gz"
    snapshot.write(make_dataset(tmp_path / "ds", [RANGED]), built, generated="2026-12-04")
    monkeypatch.setattr(snapshot, "SNAPSHOT", built)
    project = tmp_path / "project"
    project.mkdir()
    (project / "requirements.txt").write_text("openssl==1.1.1j\n", encoding="utf-8")

    out = tmp_path / "out"
    assert main(["scan", str(project), "--out", str(out)]) == 0
    text = (out / "report.md").read_text(encoding="utf-8")
    assert "Уязвимых версий в манифестах: 1" in text
    assert "не провер" not in text
    sarif = (out / "sarif.json").read_text(encoding="utf-8")
    assert "PQ-DEP-CVE-2020-1111" in sarif


def test_cli_reports_the_snapshot_source(tmp_path, monkeypatch, capsys):
    built = tmp_path / "snapshot.json.gz"
    snapshot.write(make_dataset(tmp_path / "ds", [RANGED]), built, generated="2026-12-04")
    monkeypatch.setattr(snapshot, "SNAPSHOT", built)
    project = tmp_path / "project"
    project.mkdir()
    (project / "requirements.txt").write_text("openssl==1.1.1k\n", encoding="utf-8")

    assert main(["scan", str(project), "--out", str(tmp_path / "out")]) == 0
    assert "offline snapshot: 1 crypto CVE ranges" in capsys.readouterr().out


def test_generated_date_needs_only_the_head_of_the_file(tmp_path, monkeypatch):
    built = tmp_path / "snapshot.json.gz"
    snapshot.write(make_dataset(tmp_path / "ds", [RANGED]), built, generated="2026-12-04")

    def no_full_parse(path=None):
        raise AssertionError("the whole extract was parsed just to date the base")

    monkeypatch.setattr(snapshot, "_document", no_full_parse)
    assert snapshot.generated_date(built) == "2026-12-04"


def test_describe_is_parsed_once_per_file(tmp_path, monkeypatch):
    built = tmp_path / "snapshot.json.gz"
    snapshot.write(make_dataset(tmp_path / "ds", [RANGED]), built, generated="2026-12-04")
    calls = []
    real = snapshot._document

    def counted(path=None):
        calls.append(path)
        return real(path)

    monkeypatch.setattr(snapshot, "_document", counted)
    first = snapshot.describe(built)
    second = snapshot.describe(built)
    assert first == second and first["count"] == 1
    assert len(calls) == 1


def test_document_cache_keeps_one_version_per_path(tmp_path, monkeypatch):
    monkeypatch.setattr(snapshot, "_DOCUMENT_CACHE", {})
    path = tmp_path / "snapshot.json.gz"

    def write(records):
        with gzip.open(path, "wt", encoding="utf-8") as handle:
            json.dump({"count": len(records), "records": records}, handle)
        state = path.stat()
        path.touch()
        import os
        os.utime(path, ns=(state.st_atime_ns, state.st_mtime_ns + 1_000_000))

    write([{"id": "one"}])
    first = snapshot._document(path)
    write([{"id": "two"}, {"id": "three"}])
    second = snapshot._document(path)
    assert first != second
    assert len(snapshot._DOCUMENT_CACHE) == 1
    assert list(snapshot._DOCUMENT_CACHE) == [str(path)]
    assert snapshot._DOCUMENT_CACHE[str(path)][2] == second

    other = tmp_path / "other.json.gz"
    with gzip.open(other, "wt", encoding="utf-8") as handle:
        json.dump({"count": 0, "records": []}, handle)
    snapshot._document(other)
    assert len(snapshot._DOCUMENT_CACHE) == 2
