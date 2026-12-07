from __future__ import annotations

import importlib.util
import json
import zipfile
from pathlib import Path

import pytest

from pqreadiness import deps, ecosystems
from pqreadiness.manifests import Dependency
from pqreadiness.models import ScanResult

ROOT = Path(__file__).resolve().parent.parent


def _builder():
    spec = importlib.util.spec_from_file_location("fetch_osv", ROOT / "scripts" / "fetch_osv.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize("left,right,expected", [
    ("1.0.0", "1.0.0", 0),
    ("2.0", "2.0.0", 0),
    ("1.0.1", "1.0.0", 1),
    ("0.9.6", "0.9.10", -1),
    ("1.0.0-rc.1", "1.0.0", -1),
    ("1.0.0", "1.0.0-rc.1", 1),
    ("1.0a1", "1.0", -1),
    ("1.0.post1", "1.0", 1),
    ("0.17.12", "0.17.8", 1),
    ("v1.2.3", "1.2.3", 0),
    ("0.0.0-20210101000000-abcdef", "0.0.0-20190101000000-abcdef", 1),
])
def test_version_order(left, right, expected):
    assert ecosystems.compare(left, right) == expected
    assert ecosystems.compare(right, left) == -expected


@pytest.mark.parametrize("left,right,expected", [
    ("2.0.0-2", "2.0.0", -1),
    ("1.0.0-1", "1.0.0-2", -1),
    ("0.0.0-20240101120000-abc", "0.0.0", -1),
    ("1.0.dev1", "1.0a1", -1),
    ("1.0a1", "1.0b1", -1),
    ("1.0b1", "1.0rc1", -1),
    ("1.0rc1", "1.0", -1),
    ("1.0", "1.0.post1", -1),
])
def test_prerelease_naming_is_not_release_numbers(left, right, expected):
    """2.0.0-2 is a prerelease of 2.0.0, and .dev sorts below alpha."""
    assert ecosystems.compare(left, right) == expected
    assert ecosystems.compare(right, left) == -expected


def test_digit_prerelease_stays_inside_the_advisory_window():
    """A false negative here reports a vulnerable peer as safe."""
    window = (["introduced", "1.0.0"], ["fixed", "2.0.0"])
    assert ecosystems.inside(window, "2.0.0-2")


def test_osv_events_close_the_window():
    window = (["introduced", "0"], ["fixed", "1.2.0"])
    assert ecosystems.inside(window, "1.1.9")
    assert ecosystems.inside(window, "0.0.1")
    assert not ecosystems.inside(window, "1.2.0")

    last = (["introduced", "1.0"], ["last_affected", "1.4"])
    assert ecosystems.inside(last, "1.4")
    assert ecosystems.inside(last, "1.0")
    assert not ecosystems.inside(last, "1.4.1")

    capped = (["introduced", "1.0"], ["limit", "2.0"])
    assert ecosystems.inside(capped, "1.9")
    assert not ecosystems.inside(capped, "2.0")


def test_advisory_answers_with_fix_version():
    advisory = ecosystems.Advisory(
        id="GHSA-test", summary="", severity="high", cvss=7.5, url="", published="",
        ranges=((["introduced", "0"], ["fixed", "0.9.10"]),
                (["introduced", "1.0"], ["fixed", "1.4.0"])),
        versions=(),
    )
    assert advisory.applies_to("0.9.6")
    assert advisory.applies_to("1.3.0")
    assert not advisory.applies_to("1.4.0")
    assert advisory.fix_for("0.9.6") == "0.9.10"
    assert advisory.fix_for("1.3.0") == "1.4.0"


def test_pypi_names_compare_pep503_way():
    assert ecosystems.normalize("Zope.Interface", "pip") == "zope-interface"
    assert ecosystems.normalize("Django", "pip") == ecosystems.normalize("django", "pip")
    assert ecosystems.normalize("GoLang.org/X/Crypto", "golang") == "golang.org/x/crypto"


def test_shipped_base_flags_an_old_crate():
    """The shipped OSV slice answers a real question, not a placeholder."""
    old = ecosystems.findings([Dependency("rsa", "0.9.6", "cargo", "Cargo.toml", 3)])
    ids = {advisory.id for _dep, advisory in old}
    aliases = {alias for _dep, advisory in old for alias in advisory.aliases}
    assert "CVE-2023-49092" in ids
    assert "GHSA-9c48-w39g-hm26" in aliases
    assert all(advisory.fix_for("0.9.6") for _dep, advisory in old)
    assert not ecosystems.findings([Dependency("rsa", "0.10.0", "cargo", "Cargo.toml", 3)])


def test_cve_and_osv_bases_merge_into_one_check():
    result = ScanResult()
    result.dependencies = [Dependency("rsa", "0.9.6", "cargo", "Cargo.toml", 3)]
    check = deps.collect(result)
    assert check.checked
    assert check.source == "snapshot+osv"
    assert check.base["crates.io"]["count"] > 0
    finding = check.findings[0]
    assert finding.ref_id.startswith(("GHSA-", "CVE-", "RUSTSEC-"))
    assert finding.fixed
    assert finding.url.startswith("https://osv.dev/vulnerability/")


def test_unpackaged_ecosystem_is_not_claimed_as_checked():
    result = ScanResult()
    result.dependencies = [Dependency("openssl", "1.1.1j", "pypi", "requirements.txt", 1)]
    check = deps.collect(result, offline=False)
    assert not check.checked
    assert check.findings == []


def _archive(path: Path, record: dict) -> Path:
    with zipfile.ZipFile(path, "w") as bundle:
        bundle.writestr(f"{record['id']}.json", json.dumps(record))
    return path


def test_builder_flattens_ranges_and_reads_cvss(tmp_path):
    builder = _builder()
    record = {
        "id": "GHSA-test-0000-0000",
        "summary": "Django issue",
        "aliases": ["CVE-2020-0001"],
        "severity": [{"type": "CVSS_V3",
                      "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
        "affected": [{
            "package": {"ecosystem": "PyPI", "name": "Django"},
            "ranges": [{"type": "ECOSYSTEM",
                        "events": [{"introduced": "1.0"}, {"fixed": "1.5"}]}],
            "versions": [],
        }],
    }
    document = builder.build("PyPI", _archive(tmp_path / "PyPI.zip", record))
    advisory = document["packages"]["django"][0]
    assert advisory["ranges"] == [[["introduced", "1.0"], ["fixed", "1.5"]]]
    assert advisory["cvss"] == 9.8
    assert advisory["severity"] == "critical"


def test_builder_drops_withdrawn_and_informational(tmp_path):
    builder = _builder()
    withdrawn = {"id": "GHSA-a", "withdrawn": "2024-01-01T00:00:00Z",
                 "affected": [{"package": {"ecosystem": "PyPI", "name": "x"},
                               "ranges": [{"events": [{"introduced": "0"}]}]}]}
    informational = {"id": "GHSA-b", "affected": [{
        "package": {"ecosystem": "PyPI", "name": "x"},
        "database_specific": {"informational": "unmaintained"},
        "ranges": [{"events": [{"introduced": "0"}]}]}]}
    live = {"id": "GHSA-c", "affected": [{
        "package": {"ecosystem": "PyPI", "name": "x"},
        "ranges": [{"events": [{"introduced": "0"}, {"fixed": "2.0"}]}]}]}
    path = tmp_path / "PyPI.zip"
    with zipfile.ZipFile(path, "w") as bundle:
        for record in (withdrawn, informational, live):
            bundle.writestr(f"{record['id']}.json", json.dumps(record))
    document = builder.build("PyPI", path)
    assert [item["id"] for item in document["packages"]["x"]] == ["GHSA-c"]


def test_builder_merges_the_same_issue_under_two_ids():
    builder = _builder()
    items = [
        {"id": "GHSA-1", "aliases": ["CVE-2021-1"], "cvss": None, "ranges": [], "summary": ""},
        {"id": "PYSEC-1", "aliases": ["CVE-2021-1"], "cvss": 7.5, "ranges": [["x"]], "summary": ""},
    ]
    merged = builder.merge_aliases(items)
    assert len(merged) == 1
    assert merged[0]["id"] == "CVE-2021-1"
    assert set(merged[0]["aliases"]) == {"GHSA-1", "PYSEC-1"}


def test_describe_base_names_the_slice_behind_a_zero():
    from pqreadiness.deps import DependencyCheck, describe_base

    check = DependencyCheck(
        checked=True, source="snapshot+osv",
        base={"crates.io": {"count": 120}, "PyPI": {"count": 80}},
    )
    text = describe_base(check)
    assert "снимок CVE" in text
    assert "OSV, срез" in text
    assert "2 экосистем, 200 записей" in text
    assert describe_base(None) == ""
    assert describe_base(DependencyCheck(checked=False)) == ""


def test_a_floor_dependency_is_still_checked_and_labelled():
    """Документированное поведение: >= сверяется как нижняя граница, с пометкой ≥."""
    floor = Dependency("rsa", "0.9.6", "cargo", "Cargo.toml", 3, exact=False)
    found = ecosystems.findings([floor])
    assert found, "нижняя граница тоже сверяется с базой"
    assert floor.label == "rsa ≥ 0.9.6"
    assert floor.exact is False and floor.label.startswith("rsa ≥ ")
