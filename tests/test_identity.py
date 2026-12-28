from __future__ import annotations

from pqreadiness.canonical import canonical_scan
from pqreadiness.detect.source import scan_path
from pqreadiness.identity import finding_id
from pqreadiness.score import score

GO = 'package main\n\nimport "crypto/md5"\n\nvar h = md5.New()\n'


def _ids(target):
    return sorted(asset.id for asset in scan_path(str(target)).assets)


def test_id_does_not_change_when_a_line_is_added_above(tmp_path):
    first = tmp_path / "one"
    first.mkdir()
    (first / "server.go").write_text(GO, encoding="utf-8")
    second = tmp_path / "two"
    second.mkdir()
    (second / "server.go").write_text(
        "// a note added later\n// and a second note\n" + GO, encoding="utf-8")
    before = _ids(first)
    after = _ids(second)
    assert before and before == after


def test_id_does_not_depend_on_walk_order(tmp_path):
    target = tmp_path / "app"
    target.mkdir()
    (target / "a.go").write_text(GO, encoding="utf-8")
    (target / "b.go").write_text(GO.replace("md5", "sha1").replace(
        'crypto/md5', 'crypto/sha1'), encoding="utf-8")
    first = _ids(target)
    again = _ids(target)
    assert first == again
    assert len(set(first)) == len(first)


def test_two_different_algorithms_differ_and_two_identical_sites_are_kept_apart(tmp_path):
    same = finding_id(surface="source", location="x.go", algorithm="MD5",
                      evidence="md5.New()")
    other = finding_id(surface="source", location="x.go", algorithm="SHA-1",
                       evidence="md5.New()")
    assert same != other
    assert same == finding_id(surface="source", location="x.go", algorithm="MD5",
                              evidence="999: md5.New()")

    target = tmp_path / "dup"
    target.mkdir()
    (target / "main.go").write_text(
        'package main\n\nimport "crypto/md5"\n\n'
        'func a() { _ = md5.New() }\n\nfunc b() { _ = md5.New() }\n', encoding="utf-8")
    result = scan_path(str(target))
    report = score(result, [])
    scan = canonical_scan(result, report, target=str(target))
    ids = [finding["id"] for finding in scan["findings"] if finding["algorithm"] == "MD5"]
    assert len(ids) == len(set(ids))


def test_sarif_and_canonical_carry_the_same_finding_id(tmp_path):
    from pqreadiness.sarif import build_sarif

    target = tmp_path / "app"
    target.mkdir()
    (target / "main.go").write_text(GO, encoding="utf-8")
    result = scan_path(str(target))
    report = score(result, [])
    sarif = build_sarif(result, target=str(target))
    scan = canonical_scan(result, report, target=str(target))
    sarif_ids = {item["partialFingerprints"]["pqreadinessFinding"]
                 for item in sarif["runs"][0]["results"]}
    assert sarif_ids == {finding["id"] for finding in scan["findings"]}


DUPLICATE_SITES = (
    'package main\n\nimport "crypto/md5"\n\n'
    'func a() {\n\t_ = md5.New()\n}\n\n'
    'func b() {\n\t_ = md5.New()\n}\n')


def test_identical_sites_carry_one_id_per_finding_in_every_format(tmp_path):
    """The second identical call site is ``<id>-2`` everywhere, not only in scan.json.

    The suffix used to be written to the outer scan.json key only: the nested
    §2.2 record and SARIF kept the bare fingerprint, so SARIF had two results
    with one ``partialFingerprints`` value (GitHub merges such alerts) and the
    nested ``finding.id`` no longer matched the entry it belongs to.
    """
    from pqreadiness.sarif import build_sarif
    from pqreadiness.vex import build_vex

    target = tmp_path / "dup"
    target.mkdir()
    (target / "main.go").write_text(DUPLICATE_SITES, encoding="utf-8")
    result = scan_path(str(target))
    scan = canonical_scan(result, score(result, []), target=str(target))
    sarif = build_sarif(result, target=str(target))
    vex = build_vex(scan)

    findings = scan["findings"]
    second = [f for f in findings if f.get("duplicate_of")]
    assert len(second) == 1, "the two md5.New() sites share one fingerprint"
    base = second[0]["duplicate_of"]
    assert second[0]["id"] == f"{base}-2"
    pair = [f for f in findings if f["id"] == base or f.get("duplicate_of") == base]
    assert len(pair) == 2
    assert [f["finding"]["id"] for f in pair] == [f["id"] for f in pair]

    all_ids = [f["id"] for f in findings]
    assert len(set(all_ids)) == len(all_ids)
    results = sarif["runs"][0]["results"]
    assert len(results) == len(all_ids)
    fingerprints = [r["partialFingerprints"]["pqreadinessFinding"] for r in results]
    properties = [r["properties"]["finding_id"] for r in results]
    assert len(set(fingerprints)) == len(fingerprints)
    assert sorted(fingerprints) == sorted(properties) == sorted(all_ids)
    assert sorted(s["vulnerability"]["@id"] for s in vex["statements"]) == sorted(all_ids)


def test_identical_sites_keep_their_ids_across_rescans(tmp_path):
    target = tmp_path / "dup"
    target.mkdir()
    (target / "main.go").write_text(DUPLICATE_SITES, encoding="utf-8")

    def ids():
        result = scan_path(str(target))
        scan = canonical_scan(result, score(result, []), target=str(target))
        return [(f["id"], f["finding"]["id"]) for f in scan["findings"]]

    assert ids() == ids()


def test_sarif_carries_findings_without_a_legacy_asset(tmp_path):
    from pqreadiness.finding import from_xmodule
    from pqreadiness.sarif import build_sarif

    target = tmp_path / "app"
    target.mkdir()
    (target / "main.go").write_text(GO, encoding="utf-8")
    result = scan_path(str(target))
    extra = from_xmodule({
        "sink": {"file": "flow.go", "line": 12},
        "reason": "key flows into cipher",
        "status": "confirmed",
    })
    result.add_finding(extra)
    assert any(record.legacy_asset is None for record in result.findings)
    report = score(result, [])
    sarif = build_sarif(result, target=str(target))
    scan = canonical_scan(result, report, target=str(target))
    sarif_ids = {item["partialFingerprints"]["pqreadinessFinding"]
                 for item in sarif["runs"][0]["results"]}
    scan_ids = {finding["id"] for finding in scan["findings"]}
    assert extra.id in scan_ids
    assert sarif_ids == scan_ids


def test_unique_ids_numbers_repeats_in_order():
    from pqreadiness.identity import unique_ids

    assert unique_ids(["PQ-a", "PQ-b", "PQ-a", "PQ-a"]) == [
        "PQ-a", "PQ-b", "PQ-a-2", "PQ-a-3"]
    assert unique_ids([]) == []
