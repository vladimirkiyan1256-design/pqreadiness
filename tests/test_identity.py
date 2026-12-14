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
