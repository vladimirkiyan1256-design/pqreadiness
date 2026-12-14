import json
from pathlib import Path

import pytest

from pqreadiness import changes, registry
from pqreadiness.cli import main
from pqreadiness.models import CryptoAsset, ScanResult
from pqreadiness.score import ScoreReport

LEGACY = """
import hashlib

def digest(data):
    return hashlib.md5(data).hexdigest()
"""

TWO_DIGESTS = LEGACY + """

def cache(data):
    return hashlib.md5(data).hexdigest()
"""


def asset(label: str, location: str = "a.py", line: int = 3) -> CryptoAsset:
    info = registry.lookup(label)
    return CryptoAsset(info, "source", location, line=line, evidence="x")


def result(*assets) -> ScanResult:
    scanned = ScanResult()
    for item in assets:
        scanned.add(item)
    return scanned


def score(grade: str = "D", score_value: float = 40.3) -> ScoreReport:
    return ScoreReport(score=score_value, grade=grade, pq_score=78.0, pq_grade="B")


def project(tmp_path: Path, body: str) -> Path:
    root = tmp_path / "project"
    root.mkdir()
    (root / "app.py").write_text(body, encoding="utf-8")
    return root


def test_snapshot_roundtrip(tmp_path):
    snap = changes.build(result(asset("MD5")), score(), created="2026-12-11 10:00 UTC",
                         target="app")
    path = snap.write(tmp_path / changes.SNAPSHOT_NAME)
    loaded = changes.load(tmp_path)
    assert loaded.to_json() == snap.to_json()
    assert changes.load(path).findings == snap.findings


def test_bad_snapshot_version_rejected(tmp_path):
    (tmp_path / changes.SNAPSHOT_NAME).write_text(json.dumps({"version": 99}))
    with pytest.raises(ValueError):
        changes.load(tmp_path)


def test_identical_scans_have_no_changes():
    first = changes.build(result(asset("MD5")), score())
    second = changes.build(result(asset("MD5")), score())
    diff = changes.compare(first, second)
    assert diff.empty
    assert not diff.grade_moved


def test_second_occurrence_of_the_same_algorithm_is_new():
    before = changes.build(result(asset("MD5", line=3)), score())
    after = changes.build(result(asset("MD5", line=3), asset("MD5", line=9)), score())
    diff = changes.compare(before, after)
    assert len(diff.new) == 1
    assert diff.new[0]["line"] == 9
    assert not diff.fixed
    assert diff.worst_new == "critical"


def test_moved_line_is_not_a_new_finding():
    before = changes.build(result(asset("MD5", line=3)), score())
    after = changes.build(result(asset("MD5", line=41)), score())
    assert changes.compare(before, after).empty


def test_gone_finding_is_reported_as_fixed():
    before = changes.build(result(asset("MD5"), asset("SHA-1")), score())
    after = changes.build(result(asset("SHA-1")), score())
    diff = changes.compare(before, after)
    assert [item["algorithm"] for item in diff.fixed] == ["MD5"]
    assert not diff.new


def test_grade_move_is_reported_even_without_new_findings():
    before = changes.build(result(asset("MD5")), score("D", 40.3))
    after = changes.build(result(asset("MD5")), score("F", 29.3))
    diff = changes.compare(before, after)
    assert diff.empty and diff.grade_moved


def test_dependency_fix_with_new_version_counts_as_new():
    class Dep:
        ref_id = "CVE-2024-0001"
        dependency = "cryptography"
        version = "43.0.1"
        severity = "high"
        cvss = 7.5
        kev = False
        location = "requirements.txt"

    before = changes.build(result(), score(), [Dep()])
    Dep.version = "44.0.0"
    after = changes.build(result(), score(), [Dep()])
    diff = changes.compare(before, after)
    assert len(diff.new_dependencies) == 1
    assert len(diff.fixed_dependencies) == 1


def test_changes_section_in_report(tmp_path):
    before = changes.build(result(asset("MD5")), score(), created="2026-12-10 09:00 UTC")
    after = changes.build(result(asset("MD5", line=3), asset("MD5", line=9)), score("F", 29.3),
                          created="2026-12-11 09:00 UTC")
    diff = changes.compare(before, after)
    root = project(tmp_path, LEGACY)
    code = main(["scan", str(root), "--out", str(tmp_path / "out")])
    assert code == 0
    (root / "app.py").write_text(TWO_DIGESTS, encoding="utf-8")
    code = main(["scan", str(root), "--out", str(tmp_path / "second"),
                 "--compare", str(tmp_path / "out")])
    assert code == 0
    markdown = (tmp_path / "second" / "report.md").read_text(encoding="utf-8")
    assert "Изменения с прошлого скана" in markdown
    assert "Новые находки: 1" in markdown

    from pqreadiness.report import to_html, to_markdown
    scanned = result(asset("MD5", line=3), asset("MD5", line=9))
    md = to_markdown(scanned, score("F", 29.3), target="demo", changes=diff)
    assert "Новые находки: 1" in md
    assert "критично 1" in md
    page = to_html(scanned, score("F", 29.3), target="demo", changes=diff)
    assert "<h2>Изменения с прошлого скана</h2>" in page
    assert "<strong>Новые находки: 1</strong>" in page
    assert "a.py:9" in page


def test_cli_compare_writes_snapshot_and_passes_when_nothing_changed(tmp_path):
    root = project(tmp_path, LEGACY)
    first = tmp_path / "first"
    second = tmp_path / "second"
    assert main(["scan", str(root), "--out", str(first)]) == 0
    assert (first / changes.SNAPSHOT_NAME).exists()
    assert main(["scan", str(root), "--out", str(second), "--compare", str(first),
                 "--fail-on-new", "critical"]) == 0
    summary = json.loads((first / changes.SNAPSHOT_NAME).read_text())
    assert summary["grade"]


def test_cli_fail_on_new_stops_the_build(tmp_path):
    root = project(tmp_path, LEGACY)
    first = tmp_path / "first"
    assert main(["scan", str(root), "--out", str(first)]) == 0
    (root / "app.py").write_text(TWO_DIGESTS, encoding="utf-8")
    code = main(["scan", str(root), "--out", str(tmp_path / "second"),
                 "--compare", str(first), "--fail-on-new", "critical"])
    assert code == 1


def test_cli_fail_on_new_ignores_informational_findings(tmp_path, capsys):
    root = project(tmp_path, LEGACY)
    first = tmp_path / "first"
    assert main(["scan", str(root), "--out", str(first)]) == 0
    (root / "app.py").write_text(
        LEGACY + """

def cache(data):
    return hashlib.sha1(data, usedforsecurity=False).hexdigest()
""", encoding="utf-8")
    code = main(["scan", str(root), "--out", str(tmp_path / "second"),
                 "--compare", str(first), "--fail-on-new", "critical"])
    assert code == 0
    assert "Traceback" not in capsys.readouterr().err


def test_cli_fail_on_new_needs_compare(tmp_path, capsys):
    root = project(tmp_path, LEGACY)
    code = main(["scan", str(root), "--out", str(tmp_path / "out"), "--fail-on-new", "high"])
    assert code == 2
    assert "--fail-on-new needs --compare" in capsys.readouterr().err


def test_cli_compare_rejects_a_broken_snapshot(tmp_path, capsys):
    root = project(tmp_path, LEGACY)
    broken = tmp_path / "broken"
    broken.mkdir()
    (broken / changes.SNAPSHOT_NAME).write_text("{not json")
    code = main(["scan", str(root), "--out", str(tmp_path / "out"), "--compare", str(broken)])
    assert code == 2
    assert "error: snapshot" in capsys.readouterr().err
