from __future__ import annotations

from pqreadiness.deps import VersionFinding
from pqreadiness.models import ScanResult
from pqreadiness.report import _summary_lines
from pqreadiness.sarif import build_sarif, sarif_has_errors
from pqreadiness.score import score


def finding(**overrides):
    values = dict(ref_id="CVE-2023-38325", dependency="cryptography", version="3.3.2",
                  ecosystem="pip", location="requirements.txt", line=1, severity="high",
                  cvss=7.5, kev=False, title="cryptography before 41.0.2 mishandles certs",
                  url="https://nvd.nist.gov/vuln/detail/CVE-2023-38325", exact=True)
    values.update(overrides)
    return VersionFinding(**values)


def test_sarif_rule_per_cve_with_location_and_severity():
    sarif = build_sarif(ScanResult(), target=".", dependency_findings=[finding()])
    run = sarif["runs"][0]
    result = run["results"][0]

    assert result["ruleId"] == "PQ-DEP-CVE-2023-38325"
    assert result["level"] == "error"
    assert result["locations"][0]["physicalLocation"] == {
        "artifactLocation": {"uri": "requirements.txt"}, "region": {"startLine": 1}}
    assert "7.5" in result["message"]["text"]
    assert result["properties"]["security-severity"] == "7.5"
    assert run["tool"]["driver"]["rules"][0]["name"] == "CVE-2023-38325"


def test_sarif_without_dependencies_is_unchanged():
    sarif = build_sarif(ScanResult(), target=".")
    assert sarif["runs"][0]["results"] == []


def test_dependency_findings_raise_the_gate():
    clean = score(ScanResult())
    dirty = score(ScanResult(), [finding()])

    assert dirty.score < clean.score
    assert dirty.dependency_total == 1
    assert dirty.dependency_penalties > 0


def test_repeated_cve_for_two_manifests_counts_once():
    report = score(ScanResult(), [finding(), finding(location="pyproject.toml")])

    assert report.dependency_total == 1


def test_kev_cve_caps_the_grade():
    report = score(ScanResult(), [finding(severity="critical", cvss=9.8, kev=True)])

    assert report.grade in ("D", "E", "F")
    assert report.dependency_kev == 1


def test_manifest_versions_without_dataset_are_reported_as_unchecked():
    result = ScanResult()
    result.dependencies = ["cryptography 3.3.2", "requests 2.25.1"]
    lines = _summary_lines(result, score(result))

    skipped = [line for line in lines if "не сверены" in line]
    assert skipped, lines
    assert "2" in skipped[0]


def test_manifest_versions_with_dataset_are_not_called_unchecked():
    result = ScanResult()
    result.dependencies = ["cryptography 3.3.2"]
    lines = _summary_lines(result, score(result, [], dependencies_checked=True))

    assert not [line for line in lines if "не сверены" in line]


def test_dev_findings_stay_in_the_report_and_are_marked():
    report = score(ScanResult(), [finding(scope="dev")])

    assert report.dependency_total == 1
    assert report.dependency_dev == 1
    summary = _summary_lines(ScanResult(), report)
    assert any("dev-зависимостей 1" in line for line in summary), summary


def test_sarif_and_cbom_carry_the_scope():
    sarif = build_sarif(ScanResult(), target=".", dependency_findings=[finding(scope="dev")])
    assert sarif["runs"][0]["results"][0]["properties"]["scope"] == "dev"
