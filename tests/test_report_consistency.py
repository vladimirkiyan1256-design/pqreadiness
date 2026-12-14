from __future__ import annotations

import json
import re

from pqreadiness import cli

SUMMARY = re.compile(r"Найдено активов: (\d+) \(критично (\d+), высоких (\d+)")
PQ = re.compile(r"Квантово-уязвимых: (\d+); устаревших: (\d+)")


def _run(tmp_path):
    out = tmp_path / "out"
    code = cli.main(["scan", "examples/legacy-go", "--out", str(out)])
    assert code == 0
    return out


def test_every_format_reports_the_same_counters(tmp_path):
    out = _run(tmp_path)
    scan = json.loads((out / "scan.json").read_text(encoding="utf-8"))
    sarif = json.loads((out / "sarif.json").read_text(encoding="utf-8"))
    cbom = json.loads((out / "cbom.json").read_text(encoding="utf-8"))
    markdown = (out / "report.md").read_text(encoding="utf-8")
    page = (out / "report.html").read_text(encoding="utf-8")

    summary = scan["summary"]
    findings = summary["findings"]
    critical = summary["counts"]["critical"]
    high = summary["counts"]["high"]
    vulnerable = summary["quantum_vulnerable"]

    assert len(sarif["runs"][0]["results"]) == findings
    assert len(cbom["components"]) == findings
    properties = {item["name"]: item["value"] for item in cbom["properties"]}
    assert int(properties["pqreadiness:critical"]) == critical
    assert int(properties["pqreadiness:high"]) == high
    assert int(properties["pqreadiness:quantum_vulnerable"]) == vulnerable

    for text in (markdown, page):
        found = SUMMARY.search(text)
        assert found, "the summary line is missing"
        assert int(found.group(1)) == findings
        assert int(found.group(2)) == critical
        assert int(found.group(3)) == high
        assert int(PQ.search(text).group(1)) == vulnerable

    assert scan["manifest"] == sarif["runs"][0]["properties"]["pqreadiness"]
    assert properties["pqreadiness:rule_pack_hash"] == scan["manifest"]["rule_pack_hash"]
    assert properties["pqreadiness:config_hash"] == scan["manifest"]["config_hash"]


def test_findings_in_every_format_carry_stable_ids(tmp_path):
    out = _run(tmp_path)
    scan = json.loads((out / "scan.json").read_text(encoding="utf-8"))
    sarif = json.loads((out / "sarif.json").read_text(encoding="utf-8"))
    ids = {finding["id"] for finding in scan["findings"]}
    sarif_ids = {item["properties"]["finding_id"] for item in sarif["runs"][0]["results"]}
    assert ids == sarif_ids
    assert all(item in ids for item in sarif_ids)
