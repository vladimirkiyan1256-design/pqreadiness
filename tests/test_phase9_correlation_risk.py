"""Tests for §9 correlation and §10 risk wiring in the xmodule command."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from pqreadiness import correlation, risk
from pqreadiness.cli import run_xmodule_command


def _finding(fid: str, text: str, file: str = "src/crypto.py",
             line: int = 10, severity: str = "high") -> dict:
    return {
        "id": fid,
        "rule": "demo-rule",
        "severity": severity,
        "file": file,
        "line": line,
        "snippet": text,
        "defect_class": "weak_rng" if "random" in text else "static_iv",
    }


@pytest.fixture()
def project(tmp_path: Path) -> Path:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "m.py").write_text("x = 1\n")
    return tmp_path


def _run(project: Path, tmp_path: Path, findings: list[dict]) -> dict:
    scan = tmp_path / "scan.json"
    scan.write_text(json.dumps({"findings": findings}), encoding="utf-8")
    out = tmp_path / "xmodule.json"
    code = run_xmodule_command(type("A", (), {
        "path": str(project), "out": str(out), "mode": "static-only",
        "corpus": None, "findings": str(scan),
    })())
    assert code == 0
    return json.loads(out.read_text(encoding="utf-8"))


def test_risk_assess_all_never_touches_score_model():
    result = risk.assess_all([_finding("F-1", "uses random for key")])
    assert result["model"] == risk.MODEL
    item = result["assessments"][0]
    assert item["defect_class"] == "weak_rng"
    assert item["changed_pq_readiness"] is False
    assert item["changed_risk_today"] is False


def test_risk_unknown_class_falls_back():
    assert risk.defect_class({"rule": "something-else"}) == "unknown"
    assert risk.rubric_for("no-such-class")["violated_property"]


def test_correlation_requires_proven_links():
    findings = [_finding("F-1", "uses random"), _finding("F-2", "static IV")]
    payload = correlation.discover(findings, {"chains": []})
    assert payload["hypotheses"] == []
    assert payload["originals_preserved"] == 2


def test_correlation_builds_hypothesis_from_chain():
    findings = [_finding("F-1", "uses random"), _finding("F-2", "static IV")]
    chain = {
        "id": "AP-x", "severity": "high", "impact": "weak key",
        "finding_ids": ["F-1", "F-2"], "finding_sequence": [
            {"finding_id": "F-1"}, {"finding_id": "F-2"}],
        "sequence_status": "linear", "links": [
            {"from": "F-1", "to": "F-2", "kind": "data-flow",
             "evidence_strength": 0.9}],
        "evidence_strength": 0.9, "verification_status": "candidate",
    }
    payload = correlation.discover(findings, {"chains": [chain]})
    assert len(payload["hypotheses"]) == 1
    hyp = payload["hypotheses"][0]
    assert hyp["member_ids"] == ["F-1", "F-2"]
    assert hyp["root_cause"]["finding_id"] == "F-1"
    assert {m["finding_id"] for m in hyp["members"]} == {"F-1", "F-2"}
    assert hyp["combined_impact"]["violated_properties"]
    assert payload["graph"]["nodes"] == ["F-1", "F-2"]
    assert payload["graph"]["isolated_members"] == []


def test_correlation_suppresses_duplicate_member_sets_and_records_them():
    findings = [_finding("F-1", "uses random"), _finding("F-2", "static IV")]
    chain = {
        "id": "AP-x", "finding_ids": ["F-1", "F-2"],
        "finding_sequence": [{"finding_id": "F-1"}, {"finding_id": "F-2"}],
        "links": [{"from": "F-1", "to": "F-2", "kind": "data-flow",
                   "evidence_strength": 0.9}],
    }
    payload = correlation.discover(findings, {"chains": [chain, dict(chain, id="AP-y")]})
    assert len(payload["hypotheses"]) == 1
    assert payload["duplicates_suppressed"] == [{
        "duplicate_of": payload["hypotheses"][0]["id"],
        "fingerprint": payload["duplicates_suppressed"][0]["fingerprint"],
        "member_ids": ["F-1", "F-2"],
    }]


def test_xmodule_command_wires_correlation_and_risk(project: Path, tmp_path: Path):
    findings = [_finding("F-1", "uses random"), _finding("F-2", "static IV")]
    payload = _run(project, tmp_path, findings)
    assert payload["correlation"]["schema"] == correlation.SCHEMA
    assert payload["risk"]["schema"]
    assert payload["risk"]["assessments"]
    # originals preserved even when no chains exist
    assert payload["correlation"]["originals_preserved"] == 2
    text = correlation.report_section(payload["correlation"])
    assert "Корреляция" in text


def test_report_section_lists_suppressed_duplicates():
    text = correlation.report_section({
        "hypotheses": [], "duplicates_suppressed": [{"duplicate_of": "COR-1"}],
    })
    assert "подавлено: 1" in text
