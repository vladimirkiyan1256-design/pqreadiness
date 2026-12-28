"""Phase 11 — final integration test (§17–§18).

One fixed git repository goes through the whole chain in a single run:
Repository -> Detection -> Semantic -> Cross-Module -> LLM -> Verification ->
Correlation -> Risk -> Reports.  All output formats must agree on the same
commit and on the same finding identities.
"""
from __future__ import annotations

import importlib.util
import json
import re
import shutil
import subprocess
from pathlib import Path

import pymupdf
import pytest

from pqreadiness import cli, harness
from pqreadiness.verification import run_verification

requires_sandbox = pytest.mark.skipif(
    not harness.available(),
    reason="bubblewrap OS sandbox is unavailable; dynamic probes are refused as unsupported",
)


ROOT = Path(__file__).parent / "fixtures" / "integration_smoke"


def _load_smoke():
    spec = importlib.util.spec_from_file_location(
        "phase11_smoke_helpers", Path(__file__).with_name("test_integration_smoke.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _git_repo(tmp_path: Path) -> tuple[Path, str]:
    repo = tmp_path / "repo"
    shutil.copytree(ROOT, repo, ignore=shutil.ignore_patterns("__pycache__"))
    env = {
        "GIT_AUTHOR_DATE": "2026-12-01T00:00:00Z",
        "GIT_COMMITTER_DATE": "2026-12-01T00:00:00Z",
    }
    import os

    full_env = dict(os.environ, **env)
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True, env=full_env)
    subprocess.run(["git", "add", "-A"], cwd=repo, check=True, env=full_env)
    subprocess.run(
        ["git", "-c", "user.name=Test", "-c", "user.email=test@example.com",
         "commit", "-qm", "fixture"],
        cwd=repo, check=True, env=full_env)
    sha = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=repo, check=True, capture_output=True,
        text=True).stdout.strip()
    return repo, sha


def test_full_chain_on_one_commit_is_consistent(monkeypatch, tmp_path):
    smoke = _load_smoke()
    repo, sha = _git_repo(tmp_path)
    out = tmp_path / "out"
    monkeypatch.setattr("pqreadiness.llm.client_from_env", lambda: smoke._FakeClient())

    code = cli.main([
        "scan", str(repo), "--out", str(out), "--llm", "--verify", "--deep", "--pdf",
        "--timestamp", "2026-12-18T12:00:00Z",
    ])
    assert code == 0

    for name in ("scan.json", "sarif.json", "cbom.json", "vex.json", "report.md",
                 "report.html", "report.pdf", "snapshot.json", "hypotheses.json",
                 "analysis-verification.json", "analysis-correlation.json",
                 "analysis-risk.json"):
        assert (out / name).is_file(), name

    scan = json.loads((out / "scan.json").read_text(encoding="utf-8"))
    sarif = json.loads((out / "sarif.json").read_text(encoding="utf-8"))
    cbom = json.loads((out / "cbom.json").read_text(encoding="utf-8"))
    vex = json.loads((out / "vex.json").read_text(encoding="utf-8"))
    risk = json.loads((out / "analysis-risk.json").read_text(encoding="utf-8"))
    correlation = json.loads(
        (out / "analysis-correlation.json").read_text(encoding="utf-8"))
    verification = json.loads(
        (out / "analysis-verification.json").read_text(encoding="utf-8"))

    # 1. One commit everywhere: JSON/SARIF/CBOM/PDF/Markdown/HTML.
    assert scan["manifest"]["project_commit"] == sha
    assert sarif["runs"][0]["properties"]["pqreadiness"]["project_commit"] == sha
    cbom_props = {p["name"]: p["value"] for p in cbom.get("properties") or []}
    assert cbom_props["pqreadiness:project_commit"] == sha
    short = sha[:12]
    assert short in (out / "report.md").read_text(encoding="utf-8")
    assert short in (out / "report.html").read_text(encoding="utf-8")
    pdf_text = "\n".join(page.get_text() for page in pymupdf.open(out / "report.pdf"))
    assert short in pdf_text

    # 2. Detection, semantic analysis and cross-module flow ran in this scan.
    finding_ids = [f["id"] for f in scan["findings"]]
    assert finding_ids
    assert scan["semantic"].get("status") == "ok"
    assert scan["dependencies"], "dependency findings are part of the chain"

    # 3. LLM hypotheses were verified, not promoted without engine evidence.
    hyp_cards = [c for c in scan["vulnerability_cards"] if c["id"].startswith("H-")]
    assert hyp_cards
    assert verification["counts"] == {"needs-manual-review": len(hyp_cards)}
    assert all(c["status_class"] == "ai_hypothesis" for c in hyp_cards)
    assert all(c["verification_status"] == "needs-manual-review" for c in hyp_cards)

    # 4. Correlation and risk cover every finding of this run (findings + deps).
    expected_ids = set(finding_ids) | {d["id"] for d in scan["dependencies"]}
    assert {a["finding_id"] for a in risk["assessments"]} == expected_ids
    assert set(correlation["finding_ids"]) == expected_ids

    # 5. Format identity agreement.
    sarif_ids = [
        r["partialFingerprints"].get("pqreadinessFinding")
        or r["partialFingerprints"].get("pqreadinessDependency")
        for r in sarif["runs"][0]["results"]
    ]
    assert set(sarif_ids) == expected_ids
    statement_ids = [s["@id"] for s in vex["statements"]]
    assert len(statement_ids) == len(set(statement_ids))
    vex_ids = {s["vulnerability"]["@id"] for s in vex["statements"]}
    dependency_vex_ids = {
        d["id"] for d in scan["dependencies"]
        if d.get("advisory") and d.get("source") != "git"
    }
    assert vex_ids == set(finding_ids) | dependency_vex_ids
    assert all(
        s["status"] == "under_investigation"
        for s in vex["statements"]
        if s["vulnerability"]["@id"] in dependency_vex_ids
    )
    cbom_locations = {
        (o["location"], o["line"])
        for comp in cbom.get("components") or []
        for o in (comp.get("evidence") or {}).get("occurrences") or []
    }
    for f in scan["findings"]:
        assert (f["location"], f["line"]) in cbom_locations

    # 6. Every card reaches JSON, Markdown, HTML and PDF; sections use cards.
    cards = scan["vulnerability_cards"]
    card_ids = {c["id"] for c in cards}
    markdown = (out / "report.md").read_text(encoding="utf-8")
    html = (out / "report.html").read_text(encoding="utf-8")
    for card in cards:
        assert card["id"] in markdown
        assert card["id"] in html
        assert card["id"] in pdf_text
    sections = {s["id"]: s for s in scan["report_sections"]}
    assert len(scan["report_sections"]) == 14
    for section in scan["report_sections"]:
        assert section["title"] in markdown, section["id"]
        assert section["title"] in html, section["id"]
        assert section["title"] in pdf_text, section["id"]
    section_ids = {
        match.group(1)
        for key in ("confirmed_vulnerabilities", "probable_vulnerabilities", "ai_hypotheses")
        for item in sections[key]["items"]
        for match in [re.match(r"^([A-Z]+-[0-9A-Za-z]+):", item)]
        if match
    }
    assert section_ids <= card_ids
    assert {c["id"] for c in hyp_cards} == {
        re.match(r"^([A-Z]+-[0-9A-Za-z]+):", item).group(1)
        for item in sections["ai_hypotheses"]["items"]
    }


def test_deep_analysis_runs_after_verification(monkeypatch, tmp_path):
    """A finding promoted by verification is visible to correlation and risk."""
    repo, _sha = _git_repo(tmp_path)
    out = tmp_path / "out"
    promoted = {
        "id": "H-PROMOTED-1",
        "title": "weak hash MD5",
        "category": "weak-hash",
        "rule_id": "weak-primitive",
        "algorithm": "MD5",
        "defect_class": "weak_primitive",
        "file": "app.py",
        "line_start": 14,
        "severity": "high",
    }

    def fake_verify(_hypotheses, _root, **_kwargs):
        return {
            "schema": "pqreadiness-verification/1",
            "status": "complete",
            "mode": "test",
            "hypotheses": [],
            "counts": {},
            "findings": [promoted],
        }

    monkeypatch.setattr("pqreadiness.verification.run_verification", fake_verify)
    hypotheses = tmp_path / "hypotheses.json"
    hypotheses.write_text("[]", encoding="utf-8")

    code = cli.main([
        "scan", str(repo), "--out", str(out), "--verify", "--deep",
        "--hypotheses", str(hypotheses),
        "--timestamp", "2026-12-18T12:00:00Z",
    ])
    assert code == 0
    risk = json.loads((out / "analysis-risk.json").read_text(encoding="utf-8"))
    correlation = json.loads(
        (out / "analysis-correlation.json").read_text(encoding="utf-8"))
    assert "H-PROMOTED-1" in {a["finding_id"] for a in risk["assessments"]}
    assert "H-PROMOTED-1" in correlation["finding_ids"]


CIPHER_SOURCE = (
    "def check_nonce(iv):\n"
    "    return iv == b'\\x00' * 16\n"
)


def _hypothesis():
    return {
        "hypothesis_id": "H-1",
        "title": "Fixed IV in seal",
        "vulnerability_class": "static-iv",
        "description": "IV is constant",
        "affected_locations": [{"file": "cipher.py", "line": 2}],
        "related_functions": ["check_nonce"],
        "evidence": [{"file": "cipher.py", "line": 2,
                      "snippet": "return iv == b'\\x00' * 16"}],
        "missing_security_invariant": "IV must be unique per encryption",
        "attack_preconditions": ["attacker observes two ciphertexts"],
        "potential_impact": "keystream reuse",
        "verification_plan": ["check IV constant across calls"],
        "recommended_references": [],
        "confidence_rationale": "constant byte string",
    }


@requires_sandbox
def test_real_verifier_confirmation_reaches_risk_and_cards(tmp_path, monkeypatch):
    """A real worker probe stays an advisory hypothesis in risk and cards."""
    repo, _sha = _git_repo(tmp_path)
    (repo / "cipher.py").write_text(CIPHER_SOURCE, encoding="utf-8")
    from pqreadiness.xmodule import properties
    probe = properties.probe(properties.PropertyCase(
        case_id="prop-1", kind="nonce-uniqueness", file="cipher.py",
        function="check_nonce", line=2, args={"iv": b"\x00" * 16}), str(repo))
    result = run_verification(
        [_hypothesis()], repo, probes={"H-1": probe}, execute=True)
    assert result["execution"]["performed"] is True
    assert result["counts"] == {"needs-manual-review": 1}
    assert result["findings"] == []
    assert result["hypotheses"][0]["status"] == "needs-manual-review"

    monkeypatch.setattr("pqreadiness.verification.run_verification",
                        lambda *_args, **_kwargs: result)
    hypotheses = tmp_path / "hypotheses.json"
    hypotheses.write_text(json.dumps(
        {"schema": "pqreadiness-hypotheses/1", "hypotheses": [_hypothesis()]}),
        encoding="utf-8")
    out = tmp_path / "out"
    code = cli.main([
        "scan", str(repo), "--out", str(out), "--verify", "--deep",
        "--hypotheses", str(hypotheses),
        "--timestamp", "2026-12-18T12:00:00Z",
    ])
    assert code == 0
    risk = json.loads((out / "analysis-risk.json").read_text(encoding="utf-8"))
    assert "H-1" not in {a["finding_id"] for a in risk["assessments"]}
    assert all(a["confirmed"] is False for a in risk.get("assessments", []))
    scan = json.loads((out / "scan.json").read_text(encoding="utf-8"))
    cards = {c["id"]: c for c in scan["vulnerability_cards"]}
    assert cards["H-1"]["status_class"] == "ai_hypothesis"
    assert cards["H-1"]["verification_status"] == "needs-manual-review"
