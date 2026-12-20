"""Phase 10 — Reporting V2, deep/verify/research CLI, config and benchmark (§11–§14)."""
from __future__ import annotations

import json
import re
import subprocess
import zlib

import pytest

from pqreadiness import benchmark, cli, policy, registry, reporting, verify
from pqreadiness.models import CryptoAsset, ScanResult
from pqreadiness.pdf import find_default_font, load_font, render
from pqreadiness.pdf.fonts import encode_text
from pqreadiness.reporting import CARD_FIELDS, SECTION_TITLES
from pqreadiness.score import score


def _scan_result():
    result = ScanResult(scanned_files=1)
    result.add(CryptoAsset(registry.lookup("md5"), "source", "a.py", 3, "hashlib.md5(secret)"))
    result.add(CryptoAsset(registry.lookup("des"), "source", "b.py", 7, "DES.new(k, DES.MODE_ECB)"))
    return result


def _write_policy(tmp_path, body):
    path = tmp_path / ".pqreadiness.yaml"
    path.write_text(body, encoding="utf-8")
    return path


# --- Reporting V2: cards and status classes ---------------------------------

def test_every_card_has_all_spec_fields():
    cards = reporting.build_cards(_scan_result())
    assert cards
    for card in cards:
        for field in CARD_FIELDS:
            assert field in card, field
    exported = reporting.export_cards(cards)
    assert all(set(item) == set(CARD_FIELDS) for item in exported)


def test_status_classes_are_not_conflated():
    result = _scan_result()
    hypothesis = {
        "hypothesis_id": "H-1", "title": "LLM claim", "description": "claim",
        "verification_status": verify.CONFIRMED,  # a caller claim, not engine evidence
    }
    cards = reporting.build_cards(
        result,
        dependency_findings=[{"id": "D-1", "dependency": "openssl", "version": "1.0.1",
                              "severity": "high", "fixed": "1.0.2"}],
        hypotheses=[hypothesis],
    )
    by_id = {card["id"]: card for card in cards}
    assert by_id["H-1"]["status_class"] == "ai_hypothesis"
    assert by_id["H-1"]["verification_status"] == "not-verified"
    assert by_id["D-1"]["status_class"] == "recommendation"
    assert all(card["status_class"] != "confirmed" for card in cards)

    verified = {"hypotheses": [{"hypothesis_id": "H-2", "status": verify.CONFIRMED,
                                "finding": {"id": "F-2", "title": "Confirmed IV reuse",
                                            "severity": "high", "file": "c.py",
                                            "line_start": 4}}]}
    cards2 = reporting.build_cards(
        result, hypotheses=[{"hypothesis_id": "H-2", "title": "IV reuse"}],
        verification=verified,
        findings=[dict(verified["hypotheses"][0]["finding"],
                       verification_status=verify.CONFIRMED)],
    )
    by_id2 = {card["id"]: card for card in cards2}
    assert by_id2["F-2"]["status_class"] == "confirmed"
    assert by_id2["F-2"]["location"] == "c.py:4"


def test_hypothesis_card_ignores_caller_claimed_status():
    result = _scan_result()
    claimed = {"hypothesis_id": "H-1", "title": "caller says confirmed",
               "verification_status": verify.CONFIRMED}
    rejected = {"hypothesis_id": "H-3", "title": "caller says rejected",
                "verification_status": verify.REJECTED}
    cards = reporting.build_cards(
        result, hypotheses=[claimed, rejected],
        verification={"hypotheses": [{"hypothesis_id": "H-3", "status": verify.REJECTED,
                                      "reason": "no sink on the path"}]},
    )
    by_id = {card["id"]: card for card in cards}
    assert by_id["H-1"]["status_class"] == "ai_hypothesis"
    assert by_id["H-1"]["verification_status"] == "not-verified"
    assert by_id["H-3"]["status_class"] == "ai_hypothesis"
    assert by_id["H-3"]["verification_status"] == verify.REJECTED


def test_cards_mask_secrets_in_evidence():
    result = ScanResult(scanned_files=1)
    result.add(CryptoAsset(
        registry.lookup("md5"), "source", "a.py", 1,
        "password = 'Sup3rS3cr3tValue123456'; hashlib.md5(password)"))
    cards = reporting.build_cards(result)
    text = json.dumps(cards)
    assert "Sup3rS3cr3tValue123456" not in text


def test_sections_follow_spec_order():
    cards = reporting.build_cards(_scan_result())
    sections = reporting.build_sections(cards, profile="bounty", target="demo")
    assert [item["id"] for item in sections] == [key for key, _ in SECTION_TITLES]
    assert len(sections) == 14
    assert all(item["title"] and item["items"] for item in sections)


def test_markdown_and_html_distinguish_the_four_classes():
    cards = reporting.build_cards(
        _scan_result(),
        hypotheses=[{"hypothesis_id": "H-1", "title": "AI idea", "description": "idea"}],
        verification={"hypotheses": [{"hypothesis_id": "H-2", "status": verify.CONFIRMED}]},
        findings=[{"id": "F-2", "title": "Confirmed bug", "category": "implementation_bug",
                   "verification_status": verify.CONFIRMED}],
    )
    markdown = reporting.cards_markdown(cards)
    html = reporting.cards_html(cards)
    for label in ("Подтверждённый дефект", "Гипотеза AI", "Криптографическая рекомендация"):
        assert label in markdown
        assert label in html
    assert 'class="vuln-card status-confirmed"' in html
    assert 'class="vuln-card status-ai_hypothesis"' in html
    assert "status-recommendation" in html


def test_pdf_contains_cards_section():
    assert find_default_font() is not None
    result = _scan_result()
    cards = reporting.build_cards(result)
    pdf = render(result, score(result), target="demo", font_path=None, cards=cards)
    assert pdf.startswith(b"%PDF-")
    content = b""
    for chunk in re.findall(rb"stream\r?\n(.*?)endstream", pdf, re.S):
        try:
            content += zlib.decompress(chunk)
        except zlib.error:
            continue
    font = load_font(find_default_font())
    assert encode_text("Карточки уязвимостей", font).encode() in content


# --- scan outputs consistency ------------------------------------------------

def _project(tmp_path):
    root = tmp_path / "proj"
    root.mkdir(parents=True, exist_ok=True)
    (root / "crypto.py").write_text(
        "import hashlib\nfrom Crypto.Cipher import DES\n\n"
        "def digest(data):\n    return hashlib.md5(data).hexdigest()\n\n"
        "def enc(key, data):\n    return DES.new(key, DES.MODE_ECB).encrypt(data)\n",
        encoding="utf-8")
    return root


def test_scan_outputs_share_the_same_cards(tmp_path):
    root = _project(tmp_path)
    out = tmp_path / "out"
    code = cli.main(["scan", str(root), "--out", str(out), "--pdf"])
    assert code in (0, 1)
    scan = json.loads((out / "scan.json").read_text(encoding="utf-8"))
    cards = scan["vulnerability_cards"]
    assert scan["reporting_schema"] == reporting.SCHEMA
    assert len(scan["report_sections"]) == 14
    assert cards, "findings must produce cards"
    markdown = (out / "report.md").read_text(encoding="utf-8")
    html = (out / "report.html").read_text(encoding="utf-8")
    assert "## Карточки уязвимостей" in markdown
    assert 'id="vulnerability-cards"' in html
    for card in cards[:5]:
        assert card["id"] in markdown
        assert card["id"] in html
    # SARIF and VEX never gain hypothesis or card claims.
    assert "vulnerability_cards" not in (out / "sarif.json").read_text(encoding="utf-8")
    assert "vulnerability_cards" not in (out / "vex.json").read_text(encoding="utf-8")


def test_deep_flag_writes_analysis_without_llm(tmp_path):
    root = _project(tmp_path)
    out = tmp_path / "out"
    code = cli.main(["scan", str(root), "--out", str(out), "--deep"])
    assert code in (0, 1)
    assert (out / "analysis-attack-paths.json").exists()
    assert (out / "analysis-correlation.json").exists()
    assert (out / "analysis-risk.json").exists()
    assert not (out / "hypotheses.json").exists()


def test_verify_promotes_only_engine_evidence_and_keeps_sarif_clean(tmp_path):
    root = _project(tmp_path)
    hyp = {
        "hypothesis_id": "H-1", "title": "Unverified LLM hypothesis",
        "vulnerability_class": "static-iv", "description": "IV maybe constant",
        "affected_locations": [{"file": "crypto.py", "line": 8}],
        "related_functions": ["enc"],
        "evidence": [{"file": "crypto.py", "line": 8,
                      "snippet": "return DES.new(key, DES.MODE_ECB).encrypt(data)"}],
        "missing_security_invariant": "IV unique", "attack_preconditions": [],
        "potential_impact": "keystream reuse", "verification_plan": [],
        "confidence_rationale": "x",
    }
    hyp_file = tmp_path / "hyp.json"
    hyp_file.write_text(json.dumps({"hypotheses": [hyp]}), encoding="utf-8")
    out = tmp_path / "out"
    code = cli.main(["scan", str(root), "--out", str(out), "--verify",
                     "--hypotheses", str(hyp_file)])
    assert code in (0, 1)
    verification = json.loads(
        (out / "analysis-verification.json").read_text(encoding="utf-8"))
    assert verification["execution"]["performed"] is False
    assert verification["mode"] == "static-only"
    scan = json.loads((out / "scan.json").read_text(encoding="utf-8"))
    hyp_cards = [card for card in scan["vulnerability_cards"] if card["id"] == "H-1"]
    assert len(hyp_cards) == 1
    assert hyp_cards[0]["status_class"] in ("ai_hypothesis", "probable")
    assert hyp_cards[0]["status_class"] != "confirmed"
    sarif = (out / "sarif.json").read_text(encoding="utf-8")
    vex = (out / "vex.json").read_text(encoding="utf-8")
    assert "Unverified LLM hypothesis" not in sarif
    assert "Unverified LLM hypothesis" not in vex


def test_verify_without_hypotheses_is_an_error(tmp_path):
    root = _project(tmp_path)
    out = tmp_path / "out"
    assert cli.main(["scan", str(root), "--out", str(out), "--verify"]) == 2
    assert not (out / "scan.json").exists()


def test_research_flag_loads_local_db_and_refuses_without_one(tmp_path):
    from pqreadiness.research import gate

    root = _project(tmp_path)
    out = tmp_path / "out"
    assert cli.main(["scan", str(root), "--out", str(out), "--research"]) == 2
    db_path = tmp_path / "research.json"
    gate.save(db_path, gate.empty_db())
    code = cli.main(["scan", str(root), "--out", str(out), "--research",
                     "--research-db", str(db_path)])
    assert code in (0, 1)
    pack = json.loads((out / "analysis-research.json").read_text(encoding="utf-8"))
    assert pack["network"] is False
    assert pack["approved"] == 0
    scan = json.loads((out / "scan.json").read_text(encoding="utf-8"))
    appendix = [s for s in scan["report_sections"] if s["id"] == "appendix"][0]
    assert any("Research:" in line for line in appendix["items"])


# --- configuration (§12–§13) --------------------------------------------------

def test_policy_accepts_analysis_settings(tmp_path):
    path = _write_policy(tmp_path, """
profile: enterprise
analyzers: [static, deep, verification, research]
languages: [Python, Go]
library_profiles: [crypto]
llm:
  provider: local
  mode: local
  model: llama3
  max_tokens: 2000
  timeout: 30
verification:
  policy: static-only
research:
  db: research.json
  corpus_version: "2026-01"
confidence:
  low: 0.3
  medium: 0.6
  high: 0.85
""")
    loaded = policy.load_policy(path)
    assert loaded.settings["analyzers"] == ["static", "deep", "verification", "research"]
    assert loaded.settings["languages"] == ["python", "go"]
    assert loaded.settings["llm"]["mode"] == "local"
    assert loaded.settings["confidence"]["high"] == 0.85


@pytest.mark.parametrize("body,fragment", [
    ("analyzers: [magic]\n", "unknown analyzer"),
    ("llm:\n  mode: external\n", "allow_external"),
    ("llm:\n  api_key: sk-test\n", "secret"),
    ("llm:\n  mode: network\n", "local or external"),
    ("verification:\n  policy: test-assisted\n", "test_assisted"),
    ("confidence:\n  low: 0.9\n  medium: 0.5\n  high: 0.8\n", "low <= medium <= high"),
    ("confidence:\n  high: 2\n", "between 0 and 1"),
])
def test_policy_rejects_unsafe_or_invalid_settings(tmp_path, body, fragment):
    path = _write_policy(tmp_path, body)
    with pytest.raises(policy.PolicyError) as excinfo:
        policy.load_policy(path)
    assert fragment in str(excinfo.value)


def test_policy_analyzers_enable_deep_scan(tmp_path):
    root = _project(tmp_path / "work")
    out = tmp_path / "out"
    cfg = _write_policy(tmp_path, "analyzers: [deep]\n")
    code = cli.main(["scan", str(root), "--out", str(out), "--policy", str(cfg)])
    assert code in (0, 1)
    assert (out / "analysis-attack-paths.json").exists()


# --- benchmark reporting (§14) ------------------------------------------------

def test_benchmark_metrics_and_zero_denominators():
    report = benchmark.evaluate(
        [
            {"id": "a", "expected": True, "detected": True, "verified": True, "time_s": 1.0},
            {"id": "b", "expected": True, "detected": False, "time_s": 3.0},
            {"id": "c", "expected": False, "detected": True, "verified": False},
            {"id": "d", "expected": False, "detected": False},
        ],
        dataset="synthetic-v1", methodology="labeled cases, one run each",
    )
    assert report["counts"] == {"tp": 1, "fp": 1, "fn": 1, "tn": 1}
    assert report["metrics"]["precision"] == 0.5
    assert report["metrics"]["recall"] == 0.5
    assert report["metrics"]["coverage"] == 0.5
    assert report["metrics"]["verification_rate"] == 0.5
    assert report["metrics"]["avg_time_s"] == 2.0
    assert report["llm"]["cases"] == 0
    assert report["llm"]["valid_hypothesis_rate"] is None

    empty = benchmark.evaluate([], dataset="d", methodology="m")
    assert empty["metrics"]["precision"] is None
    assert "n/a" in benchmark.render_markdown(empty)


def test_benchmark_refuses_publishing_without_context(tmp_path):
    with pytest.raises(ValueError):
        benchmark.render_markdown({"dataset": "", "methodology": "m", "metrics": {}})
    cases = tmp_path / "cases.json"
    cases.write_text(json.dumps({"cases": [{"expected": True, "detected": True}]}),
                     encoding="utf-8")
    assert cli.main(["benchmark", "--cases", str(cases)]) == 2


def test_benchmark_cli_renders_markdown_and_json(tmp_path):
    cases = tmp_path / "cases.json"
    cases.write_text(json.dumps({
        "dataset": "synthetic-v1",
        "methodology": "one run per labelled repository",
        "cases": [
            {"id": "a", "expected": True, "detected": True, "detector": "static"},
            {"id": "b", "expected": False, "detected": False, "detector": "static"},
        ],
    }), encoding="utf-8")
    out = tmp_path / "report.json"
    assert cli.main(["benchmark", "--cases", str(cases), "--out", str(out)]) == 0
    saved = json.loads(out.read_text(encoding="utf-8"))
    assert saved["metrics"]["precision"] == 1.0
    assert saved["metrics"]["recall"] == 1.0
    assert cli.main(["benchmark", "--cases", str(cases), "--json"]) == 0


def test_evaluate_llm_avg_tokens_is_per_case_for_both_usage_paths():
    report = benchmark.evaluate_llm({
        "status": "ok",
        "metrics": {"cases_total": 4, "latency_ms_avg_per_case": 10.0,
                    "cost_usd_per_case": 0.0025},
        "usage": {"prompt_tokens": 3000, "completion_tokens": 500,
                  "estimated_tokens": 9999},
        "client": {"replay": True},
    })
    assert report["avg_tokens"] == 875.0
    assert report["cost_per_case"] == 0.0025
    assert "cost_per_repo" not in report

    estimated = benchmark.evaluate_llm({
        "status": "ok",
        "metrics": {"cases_total": 4, "cost_usd_per_case": 0.01},
        "usage": {"prompt_tokens": 0, "completion_tokens": 0,
                  "estimated_tokens": 1600},
    })
    assert estimated["avg_tokens"] == 400.0
    assert estimated["cost_per_case"] == 0.01


def test_benchmark_llm_cost_field_is_per_case():
    report = benchmark.evaluate([
        {"id": "a", "expected": True, "detected": True, "detector": "llm",
         "llm": {"cost_usd": 0.02, "tokens": 100}},
        {"id": "b", "expected": False, "detected": False, "detector": "llm",
         "llm": {"cost_usd": 0.04, "tokens": 300}},
    ], dataset="d", methodology="m")
    assert report["llm"]["cost_per_case"] == 0.03
    assert report["llm"]["avg_tokens"] == 200.0
    assert "cost_per_repo" not in report["llm"]


git_available = pytest.mark.skipif(
    subprocess.run(["git", "--version"], capture_output=True).returncode != 0,
    reason="git is not installed")


def _git(path, *args):
    return subprocess.run(["git", "-C", str(path), *args], check=True,
                          capture_output=True, text=True).stdout


@git_available
def test_scan_manifest_keeps_source_commit_when_head_only_updates_reports(
        tmp_path):
    from pqreadiness.git import source_commit

    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "config", "user.email", "dev@example.com")
    _git(repo, "config", "user.name", "Dev")
    (repo / "app.py").write_text(
        "import hashlib\nhashlib.md5(b'x').digest()\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "source")
    source = _git(repo, "rev-parse", "HEAD").strip()

    first = tmp_path / "out-1"
    assert cli.main(["scan", str(repo), "--out", str(first)]) in (0, 1)
    scan_one = json.loads((first / "scan.json").read_text(encoding="utf-8"))
    assert scan_one["manifest"]["project_commit"] == source

    (repo / "pqreadiness-out").mkdir()
    (repo / "pqreadiness-out" / "scan.json").write_text("{}\n", encoding="utf-8")
    (repo / "benchmarks").mkdir()
    (repo / "benchmarks" / "report.md").write_text(
        "# Benchmark report\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "resync report artifacts")
    head = _git(repo, "rev-parse", "HEAD").strip()
    assert head != source
    assert source_commit(repo).sha == source

    second = tmp_path / "out-2"
    assert cli.main(["scan", str(repo), "--out", str(second)]) in (0, 1)
    scan_two = json.loads((second / "scan.json").read_text(encoding="utf-8"))
    assert scan_two["manifest"]["project_commit"] == source
    assert scan_two["manifest"]["project_commit"] != head
