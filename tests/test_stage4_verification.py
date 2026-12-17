"""Stage 4 — Vulnerability Verification Engine (master specification §6)."""
from __future__ import annotations

import json

import pytest

from pqreadiness import cli, harness, verify
from pqreadiness.verification import (
    SCHEMA,
    VerificationEngine,
    dossier,
    methods,
    normalize_record,
    run_verification,
)

SOURCE = (
    "def check_nonce(iv):\n"
    "    return iv == b'\\x00' * 16\n"
)


def _hypothesis(file="cipher.py", line=2, snippet="return iv == b'\\x00' * 16",
                hyp_id="H-1"):
    return {
        "hypothesis_id": hyp_id,
        "title": "Fixed IV in seal",
        "vulnerability_class": "static-iv",
        "description": "IV is constant",
        "affected_locations": [{"file": file, "line": line}],
        "related_functions": ["check_nonce"],
        "evidence": [{"file": file, "line": line, "snippet": snippet}],
        "missing_security_invariant": "IV must be unique per encryption",
        "attack_preconditions": ["attacker observes two ciphertexts"],
        "potential_impact": "keystream reuse",
        "verification_plan": ["check IV constant across calls"],
        "recommended_references": [{"title": "NIST SP 800-38D", "source": "https://example.test/38d"}],
        "confidence_rationale": "constant byte string",
    }


def _root(tmp_path):
    (tmp_path / "cipher.py").write_text(SOURCE, encoding="utf-8")
    return tmp_path


def test_methods_catalogue_covers_allowed_and_refuses_unknown():
    assert methods.is_allowed("unit-test")
    assert methods.is_allowed("cryptographic-invariant")
    assert not methods.is_allowed("llm-confidence")
    record, reason = normalize_record({"method": "llm-confidence", "outcome": "reproduced",
                                       "status": "confirmed"})
    assert record is None and "недопустимый метод" in reason


def test_caller_supplied_status_is_recomputed_not_trusted():
    record, reason = normalize_record({"method": "unit-test", "outcome": "not-run",
                                       "status": "confirmed"})
    assert reason == ""
    assert record["status"] != verify.CONFIRMED
    assert record["status"] == verify.MANUAL
    record, _ = normalize_record({"method": "static-evidence", "claim": "reachability",
                                  "outcome": "reached", "status": "confirmed"})
    assert record["status"] == verify.UNDER_ANALYSIS


def test_static_only_evidence_leaves_hypothesis_manual_and_unpromoted(tmp_path):
    root = _root(tmp_path)
    result = VerificationEngine(root).verify(_hypothesis())
    assert result["status"] == verify.MANUAL
    assert result["promoted"] is False
    assert result["finding"] is None
    assert result["records"][0]["method"] == "static-evidence"
    assert result["records"][0]["status"] == verify.UNDER_ANALYSIS


def test_fabricated_citation_is_not_promoted(tmp_path):
    root = _root(tmp_path)
    result = VerificationEngine(root).verify(_hypothesis(snippet="return True"))
    assert result["status"] == verify.MANUAL
    assert result["records"][0]["outcome"] == "not-reached"
    assert result["promoted"] is False


def test_static_only_mode_never_runs_probe(tmp_path):
    root = _root(tmp_path)
    probe = "finish('reproduced', 'fixed iv')\n"
    result = VerificationEngine(root, execute=False).verify(_hypothesis(), probe=probe)
    assert result["status"] == verify.MANUAL
    assert result["promoted"] is False
    assert all(record["outcome"] != "reproduced" for record in result["records"])


requires_sandbox = pytest.mark.skipif(
    not harness.available(),
    reason="bubblewrap OS sandbox is unavailable; dynamic probes are refused as unsupported",
)


@requires_sandbox
def test_reproduced_probe_confirms_and_promotes_with_dossier(tmp_path):
    root = _root(tmp_path)
    probe = ("import sys\n"
             f"sys.path.insert(0, {str(root)!r})\n"
             "import cipher\n"
             "assert cipher.check_nonce(b'\\x00' * 16) is True\n"
             "finish('reproduced', 'fixed IV detected')\n")
    result = VerificationEngine(root, execute=True).verify(_hypothesis(), probe=probe)
    assert result["status"] == verify.CONFIRMED
    assert result["promoted"] is True
    finding = result["finding"]
    assert finding["verification_status"] == verify.CONFIRMED
    assert finding["tests"][-1]["method"] == "reproduction-harness"
    assert tuple(result["dossier"]) == dossier.FIELDS
    assert len(result["dossier"]) == 9
    assert result["dossier"]["result"]["outcome"] == "reproduced"
    assert result["dossier"]["method"] == "reproduction-harness"


@requires_sandbox
def test_not_reproduced_probe_rejects_without_promotion(tmp_path):
    root = _root(tmp_path)
    probe = "finish('not-reproduced', 'no defect')\n"
    result = VerificationEngine(root, execute=True).verify(_hypothesis(), probe=probe)
    assert result["status"] == verify.REJECTED
    assert result["finding"] is None


def test_invariant_confirmation_requires_deterministic_check(tmp_path):
    root = _root(tmp_path)
    bare = {"method": "cryptographic-invariant", "outcome": "reproduced"}
    result = VerificationEngine(root).verify(_hypothesis(), records=[bare])
    assert result["refused_records"]
    assert result["status"] != verify.CONFIRMED
    checked = {"method": "cryptographic-invariant", "outcome": "reproduced",
               "check": "iv-is-constant-literal"}
    result = VerificationEngine(root).verify(_hypothesis(), records=[checked])
    assert result["refused_records"]
    assert result["status"] != verify.CONFIRMED
    assert result["promoted"] is False


def test_run_writes_findings_separately_and_counts(tmp_path):
    root = _root(tmp_path)
    payload = run_verification([_hypothesis()], root)
    assert payload["schema"] == SCHEMA
    assert payload["promotion"] == "verification-engine-only"
    assert payload["mode"] == "static-only"
    assert payload["findings"] == []
    assert payload["counts"] == {"needs-manual-review": 1}


@requires_sandbox
def test_cli_verify_static_and_test_assisted(tmp_path, monkeypatch):
    root = _root(tmp_path)
    hypotheses = tmp_path / "hypotheses.json"
    hypotheses.write_text(json.dumps({"schema": "pqreadiness-hypotheses/1",
                                      "hypotheses": [_hypothesis()]}), encoding="utf-8")
    out = tmp_path / "verification.json"
    assert cli.main(["verify", str(hypotheses), "--root", str(root),
                     "--out", str(out)]) == 0
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert payload["mode"] == "static-only"
    assert payload["findings"] == []

    probes = tmp_path / "probes.json"
    probes.write_text(json.dumps({"H-1": "finish('reproduced', 'ok')\n"}), encoding="utf-8")
    out2 = tmp_path / "verification-assisted.json"
    assert cli.main(["verify", str(hypotheses), "--root", str(root), "--out", str(out2),
                     "--probes", str(probes), "--test-assisted"]) == 0
    assisted = json.loads(out2.read_text(encoding="utf-8"))
    assert assisted["mode"] == "test-assisted"
    assert assisted["counts"] == {"confirmed": 1}
    assert len(assisted["findings"]) == 1
