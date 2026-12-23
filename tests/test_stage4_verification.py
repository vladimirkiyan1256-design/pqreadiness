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


def _generated_probe(root, *, file="cipher.py", kind="nonce-uniqueness",
                     function="check_nonce", args=None, peer="",
                     message_param="", peer_args=None):
    from pqreadiness.xmodule import properties

    case = properties.PropertyCase(
        case_id="prop-1", kind=kind, file=file, function=function, line=2,
        peer=peer, message_param=message_param,
        args=args if args is not None else {"iv": b"\x00" * 12},
        peer_args=peer_args or {})
    return properties.probe(case, str(root))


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
    # An admitted static record alone does not create a dossier.
    assert len(result["records"]) == 1
    assert result["dossier"] is None


def test_fabricated_citation_is_not_promoted(tmp_path):
    root = _root(tmp_path)
    result = VerificationEngine(root).verify(_hypothesis(snippet="return True"))
    assert result["status"] == verify.MANUAL
    assert result["records"][0]["outcome"] == "not-reached"
    assert result["promoted"] is False
    assert result["dossier"] is None


def test_static_only_mode_never_runs_probe(tmp_path):
    root = _root(tmp_path)
    probe = "finish('reproduced', 'fixed iv')\n"
    result = VerificationEngine(root, execute=False).verify(_hypothesis(), probe=probe)
    assert result["status"] == verify.MANUAL
    assert result["promoted"] is False
    assert all(record["outcome"] != "reproduced" for record in result["records"])
    assert result["dossier"] is None


def test_promoted_finding_carries_dossier_with_all_nine_fields(tmp_path, monkeypatch):
    from pqreadiness.verification import engine

    root = _root(tmp_path)
    # No trusted oracle is registered yet, so stand in at the status seam:
    # a promoted status is exactly what makes the engine build the dossier.
    monkeypatch.setattr(engine.verify, "status", lambda _records: verify.CONFIRMED)
    result = VerificationEngine(root).verify(_hypothesis())
    assert result["status"] == verify.CONFIRMED
    assert result["promoted"] is True
    assert result["finding"] is not None
    assert isinstance(result["dossier"], dict)
    assert set(result["dossier"]) == set(dossier.FIELDS)
    assert len(result["dossier"]) == 9


requires_sandbox = pytest.mark.skipif(
    not harness.available(),
    reason="bubblewrap OS sandbox is unavailable; dynamic probes are refused as unsupported",
)


@requires_sandbox
def test_reproduced_probe_stays_advisory_and_never_promotes(tmp_path):
    root = _root(tmp_path)
    result = VerificationEngine(root, execute=True).verify(
        _hypothesis(), probe=_generated_probe(root))
    assert result["status"] == verify.MANUAL
    assert result["promoted"] is False
    assert result["finding"] is None
    assert result["counts"] == {"needs-manual-review": 1}
    record = result["records"][-1]
    assert record["method"] == "reproduction-harness"
    assert record["outcome"] == "inconclusive"
    assert record["status"] == verify.MANUAL
    assert record["observations_integrity"] == "untrusted-worker"
    assert record["observations_trusted"] is False
    assert record["advisory"] is True
    assert record["evidence"]["observations_verdict"] == "reproduced"
    # The worker's observation is preserved, but no dossier exists without a
    # confirmed finding because worker-reported observations cannot promote.
    assert result["dossier"] is None


@requires_sandbox
def test_not_reproduced_probe_is_advisory_and_never_rejects(tmp_path):
    root = _root(tmp_path)
    (root / "identity.py").write_text(
        "def encrypt(data):\n    return data\n\n"
        "def decrypt(data):\n    return data\n", encoding="utf-8")
    probe = _generated_probe(root, file="identity.py", kind="round-trip",
                             function="encrypt", peer="decrypt",
                             message_param="data", args={"data": b"hello"})
    result = VerificationEngine(root, execute=True).verify(_hypothesis(), probe=probe)
    assert result["status"] == verify.MANUAL
    assert result["finding"] is None
    assert result["counts"] == {"needs-manual-review": 1}
    record = result["records"][-1]
    assert record["outcome"] == "inconclusive"
    assert record["status"] == verify.MANUAL
    assert record["advisory"] is True
    assert record["evidence"]["observations_verdict"] == "not-reproduced"
    assert record["status"] != verify.REJECTED
    assert result["status"] != verify.REJECTED
    assert result["promoted"] is False
    assert result["dossier"] is None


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
    probes.write_text(json.dumps({"H-1": (
        "finish_evidence('nonce-uniqueness', "
        "[{'inputs': {'call': 0}, 'observations': {'iv': 'fixed'}}, "
        "{'inputs': {'call': 1}, 'observations': {'iv': 'fixed'}}], "
        "variable='iv', target='check_nonce', detail='ok')\n")}), encoding="utf-8")
    out2 = tmp_path / "verification-assisted.json"
    assert cli.main(["verify", str(hypotheses), "--root", str(root), "--out", str(out2),
                     "--probes", str(probes), "--test-assisted"]) == 0
    assisted = json.loads(out2.read_text(encoding="utf-8"))
    assert assisted["mode"] == "test-assisted"
    assert assisted["counts"] == {"needs-manual-review": 1}
    assert assisted["findings"] == []
    record = assisted["hypotheses"][0]["records"][-1]
    assert record["outcome"] == "inconclusive"
    assert record["evidence"]["observations_trusted"] is False


def test_reachability_record_keeps_reached_verdict_and_detail(monkeypatch):
    from pqreadiness.verification import engine

    monkeypatch.setattr(engine, "_harness_provenance_problem",
                        lambda *_args, **_kwargs: "")
    record, reason = engine.normalize_record({
        "method": "reproduction-harness",
        "claim": "reachability",
        "outcome": "inconclusive",
        "detail": "строка приёмника выполнена",
        "probe_result": {"reached": True, "calls": [["app.py", 3]], "error": ""},
        "harness": {"isolated": True},
    })
    assert reason == ""
    assert record["outcome"] == "inconclusive"
    assert record["status"] == "needs-manual-review"
    assert record["advisory"] is True
    assert record["observations_trusted"] is False
    assert record["observations_integrity"] == "untrusted-worker"
    assert record["evidence"]["observations_verdict"] == "reached"
    assert "строка приёмника выполнена" in record["detail"]
