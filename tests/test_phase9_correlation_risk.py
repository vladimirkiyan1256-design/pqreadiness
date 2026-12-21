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


@pytest.mark.parametrize("status", ["confirmed", "rejected"])
def test_risk_does_not_trust_bare_verification_status(status: str):
    finding = _finding("F-1", "uses random for key")
    finding["verification_status"] = status
    item = risk.assess(finding)
    assert item["status"] == "potential"
    assert item["confirmed"] is False
    assert item["status"] != "rejected"


def test_risk_does_not_trust_nested_verification_status_or_forged_provenance():
    finding = _finding("F-1", "uses random for key")
    finding["verification_status"] = "confirmed"
    finding["finding"] = {"verification_status": "confirmed"}
    finding["tests"] = [{
        "method": "unit-test", "outcome": "reproduced",
        "harness": {"run_id": "run-1", "probe_sha256": "0" * 64,
                    "signature": "0" * 64},
    }]
    item = risk.assess(finding)
    assert item["status"] == "potential"
    assert item["confirmed"] is False


def test_risk_accepts_confirmed_only_with_verified_provenance(monkeypatch):
    from pqreadiness import verify
    from pqreadiness.verification import engine

    monkeypatch.setattr(
        engine, "normalize_record",
        lambda record: ({"status": verify.CONFIRMED, "method": "unit-test",
                         "outcome": "reproduced"}, ""),
    )
    finding = _finding("F-1", "uses random for key")
    finding["verification_status"] = "confirmed"
    finding["tests"] = [{"method": "unit-test", "outcome": "reproduced",
                         "harness": {"run_id": "run-1"}}]
    item = risk.assess(finding)
    assert item["status"] == "confirmed"
    assert item["confirmed"] is True


@pytest.mark.parametrize("text", [
    "PBKDF2-HMAC-SHA1 with 1000 iterations",
    "bcrypt cost 4",
    "scrypt N=1024 r=8 p=1",
    "Argon2 with weak parameters",
    "insecure KDF configuration",
    "KDF with low iterations",
])
def test_risk_weak_kdf_positive(text: str):
    finding = {"id": "F-1", "rule": "demo-rule", "title": text, "snippet": text}
    assert risk.defect_class(finding) == "weak_kdf"


@pytest.mark.parametrize("text", [
    "Argon2id time=3 memory=65536 parallelism=4",
    "scrypt N=32768 r=8 p=1",
    "bcrypt cost=12",
    "PBKDF2-HMAC-SHA256 with 600000 iterations",
    "uses PBKDF2 for key derivation",
    "Argon2id key derivation",
])
def test_risk_weak_kdf_negative(text: str):
    finding = {"id": "F-1", "rule": "demo-rule", "title": text, "snippet": text}
    assert risk.defect_class(finding) != "weak_kdf"


def test_correlation_cyclic_chain_has_no_fabricated_root_cause():
    findings = [_finding("F-1", "uses random"), _finding("F-2", "static IV"),
                _finding("F-3", "uses random")]
    chain = {
        "id": "AP-cycle", "severity": "medium", "impact": "cycle",
        "finding_ids": ["F-1", "F-2", "F-3"], "finding_sequence": [],
        "sequence_status": "cyclic", "cyclic": True, "links": [
            {"from": "F-1", "to": "F-2", "reason": "call-graph"},
            {"from": "F-2", "to": "F-3", "reason": "state-transition"},
            {"from": "F-3", "to": "F-1", "reason": "operation-sequence"},
        ],
        "evidence_strength": 0.7, "verification_status": "candidate",
    }
    payload = correlation.discover(findings, {"chains": [chain]})
    hyp = payload["hypotheses"][0]
    assert hyp["root_cause"]["finding_id"] is None
    assert hyp["root_cause"]["determined"] is False
    assert hyp["member_ids"] == ["F-1", "F-2", "F-3"]
    assert len(hyp["members"]) == 3
    assert len(payload["graph"]["edges"]) == 3
    assert payload["originals_preserved"] == 3
    assert payload["finding_ids"] == ["F-1", "F-2", "F-3"]
    text = correlation.report_section(payload)
    assert "корень не определён" in text
    assert "None" not in text


def test_correlation_preserves_link_reason_as_graph_edge_kind():
    findings = [_finding("F-1", "uses random"), _finding("F-2", "static IV")]
    reasons = ["data-flow", "call-graph", "state-transition", "operation-sequence"]
    chain = {
        "id": "AP-links", "finding_ids": ["F-1", "F-2"],
        "finding_sequence": [{"finding_id": "F-1"}, {"finding_id": "F-2"}],
        "sequence_status": "linear",
        "links": [{"from": "F-1", "to": "F-2", "reason": reason}
                  for reason in reasons],
        "evidence_strength": 0.9, "verification_status": "candidate",
    }
    payload = correlation.discover(findings, {"chains": [chain]})
    kinds = {edge["kind"] for edge in payload["graph"]["edges"]}
    assert kinds == set(reasons)


def test_correlation_graph_edges_carry_real_attack_path_reasons():
    from pqreadiness.xmodule import attack_paths

    findings = [
        _finding("F-1", "uses random for key", file="src/a.py", line=10),
        _finding("F-2", "static IV", file="src/b.py", line=20),
        _finding("F-3", "uses random for nonce", file="src/c.py", line=30),
    ]
    for finding in findings:
        finding["finding"] = {"data_flow": {"paths": [{
            "source": {"file": "src/a.py", "line": 10, "name": "key"},
            "sink": {"file": "src/b.py", "line": 20, "name": "seal"},
            "steps": [{"file": "src/c.py", "line": 30, "name": "step"}],
        }]}}
    chains = attack_paths.discover(findings, root=".")
    assert chains["chains"], "expected a real proven chain"
    reasons = {link["reason"] for chain in chains["chains"]
               for link in chain["links"]}
    assert reasons <= {"data-flow", "call-graph", "state-transition",
                       "operation-sequence"}
    payload = correlation.discover(findings, chains)
    edge_reasons = [edge["kind"] for edge in payload["graph"]["edges"]]
    assert edge_reasons, "correlation graph must keep the real link reasons"
    assert set(edge_reasons) == reasons



def test_risk_refuses_unsandboxed_harness_run(tmp_path):
    from pqreadiness import harness

    def _unescaped_probe(script: str, *, root, limits=None):
        return harness.Run(
            exit_code=0, result={"outcome": "reproduced", "detail": "fixed iv"},
            limits=limits or harness.Limits(timeout=10),
            probe_sha256=harness.hashlib.sha256(
                (harness.PREAMBLE + "\n" + script).encode()).hexdigest(),
            isolated=False, sandbox="", run_id=harness.secrets.token_hex(16),
            started_at=harness._now_utc(),
        )

    def _stub_program(files, commands, *, root, limits=None, env=None):
        return harness.Run(limits=limits or harness.Limits(timeout=10),
                           isolated=False, sandbox="",
                           error="program runner stub",
                           run_id=harness.secrets.token_hex(16),
                           started_at=harness._now_utc())

    finding = _finding("F-1", "uses random for key")
    finding["verification_status"] = "confirmed"
    assert risk.assess(finding)["status"] == "potential"

    run, _run_program, provenance_for_run, verify = harness._make_authority(
        _unescaped_probe, _stub_program)
    result = run("finish('reproduced', 'fixed iv')\n", root=tmp_path,
                 limits=harness.Limits(timeout=10))
    assert result.isolated is False
    provenance = provenance_for_run(result)
    assert provenance["attested"] is False
    assert verify(provenance) != ""

    finding["tests"] = [{"method": "unit-test", "outcome": "reproduced",
                         "probe_sha256": result.probe_sha256,
                         "harness": provenance}]
    assert risk.assess(finding)["status"] == "potential"
    assert risk.assess(finding)["confirmed"] is False

    forged = harness.Run(
        exit_code=0, result={"outcome": "reproduced", "detail": "fixed iv"},
        isolated=True, sandbox=harness.SANDBOX,
        probe_sha256=result.probe_sha256,
        run_id=harness.secrets.token_hex(16),
        started_at=harness._now_utc(),
    ).provenance()
    finding["tests"] = [{"method": "unit-test", "outcome": "reproduced",
                         "probe_sha256": result.probe_sha256,
                         "harness": forged}]
    assert risk.assess(finding)["status"] == "potential"
    assert risk.assess(finding)["confirmed"] is False


def test_risk_confirmed_only_with_genuine_harness_attestation(tmp_path):
    import importlib
    from pqreadiness import harness

    evidence_payload = {
        "outcome": "evidence", "detail": "fixed iv",
        "protocol": "pqreadiness-probe/2", "test_version": "1",
        "property": {"id": "nonce-uniqueness", "variable": "iv"},
        "target": {"function": "encrypt"},
        "calls": [
            {"inputs": {"call": 0}, "observations": {"iv": "a"}},
            {"inputs": {"call": 1}, "observations": {"iv": "a"}},
        ],
    }
    probe_script = (
        "finish_evidence('nonce-uniqueness', ["
        "{'inputs': {'call': 0}, 'observations': {'iv': 'a'}}, "
        "{'inputs': {'call': 1}, 'observations': {'iv': 'a'}}],"
        " variable='iv', target='encrypt', detail='fixed iv')\n")

    from pqreadiness.verification import engine as verification_engine
    from pqreadiness.verification import evidence as probe_evidence
    from pqreadiness.xmodule import properties
    target = tmp_path / "cipher.py"
    target.write_text("def encrypt(iv):\n    return b'fixed'\n",
                      encoding="utf-8")
    trusted_script = properties.probe(properties.PropertyCase(
        case_id="prop-1", kind="nonce-uniqueness", file="cipher.py",
        function="encrypt", line=2, args={"iv": b"\x00" * 16}), str(tmp_path))

    def _fake_probe(script: str, *, root, limits=None):
        return harness.Run(
            exit_code=0, result=evidence_payload,
            limits=limits or harness.Limits(timeout=10),
            probe_sha256=harness.hashlib.sha256(
                (harness.PREAMBLE + "\n" + script).encode()).hexdigest(),
            isolated=True, sandbox=harness.SANDBOX,
            run_id=harness.secrets.token_hex(16),
            started_at=harness._now_utc(),
        )

    def _fake_program(files, commands, *, root, limits=None, env=None):
        return harness.Run(limits=limits, isolated=False, sandbox="",
                           error="program runner stub", run_id=harness.secrets.token_hex(16),
                           started_at=harness._now_utc())

    originals = None
    try:
        if harness.available():
            result = harness.run(trusted_script,
                                 root=tmp_path,
                                 limits=harness.Limits(timeout=10))
            provenance = result.provenance()
            outside = harness.run(probe_script,
                                  root=tmp_path,
                                  limits=harness.Limits(timeout=10))
        else:
            run, _run_program, provenance_for_run, verify = harness._make_authority(
                _fake_probe, _fake_program)
            originals = (harness.run, harness.verify_provenance)
            harness.run, harness.verify_provenance = run, verify
            result = harness.run(trusted_script,
                                 root=tmp_path,
                                 limits=harness.Limits(timeout=10))
            provenance = provenance_for_run(result)
            outside = harness.run(probe_script,
                                  root=tmp_path,
                                  limits=harness.Limits(timeout=10))
        assert result.isolated is True

        # The same signed observations from a probe the engine did not
        # generate cannot confirm a finding on their own.
        outside_outcome, _detail, outside_assessment = \
            verification_engine.probe_assessment(outside)
        assert outside_outcome == "inconclusive"
        assert outside_assessment["observations_trusted"] is False
        assert outside_assessment["observations_verdict"] == "violation"

        finding = _finding("F-1", "uses random for key")
        finding["verification_status"] = "confirmed"
        derived = probe_evidence.outcome(probe_evidence.assess(result.result))
        finding["tests"] = [{"method": "unit-test", "outcome": derived,
                             "probe_result": result.result,
                             "probe_sha256": result.probe_sha256,
                             "harness": provenance}]
        item = risk.assess(finding)
        assert item["status"] == "potential"
        assert item["confirmed"] is False
        normalized, reason = verification_engine.normalize_record(finding["tests"][0])
        assert normalized is not None, reason
        assert normalized["observations_trusted"] is False
        assert normalized["status"] == "needs-manual-review"

        forged = dict(provenance)
        forged["signature"] = "0" * 64
        finding["tests"] = [{"method": "unit-test", "outcome": "reproduced",
                             "probe_sha256": result.probe_sha256, "harness": forged}]
        assert risk.assess(finding)["status"] == "potential"
    finally:
        if originals is not None:
            harness.run, harness.verify_provenance = originals


def _root_chain(findings, sequence, status=None, members=None):
    finding_ids = members or [f["id"] for f in findings]
    chain = {
        "id": "AP-root", "finding_ids": finding_ids,
        "finding_sequence": [{"finding_id": fid} for fid in sequence],
        "links": [{"from": finding_ids[0], "to": finding_ids[1],
                   "reason": "data-flow"}],
        "evidence_strength": 0.9, "verification_status": "candidate",
    }
    if status is not None:
        chain["sequence_status"] = status
    payload = correlation.discover(findings, {"chains": [chain]})
    return payload["hypotheses"][0]


def test_correlation_root_cause_requires_linear_complete_unique_sequence():
    findings = [_finding("F-1", "uses random"), _finding("F-2", "static IV"),
                _finding("F-3", "uses random")]
    for status in (None, "unknown"):
        hyp = _root_chain(findings, ["F-1", "F-2"], status=status,
                          members=["F-1", "F-2"])
        assert hyp["root_cause"]["finding_id"] is None
        assert hyp["root_cause"]["determined"] is False
        assert hyp["attack_path"]["sequence_status"] == "unknown"

    incomplete = _root_chain(findings, ["F-1", "F-2"], status="linear")
    assert incomplete["root_cause"]["finding_id"] is None
    assert incomplete["root_cause"]["determined"] is False

    duplicate = _root_chain(findings[:2], ["F-1", "F-1"], status="linear")
    assert duplicate["root_cause"]["finding_id"] is None
    assert duplicate["root_cause"]["determined"] is False

    linear = _root_chain(findings, ["F-1", "F-2", "F-3"], status="linear")
    assert linear["root_cause"]["finding_id"] == "F-1"
    assert linear["root_cause"]["determined"] is True
