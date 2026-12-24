"""Stage 6 — Crypto Research Intelligence (master specification §8)."""
from __future__ import annotations

import json

import pytest

from pqreadiness import cli
from pqreadiness.research import candidates, extract, gate, sources

TEXT = (
    "Section 3: nonce reuse with a static IV breaks confidentiality. "
    "Safe pattern: a fresh random 96-bit nonce per message."
)


def _source(sid="nist-sp-800-38d", source_type="nist", content=TEXT):
    url = ("https://www.rfc-editor.org/rfc/rfc5116" if source_type == "rfc"
           else "https://nvlpubs.nist.gov/38d")
    publisher = "IETF" if source_type == "rfc" else "NIST"
    return {
        "source_id": sid, "title": "Block Cipher Modes", "url": url,
        "publisher": publisher, "source_type": source_type, "published_at": "2007-11-01",
        "updated_at": "2007-11-01", "version": "1.0", "retrieved_at": "2026-12-16",
        "related_algorithms": ["AES-GCM"], "related_vulnerability_classes": ["static-iv"],
        "content": content,
    }


def _proposal(sid="nist-sp-800-38d"):
    return {
        "source_id": sid,
        "vulnerability_class": "static-iv",
        "affected_algorithms": ["AES-GCM"],
        "affected_libraries": ["cryptography"],
        "affected_versions": ["<41"],
        "preconditions": ["same IV reused under same key"],
        "attack_model": "passive observer of two ciphertexts",
        "required_security_properties": ["unique nonce per encryption"],
        "known_vulnerable_patterns": ["cipher = AES.new(key, AES.MODE_GCM, nonce=b'0'*12)"],
        "known_safe_patterns": ["nonce = os.urandom(12)"],
        "mitigations": ["generate a fresh random nonce"],
        "references": ["https://nvlpubs.nist.gov/38d"],
        "evidence": [{"quote": "nonce reuse with a static IV breaks confidentiality"}],
    }


def test_ingestion_keeps_provenance_and_checksum():
    result = sources.ingest([_source(), _source("rfc-5116", "rfc", "RFC 5116 text")])
    by_id = {item["source_id"]: item for item in result["sources"]}
    assert by_id["nist-sp-800-38d"]["checksum"].startswith("sha256:")
    assert by_id["nist-sp-800-38d"]["trust_status"] == "authoritative"
    assert by_id["rfc-5116"]["trust_status"] == "authoritative"
    assert by_id["nist-sp-800-38d"]["trust_rank"] == by_id["rfc-5116"]["trust_rank"] == 5
    for field in sources.REQUIRED_FIELDS:
        assert field in by_id["nist-sp-800-38d"]


def test_unknown_source_type_is_unverified_not_trusted():
    raw = _source("blog-1", "blog")
    raw["checksum"] = None
    item = sources.ingest([raw])["sources"][0]
    assert item["trust_status"] == "unverified"
    assert item["trust_rank"] == 1


def test_checksum_mismatch_is_rejected():
    raw = _source()
    raw["checksum"] = "sha256:" + "0" * 64
    with pytest.raises(ValueError):
        sources.ingest([raw])


def test_extraction_requires_quote_from_source():
    source = sources.ingest([_source()])["sources"][0]
    ok = extract.extract(source, _proposal())
    for field in extract.KNOWLEDGE_FIELDS:
        assert field in ok
    assert ok["evidence"][0]["source_id"] == "nist-sp-800-38d"
    bad = _proposal()
    bad["evidence"] = [{"quote": "a quote that is not in the document"}]
    with pytest.raises(ValueError):
        extract.extract(source, bad)


def test_extract_all_refuses_unknown_source_and_ungrounded_quote():
    source = sources.ingest([_source()])["sources"][0]
    unknown = _proposal("missing-source")
    ungrounded = _proposal()
    ungrounded["evidence"] = [{"quote": "invented"}]
    result = extract.extract_all([source], [_proposal(), unknown, ungrounded])
    assert len(result["knowledge"]) == 1
    assert len(result["refused"]) == 2


def test_candidate_has_required_fields_and_refuses_incomplete():
    source = sources.ingest([_source()])["sources"][0]
    knowledge = extract.extract(source, _proposal())
    built = candidates.generate([knowledge])
    assert len(built["candidates"]) == 1
    candidate = built["candidates"][0]
    assert candidates.validate_candidate(candidate) == []
    for field in candidates.REQUIRED:
        assert field in candidate
    assert candidate["status"] == "candidate"
    assert candidate["positive_tests"] and candidate["negative_tests"]
    incomplete = dict(knowledge)
    incomplete["known_safe_patterns"] = []
    result = candidates.generate([incomplete])
    assert result["candidates"] == []
    assert result["skipped"]


def test_review_gate_requires_order_reviewer_and_evidence():
    source = sources.ingest([_source()])["sources"][0]
    knowledge = extract.extract(source, _proposal())
    db = gate.empty_db()
    candidate = candidates.build(knowledge)
    gate.add_candidate(db, candidate)
    cid = candidate["candidate_id"]
    with pytest.raises(ValueError):
        gate.advance(db, cid, "benchmark", reviewer="alice", note="skip")
    with pytest.raises(ValueError):
        gate.advance(db, cid, "technical_review", reviewer="", note="ok")
    gate.advance(db, cid, "technical_review", reviewer="alice", note="looks sound")
    with pytest.raises(ValueError):
        gate.advance(db, cid, "benchmark", reviewer="bob", note="ran")
    gate.advance(db, cid, "benchmark", reviewer="bob", note="benchmark passed",
                 evidence={"passed": True, "benchmark_id": "bench-1",
                           "cases_total": 4, "cases_passed": 4,
                           "false_positives": 0, "false_negatives": 0})
    with pytest.raises(ValueError):
        gate.advance(db, cid, "regression_tests", reviewer="carol", note="ran")
    gate.advance(db, cid, "regression_tests", reviewer="carol", note="tests green",
                 evidence={"passed": True, "suite": "crypto",
                           "tests_total": 8, "tests_passed": 8, "tests_failed": 0})
    gate.advance(db, cid, "approved_rule_pack", reviewer="dave", note="approved")
    pack = gate.export_rule_pack(db)
    assert len(pack["approved"]) == 1
    assert pack["withheld"] == 0


def test_unapproved_candidate_is_never_exported():
    source = sources.ingest([_source()])["sources"][0]
    knowledge = extract.extract(source, _proposal())
    db = gate.empty_db()
    gate.add_candidate(db, candidates.build(knowledge))
    pack = gate.export_rule_pack(db)
    assert pack["approved"] == []
    assert pack["withheld"] == 1


def test_cli_research_pipeline_grounded_and_gated(tmp_path):
    db = tmp_path / "research.json"
    input_file = tmp_path / "sources.json"
    input_file.write_text(json.dumps([_source()]), encoding="utf-8")
    assert cli.main(["research", "ingest", "--db", str(db),
                     "--input", str(input_file)]) == 0
    proposals = tmp_path / "proposals.json"
    proposals.write_text(json.dumps([_proposal()]), encoding="utf-8")
    assert cli.main(["research", "extract", "--db", str(db),
                     "--input", str(proposals)]) == 0
    assert cli.main(["research", "candidate", "--db", str(db)]) == 0
    data = json.loads(db.read_text(encoding="utf-8"))
    cid = data["candidates"][0]["candidate_id"]
    for stage in ("technical_review", "benchmark", "regression_tests",
                  "approved_rule_pack"):
        cmd = ["research", "review", "--db", str(db), "--id", cid,
               "--stage", stage, "--reviewer", "alice", "--note", "checked"]
        if stage == "benchmark":
            cmd += ["--evidence", json.dumps({"passed": True, "benchmark_id": "b1",
                "cases_total": 4, "cases_passed": 4, "false_positives": 0, "false_negatives": 0})]
        if stage == "regression_tests":
            cmd += ["--evidence", json.dumps({"passed": True, "suite": "s",
                "tests_total": 4, "tests_passed": 4, "tests_failed": 0})]
        assert cli.main(cmd) == 0
    out = tmp_path / "rulepack.json"
    assert cli.main(["research", "export", "--db", str(db), "--output", str(out)]) == 0
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert len(payload["approved"]) == 1
    assert payload["approved"][0]["candidate_id"] == cid
