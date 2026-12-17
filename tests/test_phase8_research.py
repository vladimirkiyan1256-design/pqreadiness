"""Phase 8 — Research Intelligence connectors, dedupe, conflicts (§8)."""
from __future__ import annotations

import json

import pytest

from pqreadiness import cli
from pqreadiness.research import (
    candidates,
    conflicts,
    connectors,
    extract,
    gate,
    sources,
)

TEXT = (
    "Section 3: nonce reuse with a static IV breaks confidentiality. "
    "Safe pattern: a fresh random 96-bit nonce per message."
)


def _source(sid="nist-sp-800-38d", source_type="nist", content=TEXT,
            url="https://example.test/38d"):
    return {
        "source_id": sid, "title": "Block Cipher Modes", "url": url,
        "publisher": "NIST", "source_type": source_type,
        "published_at": "2007-11-01", "updated_at": "2007-11-01",
        "version": "1.0", "retrieved_at": "2026-12-16",
        "related_algorithms": ["AES-GCM"],
        "related_vulnerability_classes": ["static-iv"],
        "content": content,
    }


def _proposal(sid="nist-sp-800-38d", **overrides):
    data = {
        "source_id": sid,
        "vulnerability_class": "static-iv",
        "affected_algorithms": ["AES-GCM"],
        "affected_libraries": ["cryptography"],
        "affected_versions": ["<41"],
        "preconditions": ["same IV reused under same key"],
        "attack_model": "passive observer of two ciphertexts",
        "required_security_properties": ["unique nonce per encryption"],
        "known_vulnerable_patterns": ["nonce=b'0'*12"],
        "known_safe_patterns": ["nonce = os.urandom(12)"],
        "mitigations": ["generate a fresh random nonce"],
        "references": ["https://example.test/38d"],
        "evidence": [{"quote": "nonce reuse with a static IV breaks confidentiality"}],
    }
    data.update(overrides)
    return data


def test_file_connector_builds_provenance_and_checksum(tmp_path):
    path = tmp_path / "spec.txt"
    path.write_text(TEXT, encoding="utf-8")
    record = connectors.from_file(
        path, source_id="nist-sp-800-38d", publisher="NIST",
        source_type="nist", url="https://example.test/38d",
        related_algorithms=["AES-GCM"],
        related_vulnerability_classes=["static-iv"])
    item = sources.ingest([record])["sources"][0]
    assert item["checksum"] == sources.checksum(TEXT.encode("utf-8"))
    assert item["trust_status"] == "authoritative"
    assert item["title"] == "spec.txt"
    assert item["retrieved_at"]


def test_directory_connector_is_sorted_and_scoped(tmp_path):
    (tmp_path / "b.txt").write_text("b text", encoding="utf-8")
    (tmp_path / "a.txt").write_text("a text", encoding="utf-8")
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "c.txt").write_text("c text", encoding="utf-8")
    records = connectors.from_directory(tmp_path, source_type="library-doc")
    assert [r["source_id"] for r in records] == ["file-a", "file-b"]
    recursive = connectors.from_directory(tmp_path, source_type="library-doc",
                                          recursive=True)
    assert [r["source_id"] for r in recursive] == [
        "file-a", "file-b", "file-sub-c"]
    with pytest.raises(ValueError):
        connectors.from_directory(tmp_path / "missing")


def test_url_connector_requires_explicit_fetcher_and_verifies_checksum():
    entry = {
        "source_id": "rfc-5116", "title": "RFC 5116", "url": "https://example.test/5116",
        "publisher": "IETF", "source_type": "rfc", "published_at": "2008-01-01",
        "updated_at": "2008-01-01", "version": "1.0",
    }
    fetched_urls = []

    def fetch(url):
        fetched_urls.append(url)
        return TEXT.encode("utf-8")

    record = connectors.from_url(entry, fetch=fetch)
    assert fetched_urls == ["https://example.test/5116"]
    assert record["checksum"] == sources.checksum(TEXT.encode("utf-8"))
    with pytest.raises(ValueError) as excinfo:
        connectors.from_url(entry)
    assert "explicit fetch" in str(excinfo.value)
    bad = dict(entry, checksum="sha256:" + "0" * 64)
    with pytest.raises(ValueError):
        connectors.from_url(bad, fetch=fetch)


def test_identical_content_under_new_id_is_deduplicated():
    result = sources.ingest([
        _source("nist-sp-800-38d"),
        _source("mirror-copy", "blog", url="https://mirror.test/38d"),
    ])
    assert [item["source_id"] for item in result["sources"]] == ["nist-sp-800-38d"]
    assert result["duplicates"] == [{
        "source_id": "mirror-copy",
        "duplicate_of": "nist-sp-800-38d",
        "checksum": sources.checksum(TEXT.encode("utf-8")),
    }]
    assert result["conflicts"] == []


def test_same_url_with_changed_content_is_revision_and_conflict():
    result = sources.ingest([
        _source("nist-old", content=TEXT),
        _source("nist-new", content=TEXT + " Errata."),
    ])
    assert len(result["sources"]) == 2
    assert result["revisions"][0]["supersedes"] == "nist-old"
    assert result["revisions"][0]["source_id"] == "nist-new"
    conflict = result["conflicts"][0]
    assert conflict["resolution"] == "human-review"
    assert conflict["source_ids"] == ["nist-old", "nist-new"]


def test_conflicting_knowledge_is_reported_for_human_review():
    source_a = sources.ingest([_source("nist-sp-800-38d")])["sources"][0]
    source_b = sources.ingest([
        _source("lib-doc-1", "library-doc",
                url="https://example.test/lib", content=TEXT)])["sources"][0]
    knowledge_a = extract.extract(source_a, _proposal("nist-sp-800-38d"))
    knowledge_b = extract.extract(
        source_b, _proposal("lib-doc-1", mitigations=["disable encryption"]))
    report = conflicts.detect([knowledge_a, knowledge_b], [source_a, source_b])
    assert report["count"] >= 1
    found = [item for item in report["conflicts"]
             if item["field"] == "mitigations"]
    assert found
    conflict = found[0]
    assert conflict["resolution"] == "human-review"
    assert {pos["source_id"] for pos in conflict["positions"]} == {
        "nist-sp-800-38d", "lib-doc-1"}
    assert conflict["higher_trust_sources"] == ["nist-sp-800-38d"]


def test_agreeing_knowledge_has_no_conflicts():
    source = sources.ingest([_source()])["sources"][0]
    knowledge = extract.extract(source, _proposal())
    report = conflicts.detect([knowledge, dict(knowledge,
                                              knowledge_id="k-copy")], [source])
    assert report["count"] == 0


def test_review_gate_refuses_automated_reviewer_and_exports_provenance():
    source = sources.ingest([_source()])["sources"][0]
    knowledge = extract.extract(source, _proposal())
    db = gate.empty_db()
    db["sources"].append(source)
    db["knowledge"].append(knowledge)
    candidate = candidates.build(knowledge)
    gate.add_candidate(db, candidate)
    cid = candidate["candidate_id"]
    with pytest.raises(ValueError):
        gate.advance(db, cid, "technical_review", reviewer="system", note="auto")
    gate.advance(db, cid, "technical_review", reviewer="alice", note="checked")
    gate.advance(db, cid, "benchmark", reviewer="bob", note="passed",
                 evidence={"passed": True})
    gate.advance(db, cid, "regression_tests", reviewer="carol", note="green",
                 evidence={"passed": True})
    gate.advance(db, cid, "approved_rule_pack", reviewer="dave", note="approved")
    pack = gate.export_rule_pack(db)
    provenance = pack["approved"][0]["source_provenance"]
    assert provenance and provenance[0]["checksum"] == source["checksum"]
    assert provenance[0]["trust_status"] == "authoritative"


def test_cli_ingest_files_and_conflicts(tmp_path, capsys):
    docs = tmp_path / "docs"
    docs.mkdir()
    (docs / "a.txt").write_text(TEXT, encoding="utf-8")
    (docs / "b.txt").write_text(TEXT, encoding="utf-8")
    db = tmp_path / "research.json"
    assert cli.main(["research", "ingest-files", "--db", str(db),
                     "--input", str(docs), "--source-type", "nist",
                     "--publisher", "NIST"]) == 0
    assert "duplicates: 1" in capsys.readouterr().out
    data = json.loads(db.read_text(encoding="utf-8"))
    assert len(data["sources"]) == 1
    assert len(data["duplicates"]) == 1
    proposals = tmp_path / "proposals.json"
    proposals.write_text(json.dumps([_proposal("file-a")]), encoding="utf-8")
    assert cli.main(["research", "extract", "--db", str(db),
                     "--input", str(proposals)]) == 0
    out = tmp_path / "conflicts.json"
    assert cli.main(["research", "conflicts", "--db", str(db),
                     "--output", str(out)]) == 0
    report = json.loads(out.read_text(encoding="utf-8"))
    assert report["count"] == 0
    assert cli.main(["research", "status", "--db", str(db)]) == 0
