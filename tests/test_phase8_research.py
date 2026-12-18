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


def _benchmark_evidence(**overrides):
    data = {"passed": True, "benchmark_id": "bench-static-iv",
            "cases_total": 20, "cases_passed": 20,
            "false_positives": 0, "false_negatives": 0}
    data.update(overrides)
    return data


def _regression_evidence(**overrides):
    data = {"passed": True, "suite": "tests/crypto",
            "tests_total": 40, "tests_passed": 40, "tests_failed": 0}
    data.update(overrides)
    return data


def _source(sid="nist-sp-800-38d", source_type="nist", content=TEXT,
            url="https://nvlpubs.nist.gov/38d", **overrides):
    data = {
        "source_id": sid, "title": "Block Cipher Modes", "url": url,
        "publisher": "NIST", "source_type": source_type,
        "published_at": "2007-11-01", "updated_at": "2007-11-01",
        "version": "1.0", "retrieved_at": "2026-12-16",
        "related_algorithms": ["AES-GCM"],
        "related_vulnerability_classes": ["static-iv"],
        "content": content,
    }
    data.update(overrides)
    return data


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
        source_type="nist", url="https://nvlpubs.nist.gov/38d",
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
    assert [r["source_id"] for r in records] == ["file-a.txt", "file-b.txt"]
    recursive = connectors.from_directory(tmp_path, source_type="library-doc",
                                          recursive=True)
    assert [r["source_id"] for r in recursive] == [
        "file-a.txt", "file-b.txt", "file-sub/c.txt"]
    with pytest.raises(ValueError):
        connectors.from_directory(tmp_path / "missing")


def test_directory_connector_source_ids_match_relative_paths(tmp_path):
    # a-b.txt and a/b.txt used to collapse into the same id "file-a-b".
    (tmp_path / "a-b.txt").write_text("flat", encoding="utf-8")
    (tmp_path / "a").mkdir()
    (tmp_path / "a" / "b.txt").write_text("nested", encoding="utf-8")
    records = connectors.from_directory(tmp_path, recursive=True)
    ids = [r["source_id"] for r in records]
    assert ids == ["file-a/b.txt", "file-a-b.txt"]
    assert len(set(ids)) == len(ids)
    assert len({r["checksum"] for r in records}) == 2


def test_file_connector_keeps_source_dates_apart_from_file_metadata(tmp_path):
    path = tmp_path / "spec.txt"
    path.write_text(TEXT, encoding="utf-8")
    record = connectors.from_file(path, source_type="nist")
    assert record["published_at"] == ""
    assert record["updated_at"] == ""
    assert record["file_modified_at"]  # local file metadata, not publication
    dated = connectors.from_file(path, source_type="nist",
                                 published_at="2007-11-01",
                                 updated_at="2007-11-01")
    assert dated["published_at"] == "2007-11-01"
    assert dated["updated_at"] == "2007-11-01"


def test_url_connector_requires_explicit_fetcher_and_verifies_checksum():
    entry = {
        "source_id": "rfc-5116", "title": "RFC 5116", "url": "https://example.test/5116",
        "publisher": "IETF", "source_type": "rfc", "published_at": "2008-01-01",
        "updated_at": "2008-01-01", "version": "1.0",
    }
    fetched_urls = []

    def fetch(url):
        fetched_urls.append(str(url))
        return TEXT.encode("utf-8")

    transport = connectors.MockTransport(fetch)
    public = lambda host: ["8.8.8.8"]
    record = connectors.from_url(entry, transport=transport, allow_test_transport=True, resolver=public)
    assert fetched_urls == ["https://example.test/5116"]
    assert record["checksum"] == sources.checksum(TEXT.encode("utf-8"))
    with pytest.raises(ValueError) as excinfo:
        connectors.from_url(entry)
    assert "explicit Transport" in str(excinfo.value)
    bad = dict(entry, checksum="sha256:" + "0" * 64)
    with pytest.raises(ValueError):
        connectors.from_url(bad, transport=transport, allow_test_transport=True, resolver=public)


def test_identical_content_under_new_id_is_deduplicated():
    result = sources.ingest([
        _source("nist-sp-800-38d"),
        _source("mirror-copy", "blog", url="https://mirror.test/38d"),
    ])
    assert [item["source_id"] for item in result["sources"]] == ["nist-sp-800-38d"]
    duplicates = result["duplicates"]
    assert duplicates[0]["source_id"] == "mirror-copy"
    assert duplicates[0]["duplicate_of"] == 0
    assert duplicates[0]["checksum"] == sources.checksum(TEXT.encode("utf-8"))
    assert duplicates[0]["url"] == "https://mirror.test/38d"
    assert duplicates[0]["independent"] is False  # same publisher, independence unknown
    assert result["conflicts"] == []


def test_revision_is_tracked_for_url_that_was_deduplicated():
    result = sources.ingest([
        _source("nist-orig"),
        _source("mirror-b", "blog", url="https://mirror-b.test/38d",
                publisher="Blog"),
        _source("mirror-b-new", "blog", url="https://mirror-b.test/38d",
                publisher="Blog", content=TEXT + " Revised."),
    ])
    revisions = result["revisions"]
    assert len(revisions) == 1
    assert revisions[0]["url"] == "https://mirror-b.test/38d"
    assert revisions[0]["source_id"] == "mirror-b-new"
    assert revisions[0]["supersedes"] == "mirror-b"
    assert result["conflicts"], "changed content on URL B must be a conflict"
    assert result["conflicts"][0]["url"] == "https://mirror-b.test/38d"
    assert result["conflicts"][0]["resolution"] == "human-review"


def test_dedup_keeps_provenance_of_every_independent_source():
    result = sources.ingest([
        _source("nist-sp-800-38d"),
        _source("mirror-copy", "blog", url="https://mirror.test/38d",
                publisher="Blog", published_at="2026-01-01",
                updated_at="2026-02-01", retrieved_at="2026-12-17"),
        _source("mirror-copy-2", "rfc", url="https://www.rfc-editor.org/38d",
                publisher="IETF"),
    ])
    kept = result["sources"][0]
    assert kept["checksum"] == sources.checksum(TEXT.encode("utf-8"))
    assert kept["publisher"] == "NIST"  # first source stays the record body
    prov = kept["provenance"]
    assert len(prov) == 3
    assert [p["source_id"] for p in prov] == [
        "nist-sp-800-38d", "mirror-copy", "mirror-copy-2"]
    mirror = prov[1]
    assert (mirror["publisher"], mirror["source_type"]) == ("Blog", "blog")
    assert (mirror["published_at"], mirror["updated_at"]) == ("2026-01-01", "2026-02-01")
    assert mirror["url"] == "https://mirror.test/38d"
    assert prov[2]["publisher"] == "IETF"
    # Only the two trusted, distinct-publisher sources confirm independently;
    # the unverified blog copy does not.
    assert prov[1]["independent"] is False
    assert prov[2]["independent"] is True
    assert kept["independent_confirmations"] == 1
    assert kept["independence"]["independent_primary_sources"] == 2
    assert len(result["sources"]) == 1 and result["conflicts"] == []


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
                 evidence=_benchmark_evidence())
    gate.advance(db, cid, "regression_tests", reviewer="carol", note="green",
                 evidence=_regression_evidence())
    gate.advance(db, cid, "approved_rule_pack", reviewer="dave", note="approved")
    pack = gate.export_rule_pack(db)
    provenance = pack["approved"][0]["source_provenance"]
    assert provenance and provenance[0]["checksum"] == source["checksum"]
    assert provenance[0]["trust_status"] == "authoritative"


def test_gate_requires_passed_exactly_true():
    source = sources.ingest([_source()])["sources"][0]
    knowledge = extract.extract(source, _proposal())
    db = gate.empty_db()
    db["sources"].append(source)
    db["knowledge"].append(knowledge)
    candidate = candidates.build(knowledge)
    gate.add_candidate(db, candidate)
    cid = candidate["candidate_id"]
    gate.advance(db, cid, "technical_review", reviewer="alice", note="checked")
    for bad in ("false", "true", 1, ""):
        with pytest.raises(ValueError, match="exactly True"):
            gate.advance(db, cid, "benchmark", reviewer="bob", note="bad",
                         evidence={"passed": bad})
    for bad in (None, ["passed", True], "passed"):
        with pytest.raises(ValueError, match="mapping|exactly True"):
            gate.advance(db, cid, "benchmark", reviewer="bob", note="bad",
                         evidence=bad)
    gate.advance(db, cid, "benchmark", reviewer="bob", note="passed",
                 evidence=_benchmark_evidence())
    for bad in ("false", "true", 1, ""):
        with pytest.raises(ValueError, match="exactly True"):
            gate.advance(db, cid, "regression_tests", reviewer="bob", note="bad",
                         evidence={**_regression_evidence(), "passed": bad})
    gate.advance(db, cid, "regression_tests", reviewer="bob", note="passed",
                 evidence=_regression_evidence())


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
