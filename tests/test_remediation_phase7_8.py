"""Remediation Phase 7–8 — trust integrity and research validation."""
from __future__ import annotations

import copy
import hashlib
import json
import socket

import pytest

from pqreadiness import harness, verify
from pqreadiness.research import conflicts, connectors, extract, gate, sources
from pqreadiness.verification.engine import normalize_record

TEXT = (
    "Section 3: nonce reuse with a static IV breaks confidentiality. "
    "Safe pattern: a fresh random 96-bit nonce per message."
)
NIST_URL = "https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38d.pdf"


def _needs_bwrap():
    return pytest.mark.skipif(not harness.available(),
                              reason="bubblewrap sandbox is not available")


def _source(sid="nist-sp-800-38d", source_type="nist", content=TEXT,
            url=NIST_URL, **overrides):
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
        "references": [NIST_URL],
        "evidence": [{"quote": "nonce reuse with a static IV breaks confidentiality"}],
    }
    data.update(overrides)
    return data


# --- P0: provenance signing, attestation and replay -------------------------

@_needs_bwrap()
def test_verification_refuses_tampered_and_replayed_attestations(tmp_path):
    root = tmp_path
    (root / "cipher.py").write_text("key = b'static'\n", encoding="utf-8")
    first = harness.run("finish('reproduced', 'first')\n", root=root,
                        limits=harness.Limits(timeout=10))
    second = harness.run("finish('not-reproduced', 'second')\n", root=root,
                         limits=harness.Limits(timeout=10))
    assert first.outcome == "reproduced" and second.outcome == "not-reproduced"

    def record_for(result, proof):
        return {
            "method": "reproduction-harness", "claim": "defect",
            "outcome": result.outcome, "detail": result.detail,
            "probe_sha256": result.probe_sha256, "exit_code": result.exit_code,
            "limits": result.limits.to_dict(), "run_id": result.run_id,
            "harness": proof,
        }

    # Genuine provenance from first run replayed for the second run.
    replayed = record_for(second, first.provenance())
    admitted, reason = normalize_record(replayed)
    assert admitted is None and reason

    # Unsigned external JSON record claiming a reproduced result.
    external = record_for(first, first.provenance())
    external["harness"] = {key: value for key, value in external["harness"].items()
                           if key != "signature"}
    admitted, reason = normalize_record(external)
    assert admitted is None and reason

    # Signature made for another payload does not transfer.
    moved = record_for(first, dict(first.provenance(), outcome="not-reproduced"))
    admitted, reason = normalize_record(moved)
    assert admitted is None and reason


def test_hand_made_run_never_gets_trusted_provenance(tmp_path):
    manual = harness.Run(
        result={"outcome": "reproduced", "detail": "hand made"},
        isolated=True, sandbox="bwrap", probe_sha256="a" * 64,
        limits=harness.Limits(timeout=10), exit_code=0, timed_out=False,
        run_id="deadbeef" * 4,
    )
    proof = manual.provenance()
    assert proof["attested"] is False and proof["signature"] == ""
    record, reason = normalize_record({
        "method": "reproduction-harness", "claim": "defect",
        "outcome": "reproduced", "detail": "hand made",
        "probe_sha256": "a" * 64, "exit_code": 0,
        "limits": harness.Limits(timeout=10).to_dict(),
        "run_id": manual.run_id, "harness": proof,
    })
    assert record is None
    assert "attest" in reason or "signature" in reason


def test_attestation_cannot_be_issued_outside_run():
    manual = harness.Run(
        result={"outcome": "reproduced", "detail": "hand made"},
        isolated=True, sandbox="bwrap", probe_sha256="a" * 64,
        limits=harness.Limits(timeout=10), exit_code=0, timed_out=False,
        run_id="feedface" * 4,
    )
    assert not hasattr(harness, "_issue_attestation")
    assert not hasattr(harness, "_SIGNING_KEY")
    assert not hasattr(harness, "_ATTESTATION_KEY")
    assert not hasattr(harness, "_ISSUED_ATTESTATIONS")
    for name in dir(harness):
        candidate = getattr(harness, name)
        if name in ("Run",) or not callable(candidate):
            continue
        try:
            candidate(manual)
        except TypeError:
            continue
        except Exception:
            continue
    assert manual.provenance()["attested"] is False
    assert harness.verify_provenance(manual.provenance()) != ""


def test_verification_engine_refuses_unsupported_as_confirmation(tmp_path, monkeypatch):
    monkeypatch.setattr(harness, "_SANDBOX_AVAILABLE", False)
    result = harness.run("finish('reproduced', 'x')\n", root=tmp_path)
    assert result.outcome == "unsupported"
    record, reason = normalize_record({
        "method": "reproduction-harness", "claim": "defect",
        "outcome": "reproduced", "detail": result.detail,
        "probe_sha256": result.probe_sha256, "exit_code": result.exit_code,
        "limits": result.limits.to_dict(), "run_id": result.run_id,
        "harness": result.provenance(),
    })
    assert record is None and reason


# --- P1: source authenticity and URL safety ---------------------------------

@pytest.mark.parametrize("publisher", [
    "Not NIST",
    "NIST impersonator",
    "NIST, but not really",
    "Not IETF",
    "Not MITRE",
])
def test_publisher_identity_requires_exact_name(publisher):
    item = sources.ingest([_source(
        "spoofed-publisher", url="https://www.nist.gov/publications/sp800-38d",
        publisher=publisher)])["sources"][0]
    assert item["trust_status"] == "unverified"
    assert item["authenticity"]["verified"] is False


@pytest.mark.parametrize("publisher", [
    "NIST",
    "National Institute of Standards and Technology",
    "nist",
])
def test_publisher_identity_accepts_official_name(publisher):
    item = sources.ingest([_source(
        "official-nist", url="https://www.nist.gov/publications/sp800-38d",
        publisher=publisher)])["sources"][0]
    assert item["trust_status"] == "authoritative"
    assert item["authenticity"]["verified"] is True


def test_source_type_and_publisher_metadata_cannot_grant_trust():
    cases = [
        _source("spoofed-nist", url="https://evil.example/38d"),
        _source("spoofed-publisher", url="https://nvlpubs.nist.gov/38d",
                publisher="Not NIST"),
        _source("missing-url", url=""),
        _source("missing-publisher", publisher=""),
        _source("unknown-type", source_type="official-blog",
                url="https://nvlpubs.nist.gov/38d"),
    ]
    result = sources.ingest(cases)
    for item in result["sources"]:
        assert item["trust_status"] == "unverified", item["source_id"]
        assert item["trust_rank"] == 1
        assert item["authenticity"]["verified"] is False
    with pytest.raises(ValueError, match="scheme"):
        sources.ingest([_source("http-not-https", url="http://nvlpubs.nist.gov/38d")])


def test_verified_domain_publisher_and_type_grant_trust():
    good = sources.ingest([
        _source(),
        _source("rfc-1", "rfc", url="https://www.rfc-editor.org/rfc/rfc5116",
                publisher="IETF", content="RFC 5116 text"),
        _source("ghsa-1", "ghsa", url="https://github.com/advisories/GHSA-xxxx",
                publisher="GitHub", content="GHSA text"),
    ])["sources"]
    assert [item["trust_status"] for item in good] == [
        "authoritative", "authoritative", "curated"]
    assert good[0]["verified_source_type"] == "nist"
    assert good[0]["authenticity"]["verified"] is True


@pytest.mark.parametrize("url", [
    "http://example.org/doc",
    "file:///etc/passwd",
    "ftp://example.org/doc",
    "javascript:alert(1)",
    "https://user:pass@example.org/doc",
    "https://localhost/doc",
    "https://metadata.google.internal/computeMetadata/v1/",
    "https://127.0.0.1/doc",
    "https://10.0.0.5/doc",
    "https://169.254.169.254/latest/meta-data/",
    "https://192.168.1.1/doc",
    "https://[::1]/doc",
    "https://[fe80::1]/doc",
    "https://example.org:8080/doc",
    "https://2130706433/doc",
    "https://example.org/doc with space",
])
def test_url_connector_refuses_unsafe_urls(url):
    called = []
    with pytest.raises(ValueError):
        connectors.from_url(
            {"source_id": "x", "url": url, "title": "t", "publisher": "p",
             "source_type": "nist"},
            allow_test_transport=True, transport=connectors.MockTransport(
                lambda target: called.append(target) or b"text"))
    assert called == [], "fetch must never run for a refused URL"


def test_url_connector_refuses_bare_callable_transport():
    """API-level guarantee: only a Transport object may be plugged in."""
    entry = {"source_id": "x", "title": "t", "publisher": "NIST",
             "source_type": "nist", "url": "https://a.example/doc"}

    def bare(target):  # would re-resolve the hostname: loses the pin
        return b"text"

    with pytest.raises(ValueError, match="Transport"):
        connectors.from_url(entry, transport=bare,
                            resolver=lambda host: ["8.8.8.8"])
    with pytest.raises(ValueError, match="explicit Transport"):
        connectors.from_url(entry, resolver=lambda host: ["8.8.8.8"])
    record = connectors.from_url(
        entry, allow_test_transport=True, transport=connectors.MockTransport(bare),
        resolver=lambda host: ["8.8.8.8"])
    assert record["checksum"] == sources.checksum(b"text")


def test_url_connector_validates_redirects_hosts_content_type_and_size():
    entry = {"source_id": "x", "title": "t", "publisher": "NIST",
             "source_type": "nist", "url": "https://nvlpubs.nist.gov/doc"}
    public = lambda host: ["8.8.8.8"]
    with pytest.raises(ValueError, match="allowed hosts"):
        connectors.from_url(
            {**entry, "url": "https://evil.example/doc"},
            allow_test_transport=True, transport=connectors.MockTransport(lambda target: b"text"),
            allowed_hosts=["nist.gov"],
            resolver=public)
    with pytest.raises(ValueError, match="public|internal|loopback|metadata"):
        connectors.from_url(
            entry, allow_test_transport=True, transport=connectors.MockTransport(
                lambda target: {"content": b"text",
                                "final_url": "https://127.0.0.1/admin"}),
            resolver=public)
    with pytest.raises(ValueError, match="too many redirects"):
        connectors.from_url(
            entry, allow_test_transport=True, transport=connectors.MockTransport(lambda target: {
                "content": b"text",
                "redirects": ["https://a.example/1", "https://b.example/2",
                              "https://c.example/3", "https://d.example/4"]}),
            resolver=public)
    with pytest.raises(ValueError, match="content type"):
        connectors.from_url(
            entry, allow_test_transport=True, transport=connectors.MockTransport(
                lambda target: {"content": b"MZ...",
                                "content_type": "application/x-msdownload"}),
            resolver=public)
    with pytest.raises(ValueError, match="exceeds limit"):
        connectors.from_url(entry, max_bytes=1024,
                            allow_test_transport=True, transport=connectors.MockTransport(
                                lambda target: b"x" * 2048),
                            resolver=public)
    with pytest.raises(ValueError, match="public destination"):
        connectors.from_url(entry, resolver=lambda host: ["10.0.0.7"],
                            allow_test_transport=True, transport=connectors.MockTransport(
                                lambda target: b"x"))
    # Valid flow with checksum, resolver on public address and redirect chain.
    data = b"public document"
    record = connectors.from_url(
        entry, allow_test_transport=True, transport=connectors.MockTransport(lambda target: {
            "content": data, "checksum": sources.checksum(data),
            "content_type": "text/plain; charset=utf-8",
            "redirects": ["https://nvlpubs.nist.gov/moved"]}),
        resolver=lambda host: ["8.8.8.8"])
    assert record["checksum"] == sources.checksum(data)


def test_url_connector_pins_validated_address_and_redirects_before_connecting():
    entry = {"source_id": "x", "title": "t", "publisher": "NIST",
             "source_type": "nist", "url": "https://a.example/doc"}
    resolved = []

    def resolver(host):
        resolved.append(host)
        return {"a.example": ["8.8.8.8"], "b.example": ["1.1.1.1"]}[host]

    fetched = []

    def fetch(target):
        fetched.append((str(target), target.host, target.address))
        if len(fetched) == 1:
            return {"status": 302, "location": "https://b.example/moved"}
        return {"content": b"public document", "content_type": "text/plain"}

    transport = connectors.MockTransport(fetch)

    record = connectors.from_url(entry, transport=transport, allow_test_transport=True, resolver=resolver)
    assert record["checksum"] == sources.checksum(b"public document")
    assert resolved == ["a.example", "b.example"]
    assert fetched == [
        ("https://a.example/doc", "a.example", "8.8.8.8"),
        ("https://b.example/moved", "b.example", "1.1.1.1"),
    ]


def test_url_connector_refuses_redirect_to_private_ip_before_request():
    entry = {"source_id": "x", "title": "t", "publisher": "NIST",
             "source_type": "nist", "url": "https://a.example/doc"}
    calls = []

    def resolver(host):
        return ["8.8.8.8"] if host == "a.example" else ["127.0.0.1"]

    def fetch(target):
        calls.append((target.host, target.address))
        return {"status": 302, "location": "https://b.example/admin"}

    transport = connectors.MockTransport(fetch)

    with pytest.raises(ValueError, match="public destination"):
        connectors.from_url(entry, transport=transport, allow_test_transport=True, resolver=resolver)
    assert calls == [("a.example", "8.8.8.8")]


def test_url_connector_refuses_when_any_resolved_address_is_private():
    entry = {"source_id": "x", "title": "t", "publisher": "NIST",
             "source_type": "nist", "url": "https://a.example/doc"}
    called = []
    with pytest.raises(ValueError, match="public destination"):
        connectors.from_url(
            entry, allow_test_transport=True, transport=connectors.MockTransport(
                lambda target: called.append(target) or b"x"),
            resolver=lambda host: ["8.8.8.8", "10.0.0.5"])
    assert called == []


def test_fetch_pinned_connects_to_ip_with_host_sni(monkeypatch):
    seen = {}

    class FakeSocket:
        pass

    class FakeContext:
        def wrap_socket(self, sock, server_hostname=None):
            seen["sni"] = server_hostname
            return sock

    def fake_create_connection(address, timeout=None, source_address=None):
        seen["address"] = address
        return FakeSocket()

    monkeypatch.setattr(connectors.socket, "create_connection", fake_create_connection)
    target = connectors.PinnedURL(
        "https://nist.example/doc", host="nist.example", port=443,
        address="8.8.8.8")
    conn = connectors._PinnedHTTPSConnection("nist.example", 443, "8.8.8.8")
    conn._context = FakeContext()
    conn.connect()
    assert seen == {"address": ("8.8.8.8", 443), "sni": "nist.example"}
    with pytest.raises(ValueError, match="PinnedURL"):
        connectors.fetch_pinned("https://nist.example/doc")


def test_tracking_parameters_and_formatting_do_not_create_new_documents():
    result = sources.ingest([
        _source("orig", url=NIST_URL + "?utm_source=feed&fbclid=1"),
        _source("tracked", url="https://nvlpubs.nist.gov/nistpubs/Legacy/SP/"
                "nistspecialpublication800-38d.pdf?utm_medium=email"),
        _source("formatted", content="  " + TEXT.replace(" ", "  ") + "\r\n"),
    ])
    assert len(result["sources"]) == 1
    kept = result["sources"][0]
    assert len(result["duplicates"]) == 2
    assert kept["unique_urls"] == 1
    assert kept["unique_documents"] == 1
    assert kept["independent_confirmations"] == 0


def test_independence_rules_for_same_publisher_and_reprints():
    # 1. Two URLs of one publisher with independent documents.
    two_docs = sources.ingest([
        _source("nist-a", content=TEXT),
        _source("nist-b", content="Another NIST document " + TEXT),
    ])["sources"]
    assert len(two_docs) == 2
    assert all(item["independent_confirmations"] == 0 for item in two_docs)

    # 2. Two URLs of one publisher with the same document.
    same_doc = sources.ingest([
        _source("nist-a"),
        _source("nist-b", url="https://csrc.nist.gov/38d"),
    ])["sources"][0]
    assert same_doc["independence"]["independent_primary_sources"] == 1
    assert same_doc["independent_confirmations"] == 0
    assert same_doc["unique_urls"] == 2

    # 3. Two publishers reprinting one material (same origin group).
    reprint = sources.ingest([
        _source("nist-a", independence_group="origin:sp-800-38d"),
        _source("rfc-reprint", "rfc", url="https://www.rfc-editor.org/38d",
                publisher="IETF", independence_group="origin:sp-800-38d"),
    ])["sources"][0]
    assert reprint["independence"]["independent_primary_sources"] == 1
    assert reprint["independent_confirmations"] == 0
    assert reprint["provenance"][1]["independent"] is False
    assert "independence_group" in reprint["provenance"][1]["independence_reason"]

    # Two genuinely independent trusted publishers do confirm.
    independent = sources.ingest([
        _source("nist-a"),
        _source("rfc-independent", "rfc", url="https://www.rfc-editor.org/38d",
                publisher="IETF"),
    ])["sources"][0]
    assert independent["independence"]["independent_primary_sources"] == 2
    assert independent["independent_confirmations"] == 1


# --- P1/P2: conflicts and gate ----------------------------------------------

def test_conflicts_distinguish_trust_and_never_auto_resolve():
    trusted = sources.ingest([_source("nist-sp-800-38d")])["sources"][0]
    spoofed = sources.ingest([
        _source("spoof", url="https://evil.example/38d")])["sources"][0]
    untrusted = sources.ingest([
        _source("blog", "blog", url="https://blog.example/38d",
                publisher="Somebody")])["sources"][0]
    k_nist = extract.extract(trusted, _proposal("nist-sp-800-38d"))
    k_spoof = extract.extract(
        spoofed, _proposal("spoof", mitigations=["disable encryption"]))
    k_blog = extract.extract(
        untrusted, _proposal("blog", mitigations=["do nothing"]))
    report = conflicts.detect([k_nist, k_spoof, k_blog],
                              [trusted, spoofed, untrusted])
    found = [c for c in report["conflicts"] if c["field"] == "mitigations"]
    assert found
    trusted_categories = {c["category"] for c in found}
    assert "authoritative_vs_unverified" in trusted_categories
    assert report["blocking_count"] >= 1
    for conflict in found:
        assert conflict["resolution"] == "human-review"
        assert conflict["resolution_status"] == "open"
        assert conflict["conflict_type"] == "semantic-conflict"
        by_id = {pos["source_id"]: pos for pos in conflict["positions"]}
        assert by_id["spoof"]["trust_status"] == "unverified"
        assert by_id["nist-sp-800-38d"]["trust_status"] == "authoritative"
        assert by_id["nist-sp-800-38d"]["trust_rank"] == 5
        assert "url" in by_id["nist-sp-800-38d"]
        assert "provenance" in by_id["nist-sp-800-38d"]
    conflict = found[0]
    blocking_before = len(conflicts.unresolved_critical(report))
    with pytest.raises(ValueError):
        conflicts.record_resolution(report, conflict["conflict_id"],
                                    reviewer="system", decision="accept-a",
                                    reason="auto")
    conflicts.record_resolution(report, conflict["conflict_id"],
                                reviewer="alice", decision="accept-a",
                                reason="primary document checked")
    assert conflict["resolution_status"] == "reviewed"
    assert len(conflict["resolution_history"]) == 1
    assert len(conflicts.unresolved_critical(report)) == blocking_before - 1
    # Keeping the original open position is preserved in the history entry.
    assert conflict["resolution_history"][0]["reviewer"] == "alice"


def test_two_unverified_sources_do_not_become_authoritative_conflict():
    a = sources.ingest([_source("a", "blog", url="https://a.example/x")])["sources"][0]
    b = sources.ingest([_source("b", "blog", url="https://b.example/x")])["sources"][0]
    report = conflicts.detect(
        [extract.extract(a, _proposal("a", mitigations=["x"])),
         extract.extract(b, _proposal("b", mitigations=["y"]))],
        [a, b])
    assert report["conflicts"]
    conflict = next(c for c in report["conflicts"] if c["field"] == "mitigations")
    assert conflict["category"] == "unverified_vs_unverified"
    assert conflict["severity"] == "unverified-disagreement"
    assert report["blocking_count"] == 0


def test_temporal_revision_is_its_own_conflict_kind():
    result = sources.ingest([
        _source("nist-old"),
        _source("nist-new", content=TEXT + " Errata."),
    ])
    assert result["revisions"]
    conflict = result["conflicts"][0]
    assert conflict["conflict_type"] == "temporal-revision"
    assert conflict["resolution"] == "human-review"
    assert conflict["conflict_id"]


def _candidate_db():
    source = sources.ingest([_source()])["sources"][0]
    knowledge = extract.extract(source, _proposal())
    from pqreadiness.research import candidates
    candidate = candidates.build(knowledge)
    db = gate.empty_db()
    db["sources"].append(source)
    db["knowledge"].append(knowledge)
    gate.add_candidate(db, candidate)
    return db, candidate["candidate_id"]


def test_gate_detects_tampered_or_truncated_history_and_audit(tmp_path):
    db, cid = _candidate_db()
    gate.advance(db, cid, "technical_review", reviewer="alice", note="ok")
    gate.save(tmp_path / "db.json", db)
    assert gate.load(tmp_path / "db.json")["audit_head"] == db["audit_head"]
    assert [entry["seq"] for entry in db["audit"]] == list(range(1, len(db["audit"]) + 1))
    assert db["audit"][1]["prev_hash"] == db["audit"][0]["hash"]

    edited = copy.deepcopy(db)
    edited["audit"][0]["action"] = "tampered"
    with pytest.raises(ValueError, match="audit"):
        gate.verify_db(edited)

    deleted = copy.deepcopy(db)
    del deleted["audit"][0]
    with pytest.raises(ValueError, match="audit"):
        gate.verify_db(deleted)

    truncated_audit = copy.deepcopy(db)
    truncated_audit["audit"].pop()
    with pytest.raises(ValueError, match="audit"):
        gate.verify_db(truncated_audit)

    history = copy.deepcopy(db)
    history["gate"][cid]["history"][0]["note"] = "rewritten"
    with pytest.raises(ValueError, match="gate history"):
        gate.verify_db(history)

    truncated = copy.deepcopy(db)
    truncated["gate"][cid]["history"].pop()
    with pytest.raises(ValueError, match="gate history"):
        gate.verify_db(truncated)

    tampered_file = copy.deepcopy(db)
    tampered_file["audit"][0]["reviewer"] = "forged"
    path = tmp_path / "tampered.json"
    path.write_text(json.dumps(tampered_file), encoding="utf-8")
    with pytest.raises(ValueError, match="audit"):
        gate.load(path)


def test_external_anchor_detects_full_consistent_rewrite(tmp_path):
    """A consistent re-chain passes verify_audit_chain but fails the anchor."""
    db, cid = _candidate_db()
    gate.advance(db, cid, "technical_review", reviewer="alice", note="ok")
    anchor = gate.external_anchor(db)
    assert anchor["audit_count"] == str(len(db["audit"]))
    assert anchor["audit_head"] == db["audit_head"]
    gate.verify_external_anchor(db, **anchor)

    forged = copy.deepcopy(db)
    forged["audit"][0]["note"] = "rewritten consistently"
    forged["audit_count"] = 0
    forged["audit_head"] = gate.GENESIS_HASH
    previous = gate.GENESIS_HASH
    for seq, entry in enumerate(forged["audit"], 1):
        entry["seq"] = seq
        entry["prev_hash"] = previous
        payload = json.dumps(
            {key: value for key, value in entry.items() if key != "hash"},
            sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        entry["hash"] = hashlib.sha256(payload.encode("utf-8")).hexdigest()
        previous = entry["hash"]
    forged["audit_head"] = previous
    forged["audit_count"] = len(forged["audit"])

    gate.verify_audit_chain(forged)  # the re-chain itself is consistent
    with pytest.raises(ValueError, match="externally anchored"):
        gate.verify_external_anchor(forged, **anchor)

    db2, cid2 = _candidate_db()
    gate.advance(db2, cid2, "technical_review", reviewer="bob", note="later")
    with pytest.raises(ValueError, match="externally anchored"):
        gate.verify_external_anchor(db2, **anchor)


def test_gate_requires_complete_evidence_and_consistent_counts():
    db, cid = _candidate_db()
    with pytest.raises(ValueError):
        gate.advance(db, cid, "benchmark", reviewer="alice", note="skip")
    gate.advance(db, cid, "technical_review", reviewer="alice", note="checked")
    with pytest.raises(ValueError, match="evidence fields"):
        gate.advance(db, cid, "benchmark", reviewer="bob", note="x",
                     evidence={"passed": True})
    base = {"passed": True, "benchmark_id": "b1", "cases_total": 10,
            "cases_passed": 10, "false_positives": 0, "false_negatives": 0}
    for broken in (
        {**base, "cases_passed": 9},
        {**base, "cases_total": 0},
        {**base, "cases_total": True},
        {**base, "benchmark_id": ""},
        {**base, "false_positives": -1},
    ):
        with pytest.raises(ValueError):
            gate.advance(db, cid, "benchmark", reviewer="bob", note="x",
                         evidence=broken)
    gate.advance(db, cid, "benchmark", reviewer="bob", note="ok", evidence=base)
    # Cannot skip the regression stage.
    with pytest.raises(ValueError, match="cannot move"):
        gate.advance(db, cid, "approved_rule_pack", reviewer="carol", note="x")
    with pytest.raises(ValueError, match="evidence fields"):
        gate.advance(db, cid, "regression_tests", reviewer="carol", note="x",
                     evidence={"passed": True})
    gate.advance(db, cid, "regression_tests", reviewer="carol", note="ok",
                 evidence={"passed": True, "suite": "crypto", "tests_total": 5,
                           "tests_passed": 5, "tests_failed": 0})
    # Replaying an earlier transition does not rewrite history or allow repeats.
    history_len = len(db["gate"][cid]["history"])
    with pytest.raises(ValueError):
        gate.advance(db, cid, "regression_tests", reviewer="carol", note="again",
                     evidence={"passed": True, "suite": "crypto", "tests_total": 5,
                               "tests_passed": 5, "tests_failed": 0})
    assert len(db["gate"][cid]["history"]) == history_len
    assert {entry["action"] for entry in db["audit"]} >= {
        "candidate_added", "stage_advanced"}


def test_rule_pack_cannot_be_approved_with_open_critical_conflicts():
    db, cid = _candidate_db()
    gate.advance(db, cid, "technical_review", reviewer="a", note="ok")
    gate.advance(db, cid, "benchmark", reviewer="b", note="ok",
                 evidence={"passed": True, "benchmark_id": "b1",
                           "cases_total": 2, "cases_passed": 2,
                           "false_positives": 0, "false_negatives": 0})
    gate.advance(db, cid, "regression_tests", reviewer="c", note="ok",
                 evidence={"passed": True, "suite": "s", "tests_total": 2,
                           "tests_passed": 2, "tests_failed": 0})
    db["knowledge_conflicts"].append({
        "conflict_id": "conf-open", "category": "authoritative_vs_authoritative",
        "resolution": "human-review", "resolution_status": "open"})
    with pytest.raises(ValueError, match="unresolved conflicts"):
        gate.advance(db, cid, "approved_rule_pack", reviewer="d", note="ok")
    pack = gate.export_rule_pack(db)
    assert pack["approved"] == []
    assert pack["blocked_by_conflicts"] == 1
    db["knowledge_conflicts"][0]["resolution_status"] = "reviewed"
    gate.advance(db, cid, "approved_rule_pack", reviewer="d", note="ok")
    pack = gate.export_rule_pack(db)
    assert len(pack["approved"]) == 1
