"""Regression tests for the PR #47 technical review (Phase 4 gaps)."""
from __future__ import annotations

import json

import pytest

from pqreadiness import harness, verify
from pqreadiness.cli import run_scan
from pqreadiness.verification import evidence as probe_evidence
from pqreadiness.xmodule import (attack_paths, flow, graph as graphmod, integration,
                                 modes, properties, sequence)


def _tree(tmp_path, files):
    for name, text in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return tmp_path


def _finding(fid, title, file, line, **extra):
    item = {"id": fid, "title": title, "severity": extra.pop("severity", "medium"),
            "location": {"file": file, "line": line},
            "finding": {"rule_id": extra.pop("rule_id", fid), "title": title}}
    item.update(extra)
    return item


def _flow_finding(fid, file, line, source, sink, **extra):
    return _finding(fid, extra.pop("title", "fixed IV nonce"), file, line, data_flow={
        "paths": [{"source": {"file": source[0], "line": source[1], "name": source[2]},
                   "sink": {"file": sink[0], "line": sink[1], "name": sink[2]},
                   "steps": [{"file": sink[0], "line": sink[1], "name": sink[2]}]}]
    }, **extra)


def test_attack_paths_ignore_same_file_and_same_names(tmp_path):
    root = _tree(tmp_path, {"a.py": "x = 1\n", "b.py": "y = 2\n"})
    findings = [
        _finding("F-1", "fixed IV nonce", "a.py", 1, severity="high"),
        _finding("F-2", "key reuse across files", "a.py", 2, severity="high"),
        _finding("F-3", "swallowed error", "b.py", 1, severity="medium"),
    ]
    payload = attack_paths.discover(findings, root=str(root))
    assert payload["chains"] == []
    # Same file is only a heuristic group, and it never raises severity.
    assert payload["related"]
    assert payload["related"][0]["heuristic"] is True
    assert "same-file" in payload["related"][0]["basis"]


def test_attack_paths_require_proven_link_and_use_max_severity(tmp_path):
    root = _tree(tmp_path, {"a.py": "def seal(key):\n    return key\n"})
    findings = [
        _flow_finding("F-1", "a.py", 1, ("a.py", 1, "key"), ("a.py", 2, "AES"),
                      severity="low"),
        _finding("F-2", "key reuse across sessions", "a.py", 2, severity="high"),
        _finding("F-3", "isolated error swallow", "a.py", 9, severity="low"),
        _finding("F-4", "single weak nonce", "a.py", 12, severity="low"),
    ]
    payload = attack_paths.discover(findings, root=str(root))
    chains = payload["chains"]
    assert len(chains) == 1
    chain = chains[0]
    assert chain["finding_ids"] == ["F-1", "F-2"]
    assert chain["links"][0]["reason"] == "data-flow"
    assert chain["links"][0]["evidence_strength_kind"] == "heuristic"
    assert chain["links"][0]["evidence_strength"] == 1.0
    assert chain["evidence_strength_kind"] == "heuristic"
    assert chain["severity"] == "high"  # max, not a sum of categories
    assert chain["preconditions"] == []
    assert chain["verification_status"] != verify.CONFIRMED
    # Single finding and unrelated finding never become attack paths.
    assert all("F-4" not in [step["finding_id"] for step in item["finding_sequence"]]
               for item in chains)


def test_attack_paths_operation_sequence_and_state_transition(tmp_path):
    root = _tree(tmp_path, {"a.py": "x = 1\nb = 2\n"})
    findings = [
        _finding("F-1", "fixed IV nonce", "a.py", 1,
                 operation_sequence=[{"finding_id": "F-1"},
                                     {"finding_id": "F-2"}]),
        _finding("F-2", "key reuse", "a.py", 2),
        _finding("F-3", "swallowed error", "a.py", 3,
                 state_transition={"from": "decrypt", "to": "verify",
                                   "file": "a.py", "line": 2}),
    ]
    payload = attack_paths.discover(findings, root=str(root))
    reasons = {link["reason"] for chain in payload["chains"] for link in chain["links"]}
    assert "operation-sequence" in reasons or "state-transition" in reasons


def test_sequence_rotation_is_per_key(tmp_path):
    root = _tree(tmp_path, {"s.py": (
        "KEY_A = b'aaaaaaaaaaaaaaaa'\n"
        "KEY_B = b'bbbbbbbbbbbbbbbb'\n\n"
        "def rotate_key():\n"
        "    global KEY_A\n"
        "    KEY_A = new_key()\n\n"
        "def enc_one(data):\n"
        "    return use(KEY_A, KEY_B, data)\n\n"
        "def enc_two(data):\n"
        "    return use(KEY_A, KEY_B, data)\n"
    )})
    found = sequence.scan_graph(graphmod.build(root), root)
    lines = [line for key, file, line, snippet in found if key == "shared-key-no-rotation"]
    assert lines == [2]  # only KEY_B, not rotated; KEY_A is rotated


def test_sequence_session_invalidation_is_per_variable(tmp_path):
    root = _tree(tmp_path, {"s.py": (
        "def login(user):\n"
        "    session_a = create_session(user)\n"
        "    session_b = create_session(user)\n"
        "    return session_a, session_b\n\n"
        "def logout_a(session_a):\n"
        "    invalidate(session_a)\n"
    )})
    found = sequence.scan_graph(graphmod.build(root), root)
    lines = [line for key, file, line, snippet in found
             if key == "session-not-invalidated"]
    assert lines == [3]


def test_sequence_shared_nonce_requires_same_key(tmp_path):
    base = (
        "from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n"
        "NONCE = b'000000000000'\n"
        "KEY_A = b'aaaaaaaaaaaaaaaa'\n"
        "KEY_B = b'bbbbbbbbbbbbbbbb'\n\n"
        "def enc_one(data):\n"
        "    return AESGCM({key_one}).encrypt(NONCE, data, None)\n\n"
        "def enc_two(data):\n"
        "    return AESGCM({key_two}).encrypt(NONCE, data, None)\n"
    )
    same = _tree(tmp_path / "same", {"s.py": base.format(key_one="KEY_A", key_two="KEY_A")})
    assert "shared-nonce-state" in {
        key for key, *_ in sequence.scan_graph(graphmod.build(same), same)}
    different = _tree(tmp_path / "diff",
                      {"s.py": base.format(key_one="KEY_A", key_two="KEY_B")})
    different_keys = {key for key, *_ in sequence.scan_graph(graphmod.build(different), different)}
    assert "shared-nonce-state" not in different_keys
    assert "shared-nonce-potential" in different_keys
    rotated = _tree(tmp_path / "rotated", {"s.py": (
        "from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n"
        "from keymgmt import new_key, rotate_key\n"
        "NONCE = b'000000000000'\n"
        "KEY = b'aaaaaaaaaaaaaaaa'\n\n"
        "def enc_one(data):\n"
        "    return AESGCM(KEY).encrypt(NONCE, data, None)\n\n"
        "def enc_two(data):\n"
        "    rotate_key()\n"
        "    global KEY\n"
        "    KEY = new_key()\n"
        "    return AESGCM(KEY).encrypt(NONCE, data, None)\n"
    )})
    rotated_keys = {key for key, *_ in sequence.scan_graph(graphmod.build(rotated), rotated)}
    assert "shared-nonce-state" not in rotated_keys
    assert "shared-nonce-potential" in rotated_keys


def test_attack_paths_data_flow_direction_forward(tmp_path):
    root = _tree(tmp_path, {"a.py": "x = 1\ny = 2\nz = 3\n"})
    findings = [
        _finding("F-1", "fixed IV nonce", "a.py", 1, data_flow={"paths": [{
            "source": {"file": "a.py", "line": 1, "name": "key"},
            "steps": [{"file": "a.py", "line": 2, "name": "step"}],
            "sink": {"file": "a.py", "line": 3, "name": "AES"},
        }]}),
        _finding("F-2", "key reuse", "a.py", 3),
    ]
    payload = attack_paths.discover(findings, root=str(root))
    chain = payload["chains"][0]
    assert chain["links"][0]["from"] == "F-1"
    assert chain["links"][0]["to"] == "F-2"
    assert [step["finding_id"] for step in chain["finding_sequence"]] == ["F-1", "F-2"]


def test_attack_paths_data_flow_direction_reverse(tmp_path):
    root = _tree(tmp_path, {"a.py": "x = 1\ny = 2\nz = 3\n"})
    findings = [
        _finding("F-1", "fixed IV nonce", "a.py", 3, data_flow={"paths": [{
            "source": {"file": "a.py", "line": 1, "name": "key"},
            "steps": [{"file": "a.py", "line": 2, "name": "step"}],
            "sink": {"file": "a.py", "line": 3, "name": "AES"},
        }]}),
        _finding("F-2", "key reuse", "a.py", 1),
    ]
    payload = attack_paths.discover(findings, root=str(root))
    chain = payload["chains"][0]
    assert chain["links"][0]["from"] == "F-2"
    assert chain["links"][0]["to"] == "F-1"
    assert [step["finding_id"] for step in chain["finding_sequence"]] == ["F-2", "F-1"]


def test_attack_paths_data_flow_owner_outside_flow_sink_target_is_not_a_chain(tmp_path):
    root = _tree(tmp_path, {"a.py": "x = 1\ny = 2\nz = 3\nw = 4\nv = 5\n"})
    findings = [
        _finding("F-1", "fixed IV nonce", "a.py", 5, data_flow={"paths": [{
            "source": {"file": "a.py", "line": 1, "name": "key"},
            "steps": [{"file": "a.py", "line": 2, "name": "step"}],
            "sink": {"file": "a.py", "line": 3, "name": "AES"},
        }]}),
        _finding("F-2", "key reuse", "a.py", 3),
    ]
    payload = attack_paths.discover(findings, root=str(root))
    assert payload["chains"] == []
    assert any("F-1" in item["finding_ids"] and "F-2" in item["finding_ids"]
               for item in payload["related"])


def test_attack_paths_data_flow_owner_outside_flow_source_target_is_not_a_chain(tmp_path):
    root = _tree(tmp_path, {"a.py": "x = 1\ny = 2\nz = 3\nw = 4\nv = 5\n"})
    findings = [
        _finding("F-1", "fixed IV nonce", "a.py", 5, data_flow={"paths": [{
            "source": {"file": "a.py", "line": 1, "name": "key"},
            "steps": [{"file": "a.py", "line": 2, "name": "step"}],
            "sink": {"file": "a.py", "line": 3, "name": "AES"},
        }]}),
        _finding("F-2", "key reuse", "a.py", 1),
    ]
    payload = attack_paths.discover(findings, root=str(root))
    assert payload["chains"] == []
    assert any("F-1" in item["finding_ids"] and "F-2" in item["finding_ids"]
               for item in payload["related"])


def test_attack_paths_data_flow_same_point_is_not_a_chain(tmp_path):
    root = _tree(tmp_path, {"a.py": "x = 1\ny = 2\nz = 3\n"})
    path = {
        "source": {"file": "a.py", "line": 1, "name": "key"},
        "sink": {"file": "a.py", "line": 3, "name": "AES"},
    }
    findings = [
        _finding("F-1", "fixed IV nonce", "a.py", 1, data_flow={"paths": [path]}),
        _finding("F-2", "key reuse", "a.py", 1),
    ]
    payload = attack_paths.discover(findings, root=str(root))
    assert payload["chains"] == []


def test_attack_paths_data_flow_intermediate_steps_determine_direction(tmp_path):
    root = _tree(tmp_path, {"a.py": "x = 1\ny = 2\nz = 3\nw = 4\n"})
    path = {
        "source": {"file": "a.py", "line": 1, "name": "key"},
        "steps": [{"file": "a.py", "line": 2, "name": "step"}],
        "sink": {"file": "a.py", "line": 4, "name": "AES"},
    }
    forward = attack_paths.discover([
        _finding("F-1", "fixed IV nonce", "a.py", 1, data_flow={"paths": [path]}),
        _finding("F-2", "key reuse", "a.py", 2),
    ], root=str(root))
    assert len(forward["chains"]) == 1
    link = forward["chains"][0]["links"][0]
    assert link["from"] == "F-1" and link["to"] == "F-2"
    assert link["evidence"]["role"] == "step"
    assert link["evidence_strength"] == 0.9
    assert [step["finding_id"] for step in forward["chains"][0]["finding_sequence"]] == [
        "F-1", "F-2"]

    reverse = attack_paths.discover([
        _finding("F-1", "fixed IV nonce", "a.py", 4, data_flow={"paths": [path]}),
        _finding("F-2", "key reuse", "a.py", 2),
    ], root=str(root))
    assert len(reverse["chains"]) == 1
    link = reverse["chains"][0]["links"][0]
    assert link["from"] == "F-2" and link["to"] == "F-1"
    assert link["evidence"]["role"] == "step"
    assert [step["finding_id"] for step in reverse["chains"][0]["finding_sequence"]] == [
        "F-2", "F-1"]


def test_attack_paths_data_flow_contradictory_directions_are_ambiguous(tmp_path):
    root = _tree(tmp_path, {"a.py": "x = 1\ny = 2\nz = 3\n"})
    findings = [
        _finding("F-1", "fixed IV nonce", "a.py", 1, data_flow={"paths": [{
            "source": {"file": "a.py", "line": 1, "name": "key"},
            "sink": {"file": "a.py", "line": 3, "name": "AES"},
        }]}),
        _finding("F-2", "key reuse", "a.py", 3, data_flow={"paths": [{
            "source": {"file": "a.py", "line": 3, "name": "AES"},
            "sink": {"file": "a.py", "line": 1, "name": "key"},
        }]}),
    ]
    payload = attack_paths.discover(findings, root=str(root))
    assert payload["chains"] == []


def test_attack_paths_finding_sequence_follows_data_flow_not_input_order(tmp_path):
    root = _tree(tmp_path, {"a.py": "x = 1\ny = 2\nz = 3\n"})
    path = {
        "source": {"file": "a.py", "line": 1, "name": "key"},
        "steps": [{"file": "a.py", "line": 2, "name": "step"}],
        "sink": {"file": "a.py", "line": 3, "name": "AES"},
    }
    findings = [
        _finding("F-sink", "error swallow", "a.py", 3),
        _finding("F-mid", "key reuse", "a.py", 2, data_flow={"paths": [path]}),
        _finding("F-source", "fixed IV nonce", "a.py", 1,
                 data_flow={"paths": [path]}),
    ]
    payload = attack_paths.discover(findings, root=str(root))
    assert len(payload["chains"]) == 1
    chain = payload["chains"][0]
    assert [step["finding_id"] for step in chain["finding_sequence"]] == [
        "F-source", "F-mid", "F-sink"]
    assert all(link["reason"] == "data-flow" for link in chain["links"])


def test_attack_paths_shared_source_without_transition_is_not_a_chain(tmp_path):
    root = _tree(tmp_path, {"a.py": "def seal(key, data):\n    return key\n"})
    source = {"file": "a.py", "line": 1, "name": "key"}
    findings = [
        {"id": "F-1", "title": "fixed IV nonce", "location": {"file": "a.py", "line": 5},
         "finding": {"rule_id": "static-iv", "title": "fixed IV"},
         "data_flow": {"paths": [{"source": source,
                                  "sink": {"file": "a.py", "line": 5, "name": "AES"}}]}},
        {"id": "F-2", "title": "key reuse", "location": {"file": "a.py", "line": 9},
         "finding": {"rule_id": "key-reuse", "title": "key reuse"},
         "data_flow": {"paths": [{"source": source,
                                  "sink": {"file": "a.py", "line": 9, "name": "HMAC"}}]}},
    ]
    payload = attack_paths.discover(findings, root=str(root))
    assert payload["chains"] == []
    assert any("F-1" in item["finding_ids"] and "F-2" in item["finding_ids"]
               for item in payload["related"])


def test_flow_separates_materials_and_validation_kinds(tmp_path):
    root = _tree(tmp_path, {"app.py": (
        "import hashlib\n\n"
        "def handle(user_input, certificate, mac, session, token):\n"
        "    parsed = from_json(user_input)\n"
        "    return hashlib.sha256(parsed).digest()\n"
    )})
    result = run_scan([str(root)], [], 0.5, integration=False)
    paths = [path for asset in result.assets for path in asset.data_flow_paths]
    assert any(path["material"] == "input" for path in paths)
    assert flow.material_of("certificate") == "certificate"
    assert flow.material_of("mac") == "mac"
    assert flow.material_of("session") == "session"
    assert flow.material_of("token") == "token"
    assert flow.validation_kinds_of("from_json") == {"parsing"}
    # Parsing/deserialization is recorded separately and is not validation.
    assert all(path["validation"] != "validated"
               for path in paths if path["material"] == "input")


def test_graph_legacy_edges_have_unknown_confidence(tmp_path):
    document = {
        "schema": graphmod.GRAPH_SCHEMA,
        "root": str(tmp_path),
        "nodes": [],
        "edges": [{"source": "file:a.py", "target": "file:b.py", "kind": "import"}],
        "files": {},
    }
    path = tmp_path / "graph.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    graph = graphmod.load(path)
    edge = graph.edges[0]
    assert edge.confidence is None
    assert edge.confidence_kind == "unknown"


def test_protocol_level_is_marked_heuristic_not_understood(tmp_path):
    root = _tree(tmp_path, {"tls.py": "import ssl\n\ndef server():\n    return ssl.SSLContext()\n"})
    graph = graphmod.build(root)
    details = {item["level"]: item for item in modes.level_details(graph, str(root))}
    assert details["protocol"]["status"] == "available"
    assert details["protocol"]["evidence_kind"] == "regex-heuristic"
    assert details["protocol"]["understands_protocol"] is False


requires_sandbox = pytest.mark.skipif(
    not harness.available(),
    reason="bubblewrap OS sandbox is unavailable; dynamic probes are refused as unsupported",
)


@requires_sandbox
def test_properties_signature_domain_transcript_serialization(tmp_path):
    root = _tree(tmp_path, {"crypto.py": (
        "import hashlib\nimport hmac\nimport json\n\n"
        "def sign(key, message):\n"
        "    return hmac.new(key, message, hashlib.sha256).digest()\n\n"
        "def verify(key, message, signature):\n"
        "    return hmac.compare_digest(sign(key, message), signature)\n\n"
        "def serialize(message):\n"
        "    return json.dumps(message.decode(), sort_keys=True).encode()\n\n"
        "def deserialize(data):\n"
        "    return json.loads(data.decode()).encode()\n\n"
        "def hash_with_context(message, domain):\n"
        "    return hashlib.sha256(domain + b':' + message).digest()\n\n"
        "def transcript(messages, part):\n"
        "    return hashlib.sha256(messages + part).digest()\n"
    ), "caller.py": "import crypto\n"})
    graph = graphmod.build(root)
    cases = properties.plan(graph, str(root), mode="generated-tests")
    kinds = {case.kind for case in cases}
    assert {"signature-verification", "serialization-roundtrip",
            "domain-separation"} <= kinds
    payload = properties.run(graph, str(root), mode="generated-tests")
    by_kind = {}
    verdicts = {}
    for item in payload["results"]:
        by_kind.setdefault(item["kind"], set()).add(item["status"])
        record = item["records"][-1]
        assert record["advisory"] is True
        assert record["outcome"] == "inconclusive"
        assert probe_evidence.assess(record["probe_result"])["verdict"] == "holds"
        verdicts.setdefault(item["kind"], set()).add(
            record["evidence"]["observations_verdict"])
    assert by_kind["signature-verification"] == {verify.MANUAL}
    assert by_kind["serialization-roundtrip"] == {verify.MANUAL}
    assert by_kind["domain-separation"] == {verify.MANUAL}
    # Worker observations stay advisory: the raw "holds" verdict never rejects.
    assert all(values == {"not-reproduced"} for values in verdicts.values())


@requires_sandbox
def test_properties_signature_verification_catches_accept_everything(tmp_path):
    root = _tree(tmp_path, {"crypto.py": (
        "def sign(key, message):\n"
        "    return b'sig'\n\n"
        "def verify(key, message, signature):\n"
        "    return True\n"
    ), "caller.py": "import crypto\n"})
    graph = graphmod.build(root)
    payload = properties.run(graph, str(root), mode="generated-tests")
    matches = [item for item in payload["results"]
               if item["kind"] == "signature-verification"]
    assert matches
    assert all(item["status"] == verify.MANUAL and item["finding"] is None
               for item in matches)
    assert any(item["records"][-1]["evidence"]["observations_verdict"] == "reproduced"
               for item in matches)


def test_integration_reports_cross_module_invariants(tmp_path):
    root = _tree(tmp_path, {"s.py": (
        "NONCE = b'000000000000'\n"
        "KEY = b'aaaaaaaaaaaaaaaa'\n\n"
        "def enc_one(data):\n"
        "    return AESGCM(KEY).encrypt(NONCE, data, None)\n\n"
        "def enc_two(data):\n"
        "    return AESGCM(KEY).encrypt(NONCE, data, None)\n"
    ), "caller.py": "import s\n"})
    graph = graphmod.build(root)
    payload = integration.run(graph, str(root), [])
    invariants = payload["invariants"]
    assert "shared-nonce-state" in {
        item["rule_id"] for item in invariants["state_transition_invariants"]}
    assert "key_separation" in invariants and "authentication_before_use" in invariants


def test_flow_same_names_do_not_create_paths_and_crypto_validation_is_positive(tmp_path):
    root = _tree(tmp_path, {"one.py": (
        "def handle(key, data):\n"
        "    return use(key, data)\n"
    ), "two.py": (
        "from verifier import verify_signature\n\n"
        "def handle(key, data):\n"
        "    if not verify_signature(key, data, sig):\n"
        "        raise ValueError('bad')\n"
        "    return use(key, data)\n"
    ), "caller.py": "import one\nimport two\n"})
    result = run_scan([str(root)], [], 0.5, integration=False)
    paths = [path for asset in result.assets for path in asset.data_flow_paths]
    # Same parameter names in unrelated files are not a flow of one object.
    assert all(path["source"]["file"] == path["sink"]["file"] for path in paths)
    assert flow.validation_kinds_of("verify_signature") == {"crypto"}


@requires_sandbox
def test_properties_signature_rejects_invalid_key_case(tmp_path):
    root = _tree(tmp_path, {"crypto.py": (
        "import hashlib\nimport hmac\n\n"
        "def sign(key, message):\n"
        "    return hmac.new(b'const', message, hashlib.sha256).digest()\n\n"
        "def verify(key, message, signature):\n"
        "    return hmac.compare_digest(hmac.new(b'const', message, hashlib.sha256).digest(), signature)\n"
    ), "caller.py": "import crypto\n"})
    graph = graphmod.build(root)
    cases = properties.plan(graph, str(root), mode="generated-tests")
    sig_cases = [case for case in cases if case.kind == "signature-verification"]
    assert sig_cases and sig_cases[0].key_param == "key"
    payload = properties.run(graph, str(root), mode="generated-tests")
    matches = [item for item in payload["results"]
               if item["kind"] == "signature-verification"]
    assert matches
    assert all(item["status"] == verify.MANUAL and item["finding"] is None
               for item in matches)
    assert any(item["records"][-1]["evidence"]["observations_verdict"] == "reproduced"
               for item in matches)


@requires_sandbox
def test_properties_domain_separation_and_transcript_negative_cases(tmp_path):
    root = _tree(tmp_path, {"crypto.py": (
        "import hashlib\n\n"
        "def hash_with_context(message, domain):\n"
        "    return hashlib.sha256(message).digest()\n\n"
        "def transcript(messages, part):\n"
        "    return hashlib.sha256(messages + part).digest()\n"
    ), "caller.py": "import crypto\n"})
    graph = graphmod.build(root)
    payload = properties.run(graph, str(root), mode="generated-tests")
    assert all(item["status"] == verify.MANUAL and item["finding"] is None
               for item in payload["results"])
    observed = {(item["kind"], item["records"][-1]["evidence"]["observations_verdict"])
                for item in payload["results"]}
    assert ("domain-separation", "reproduced") in observed
    assert ("transcript-consistency", "not-reproduced") in observed
    bad = _tree(tmp_path / "bad", {"crypto.py": (
        "import hashlib\n\n"
        "def transcript(messages, part):\n"
        "    first, second = sorted((messages, part))\n"
        "    return hashlib.sha256(first + second).digest()\n"
    ), "caller.py": "import crypto\n"})
    bad_graph = graphmod.build(bad)
    bad_payload = properties.run(bad_graph, str(bad), mode="generated-tests")
    assert any(item["kind"] == "transcript-consistency"
               and item["status"] == verify.MANUAL
               and item["records"][-1]["evidence"]["observations_verdict"] == "reproduced"
               for item in bad_payload["results"])


def test_integration_invariants_clean_for_separated_keys(tmp_path):
    root = _tree(tmp_path, {"safe.py": (
        "def seal(enc_key, mac_key, data):\n"
        "    box = aes_encrypt(enc_key, data)\n"
        "    tag = mac_compute(mac_key, data)\n"
        "    return box, tag\n"
    ), "caller.py": "import safe\n"})
    graph = graphmod.build(root)
    payload = integration.run(graph, str(root), [], execute=False)
    invariants = payload["invariants"]
    assert invariants["key_separation"] == []
    assert invariants["authentication_before_use"] == []
    assert invariants["state_transition_invariants"] == []


def test_attack_paths_cycle_of_three_findings_is_marked_not_linear(tmp_path):
    root = _tree(tmp_path, {"a.py": "a = 1\n", "b.py": "b = 2\n", "c.py": "c = 3\n"})
    findings = [
        _finding("F-1", "fixed IV nonce", "a.py", 1,
                 state_transition=[{"finding_id": "F-2"}]),
        _finding("F-2", "key reuse", "b.py", 1,
                 state_transition=[{"finding_id": "F-3"}]),
        _finding("F-3", "error swallow", "c.py", 1,
                 state_transition=[{"finding_id": "F-1"}]),
    ]
    payload = attack_paths.discover(findings, root=str(root))
    assert len(payload["chains"]) == 1
    chain = payload["chains"][0]
    assert sorted(chain["finding_ids"]) == ["F-1", "F-2", "F-3"]
    assert chain["cyclic"] is True
    assert chain["sequence_status"] == "cyclic"
    assert chain["finding_sequence"] == []
    assert "Циклическая" in chain["description"]
    assert "[cyclic, linear sequence not defined]" in attack_paths.report_section(payload)


def test_attack_paths_acyclic_chain_stays_linear(tmp_path):
    root = _tree(tmp_path, {"a.py": "a = 1\n", "b.py": "b = 2\n"})
    findings = [
        _finding("F-1", "fixed IV nonce", "a.py", 1,
                 state_transition=[{"finding_id": "F-2"}]),
        _finding("F-2", "key reuse", "b.py", 1),
    ]
    payload = attack_paths.discover(findings, root=str(root))
    chain = payload["chains"][0]
    assert chain["cyclic"] is False
    assert chain["sequence_status"] == "linear"
    assert [step["finding_id"] for step in chain["finding_sequence"]] == ["F-1", "F-2"]


def test_attack_paths_cycle_with_prefix_wrapper_is_marked_cyclic():
    ordered, cyclic = attack_paths._order_chain(
        {"F-0", "F-1", "F-2", "F-3"},
        [{"from": "F-0", "to": "F-1"},
         {"from": "F-1", "to": "F-2"},
         {"from": "F-2", "to": "F-3"},
         {"from": "F-3", "to": "F-1"}])
    assert cyclic is True
    assert ordered == ["F-0"]


def test_attack_paths_order_chain_without_cycle_is_linear():
    ordered, cyclic = attack_paths._order_chain(
        {"F-1", "F-2"},
        [{"from": "F-1", "to": "F-2"}])
    assert cyclic is False
    assert ordered == ["F-1", "F-2"]
