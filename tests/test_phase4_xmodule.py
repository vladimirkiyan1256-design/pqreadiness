"""Phase 4 — cross-module discovery gaps from master specification §8."""
from __future__ import annotations

from pqreadiness.cli import run_scan
from pqreadiness.xmodule import attack_paths, fuzzing, flow, graph as graphmod, modes, sequence


def _tree(tmp_path, files):
    for name, text in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return tmp_path


def test_graph_edges_carry_confidence_provenance_and_protocol_level(tmp_path):
    root = _tree(tmp_path, {
        "pkg/tls.py": "import ssl\n\nclass Gateway:\n    pass\n\n"
                      "def server():\n    return ssl.SSLContext()\n",
        "pkg/use.py": "from pkg import tls\n\ndef run():\n    return tls.server()\n",
    })
    graph = graphmod.build(root)
    caller = next(edge for edge in graph.edges
                  if edge.kind == "calls" and edge.detail == "server")
    assert caller.confidence > 0 and caller.provenance == "imported-call"
    protocol_edges = graph.of_kind("uses-protocol")
    assert protocol_edges and protocol_edges[0].provenance == "regex-heuristic"
    assert protocol_edges[0].confidence_kind == "heuristic"
    details = {item["level"]: item for item in modes.level_details(graph, str(root))}
    assert details["protocol"]["status"] == "available"
    assert details["protocol"]["evidence"] == ["SSLContext"]
    assert details["class"]["status"] == "available"
    assert details["service"]["status"] == "unavailable"


def test_flow_classifies_typed_material_and_unvalidated_input(tmp_path):
    root = _tree(tmp_path, {"app.py": (
        "import hashlib\n\n"
        "def enc(user_input, public_key, session, password):\n"
        "    return hashlib.sha256(user_input).digest()\n"
    )})
    result = run_scan([str(root)], [], 0.5, integration=False)
    paths = [path for asset in result.assets for path in asset.data_flow_paths]
    assert any(path["material"] == "input" and path["validation"] == "unvalidated"
               for path in paths)
    assert flow.material_of("public_key") == "public_key"
    assert flow.material_of("session_token") == "token"
    assert flow.material_of("password") == "password"
    assert flow.material_of("salt") == "salt"


def test_validated_input_is_distinguished_and_serialization_is_marked(tmp_path):
    root = _tree(tmp_path, {"app.py": (
        "import hashlib\n\n"
        "def enc_user(user_input, key):\n"
        "    validate(user_input)\n"
        "    payload = serialize(key)\n"
        "    return hashlib.sha256(user_input).digest(), payload\n\n"
        "def enc_payload(payload):\n"
        "    return hashlib.sha256(payload).digest()\n"
    )})
    result = run_scan([str(root)], [], 0.5, integration=False)
    paths = [path for asset in result.assets for path in asset.data_flow_paths]
    assert any(path["validation"] == "validated" for path in paths)
    assert any(path["boundary"] == "serialization" for path in paths)


def test_key_separation_reports_one_key_for_cipher_and_mac(tmp_path):
    from pqreadiness.models import AlgorithmInfo, CryptoAsset
    root = _tree(tmp_path, {"k.py": (
        "def encrypt(key, data):\n"
        "    box = aes_encrypt(key, data)\n"
        "    tag = mac_compute(key, data)\n"
        "    return box, tag\n"
    )})
    graph = graphmod.build(root)
    assets = [
        CryptoAsset(algorithm=AlgorithmInfo(key="aes", label="AES", family="symmetric",
                                            primitive="block-cipher", severity="low"),
                    surface="source", location="k.py", line=2,
                    evidence="box = aes_encrypt(key, data)"),
        CryptoAsset(algorithm=AlgorithmInfo(key="hmac", label="HMAC", family="mac",
                                            primitive="mac", severity="low"),
                    surface="source", location="k.py", line=3,
                    evidence="tag = mac_compute(key, data)"),
    ]
    analysed = flow.analyse(graph, assets)
    violations = flow.key_separation(analysed)
    assert violations
    assert "mac" in violations[0]["primitives"]
    assert {path.sink_primitive for path in analysed} == {"block-cipher", "mac"}


def test_sequence_lifecycle_checks(tmp_path):
    shared = _tree(tmp_path / "shared", {"s.py": (
        "from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n"
        "API_KEY = b'0123456789abcdef'\n"
        "NONCE = b'000000000000'\n\n"
        "def enc_one(data):\n"
        "    return AESGCM(API_KEY).encrypt(NONCE, data, None)\n\n"
        "def enc_two(data):\n"
        "    return AESGCM(API_KEY).encrypt(NONCE, data, None)\n"
    )})
    found = {item[0] for item in sequence.scan_graph(graphmod.build(shared), shared)}
    assert "shared-key-no-rotation" in found
    assert "shared-nonce-state" in found
    rotated = _tree(tmp_path / "rotated", {"s.py": (
        "API_KEY = b'0123456789abcdef'\n\n"
        "def rotate_key():\n"
        "    global API_KEY\n"
        "    API_KEY = new_key()\n\n"
        "def enc_one(data):\n"
        "    return use(API_KEY, data)\n\n"
        "def enc_two(data):\n"
        "    return use(API_KEY, data)\n"
    )})
    assert "shared-key-no-rotation" not in {
        item[0] for item in sequence.scan_graph(graphmod.build(rotated), rotated)}
    session_only = _tree(tmp_path / "session", {"s.py": (
        "def login():\n"
        "    session = create_session(user)\n"
        "    return session\n"
    )})
    assert "session-not-invalidated" in {
        item[0] for item in sequence.scan_graph(graphmod.build(session_only), session_only)}
    enum_labels = _tree(tmp_path / "labels", {"s.py": (
        "KEY_EXCHANGE = \"key_exchange\"\n\n"
        "def one():\n"
        "    return KEY_EXCHANGE\n\n"
        "def two():\n"
        "    return KEY_EXCHANGE\n"
    )})
    assert "shared-key-no-rotation" not in {
        item[0] for item in sequence.scan_graph(graphmod.build(enum_labels), enum_labels)}
    session_closed = _tree(tmp_path / "closed", {"s.py": (
        "def login():\n"
        "    session = create_session(user)\n"
        "    return session\n\n"
        "def logout(session):\n"
        "    invalidate_session(session)\n"
    )})
    assert "session-not-invalidated" not in {
        item[0] for item in sequence.scan_graph(graphmod.build(session_closed), session_closed)}


def test_fuzzing_lists_non_python_targets_as_unsupported(tmp_path):
    root = _tree(tmp_path, {
        "api.py": "def seal(key, data):\n    return key + data\n",
        "go.mod": "module example.com/demo\n",
        "legacy.go": "package demo\n\nfunc Seal(key []byte) []byte { return key }\n",
    })
    graph = graphmod.build(root)
    payload = fuzzing.run(graph, str(root))
    unsupported = payload["unsupported"]
    assert unsupported and unsupported[0]["status"] == "unsupported"
    assert unsupported[0]["language"] == "go"
    assert unsupported[0]["function"] == "Seal"


def test_attack_paths_carry_sequence_links_and_confidence(tmp_path):
    root = _tree(tmp_path, {"api.py": "def seal(key):\n    return key\n"})
    findings = [
        {"id": "F-1", "title": "fixed IV nonce reuse", "location": {"file": "api.py", "line": 1},
         "finding": {"rule_id": "static-iv", "title": "fixed IV"},
         "data_flow": {"paths": [{"source": {"file": "api.py", "line": 1, "name": "iv"},
                                  "sink": {"file": "api.py", "line": 2, "name": "cipher"},
                                  "steps": [{"file": "api.py", "line": 2, "name": "cipher"}]}]}},
        {"id": "F-2", "title": "key reuse across sessions",
         "location": {"file": "api.py", "line": 2},
         "finding": {"rule_id": "key-reuse", "title": "key reuse"}},
    ]
    payload = attack_paths.discover(findings, root=str(root))
    chain = next(item for item in payload["chains"] if len(item["finding_ids"]) == 2)
    assert [step["finding_id"] for step in chain["finding_sequence"]] == ["F-1", "F-2"]
    assert chain["links"]
    assert chain["links"][0]["reason"] == "data-flow"
    assert 0 < chain["evidence_strength"] <= 1
