"""The cross-module dependency, call and interaction graph (§7.2)."""
from __future__ import annotations

import json

import pytest

from pqreadiness.detect.source import scan_path
from pqreadiness.models import AlgorithmInfo, CryptoAsset
from pqreadiness.registry import lookup
from pqreadiness.xmodule import GRAPH_SCHEMA, build, interaction, load


def _write(root, name, text):
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return name


PY_MAIN = (
    "from pkg.keys import make_key\n"
    "from pkg.cipher import wrap\n\n"
    "def run():\n"
    "    return wrap(make_key())\n"
)
PY_KEYS = "def make_key():\n    return b'k'\n"
PY_CIPHER = "def wrap(key):\n    return key\n"


def _python_tree(tmp_path):
    _write(tmp_path, "app.py", PY_MAIN)
    _write(tmp_path, "pkg/__init__.py", "")
    _write(tmp_path, "pkg/keys.py", PY_KEYS)
    _write(tmp_path, "pkg/cipher.py", PY_CIPHER)
    return build(tmp_path)


def test_imports_become_file_edges(tmp_path):
    graph = _python_tree(tmp_path)
    imports = {(edge.source, edge.target) for edge in graph.of_kind("import")}
    assert ("file:app.py", "file:pkg/keys.py") in imports
    assert ("file:app.py", "file:pkg/cipher.py") in imports
    assert all(edge.resolved for edge in graph.of_kind("import"))


def test_calls_resolve_across_modules(tmp_path):
    graph = _python_tree(tmp_path)
    calls = {(edge.source, edge.target) for edge in graph.of_kind("calls")}
    assert ("fn:app.py:run", "fn:pkg/keys.py:make_key") in calls
    assert ("fn:app.py:run", "fn:pkg/cipher.py:wrap") in calls


def test_ambiguous_call_is_left_unresolved(tmp_path):
    _write(tmp_path, "one.py", "def helper():\n    return 1\n")
    _write(tmp_path, "two.py", "def helper():\n    return 2\n")
    _write(tmp_path, "use.py", "def go():\n    return helper()\n")
    graph = build(tmp_path)
    ambiguous = [edge for edge in graph.of_kind("calls") if not edge.resolved]
    assert len(ambiguous) == 1
    assert ambiguous[0].target == "fn:*:helper"
    assert "one.py" in ambiguous[0].detail and "two.py" in ambiguous[0].detail


def test_an_import_outside_the_tree_is_marked_external(tmp_path):
    _write(tmp_path, "app.py", "import requests\n\ndef go():\n    return requests.get('x')\n")
    graph = build(tmp_path)
    external = [edge for edge in graph.of_kind("import") if not edge.resolved]
    assert len(external) == 1
    assert external[0].target == "external:requests"
    assert graph.nodes["external:requests"].kind == "external"


def test_go_import_resolves_to_the_package(tmp_path):
    _write(tmp_path, "go.mod", "module example.com/app\n")
    _write(tmp_path, "main.go", 'package main\n\nimport "example.com/app/internal/crypto"\n')
    _write(tmp_path, "internal/crypto/keys.go", "package crypto\n\nfunc Make() {}\n")
    graph = build(tmp_path)
    edges = [edge for edge in graph.of_kind("import")
             if edge.source == "file:main.go"]
    assert edges and edges[0].target == "package:internal/crypto"
    assert edges[0].resolved


def test_c_include_resolves_by_header_name(tmp_path):
    _write(tmp_path, "src/main.c", '#include "crypto.h"\n\nint main(void) { return 0; }\n')
    _write(tmp_path, "src/crypto.h", "int keygen(void);\n")
    graph = build(tmp_path)
    edges = [edge for edge in graph.of_kind("include") if edge.source == "file:src/main.c"]
    assert edges and edges[0].target == "file:src/crypto.h" and edges[0].resolved


def test_a_name_in_a_file_the_caller_never_imports_is_not_a_call(tmp_path):
    _write(tmp_path, "web.py", "def handler():\n    return log_message('x')\n")
    _write(tmp_path, "tests/test_web.py", "def log_message(text):\n    return text\n")
    graph = build(tmp_path)
    edges = [edge for edge in graph.of_kind("calls")
             if edge.source == "fn:web.py:handler"]
    assert len(edges) == 1
    assert edges[0].resolved is False
    assert "does not import" in edges[0].detail


def test_service_call_comes_from_a_url_and_a_client(tmp_path):
    _write(tmp_path, "client.py",
           "import requests\n\n"
           "def go():\n"
           "    return requests.get('https://kms.example.com/v1/keys')\n")
    _write(tmp_path, "plain.py", "URL = 'https://not-a-call.example.com'\n")
    graph = build(tmp_path)
    edges = graph.of_kind("service-call")
    assert [edge.target for edge in edges] == ["service:kms.example.com"]


def test_untouched_files_are_not_parsed_again(tmp_path, monkeypatch):
    _write(tmp_path, "a.py", "def a():\n    return 1\n")
    _write(tmp_path, "b.py", "def b():\n    return 2\n")
    first = build(tmp_path)
    parsed: list[str] = []
    from pqreadiness.xmodule import graph as graphmod
    original = graphmod._facts

    def spy(relative, text):
        parsed.append(relative)
        return original(relative, text)

    monkeypatch.setattr(graphmod, "_facts", spy)
    _write(tmp_path, "b.py", "def b():\n    return 3\n")
    second = build(tmp_path, previous=first)
    assert parsed == ["b.py"]
    assert second.reused == 1
    assert second.files["a.py"] == first.files["a.py"]


def test_document_round_trips_and_refuses_another_schema(tmp_path):
    graph = _python_tree(tmp_path)
    out = tmp_path / "graph.json"
    graph.dump(out)
    again = load(out)
    assert again.to_dict() == graph.to_dict()
    assert json.loads(out.read_text(encoding="utf-8"))["schema"] == GRAPH_SCHEMA
    broken = tmp_path / "broken.json"
    broken.write_text('{"schema": "something/9"}', encoding="utf-8")
    with pytest.raises(ValueError):
        load(broken)


def _site(key: str, location: str, line: int, primitive: str) -> CryptoAsset:
    info = lookup(key)
    asset = CryptoAsset(algorithm=AlgorithmInfo(
        key=info.key, label=info.label, family=info.family, primitive=primitive,
        severity=info.severity), surface="source", location=location, line=line)
    return asset


def test_interaction_links_a_producer_to_a_consumer_that_imports_it(tmp_path):
    _write(tmp_path, "pkg/keys.py", "def make_key():\n    return b'k'\n")
    _write(tmp_path, "pkg/cipher.py", "def wrap():\n    return b'c'\n")
    _write(tmp_path, "app.py", "from pkg.keys import make_key\n")
    graph = build(tmp_path)
    assets = [
        _site("ec-key", "pkg/keys.py", 1, "key-material"),
        _site("aes", "pkg/cipher.py", 1, "aes"),
    ]
    edges = interaction(graph, assets)
    assert len(edges) == 1
    edge = edges[0]
    assert edge.kind == "provides"
    assert edge.source == "site:pkg/keys.py:1"
    assert edge.target == "site:pkg/cipher.py:1"
    assert edge.resolved is False  # cipher.py does not import keys.py itself


def test_interaction_stays_empty_without_a_join(tmp_path):
    _write(tmp_path, "keys.py", "def make_key():\n    return b'k'\n")
    _write(tmp_path, "other.py", "def wrap():\n    return b'c'\n")
    graph = build(tmp_path)
    assets = [
        _site("ec-key", "keys.py", 1, "key-material"),
        _site("aes", "other.py", 1, "aes"),
    ]
    assert interaction(graph, assets) == []


def test_cli_writes_the_graph(tmp_path, capsys):
    from pqreadiness.cli import main

    _write(tmp_path, "app.py", PY_MAIN)
    _write(tmp_path, "pkg/__init__.py", "")
    _write(tmp_path, "pkg/keys.py", PY_KEYS)
    _write(tmp_path, "pkg/cipher.py", PY_CIPHER)
    out = tmp_path / "graph.json"
    assert main(["graph", str(tmp_path), "--out", str(out)]) == 0
    printed = capsys.readouterr().out
    assert "4 files" in printed and "unresolved" in printed
    assert load(out).nodes


def test_scan_findings_and_the_graph_agree_on_files(tmp_path):
    _write(tmp_path, "app.py",
           "import hashlib\n\ndef go(data):\n    return hashlib.md5(data).hexdigest()\n")
    graph = build(tmp_path)
    result = scan_path(str(tmp_path))
    assert result.assets
    for asset in result.assets:
        assert f"file:{asset.location}" in graph.nodes


# --- §7.3 interprocedural and cross-module data flow -----------------------

FLOW_KEYS = (
    "import hashlib\n\n\n"
    "def digest(key: bytes) -> bytes:\n"
    "    return hashlib.md5(key).digest()\n"
)
FLOW_MAIN = (
    "from pkg.keys import digest\n\n\n"
    "def run(secret_key: bytes) -> bytes:\n"
    "    return digest(secret_key)\n"
)


def _flow_tree(tmp_path):
    _write(tmp_path, "app.py", FLOW_MAIN)
    _write(tmp_path, "pkg/__init__.py", "")
    _write(tmp_path, "pkg/keys.py", FLOW_KEYS)
    return tmp_path


def test_key_flows_from_caller_parameter_to_sink_in_another_module(tmp_path):
    from pqreadiness.xmodule import flow

    root = _flow_tree(tmp_path)
    result = scan_path(root)
    paths = flow.analyse(build(root), result.assets)

    cross = [path for path in paths if path.source.file == "app.py"]
    assert cross, "a caller's parameter must reach the sink in pkg/keys.py"
    path = cross[0]
    assert path.material == "key"
    assert path.status == "confirmed"
    assert (path.sink.file, path.sink.line) == ("pkg/keys.py", 5)
    assert [step.line for step in path.steps] == [4, 4, 5]


def test_scan_attaches_paths_and_the_finding_names_every_site(tmp_path):
    from pqreadiness.cli import run_scan
    from pqreadiness.finding import finding

    root = _flow_tree(tmp_path)
    result = run_scan([str(root)], [], 0.5)
    asset = next(item for item in result.assets if item.evidence)
    assert asset.data_flow_paths, "run_scan must populate data_flow_paths"

    record = finding(asset)
    roles = [(item["role"], item["file"]) for item in record["related_locations"]]
    assert ("sink", "pkg/keys.py") in roles
    assert record["data_flow"]["complete"] is True


def test_a_sink_line_using_only_an_attribute_does_not_match(tmp_path):
    from pqreadiness.xmodule import flow

    _write(tmp_path, "m.py",
           "import hashlib\n\n"
           "class Box:\n"
           "    def __init__(self, key: bytes) -> None:\n"
           "        self.hmac_key = key\n\n"
           "    def take(self, key: bytes) -> str:\n"
           "        return hashlib.md5(self.hmac_key).hexdigest()\n")
    result = scan_path(tmp_path)
    assert result.assets, "the md5 call must still be detected"
    assert flow.analyse(build(tmp_path), result.assets) == []


# --- §7.4 operation order, session state, key reuse, error handling --------

def _seq_tree(tmp_path, files):
    for name, text in files.items():
        _write(tmp_path, name, text)
    return tmp_path


DECRYPT_THEN_VERIFY = (
    "import hmac\n"
    "from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes\n\n"
    "def handle(key, ct, tag):\n"
    "    cipher = Cipher(algorithms.AES(key), modes.CBC(b'0' * 16)).decryptor()\n"
    "    plain = cipher.update(ct)\n"
    "    if not hmac.compare_digest(hmac.new(key, ct).digest(), tag):\n"
    "        raise ValueError('bad tag')\n"
    "    return plain\n"
)


def _keys(paths):
    return sorted({key for key, _location, _line, _snippet in paths})


def test_decryption_before_authentication_is_reported(tmp_path):
    from pqreadiness.xmodule import sequence

    root = _seq_tree(tmp_path, {"v.py": DECRYPT_THEN_VERIFY})
    found = sequence.scan_graph(build(root), root)
    assert "decrypt-before-verify" in _keys(found)
    line = next(item[2] for item in found if item[0] == "decrypt-before-verify")
    assert line == 5


def test_aead_code_is_not_reported_as_decrypt_before_verify(tmp_path):
    from pqreadiness.xmodule import sequence

    root = _seq_tree(tmp_path, {"v.py": (
        "from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n\n"
        "def handle(key, nonce, ct):\n"
        "    data = AESGCM(key).decrypt(nonce, ct, None)\n"
        "    return data.verify if hasattr(data, 'verify') else data\n"
    )})
    found = sequence.scan_graph(build(root), root)
    assert "decrypt-before-verify" not in _keys(found)


def test_one_key_driving_both_a_cipher_and_a_mac_is_reported(tmp_path):
    from pqreadiness.xmodule import sequence

    root = _seq_tree(tmp_path, {"k.py": (
        "import hmac\n"
        "from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes\n\n"
        "def encrypt(key, data):\n"
        "    box = Cipher(algorithms.AES(key), modes.CBC(b'0' * 16)).encryptor()\n"
        "    mac = hmac.new(key, data).digest()\n"
        "    return box.update(data), mac\n"
    )})
    found = sequence.scan_graph(build(root), root)
    assert "key-reuse-across-primitives" in _keys(found)


def test_separate_encryption_and_mac_keys_are_not_reported(tmp_path):
    from pqreadiness.xmodule import sequence

    root = _seq_tree(tmp_path, {"k.py": (
        "import hmac\n"
        "from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes\n\n"
        "def encrypt(enc_key, mac_key, data):\n"
        "    box = Cipher(algorithms.AES(enc_key), modes.CBC(b'0' * 16)).encryptor()\n"
        "    tag = hmac.new(mac_key, data).digest()\n"
        "    return box.update(data), tag\n"
    )})
    assert sequence.scan_graph(build(root), root) == []


def test_a_verification_error_swallowed_by_an_empty_except_is_reported(tmp_path):
    from pqreadiness.xmodule import sequence

    swallowing = _seq_tree(tmp_path / "bad", {"e.py": (
        "import hmac\n\n"
        "def check(key, tag, data):\n"
        "    try:\n"
        "        hmac.compare_digest(hmac.new(key, data).digest(), tag)\n"
        "    except Exception:\n"
        "        pass\n"
        "    return data\n"
    )})
    raising = _seq_tree(tmp_path / "good", {"e.py": (
        "import hmac\n\n"
        "def check(key, tag, data):\n"
        "    try:\n"
        "        return hmac.compare_digest(hmac.new(key, data).digest(), tag)\n"
        "    except Exception:\n"
        "        raise\n"
    )})
    assert "verify-error-swallowed" in _keys(sequence.scan_graph(build(swallowing), swallowing))
    assert sequence.scan_graph(build(raising), raising) == []


def test_a_cipher_object_shared_between_functions_is_reported(tmp_path):
    from pqreadiness.xmodule import sequence

    shared = _seq_tree(tmp_path / "shared", {"s.py": (
        "from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes\n"
        "cipher = Cipher(algorithms.AES(b'k' * 16), modes.CBC(b'i' * 16))\n\n"
        "def one():\n"
        "    return cipher\n\n"
        "def two():\n"
        "    return cipher\n"
    )})
    local = _seq_tree(tmp_path / "local", {"s.py": (
        "from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes\n\n"
        "def one(key):\n"
        "    return Cipher(algorithms.AES(key), modes.CBC(b'i' * 16))\n\n"
        "def two(key):\n"
        "    return Cipher(algorithms.AES(key), modes.CBC(b'i' * 16))\n"
    )})
    assert "shared-cipher-state" in _keys(sequence.scan_graph(build(shared), shared))
    assert sequence.scan_graph(build(local), local) == []


def test_scan_reports_sequence_defects_through_the_unified_finding_model(tmp_path):
    from pqreadiness.cli import run_scan
    from pqreadiness.finding import finding

    root = _seq_tree(tmp_path, {"v.py": DECRYPT_THEN_VERIFY})
    result = run_scan([str(root)], [], 0.5)
    record = next(finding(asset) for asset in result.assets
                  if asset.algorithm.key == "decrypt-before-verify")
    assert record["category"] == "implementation_bug"
    assert record["severity"] == "high"
    assert record["file"] == "v.py" and record["line_start"] == 5
    assert "padding oracle" in record["impact"]


def test_build_accepts_a_single_file_root(tmp_path):
    name = _write(tmp_path, "pkg/keys.py", PY_KEYS)
    graph = build(tmp_path / name)
    assert list(graph.files) == ["keys.py"]
    assert "file:keys.py" in graph.nodes
