from __future__ import annotations

from pathlib import Path

from pqreadiness.detect import reach_lite
from pqreadiness.detect.source import scan_path


def _write(root: Path, name: str, text: str) -> None:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def test_go_export_is_reachable_and_private_helper_is_unknown(tmp_path):
    _write(tmp_path, "a.go",
           "package main\n\nfunc VerifyTag(tag []byte, expected []byte) bool {\n"
           "\treturn string(tag) == string(expected)\n}\n\n"
           "func checkTag(tag []byte, expected []byte) bool {\n"
           "\treturn string(tag) == string(expected)\n}\n")
    lite = reach_lite.analyze(tmp_path, ["a.go"])
    assert lite.classify("a.go", 4) == ("reachable", "VerifyTag", True)
    assert lite.classify("a.go", 8) == ("unknown", "checkTag", False)
    assert "not exported" in lite.unknown_reason("a.go", 8)


def test_rust_pub_fn_makes_arguments_tainted(tmp_path):
    _write(tmp_path, "lib.rs",
           "pub fn verify_mac(mac: &[u8], expected: &[u8]) -> bool {\n"
           "    let digest = mac;\n"
           "    digest == expected\n}\n\n"
           "fn helper(nonce: u64) -> u64 {\n    nonce + 1\n}\n")
    lite = reach_lite.analyze(tmp_path, ["lib.rs"])
    assert lite.classify("lib.rs", 3) == ("reachable", "verify_mac", True)
    assert lite.classify("lib.rs", 6)[0] == "unknown"


def test_python_def_is_public_unless_underscored(tmp_path):
    _write(tmp_path, "m.py",
           "def verify(tag, expected):\n    return tag == expected\n\n"
           "def _helper(tag, expected):\n    return tag == expected\n")
    lite = reach_lite.analyze(tmp_path, ["m.py"])
    assert lite.classify("m.py", 2) == ("reachable", "verify", True)
    assert lite.classify("m.py", 5)[0] == "unknown"


def test_jvm_public_method_is_an_entry(tmp_path):
    _write(tmp_path, "K.java",
           "class K {\n    public boolean check(byte[] tag, byte[] expected) {\n"
           "        return tag.equals(expected);\n    }\n"
           "    private boolean inner(byte[] tag) {\n        return tag.length > 0;\n    }\n}\n")
    lite = reach_lite.analyze(tmp_path, ["K.java"])
    assert lite.classify("K.java", 3) == ("reachable", "check", True)
    assert lite.classify("K.java", 6)[0] == "unknown"


def test_scan_path_annotates_non_c_misuse_findings(tmp_path):
    _write(tmp_path, "lib.rs",
           "pub fn verify_mac(mac: &[u8], expected: &[u8]) -> bool {\n    mac == expected\n}\n\n"
           "fn internal_check(mac: &[u8], expected: &[u8]) -> bool {\n    mac == expected\n}\n")
    result = scan_path(tmp_path)
    reach = {asset.line: asset for asset in result.assets
             if asset.algorithm.key == "mac-compare-non-constant"}
    assert reach[2].reachability == "reachable"
    assert reach[2].reach_entry == "verify_mac"
    assert reach[2].tainted is True
    assert reach[6].reachability == "unknown"
    assert "not exported" in reach[6].reach_unknown_reason


def test_python_return_annotation_and_multiline_signature_are_parsed(tmp_path):
    _write(tmp_path, "m.py",
           "def verify(tag: bytes, expected: bytes) -> bool:\n"
           "    return tag == expected\n\n"
           "def helper(\n"
           "    tag: bytes,\n"
           "    expected: bytes,\n"
           ") -> bool:\n"
           "    return tag == expected\n")
    lite = reach_lite.analyze(tmp_path, ["m.py"])
    assert lite.classify("m.py", 2) == ("reachable", "verify", True)
    assert lite.classify("m.py", 8) == ("reachable", "helper", True)


def test_line_numbers_after_multiline_and_crlf_sources(tmp_path):
    _write(tmp_path, "lib.rs",
           "pub fn first() -> u8 {\n    let a = 1;\n    a\n}\n\n"
           "pub fn second(\n    nonce: u64,\n) -> u64 {\n    nonce + 1\n}")
    lite = reach_lite.analyze(tmp_path, ["lib.rs"])
    assert lite.classify("lib.rs", 3) == ("reachable", "first", False)
    functions = {(item.name, item.first_line, item.last_line)
                 for item in lite.files["lib.rs"].functions}
    assert ("first", 1, 4) in functions
    assert ("second", 6, 10) in functions

    crlf = tmp_path / "Crlf.java"
    crlf.write_bytes(b"class K {\r\n    public boolean check(byte[] t) {\r\n"
                     b"        return t.length > 0;\r\n    }\r\n}\r\n")
    crlf_lite = reach_lite.analyze(tmp_path, ["Crlf.java"])
    assert crlf_lite.classify("Crlf.java", 3) == ("reachable", "check", True)
