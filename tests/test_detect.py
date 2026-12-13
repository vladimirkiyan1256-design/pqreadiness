from __future__ import annotations

from pqreadiness.detect.misuse import scan_file
from pqreadiness.detect.reach import Function, _method_index


def _fn(name: str, path: str) -> Function:
    return Function(name=name, path=path, line=1, body_line=2, end_line=2,
                    params=[], body="")


def test_method_index_resolves_a_class_method_once():
    definitions = {
        "Decoder::decode": [_fn("Decoder::decode", "a.c")],
        "Encoder::decode": [_fn("Encoder::decode", "b.c")],
        "plain": [_fn("plain", "a.c")],
    }
    index = _method_index(definitions)
    assert [f.path for f in index["decode"]] == ["a.c", "b.c"]
    assert "plain" not in index


def test_method_index_is_cached_per_definitions_object():
    definitions = {"A::run": [_fn("A::run", "a.c")]}
    assert _method_index(definitions) is _method_index(definitions)


def test_detector_flags_ecb_and_leaves_a_kw_primitive_alone():
    assert "ecb-mode" in [i.key for i, _l, _s in scan_file(
        "src/x.java",
        'Cipher c = Cipher.getInstance("AES/ECB/NoPadding");\n', "java")]
    assert "ecb-mode" not in [i.key for i, _l, _s in scan_file(
        "src/Kwp.java",
        'class Kwp {\n  Cipher c = Cipher.getInstance("AES/ECB/NoPadding");\n}\n',
        "java")]
