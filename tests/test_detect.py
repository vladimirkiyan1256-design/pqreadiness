from __future__ import annotations

from pqreadiness.detect.misuse import scan_file
from pqreadiness.detect.reach import Function, _method_index
from pqreadiness.detect.source import scan_path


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


def _scan(tmp_path, name: str, text: str):
    target = tmp_path / name
    target.write_text(text)
    return scan_path(target)


def test_documentation_string_is_not_a_call(tmp_path):
    result = _scan(tmp_path, "h.js",
                   "const documentation = \"crypto.createHash('md5')\";\n")
    assert result.assets == []


def test_python_ecdsa_signing_is_a_signature_not_key_agreement(tmp_path):
    result = _scan(
        tmp_path, "ecsign.py",
        "from cryptography.hazmat.primitives.asymmetric import ec\n"
        "from cryptography.hazmat.primitives import hashes\n"
        "key = ec.generate_private_key(ec.SECP256R1())\n"
        "sig = key.sign(b\"m\", ec.ECDSA(hashes.SHA256()))\n")
    assert "ecdsa" in [asset.algorithm.key for asset in result.assets]


def test_java_mac_digest_name_is_kept(tmp_path):
    result = _scan(
        tmp_path, "H.java",
        'class H { void f() throws Exception {\n'
        '  Mac md5mac = Mac.getInstance("HmacMD5");\n'
        '  Mac sha256mac = Mac.getInstance("HmacSHA256");\n'
        '  MessageDigest d = MessageDigest.getInstance("MD2");\n'
        '  Cipher c = Cipher.getInstance("RC2/CBC/PKCS5Padding");\n'
        '}}\n')
    found = {(asset.algorithm.key, asset.line) for asset in result.assets}
    assert ("hmac-md5", 2) in found
    assert ("hmac-sha256", 3) in found
    assert ("md2", 4) in found
    assert ("rc2", 5) in found


def test_hybrid_group_name_covers_the_classical_half(tmp_path):
    result = _scan(tmp_path, "p256.java",
                   "class K { void f() {\n"
                   "  // hybrid group SecP256r1MLKEM768\n"
                   "  KeyAgreement ka = KeyAgreement.getInstance(\"ECDH\");\n"
                   "}}\n")
    assert result.assets == []
    assert result.hybrid_covered == 1


def test_hybrid_in_another_statement_of_the_same_file_does_not_cover(tmp_path):
    # A hybrid suite elsewhere in the file says nothing about this exchange:
    # only an operation near the call may cover it.
    gap = "".join(f"filler_{n} = {n}\n" for n in range(6))
    result = _scan(tmp_path, "opts.py",
                   'suite = "X25519MLKEM768"\n' + gap + 'legacy = X25519()\n')
    assert [asset.algorithm.key for asset in result.assets] == ["x25519"]
    assert result.hybrid_covered == 0


def test_hybrid_inside_a_multiline_call_covers_the_classical_half(tmp_path):
    # One call is one operation even when its arguments run over more lines
    # than the line window: the enclosing call is the context.
    result = _scan(tmp_path, "suite.py",
                   'suite = negotiate(\n'
                   '    kem="ML-KEM-768",\n'
                   '    a=1,\n    b=2,\n    c=3,\n    d=4,\n'
                   '    legacy=X25519(),\n'
                   ')\n')
    assert result.assets == []
    assert result.hybrid_covered == 1


def test_hybrid_token_outside_the_call_does_not_cover_it(tmp_path):
    result = _scan(tmp_path, "split.py",
                   'suite = negotiate(\n'
                   '    legacy=X25519(),\n    a=1,\n    b=2,\n    c=3,\n    d=4,\n'
                   ')\n'
                   'other = "ML-KEM-768"\n')
    assert [asset.algorithm.key for asset in result.assets] == ["x25519"]
    assert result.hybrid_covered == 0


def test_hybrid_scope_name_covers_only_its_own_class(tmp_path):
    # A class that names the hybrid suite is one operation: every exchange in
    # it is one half of the suite. The next class in the same file is not.
    result = _scan(tmp_path, "kex.py",
                   'class KexMLKEM768X25519:\n'
                   '    def start(self):\n'
                   '        self.key = X25519()\n'
                   '\n'
                   'class PlainCurve:\n'
                   '    def start(self):\n'
                   '        self.key = X25519()\n')
    assert [asset.line for asset in result.assets] == [7]
    assert result.hybrid_covered == 1


def test_hybrid_class_does_not_cover_a_function_beside_it(tmp_path):
    result = _scan(tmp_path, "kex.py",
                   'class KexMLKEM768X25519:\n'
                   '    def start(self):\n'
                   '        self.key = X25519()\n'
                   '\n'
                   'def helper():\n'
                   '    return X25519()\n')
    assert [asset.line for asset in result.assets] == [6]


def test_hybrid_file_name_covers_its_exchanges(tmp_path):
    result = _scan(tmp_path, "kex_mlkem.py",
                   'def start():\n'
                   '    key = X25519()\n')
    assert result.assets == []
    assert result.hybrid_covered == 1


def test_hybrid_comment_mention_does_not_cover(tmp_path):
    gap = "".join(f"filler_{n} = {n}\n" for n in range(6))
    result = _scan(tmp_path, "c.py",
                   '# the tunnel above uses X25519MLKEM768\n' + gap + 'legacy = X25519()\n')
    assert [asset.algorithm.key for asset in result.assets] == ["x25519"]
    assert result.hybrid_covered == 0


def test_mlkem_mention_far_from_the_key_exchange_does_not_cover_it(tmp_path):
    body = "".join(f"  // filler {n}\n" for n in range(8))
    result = _scan(tmp_path, "x.go",
                   "package main\n\nfunc f() {\n"
                   "  _ = \"ML-KEM-768\"\n" + body +
                   "  _ = curve25519.X25519(nil, nil)\n"
                   "}\n")
    assert [asset.algorithm.key for asset in result.assets] == ["x25519"]
    assert result.hybrid_covered == 0


def test_jwt_alg_keeps_the_curve_and_mac_kind(tmp_path):
    result = _scan(
        tmp_path, "jwt.js",
        "jwt.sign(payload, key, { algorithm: 'ES256' });\n"
        "jwt.sign(payload, key, { algorithm: 'HS256' });\n"
        "jwt.sign(payload, key, { algorithm: 'EdDSA' });\n")
    found = {(asset.algorithm.key, asset.algorithm.parameter) for asset in result.assets}
    assert ("ecdsa", "P-256") in found
    assert ("hmac-sha256", None) in found
    assert ("ed25519", None) in found
