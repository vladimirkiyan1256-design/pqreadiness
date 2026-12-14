from pqreadiness import registry
from pqreadiness.detect import python_ast
from pqreadiness.detect.source import scan_path


def labels(code: str) -> set[str]:
    return {info.label for info, _, _ in python_ast.scan_python("sample.py", code)}


def test_hashlib_md5():
    assert "MD5" in labels("import hashlib\nh = hashlib.md5(b'x')\n")


def test_from_import_sha1():
    assert "SHA-1" in labels("from hashlib import sha1\nsha1(b'')\n")


def test_hashlib_new_by_name():
    assert "MD5" in labels("import hashlib\nhashlib.new('md5')\n")


def test_sha256_is_reported_but_informational():
    hits = python_ast.scan_python("s.py", "import hashlib\nhashlib.sha256(b'')\n")
    assert hits and hits[0][0].severity == "info"


def test_ssl_protocol_attribute():
    assert "TLS 1.0" in labels("import ssl\nctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)\n")


def test_cryptography_rsa_key_size():
    code = (
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "rsa.generate_private_key(public_exponent=65537, key_size=1024)\n"
    )
    hits = {info.label: info for info, _, _ in python_ast.scan_python("a.py", code)}
    assert "RSA-1024" in hits
    assert hits["RSA-1024"].severity == "critical"


def test_pycryptodome_rsa():
    code = "from Crypto.PublicKey import RSA\nkey = RSA.generate(2048)\n"
    assert "RSA-2048" in labels(code)


def test_aes_ecb_mode():
    code = "from Crypto.Cipher import AES\nAES.new(key, AES.MODE_ECB)\n"
    assert "AES-ECB" in labels(code)


def test_des_cipher():
    code = "from Crypto.Cipher import DES\nDES.new(key, DES.MODE_CBC)\n"
    assert "DES" in labels(code)


def test_ecdh_curve():
    code = (
        "from cryptography.hazmat.primitives.asymmetric import ec\n"
        "ec.generate_private_key(ec.SECP256R1())\n"
    )
    assert "EC key (P-256)" in labels(code)
    assert "ECDH-P-256" not in labels(code)


def test_weak_curve_is_its_own_finding():
    weak = "from cryptography.hazmat.primitives.asymmetric import ec\nec.generate_private_key(ec.SECP192R1())\n"
    labels_weak = labels(weak)
    assert "EC key (P-192)" in labels_weak
    assert "EC curve below the 112-bit floor (P-192)" in labels_weak

    strong = "from cryptography.hazmat.primitives.asymmetric import ec\nec.generate_private_key(ec.SECP256R1())\n"
    assert not any("112-bit" in label for label in labels(strong))


def test_p224_and_unknown_curve():
    assert "P-224" in registry.ec_key_info("P-224").label
    assert registry.ec_weak_curve("P-224") is not None
    assert registry.ec_weak_curve("P-256") is None
    assert registry.ec_weak_curve("brainpoolP256r1") is None
    assert registry.ec_weak_curve("some-new-curve") is None
    assert registry.ec_key_info(None).label == "EC key"
    assert registry.ec_weak_curve(None) is None


def test_ecdh_exchange_is_reported():
    code = (
        "from cryptography.hazmat.primitives.asymmetric import ec\n"
        "shared = private_key.exchange(ec.ECDH(), peer_public_key)\n"
    )
    assert "ECDH" in labels(code)


def test_ecdsa_signature_end_to_end(tmp_path):
    (tmp_path / "sign.py").write_text(
        "from cryptography.hazmat.primitives import hashes\n"
        "from cryptography.hazmat.primitives.asymmetric import ec\n"
        "signature = private_key.sign(data, ec.ECDSA(hashes.SHA256()))\n",
        encoding="utf-8",
    )
    result = scan_path(tmp_path)
    found = {asset.algorithm.key for asset in result.assets}
    assert "ecdsa" in found
    assert "ecdh" not in found


def test_ecdsa_with_import_alias(tmp_path):
    (tmp_path / "alias.py").write_text(
        "from cryptography.hazmat.primitives import hashes as h\n"
        "from cryptography.hazmat.primitives.asymmetric import ec as e\n"
        "sig = key.sign(data, e.ECDSA(h.SHA256()))\n",
        encoding="utf-8",
    )
    found = {asset.algorithm.key for asset in scan_path(tmp_path).assets}
    assert "ecdsa" in found


def test_ecdh_exchange_over_several_lines():
    code = (
        "from cryptography.hazmat.primitives.asymmetric import ec\n"
        "secret = private_key.exchange(\n"
        "    ec.ECDH(),\n"
        "    peer_public_key,\n"
        ")\n"
    )
    assert "ECDH" in labels(code)


def test_local_import_does_not_leak_to_the_module():
    code = ("from mylib import digest\n"
            "def f(data):\n    return digest(data)\n"
            "def g():\n    from hashlib import sha1 as digest\n    return digest(b'')\n")
    hits = python_ast.scan_python("s.py", code)
    assert [line for _info, line, _snippet in hits] == [6]


def test_module_import_still_covers_function_bodies():
    code = ("import hashlib\n"
            "def f(data):\n    return hashlib.md5(data)\n")
    assert labels(code) == {"MD5"}


def test_local_import_shadows_the_module_import():
    code = ("from hashlib import sha1 as digest\n"
            "def f(data):\n    from mylib import digest\n    return digest(data)\n"
            "def g(data):\n    return digest(data)\n")
    hits = python_ast.scan_python("s.py", code)
    assert [line for _info, line, _snippet in hits] == [6]


def test_jwt_algorithm_keyword():
    code = "import jwt\njwt.encode({}, 'secret', algorithm='RS256')\n"
    assert "RSA" in labels(code)


def test_line_numbers_point_at_the_call():
    code = "import hashlib\n\nh = hashlib.md5(b'x')\n"
    hits = python_ast.scan_python("l.py", code)
    assert hits[0][1] == 3
    assert "hashlib.md5" in hits[0][2]


def test_usedforsecurity_false_downgrades_to_info():
    code = "import hashlib\nhashlib.md5(b'x', usedforsecurity=False)\n"
    hits = python_ast.scan_python("d.py", code)
    assert hits[0][0].severity == "info"
    assert "usedforsecurity=False" in hits[0][0].note


def test_protocol_tls_server_is_not_a_version_finding():
    assert "TLS 1.2" not in labels(
        "import ssl\nctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)\n"
    )


def test_broken_python_falls_back_to_patterns(tmp_path):
    from pqreadiness.detect import source
    from pqreadiness.models import ScanResult

    project = tmp_path / "broken"
    project.mkdir()
    (project / "bad.py").write_text("import hashlib\nhashlib.md5(\n", encoding="utf-8")
    result = ScanResult()
    source.scan_path(project, result)
    assert "MD5" in {asset.algorithm.label for asset in result.assets}
    assert any("parse failed" in error for error in result.errors)


def test_cffi_libcrypto_constants_are_detected():
    code = (
        "TYPE_RSA = _lib.EVP_PKEY_RSA\n"
        "TYPE_DSA = _lib.EVP_PKEY_DSA\n"
        "TYPE_DH = _lib.EVP_PKEY_DH\n"
        "TYPE_EC = _lib.EVP_PKEY_EC\n"
    )
    assert {"RSA", "DSA", "DH", "ECDSA"} <= labels(code)


def test_cffi_libcrypto_calls_are_detected():
    code = "key = _lib.RSA_new()\n_lib.EC_KEY_new_by_curve_name(nid)\n"
    assert {"RSA", "ECDSA"} <= labels(code)


def test_cffi_non_crypto_symbols_are_ignored():
    assert labels("if ptr == _lib.NULL:\n    _lib.ERR_clear_error()\n") == set()


def test_import_in_a_nested_function_does_not_leak_outward(tmp_path):
    # A `def` inside a function opens its own import scope: the local sha1
    # alias must not be resolved by the enclosing scope's sha256.
    code = (
        "def outer():\n"
        "    from hashlib import sha256 as digest\n"
        "    def inner():\n"
        "        from hashlib import sha1 as digest\n"
        "        return digest(b'data')\n"
        "    return inner()\n"
    )
    assert {"SHA-1"} == labels(code)


def test_import_in_a_def_inside_an_if_uses_its_own_scope(tmp_path):
    code = (
        "def outer():\n"
        "    from hashlib import sha1 as digest\n"
        "    if True:\n"
        "        def inner():\n"
        "            from hashlib import sha256 as digest\n"
        "            return digest(b'data')\n"
        "        return inner()\n"
    )
    assert {"SHA-256"} == labels(code)


def test_nested_def_still_sees_the_enclosing_import(tmp_path):
    code = (
        "def outer():\n"
        "    from hashlib import sha1 as digest\n"
        "    def inner():\n"
        "        return digest(b'data')\n"
        "    return inner()\n"
    )
    assert {"SHA-1"} == labels(code)


def _pipeline_labels(tmp_path, code: str) -> set[str]:
    """Labels the production scan pipeline reports for one Python file."""
    (tmp_path / "module.py").write_text(code, encoding="utf-8")
    return {asset.algorithm.label for asset in scan_path(tmp_path).assets}


def test_class_body_import_does_not_reach_the_method(tmp_path):
    # `import hashlib` in the class body binds a name in the class namespace;
    # a method does not look it up, so `hashlib` there is not this import.
    code = ('class Example:\n'
            '    import hashlib\n'
            '    def calculate(self, data):\n'
            '        return hashlib.md5(data)\n')
    assert "MD5" not in _pipeline_labels(tmp_path, code)


def test_module_import_reaches_the_method(tmp_path):
    code = ('import hashlib\n'
            'class Example:\n'
            '    def calculate(self, data):\n'
            '        return hashlib.md5(data)\n')
    assert "MD5" in _pipeline_labels(tmp_path, code)


def test_method_local_import_is_seen(tmp_path):
    code = ('class Example:\n'
            '    def calculate(self, data):\n'
            '        from hashlib import sha1 as digest\n'
            '        return digest(data)\n')
    assert "SHA-1" in _pipeline_labels(tmp_path, code)


def test_class_import_does_not_override_the_module_binding(tmp_path):
    code = ('import hashlib\n'
            'class Example:\n'
            '    import hashlib\n'
            '    def calculate(self, data):\n'
            '        return hashlib.md5(data)\n')
    assert "MD5" in _pipeline_labels(tmp_path, code)


def test_class_import_does_not_reach_a_nested_class_method(tmp_path):
    code = ('class Outer:\n'
            '    import hashlib\n'
            '    class Middle:\n'
            '        class Inner:\n'
            '            def calculate(self, data):\n'
            '                return hashlib.md5(data)\n')
    assert "MD5" not in _pipeline_labels(tmp_path, code)


def test_class_body_statement_still_sees_its_own_import(tmp_path):
    code = ('class Example:\n'
            '    import hashlib\n'
            '    digest = hashlib.md5(b"")\n')
    assert "MD5" in _pipeline_labels(tmp_path, code)
