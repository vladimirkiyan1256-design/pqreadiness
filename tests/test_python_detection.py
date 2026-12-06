from pqreadiness.detect import python_ast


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
    assert "ECDH-P-256" in labels(code)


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
