from pqreadiness.detect import config, patterns


def labels(text: str, ext: str) -> set[str]:
    return {info.label for info, _, _ in patterns.scan_text("sample." + ext, text, ext)}


def test_java_message_digest():
    assert "MD5" in labels('MessageDigest.getInstance("MD5");', "java")


def test_java_cipher_des():
    assert "DES" in labels('Cipher.getInstance("DES/ECB/PKCS5Padding");', "java")


def test_java_ecb_marker_matches_actual_cipher():
    found = labels('Cipher.getInstance("DES/ECB/PKCS5Padding");', "java")
    assert "DES-ECB" in found
    assert "AES-ECB" not in found
    assert "AES-ECB" in labels('Cipher.getInstance("AES/ECB/PKCS5Padding");', "java")


def test_java_signature_sha1_with_rsa():
    found = labels('Signature.getInstance("SHA1withRSA");', "java")
    assert {"SHA-1", "RSA"} <= found


def test_java_ssl_context_tls10():
    assert "TLS 1.0" in labels('SSLContext.getInstance("TLSv1");', "java")


def test_go_imports_and_versions():
    assert "SHA-1" in labels('import "crypto/sha1"', "go")
    assert "TLS 1.0" in labels("&tls.Config{MinVersion: tls.VersionTLS10}", "go")


def test_go_key_generation_and_ciphers():
    assert "RSA" in labels("rsa.GenerateKey(rand.Reader, 2048)", "go")
    assert "ECDSA" in labels("ecdsa.GenerateKey(elliptic.P256(), rand.Reader)", "go")
    assert "AES" in labels("aes.NewCipher(key)", "go")
    assert "DES" in labels("des.NewTripleDESCipher(key)", "go")


def test_go_x509_signature_algorithms():
    assert "SHA-1" in labels("x509.SHA1WithRSA", "go")
    assert "MD5" in labels("x509.MD5WithRSA", "go")
    assert "ECDSA" in labels("x509.ECDSAWithSHA256", "go")


def test_javascript_create_hash_and_cipher():
    assert "MD5" in labels("crypto.createHash('md5')", "js")
    assert "AES-128" in labels("crypto.createCipheriv('aes-128-gcm', key, iv)", "js")


def test_c_openssl_evp_md5_and_ssl_method():
    assert "MD5" in labels("EVP_md5();", "c")
    assert "TLS 1.0" in labels("SSL_CTX *c = SSL_CTX_new(TLSv1_method());", "c")


def test_unknown_extension_returns_nothing():
    assert labels('MessageDigest.getInstance("MD5");', "txt") == set()


def test_nginx_weak_protocols_and_ciphers():
    text = (
        "server {\n"
        "  ssl_protocols TLSv1 TLSv1.1 TLSv1.2;\n"
        "  ssl_ciphers 'ECDHE-RSA-AES256-GCM-SHA384:DES-CBC3-SHA';\n"
        "}\n"
    )
    found = {info.label for info, _, _ in config.scan_config("nginx.conf", text)}
    assert {"TLS 1.0", "TLS 1.1", "3DES"} <= found


def test_sshd_weak_kex_and_macs():
    text = "KexAlgorithms diffie-hellman-group1-sha1\nMACs hmac-sha1\n"
    found = {info.label for info, _, _ in config.scan_config("sshd_config", text)}
    assert {"DH", "SHA-1"} <= found


def test_clean_nginx_has_no_protocol_findings():
    text = "ssl_protocols TLSv1.2 TLSv1.3;\nssl_ciphers 'ECDHE-RSA-AES256-GCM-SHA384';\n"
    found = {info.label for info, _, _ in config.scan_config("nginx.conf", text)}
    assert "TLS 1.0" not in found and "3DES" not in found


def test_java_security_limits_and_ignores_disabled_algorithms():
    from pqreadiness.detect import config

    assert config.scan_config("java.security", "crypto.policy=limited")
    assert config.scan_config("java.security", "CipherString = DEFAULT@SECLEVEL=1")
    assert config.scan_config(
        "java.security", "jdk.tls.disabledAlgorithms=SSLv3, TLSv1, DES, MD5"
    ) == []
    assert config.looks_like_config("conf/java.security", "")
    assert config.looks_like_config("ssl.properties", "jdk.tls.client.protocols=TLSv1")


def test_java_algorithm_constant():
    found = labels('static final String KEY_ALG_NAME = "AES";', "java")
    assert "AES" in found
    assert not labels('String message = "nothing to see";', "java")


def test_java_constant_ignores_jwk_type_literal():
    # "TYPE_VALUE" не называет алгоритм: это литерал типа JWK, а не выбор криптографии.
    assert labels('static final String TYPE_VALUE = "EC";', "java") == set()
    assert "ECDSA" in labels('static final String KEY_ALGORITHM = "EC";', "java")


def test_java_eddsa_identifier_constant():
    assert "Ed25519" in labels('private static final String ID = "EdDSA";', "java")
