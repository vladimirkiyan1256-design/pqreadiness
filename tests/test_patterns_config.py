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


def test_go_curve25519():
    assert "X25519" in labels("curve25519.X25519(priv, curve25519.Basepoint)", "go")
    assert "X25519" in labels('import "golang.org/x/crypto/curve25519"', "go")
    assert "X25519" not in labels("curve25519.foo()", "go")


def test_go_edwards25519():
    assert "Ed25519" in labels("p := new(edwards25519.Point)", "go")
    assert "Ed25519" in labels('import "filippo.io/edwards25519"', "go")


def test_rust_x25519():
    assert "X25519" in labels("use crate::backend::{ec, x25519};", "rs")
    assert "X25519" in labels("x25519::SecretKey::random(rng)", "rs")


def test_noble_curve_exports_are_assets():
    assert "ECDSA" in labels("from '@noble/curves/secp256k1.js';", "js")
    assert "ECDSA" in labels("const P = p256.Point.BASE;", "js")
    assert "X25519" in labels("x25519.getPublicKey(k)", "js")
    assert "Ed448" in labels("from '@noble/curves/ed448.js';", "js")
    # a packet tag or a string is not a curve
    assert labels("const tag = packet.tag;", "js") == set()


def test_pycryptodome_module_attribute_names_the_cipher():
    assert "AES" in labels("Crypto.Cipher.AES", "py")
    assert "AES" in labels("from Crypto.Cipher import AES, PKCS1_OAEP", "py")
    assert "3DES" in labels("from Crypto.Cipher import DES3", "py") or \
           "Triple DES" in labels("from Crypto.Cipher import DES3", "py")
    assert labels("conn.do('p256.')", "py") == set()


def test_rustcrypto_type_names_carry_the_size_and_the_mode():
    assert "AES-128" in labels("let c = Aes128::new(&key);", "rs")
    assert "AES-256" in labels("let c = Aes256Gcm::new(&key);", "rs")
    assert labels("let c = ChaCha20Poly1305::new(&key);", "rs") == {"ChaCha20"}
    # a name that only starts with Aes but spells no size is not a cipher use
    assert labels("let c = AesKey::new(&key);", "rs") == set()


def test_rustcrypto_hash_type_names_are_assets():
    assert "SHA-256" in labels("let mut h = Sha256::new();", "rs")
    assert "SHA-3" in labels("Sha3_256::digest(&d)", "rs")
    assert "SHA-3" in labels("Shake128::default()", "rs")
    assert "BLAKE2" in labels("Blake2b512::new()", "rs")
    assert "MD5" in labels("Md5::digest(x)", "rs")
    # a word that merely starts with Sha is not a hash
    assert labels("Sharding::new()", "rs") == set()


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
    # P4: `EC` is a key type, not ECDSA; the generic family is reported as such.
    assert "EC (family, curve and role unspecified)" in labels(
        'static final String KEY_ALGORITHM = "EC";', "java")


def test_java_eddsa_identifier_constant():
    # P4: EdDSA is the RFC 8032 family, not Ed25519 specifically.
    assert "EdDSA (family: Ed25519 or Ed448)" in labels(
        'private static final String ID = "EdDSA";', "java")


def test_rust_native_rsa_crate():
    # RustCrypto/RSA: реализация на чистом Rust не зовёт OpenSSL, а раньше давала 0 находок.
    found = labels("use rsa::{RsaPrivateKey, RsaPublicKey};", "rs")
    assert "RSA" in found
    assert "RSA" in labels("let key = RsaPrivateKey::new(&mut rng, 2048)?;", "rs")
    assert "RSA" in labels("use rsa::pkcs1v15::SigningKey;", "rs")


def test_rust_provider_signature_schemes():
    # rustls/ring: схема подписи приходит из провайдера, без вызова примитивов напрямую.
    assert "RSA" in labels("use SignatureScheme::RSA_PKCS1_SHA256;", "rs")
    assert "ECDSA" in labels("let s = ECDSA_P256_SHA256;", "rs")


def test_rust_native_elliptic_curves():
    assert "ECDSA" in labels("use p256::ecdsa::SigningKey;", "rs")
    assert "ECDSA" in labels("use ecdsa::SigningKey;", "rs")
    assert "Ed25519" in labels("use ed25519_dalek::SigningKey;", "rs")


def test_rust_curve_implementation_crates_count():
    assert "Ed25519" in labels("use curve25519_dalek::edwards::CompressedEdwardsY;", "rs")
    assert "X25519" in labels("use curve25519_dalek::montgomery::MontgomeryPoint;", "rs")
    assert "Ristretto255" in labels("use curve25519_dalek::ristretto::RistrettoPoint;", "rs")
    # `scalar` is shared by all three curves, so it names none of them
    assert labels("use curve25519_dalek::scalar::Scalar;", "rs") == set()


def test_rust_ignores_unrelated_module_names():
    assert labels("use serde::Serialize;", "rs") == set()
    assert labels("mod pkcs1v15_tests;", "rs") == set()


def test_go_native_asymmetric_packages():
    assert "RSA" in labels('import "crypto/rsa"', "go")
    assert "ECDSA" in labels('import "crypto/ecdsa"', "go")
    assert "RSA" in labels("rsa.SignPKCS1v15(rand.Reader, key, hash, digest)", "go")
    assert "ECDSA" in labels("ecdsa.Verify(pub, digest, r, s)", "go")


def test_python_native_key_packages():
    assert "RSA" in labels("from Crypto.PublicKey import RSA", "py")
    assert "EC (family, curve and role unspecified)" in labels(
        "from Crypto.PublicKey import ECC", "py")
    assert "RSA" in labels("from cryptography.hazmat.primitives.asymmetric import rsa", "py")
    assert "ECDSA" not in labels("ec.generate_private_key(ec.SECP256R1())", "py")
    assert "ECDSA" in labels("key.sign(msg, ec.ECDSA(hashes.SHA256()))", "py")
    assert "DSA" in labels("dsa.generate_private_key(1024)", "py")


def test_python_weak_hash_primitives():
    assert "MD5" in labels("from cryptography.hazmat.primitives import hashes; hashes.MD5()", "py")
    assert "SHA-1" in labels("hashes.SHA1()", "py")
    assert "MD5" in labels("from Crypto.Hash import MD5; MD5.new(b'x')", "py")
    assert "SHA-1" in labels("from Crypto.Hash import SHA1; SHA1.new()", "py")


def test_c_embedded_tls_libraries():
    assert "RSA" in labels("mbedtls_rsa_init(&ctx, MBEDTLS_RSA_PKCS_V15, 0);", "c")
    assert "EC (family, curve and role unspecified)" in labels(
        "mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1);", "c")
    assert "RSA" in labels("wolfSSL_RSA_new();", "c")
    assert "RSA" in labels("pk = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);", "c")
    assert "EC (family, curve and role unspecified)" in labels(
        "EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);", "c")


def test_js_native_key_generation():
    assert "RSA" in labels("forge.pki.rsa.generateKeyPair({bits: 2048})", "js")
    assert "EC (family, curve and role unspecified)" in labels(
        'crypto.generateKeyPairSync("ec", {})', "js")
    assert "RSA" in labels('subtle.generateKey({name: "RSASSA-PKCS1-v1_5"}, true, [])', "js")


def test_generic_names_do_not_collide_with_concrete_algorithms():
    # P4: a generic name and a concrete one must stay two different records.
    assert "ECDSA" not in labels('crypto.generateKeyPairSync("ec", {})', "js")
    assert "Ed25519" not in labels('private static final String ID = "EdDSA";', "java")
    assert "EC (family, curve and role unspecified)" not in labels(
        "use ecdsa::SigningKey;", "rs")
    assert "EdDSA (family: Ed25519 or Ed448)" not in labels("use ed25519_dalek::SigningKey;", "rs")


def test_js_hmac_digest_is_named_after_its_hash():
    assert "HMAC-MD5" in labels("crypto.createHmac('md5', key)", "js")
    assert "HMAC-SHA256" in labels("crypto.createHmac('sha256', key)", "js")
    assert "HMAC-SHA1" in labels("crypto.createHmac('sha-1', key)", "js")


def test_go_own_scheme_implementation():
    assert "Ed25519" in labels("package ed25519\n\nfunc Sign(k PrivateKey, m []byte) []byte {}", "go")
    assert "RSA" in labels("package rsa\n", "go")
    assert "Ed25519" not in labels("package ed25519_test\n", "go")
    assert labels("package main\n", "go") == set()


def test_go_vendored_stdlib_copy():
    # P13: the upstream URL in a vendored header is provenance, not a call.
    assert "RSA" not in labels(
        "// https://cs.opensource.google/go/go/+/refs/tags/go1.18.3:src/crypto/rsa/rsa.go", "go"
    )


def test_go_ristretto255():
    assert "Ristretto255" in labels("var g group.Ristretto255", "go")


def test_c_pairing_curve():
    assert "BLS12-381" in labels("blst_miller_loop(ret, Q, P);", "c")
    assert "BLS12-381" in labels("blst_p1_affine a;", "c")
    # A comment naming a curve is prose, not code that uses it.
    assert labels("// BLS12-381 helper functions", "c") == set()
    assert "BN254" in labels("bn254_scalar_mul(out, a, s);", "c")
    assert "BN254" in labels("alt_bn128 pairing", "c")


def test_c_pairing_needs_a_curve_name():
    assert labels("pairing(x, y)", "c") == set()
    assert labels("blst_sha256(out, in, len);", "c") == set()


def test_c_prefixed_weak_digest():
    assert "SHA-1" in labels("SHA1_Init(&ctx);", "c")
    assert "MD5" in labels("MD5_Update(&ctx, buf, n);", "c")
    assert "SHA-1" in labels("mbedtls_sha1_ret(buf, 20, out);", "c")
    assert "MD5" in labels("gcry_md_hash_buffer(GCRY_MD_MD5, out, in, n);", "c")


def test_c_prefixed_digest_skips_strong_hash_and_evp_duplicate():
    assert labels("blst_sha256(out, in, len);", "c") == set()
    hits = [info.label for info, _, _ in patterns.scan_text("x.c", "EVP_sha1();", "c")]
    assert hits.count("SHA-1") == 1


def test_pairing_curve_registry_aliases():
    from pqreadiness import registry

    assert registry.lookup("bls").key == "bls12-381"
    assert registry.lookup("alt_bn128").key == "bn254"
    assert registry.lookup("bls12-381").quantum_vulnerable


def test_rust_identifier_rules():
    # The secp256k1 crate is the usual ECDSA library in Rust and used to be missed.
    assert "ECDSA" in labels("use secp256k1::SecretKey;", "rs")
    # zksync-era names its consensus keys BLS12_381PublicKey; the rule was lowercase-only.
    assert "BLS12-381" in labels("fn f(k: &BLS12_381PublicKey) {}", "rs")
    # k256 re-exports sha2/digest: importing the hash is not a signature use site
    # (zkevm-circuits/src/witness/keccak.rs was reported as ECDSA).
    assert "ECDSA" not in labels("use ethers_core::k256::sha2::{Digest, Sha256};", "rs")
    assert "ECDSA" not in labels("use k256::digest::Digest;", "rs")
    assert "ECDSA" in labels("use k256::ecdsa::SigningKey;", "rs")
