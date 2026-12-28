from __future__ import annotations

from pathlib import Path

from pqreadiness.detect.misuse import scan_file
from pqreadiness.detect.source import scan_path
from pqreadiness.models import ScanResult


def keys(text: str, extension: str = "c") -> list[str]:
    return [info.key for info, _line, _snippet in scan_file("src/x.c", text, extension)]


def test_point_deserialised_without_subgroup_check_is_flagged():
    text = "blst_p1_affine point;\nblst_p1_uncompress(&point, compressed);\n"
    assert "bls-unchecked-point" in keys(text)


def test_point_with_subgroup_check_is_left_alone():
    text = ("blst_p1_uncompress(&point, compressed);\n"
            "if (!blst_p1_in_g1(&point)) return 0;\n")
    assert "bls-unchecked-point" not in keys(text)


def test_scalar_without_fr_check_is_flagged():
    text = "blst_scalar s;\nblst_scalar_from_bendian(&s, bytes);\n"
    assert "bls-unchecked-scalar" in keys(text)


def test_scalar_with_fr_check_is_left_alone():
    text = ("blst_scalar_from_bendian(&s, bytes);\n"
            "if (!blst_scalar_fr_check(&s)) return 0;\n")
    assert "bls-unchecked-scalar" not in keys(text)


def test_a_checked_scalar_does_not_cover_its_neighbour():
    text = ("blst_scalar_from_bendian(&a, ba);\n"
            "if (!blst_scalar_fr_check(&a)) return 0;\n"
            "blst_scalar_from_bendian(&b, bb);\n")
    assert keys(text).count("bls-unchecked-scalar") == 1


def test_scalar_destination_expression_binds_its_own_guard():
    text = ("blst_scalar_from_bendian(&(x->scalar), bytes);\n"
            "if (!blst_scalar_fr_check(&x->scalar)) return 0;\n")
    assert "bls-unchecked-scalar" not in keys(text)


def test_guard_on_another_expression_does_not_cover_the_destination():
    text = ("blst_scalar_from_bendian(&(x->scalar), bytes);\n"
            "if (!blst_scalar_fr_check(&y->scalar)) return 0;\n")
    assert "bls-unchecked-scalar" in keys(text)


def test_two_unchecked_scalars_are_two_findings():
    text = ("blst_scalar_from_bendian(&a, ba);\n"
            "blst_scalar_from_bendian(&b, bb);\n")
    assert keys(text).count("bls-unchecked-scalar") == 2


def test_memcmp_on_tag_is_flagged():
    text = "if (memcmp(expected_tag, computed_tag, 32) != 0) return 0;\n"
    assert "constant-time-compare" in keys(text)


def test_memcmp_with_constant_time_helper_is_left_alone():
    text = ("if (CRYPTO_memcmp(expected_tag, computed_tag, 32) != 0) return 0;\n")
    assert "constant-time-compare" not in keys(text)


def test_plain_memcmp_is_not_a_secret_comparison():
    text = "if (memcmp(a, b, n) != 0) {}\n"
    assert "constant-time-compare" not in keys(text)


def test_go_point_without_a_guard_is_flagged():
    text = "p := new(blstPublicKey).Uncompress(pubKey)\n"
    assert "bls-unchecked-point" in keys(text, "go")


def test_go_point_with_keyvalidate_is_left_alone():
    text = ("p := new(blstPublicKey).Uncompress(pubKey)\n"
            "if !p.KeyValidate() {\n\treturn nil, err\n}\n")
    assert "bls-unchecked-point" not in keys(text, "go")


def test_go_signature_with_sigvalidate_is_left_alone():
    text = ("s := new(blstSignature).Uncompress(sig)\n"
            "if !s.SigValidate(false) {\n\treturn nil, err\n}\n")
    assert "bls-unchecked-point" not in keys(text, "go")


def test_rust_uncompress_without_a_guard_is_flagged():
    text = "let pk = blst::min_pk::PublicKey::uncompress(bytes)?;\n"
    assert "bls-unchecked-point" in keys(text, "rs")


def test_rust_uncompress_with_validate_is_left_alone():
    text = ("let pk = blst::min_pk::PublicKey::uncompress(bytes)?;\n"
            "pk.validate()?;\n")
    assert "bls-unchecked-point" not in keys(text, "rs")


def test_rust_serialize_uncompressed_is_not_a_deserialisation():
    text = "let bytes = self.point.serialize_uncompressed();\n"
    assert keys(text, "rs") == []


def test_go_secret_key_deserialize_is_not_a_point():
    text = "sk := new(blst.SecretKey).Deserialize(privKey)\n"
    assert keys(text, "go") == []


def test_go_declared_point_uncompressed_without_a_guard_is_flagged():
    text = ("var pk blstPublicKey\n"
            "if err := pk.Uncompress(enc); err != nil {\n\treturn nil, err\n}\n")
    assert "bls-unchecked-point" in keys(text, "go")


def test_go_declared_point_with_keyvalidate_is_left_alone():
    text = ("pk := new(blst.PublicKey)\n"
            "if err := pk.Uncompress(enc); err != nil {\n\treturn nil, err\n}\n"
            "if !pk.KeyValidate() {\n\treturn nil, err\n}\n")
    assert "bls-unchecked-point" not in keys(text, "go")


def test_go_guard_on_another_key_does_not_cover_the_second_one():
    text = ("p1 := new(blstPublicKey)\n"
            "if err := p1.Uncompress(enc1); err != nil {\n\treturn err\n}\n"
            "if !p1.KeyValidate() {\n\treturn err\n}\n"
            "p2 := new(blstPublicKey)\n"
            "if err := p2.Uncompress(enc2); err != nil {\n\treturn err\n}\n")
    assert "bls-unchecked-point" in keys(text, "go")


def test_rust_validate_on_another_key_does_not_cover_the_second_one():
    text = ("let a = blst::min_pk::PublicKey::uncompress(x)?;\n"
            "a.validate()?;\n"
            "let b = blst::min_pk::PublicKey::uncompress(y)?;\n")
    assert "bls-unchecked-point" in keys(text, "rs")


def test_go_field_conversion_is_not_a_random_source():
    text = ('package core\n\nimport (\n\t"math/rand"\n)\n\n'
            'func f(genesis *Genesis, header *Header) {\n'
            '\tgenesis.Nonce = header.Nonce.Uint64()\n'
            '\t_ = rand.Intn(5)\n}\n')
    assert "weak-random-key" not in keys(text, "go")


def test_go_unimported_selector_is_not_guessed_as_math_rand():
    text = ('package core\n\nimport (\n\t"math/big"\n)\n\n'
            'func f(key *Key, header *Header) {\n'
            '\tkey.Uint64 = header.Nonce.Uint64()\n}\n')
    assert "weak-random-key" not in keys(text, "go")


def test_go_math_rand_in_an_importing_file_is_still_flagged():
    text = ('package core\n\nimport "math/rand"\n\nfunc f() {\n'
            '\tkey := rand.Uint64()\n\t_ = key\n}\n')
    assert "weak-random-key" in keys(text, "go")


def test_go_base32_nopadding_is_not_textbook_rsa():
    text = ('package core\n\nimport "encoding/base32"\n\n'
            'var enc = base32.NewEncoding("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")'
            '.WithPadding(base32.NoPadding)\n')
    assert "rsa-no-padding" not in keys(text, "go")


def test_go_openssl_no_padding_constant_is_flagged():
    text = "C.RSA_public_encrypt(n, in, out, key, C.RSA_NO_PADDING)\n"
    assert "rsa-no-padding" in keys(text, "go")


def test_sol_unchecked_ecrecover_is_flagged():
    text = ("function f(bytes32 h, uint8 v, bytes32 r, bytes32 s) public pure "
            "returns (address) {\n"
            "    address signer = ecrecover(h, v, r, s);\n"
            "    return signer;\n}\n")
    assert "sol-unchecked-ecrecover" in keys(text, "sol")


def test_sol_ecrecover_checked_against_zero_is_left_alone():
    text = ("address signer = ecrecover(h, v, r, s);\n"
            "require(signer != address(0));\n")
    assert "sol-unchecked-ecrecover" not in keys(text, "sol")


def test_sol_ecrecover_compared_with_the_owner_is_left_alone():
    text = ("address signer = ecrecover(h, v, r, s);\n"
            "require(signer == owner, \"bad signer\");\n")
    assert "sol-unchecked-ecrecover" not in keys(text, "sol")


def test_sol_ecrecover_fed_straight_into_a_mapping_index_is_unchecked():
    raw = "function f() public { owners[ecrecover(h, v, r, s)] = true; }\n"
    assert "sol-unchecked-ecrecover" in keys(raw, "sol")
    guarded = ("function f() public {\n"
               "    address signer = ecrecover(h, v, r, s);\n"
               "    if (signer == address(0)) return;\n"
               "    owners[signer] = true;\n}\n")
    assert "sol-unchecked-ecrecover" not in keys(guarded, "sol")


def test_sol_block_timestamp_ground_into_a_range_is_weak_randomness():
    text = ("uint256 idx = uint256(keccak256(abi.encodePacked(block.timestamp, "
            "msg.sender))) % players.length;\n")
    assert "sol-weak-randomness" in keys(text, "sol")


def test_sol_token_id_from_block_fields_is_not_randomness():
    text = ("uint256 id = uint256(keccak256(abi.encodePacked(block.timestamp, "
            "msg.sender)));\n")
    assert "sol-weak-randomness" not in keys(text, "sol")


def test_sol_hash_and_modulo_in_separate_statements_is_weak_randomness():
    text = ("uint256 r = uint256(keccak256(abi.encodePacked(block.timestamp)));\n"
            "winner = r % players.length;\n")
    assert "sol-weak-randomness" in keys(text, "sol")


def test_sol_prevrandao_ground_into_a_range_is_weak_randomness():
    text = "uint256 x = uint256(block.prevrandao) % 10;\n"
    assert "sol-weak-randomness" in keys(text, "sol")


def test_sol_ecrecover_copied_into_a_state_variable_is_unchecked():
    text = ("address signer = ecrecover(h, v, r, s);\n"
            "owner = signer;\n")
    assert "sol-unchecked-ecrecover" in keys(text, "sol")


def test_sol_ecrecover_copied_into_a_variable_that_is_checked_is_left_alone():
    text = ("address signer = ecrecover(h, v, r, s);\n"
            "address recovered = signer;\n"
            "require(recovered == owner);\n")
    assert "sol-unchecked-ecrecover" not in keys(text, "sol")


def test_sol_ecrecover_without_the_low_s_bound_is_malleable():
    text = ("address signer = ecrecover(h, v, r, s);\n"
            "require(signer == owner);\n")
    assert "sol-ecrecover-malleable" in keys(text, "sol")


def test_sol_ecrecover_with_the_low_s_bound_is_left_alone():
    text = ("require(uint256(s) <= "
            "0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0);\n"
            "address signer = ecrecover(h, v, r, s);\n")
    assert "sol-ecrecover-malleable" not in keys(text, "sol")


def test_sol_openzeppelin_ecdsa_recover_is_not_malleable():
    text = ("address signer = ECDSA.recover(h, v, r, s);\n"
            "require(signer == owner);\n")
    assert "sol-ecrecover-malleable" not in keys(text, "sol")


def test_point_parsed_from_a_trusted_setup_is_not_flagged():
    text = (
        "C_KZG_RET load_trusted_setup(\n"
        "    KZGSettings *out,\n"
        "    const uint8_t *g1_monomial_bytes,\n"
        "    uint64_t precompute\n"
        ") {\n"
        "    blst_p1_affine g1_affine;\n"
        "    blst_p1_uncompress(&g1_affine, g1_monomial_bytes);\n"
    )
    assert keys(text) == []


def test_point_parsed_from_a_trusted_buffer_is_not_flagged():
    text = ("blst_p1_uncompress(&g1_affine, trusted_setup_bytes);\n")
    assert keys(text) == []


def test_the_same_parse_outside_a_trusted_loader_is_still_flagged():
    text = (
        "int parse_blob(const uint8_t *compressed) {\n"
        "    blst_p1_affine point;\n"
        "    blst_p1_uncompress(&point, compressed);\n"
    )
    assert "bls-unchecked-point" in keys(text)


def test_reviewed_certificate_exception_is_not_reported():
    assert "tls-verify-disabled" not in keys(
        "InsecureSkipVerify: true, //nolint:gosec // self-signed challenge certificate\n", "go")
    assert "tls-verify-disabled" not in keys(
        'requests.get(url, verify=False)  # nosec: internal peer\n', "py")


def test_exception_above_the_declaration_covers_its_body():
    body = ("func newInsecureClient() *uaClient {\n"
            "\treturn &uaClient{\n"
            "\t\tTransport: getDefaultTransport(&tls.Config{InsecureSkipVerify: true}),\n"
            "\t}\n"
            "}\n")
    assert "tls-verify-disabled" not in keys(
        "//nolint:gosec // used in bootstrap protocol\n" + body, "go")
    assert "tls-verify-disabled" in keys(body, "go")


def test_key_from_a_non_crypto_rng_is_flagged():
    assert "weak-random-key" in keys("key := rand.Intn(1 << 20)\n", "go")
    assert "weak-random-key" in keys("nonce = random.getrandbits(128)\n", "py")
    assert "weak-random-key" in keys("const iv = Math.random().toString(36)\n", "js")
    assert "weak-random-key" not in keys("nonce = os.urandom(12)\n", "py")
    # a jitter or a retry delay is not key material
    assert "weak-random-key" not in keys("delay := rand.Intn(100)\n", "go")
    # a wire-header nonce cast to a scalar is a counter, not key material (btcd peer)
    assert "weak-random-key" not in keys("nonce := uint64(rand.Int63())\n", "go")
    # a key_id is an identifier drawn until unique, not key material (tink-py)
    assert "weak-random-key" not in keys("key_id = random.randint(1, MAX_INT32)\n", "py")


def test_mac_compared_with_equality_is_flagged():
    assert "mac-compare-non-constant" in keys("if bytes.Equal(mac, want) {\n", "go")
    assert "mac-compare-non-constant" in keys("if tag == expected_tag:\n", "py")
    assert "mac-compare-non-constant" in keys("if (tag === received) {\n", "js")
    # an OpenPGP packet tag compared with the packet's own tag is not a MAC
    assert "mac-compare-non-constant" not in keys(
        "return this.find(packet => packet.constructor.tag === tag);\n", "js")
    assert "mac-compare-non-constant" in keys(
        "if (tag === receivedTag) { return false; }\n", "js")


def test_fixed_iv_is_flagged_only_without_a_random_source():
    assert "static-iv" in keys("unsigned char iv[16] = {0};\n")
    assert "static-iv" in keys("iv := []byte{0, 0, 0, 0}\n", "go")
    assert "static-iv" in keys("const iv = Buffer.alloc(16, 0)\n", "js")
    assert "static-iv" not in keys(
        "unsigned char iv[16] = {0};\nRAND_bytes(iv, 16);\n")
    # a zero-filled Rust buffer that the next lines fill is storage, not an IV
    assert "static-iv" not in keys(
        "let mut salt = [0u8; 32];\nrng.fill_bytes(&mut salt);\n", "rs")
    assert "static-iv" not in keys(
        "let mut nonce_codesize = [0u8; 32];\n"
        "(U256::from(n)).to_big_endian(nonce_codesize.as_mut_slice());\n", "rs")
    assert "static-iv" in keys("let mut nonce = [0u8; 12];\nencrypt(nonce);\n", "rs")


def test_tls_verification_off_is_flagged_in_every_language():
    assert "tls-verify-disabled" in keys(
        "tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}\n", "go")
    assert "tls-verify-disabled" in keys("requests.get(url, verify=False)\n", "py")
    assert "tls-verify-disabled" in keys(
        "https.request({rejectUnauthorized: false})\n", "js")
    assert "tls-verify-disabled" in keys(
        "SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);\n", "c")


def test_tls_verification_left_on_is_not_flagged():
    assert "tls-verify-disabled" not in keys(
        "cfg := &tls.Config{MinVersion: tls.VersionTLS13}\n", "go")
    assert "tls-verify-disabled" not in keys(
        "SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);\n", "c")


def test_rsa_encryption_with_pkcs1_v15_is_flagged():
    assert "rsa-pkcs1-encrypt" in keys(
        "RSA_public_encrypt(len, in, out, rsa, RSA_PKCS1_PADDING);\n")
    assert "rsa-pkcs1-encrypt" in keys(
        "let ct = key.encrypt(&mut rng, Pkcs1v15Encrypt, &msg)?;\n", "rs")
    assert "rsa-pkcs1-encrypt" in keys(
        "fn seal(k: &RsaPrivateKey, pad: Pkcs1v15Encrypt) -> Vec<u8> {\n", "rs")
    assert "rsa-pkcs1-encrypt" in keys("cipher = PKCS1_v1_5.new(key)\n", "py")


def test_rsa_pkcs1_name_without_encrypt_call_is_not_flagged():
    for src in ["use rsa::{Pkcs1v15Encrypt, Pkcs1v15Sign};\n",
                "pub use crate::pkcs1v15::{Pkcs1v15Encrypt};\n",
                "pub struct Pkcs1v15Encrypt;\n",
                "impl PaddingScheme for Pkcs1v15Encrypt {}\n",
                "key.decrypt(&mut rng, Pkcs1v15Encrypt, &ct)?;\n",
                "key.decrypt_blinded(&mut rng, Pkcs1v15Encrypt, ct)\n",
                "Pkcs1v15Encrypt.decrypt::<ThreadRng>(None, &key, ct)\n",
                "/// [`Pkcs1v15Encrypt`] uses implicit rejection.\n",
                "use rsa::pkcs1v15::{\n    Pkcs1v15Encrypt,\n};\n"]:
        assert "rsa-pkcs1-encrypt" not in keys(src, "rs"), src
    assert "rsa-pkcs1-encrypt" not in keys(
        "m, err := rsa.DecryptPKCS1v15(rand.Reader, priv, ct)\n", "go")
    assert "rsa-pkcs1-encrypt" not in keys(
        "from Crypto.Cipher import PKCS1_v1_5\ncipher = PKCS1_v1_5.new(key).decrypt(ct)\n",
        "py")
    assert "rsa-pkcs1-encrypt" not in keys(
        "n = RSA_private_decrypt(n, in, out, rsa, RSA_PKCS1_PADDING);\n", "c")
    assert "rsa-pkcs1-encrypt" in keys("rsa.EncryptPKCS1v15(rand, pub, msg)\n", "go")
    assert "rsa-pkcs1-encrypt" in keys("cipher = PKCS1_v1_5.new(key)\n", "py")
    assert "rsa-pkcs1-encrypt" in keys(
        "let padding = Pkcs1v15Encrypt;\n", "rs")


def test_rsa_encryption_with_oaep_or_signing_is_left_alone():
    assert "rsa-pkcs1-encrypt" not in keys(
        "RSA_public_encrypt(len, in, out, rsa, RSA_PKCS1_OAEP_PADDING);\n")
    assert "rsa-pkcs1-encrypt" not in keys(
        "RSA_sign(NID_sha256, digest, len, sig, &siglen, rsa);\n")


def test_scan_path_reports_the_misuse_asset(tmp_path: Path):
    (tmp_path / "kzg.c").write_text(
        "blst_p1_affine point;\nblst_p1_uncompress(&point, compressed);\n",
        encoding="utf-8")
    result = ScanResult()

    scan_path(tmp_path, result)

    assert "bls-unchecked-point" in [asset.algorithm.key for asset in result.assets]


def test_aes_ecb_mode_is_flagged_where_the_mode_is_named():
    assert "ecb-mode" in keys("c = Cipher(algorithms.AES(key), modes.ECB())\n", "py")
    assert "ecb-mode" in keys("c = AES.new(key, AES.MODE_ECB)\n", "py")
    assert "ecb-mode" in keys(
        "const c = createCipheriv('aes-128-ecb', key, null);\n", "js")
    assert "ecb-mode" in keys(
        "EVP_EncryptInit_ex(ctx, EVP_aes_128_ecb(), NULL, key, NULL);\n", "c")


def test_aes_ecb_names_and_other_modes_are_left_alone():
    assert "ecb-mode" not in keys("c = Cipher(algorithms.AES(key), modes.GCM(iv))\n", "py")
    assert "ecb-mode" not in keys("c = AES.new(key, AES.MODE_CBC, iv)\n", "py")
    # Rust: `Ecb` is a type name and key wrap drives ECB as a primitive
    assert "ecb-mode" not in keys("let ecb = types::ECB.get(py)?;\n", "rs")
    assert "ecb-mode" not in keys(
        "let c = openssl::cipher::Cipher::aes_128_ecb();\n", "rs")


def test_rsa_without_padding_is_flagged_only_on_the_encrypt_path():
    assert "rsa-no-padding" in keys(
        "RSA_public_encrypt(n, in, out, rsa, RSA_NO_PADDING);\n", "c")
    assert "rsa-no-padding" in keys("c = Cipher(algorithms.RSA, modes.NoPadding)\n", "py")
    assert "rsa-no-padding" not in keys(
        "RSA_private_decrypt(n, in, out, rsa, RSA_NO_PADDING);\n", "c")
    assert "rsa-no-padding" not in keys(
        "from Crypto.Cipher import PKCS1_v1_5\n", "py")


# A pattern that only matches the *name* of a scheme fires on imports, type
# declarations and the fixed side of a scheme — the false positives that made
# rsa-pkcs1-encrypt report 10 findings where 0 were real. Every pattern must
# therefore either match a call (`(` in the regex) or be listed here with the
# reason why matching a bare name or a field assignment is the intended signal.
_NAME_MATCH_OK = {
    r"\b[Pp]kcs1v15Encrypt\b|\bEncryptPKCS1v15\b":
        "in Rust the scheme is a value, not a call; _RS_NOT_ENCRYPT drops imports, "
        "definitions and the decrypt side, so the bare name is the trigger on purpose",
    r"\bRSA_NO_PADDING\b|\bNoPadding\b":
        "the padding constant is the argument itself; the scan drops imports and "
        "the decrypt/sign side",
    r"\bInsecureSkipVerify\s*:\s*true\b":
        "a struct field, the disabling is the value",
    r"\brejectUnauthorized\s*:\s*false\b|"
    r"\bNODE_TLS_REJECT_UNAUTHORIZED\s*=\s*[\"']?0":
        "an option field and an env assignment, both values",
    r"\b(?:verify|check_hostname)\s*=\s*False\b|\bCERT_NONE\b|"
    r"\b_create_unverified_context\b":
        "a keyword argument, a constant and a helper name — all values",
}


def _patterns():
    from pqreadiness.detect import misuse

    tables = [misuse.PKCS1_ENCRYPT, misuse.WEAK_RANDOM, misuse.MAC_EQUAL,
              misuse.TLS_OFF, misuse.ECB_MODE, misuse.RSA_NO_PAD,
              misuse.STATIC_IV]
    seen = []
    for table in tables:
        for pattern in (table.values() if isinstance(table, dict) else [table]):
            if pattern not in seen:
                seen.append(pattern)
    return seen


def test_every_name_matching_pattern_is_a_known_exception():
    unexplained = [p.pattern for p in _patterns()
                   if "(" not in p.pattern and p.pattern not in _NAME_MATCH_OK]
    assert unexplained == []


def test_tag_in_a_type_check_is_not_a_mac_comparison():
    assert "mac-compare-non-constant" not in keys(
        "if (typeof tag === 'string') {\n", "js")
    assert "mac-compare-non-constant" in keys(
        "if (tag === expectedTag) {\n", "js")


def test_mac_name_variants_are_read_without_reading_dom_tags():
    for src, ext in (("if bytes.Equal(mac1, mac2) {\n", "go"),
                     ("if bytes.Equal(expected, hmac_value) {\n", "go"),
                     ("if (received_mac != hmac_value) {\n", "js"),
                     ("if mac1 != computed_mac:\n", "py")):
        assert "mac-compare-non-constant" in keys(src, ext), src
    for src, ext in (("if (tag != null) {\n", "js"),
                     ("if (tagCount !== tagLimit) {\n", "js"),
                     ("if (tagName != 'DIV') {\n", "js"),
                     ("if (m.signature === methodSignature) {\n", "js"),
                     ("if bytes.Equal(a, b) {\n", "go"),
                     ("if tag is not None:\n", "py")):
        assert "mac-compare-non-constant" not in keys(src, ext), src


def test_java_and_dotnet_name_ecb_in_the_transformation_or_mode():
    assert "ecb-mode" in keys(
        'Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");\n', "java")
    assert "ecb-mode" in keys(
        "aes.Mode = CipherMode.ECB;\n", "cs")
    assert "ecb-mode" not in keys(
        'Cipher c = Cipher.getInstance("AES/GCM/NoPadding");\n', "java")
    # AES key wrap and CMAC drive ECB a block at a time by standard
    assert "ecb-mode" not in keys(
        'class Kwp {\n  Cipher c = Cipher.getInstance("AES/ECB/NoPadding");\n}\n',
        "java")
    assert "ecb-mode" not in [info.key for info, _l, _s in scan_file(
        "src/PrfAesCmac.java",
        'Cipher c = Cipher.getInstance("AES/ECB/NoPadding");\n', "java")]


def test_java_padding_constant_in_a_lookup_table_is_not_an_encryption():
    assert "rsa-no-padding" not in keys(
        'map.put("RSA_NO_PADDING", "NONE");\n', "java")
    assert "rsa-no-padding" in keys(
        'Cipher c = Cipher.getInstance("RSA/ECB/NoPadding");\n', "java")
    # RSA-KEM applies the raw RSA transform to a random secret by standard
    assert "rsa-no-padding" not in keys(
        'class RsaKem {\n'
        '  Cipher c = Cipher.getInstance("RSA/ECB/NoPadding");\n}\n', "java")


def test_pbkdf2_iteration_count_is_read_from_the_call():
    assert "pbkdf2-low-iterations" in keys(
        "h = hashlib.pbkdf2_hmac('sha256', pw, salt, 1000)\n", "py")
    assert "pbkdf2-low-iterations" in keys(
        "d = PBKDF2(SHA256(), 32, salt, 4096)\n", "py")
    assert "pbkdf2-low-iterations" in keys(
        "crypto.pbkdf2Sync(password, salt, 1000, 32, 'sha256')\n", "js")
    assert "pbkdf2-low-iterations" in keys(
        "d, _ := pbkdf2.Key(pw, salt, 5000, 32, sha256.New)\n", "go")
    assert "pbkdf2-low-iterations" in keys(
        "new PBEKeySpec(password, salt, 1000, 256)\n", "java")
    assert "pbkdf2-low-iterations" in keys(
        "new Rfc2898DeriveBytes(password, salt, 1000)\n", "cs")
    assert "pbkdf2-low-iterations" in keys(
        "PKCS5_PBKDF2_HMAC(pw, 8, salt, 16, 1000, EVP_sha256(), 32, out)\n", "c")
    assert "pbkdf2-low-iterations" in keys(
        "pbkdf2::<Hmac<Sha256>>(b\"pw\", salt, 4096u32, &mut buf);\n", "rs")


def test_pbkdf2_modern_counts_and_other_calls_are_left_alone():
    assert "pbkdf2-low-iterations" not in keys(
        "h = hashlib.pbkdf2_hmac('sha256', pw, salt, 600_000)\n", "py")
    assert "pbkdf2-low-iterations" not in keys(
        "crypto.pbkdf2Sync(password, salt, 210000, 32, 'sha256')\n", "js")
    assert "pbkdf2-low-iterations" not in keys(
        "new PBEKeySpec(password, salt, ROUNDS, KEY_BITS)\n", "java")


def test_pbkdf2_named_constant_is_resolved_from_the_same_file():
    assert "pbkdf2-low-iterations" in keys(
        "const PBKDF2_SHA256_ITERATIONS: u32 = 10;\n"
        'pbkdf2::<Hmac<Sha256>>(b"pw", salt, PBKDF2_SHA256_ITERATIONS, &mut buf);\n', "rs")
    assert "pbkdf2-low-iterations" in keys(
        "ITERATIONS = 1000\nh = hashlib.pbkdf2_hmac('sha256', pw, salt, ITERATIONS)\n", "py")
    assert "pbkdf2-low-iterations" in keys(
        "static final int ROUNDS = 4096;\n"
        "new PBEKeySpec(password, salt, ROUNDS, 256);\n", "java")
    assert "pbkdf2-low-iterations" not in keys(
        "static final int ROUNDS = 600_000;\n"
        "new PBEKeySpec(password, salt, ROUNDS, 256);\n", "java")
    assert "pbkdf2-low-iterations" not in keys(
        "h = hashlib.pbkdf2_hmac('sha256', pw, salt, UNKNOWN_CONSTANT)\n", "py")


def test_go_pbkdf2_reads_the_iteration_count_not_the_key_length():
    assert "pbkdf2-low-iterations" not in keys(
        "d, _ := pbkdf2.Key(pw, salt, 600000, 32, sha256.New)\n", "go")
    assert "pbkdf2-low-iterations" in keys(
        "d, _ := pbkdf2.Key(pw, salt, 1000, 64, sha256.New)\n", "go")


def test_zero_filled_buffer_and_getcipher_are_read():
    assert "static-iv" in keys("const iv = Buffer.alloc(16);\n", "js")
    assert "static-iv" not in keys("const iv = crypto.randomBytes(16);\n", "js")
    assert "rsa-no-padding" in keys(
        'var c = CipherUtilities.GetCipher("RSA/ECB/NoPadding");\n', "cs")
    assert "rsa-no-padding" not in keys(
        'var c = CipherUtilities.GetCipher("AES/GCM/NoPadding");\n', "cs")



def test_pbkdf2_call_wrapped_over_several_lines():
    assert "pbkdf2-low-iterations" in keys(
        "const PBKDF2_SHA256_ITERATIONS: u32 = 10;\n"
        "let h = pbkdf2_hmac_array::<Sha256, 32>(\n"
        "    &password.as_bytes(),\n"
        "    &salt,\n"
        "    PBKDF2_SHA256_ITERATIONS,\n"
        ")\n"
        ".into();\n", "rs")


def test_aes_transformation_with_no_padding_is_not_textbook_rsa():
    got = keys('Cipher c = Cipher.getInstance("AES/GCM/NoPadding");\n', "java")
    assert "rsa-no-padding" not in got
    got = keys('Cipher c = Cipher.getInstance("AES/ECB/NoPadding");\n', "java")
    assert "rsa-no-padding" not in got and "ecb-mode" in got


def test_a_reviewed_exception_suppresses_every_class():
    assert keys("//nolint:gosec\nkey = rand();\n", "c") == []
    assert keys("cipher = AES.new(k, AES.MODE_ECB)  # nosec\n", "py") == []
    assert keys("byte[] iv = new byte[16]; // lgtm[java/hardcoded-credentials]\n",
                "java") == []
    assert keys("//nolint:gosec\nkey = rand();\n" + "\n" * 7 + "salt = rand();\n",
                "c") == ["weak-random-key"]


def test_suppression_window_is_independent_of_indent():
    col0 = "//nolint:gosec\n\n\n\n\nkey = rand();\n"
    indented = "void f() {\n    //nolint:gosec\n\n\n\n\n    key = rand();\n}\n"
    assert keys(col0, "c") == []
    assert keys(indented, "c") == []
    too_far_col0 = "//nolint:gosec\n\n\n\n\n\nkey = rand();\n"
    too_far_indented = "void f() {\n    //nolint:gosec\n\n\n\n\n\n    key = rand();\n}\n"
    assert "weak-random-key" in keys(too_far_col0, "c")
    assert "weak-random-key" in keys(too_far_indented, "c")


def test_static_iv_idioms_are_read_per_language():
    assert "static-iv" in keys("iv := make([]byte, aes.BlockSize)\n", "go")
    assert "static-iv" in keys("iv = bytes(16)\n", "py")
    assert "static-iv" in keys("let nonce = [0u8; 12];\n", "rs")
    assert "static-iv" in keys('let nonce = Nonce::from_slice(b"000000000000");\n', "rs")
    assert "static-iv" not in keys(
        "iv := make([]byte, 16)\nio.ReadFull(crand.Reader, iv)\n", "go")
    assert "static-iv" not in keys(
        "byte[] iv = new byte[16];\nnew SecureRandom().nextBytes(iv);\n", "java")
    assert "static-iv" in keys(
        "byte[] iv = new byte[16];\nnew Random(1).nextBytes(iv);\n", "java")
    # AES-KW's 8-byte IV is fixed by RFC 3394
    assert "static-iv" not in keys(
        "class Kwp {\n  byte[] iv = new byte[8];\n}\n", "java")
    # a zeroed Go buffer that the next lines fill is not a constant nonce
    assert "static-iv" not in keys(
        "nonce := make([]byte, 12)\nbinary.BigEndian.PutUint32(nonce[8:], seqNum)\n", "go")
    assert "static-iv" not in keys(
        "iv := make([]byte, cipherMode.ivSize)\ngenerateKeyMaterial(iv, tag, kex)\n", "go")
    assert "static-iv" not in keys(
        "p.salt = make([]byte, 16)\ncopy(p.salt, hashedSecret[:16])\n", "go")
    # a buffer filled from crypto/rand or io is not a constant either
    assert "static-iv" not in keys(
        "nonce := make([]byte, 12)\ncryptorand.Read(nonce)\n", "go")
    assert "static-iv" not in keys(
        "key := make([]byte, 32)\nio.ReadFull(r, key)\n", "go")
    assert "static-iv" in keys(
        "let nonce = [0u8; 12];\naead.seal(dst, nonce, msg);\n", "rs")
    assert "static-iv" not in keys(
        "let mut nonce = [0u8; 12];\nnonce[..4].copy_from_slice(&salt);\n"
        "nonce[4..].copy_from_slice(&payload[..8]);\n", "rs")
    assert "static-iv" in keys(
        "nonce := make([]byte, 12)\nc.Seal(dst, nonce, msg, ad)\n", "go")
    # a comment that states why the fixed nonce is safe is the reviewed exception
    assert "static-iv" not in keys(
        "// The nonce is fixed because each key is only used once.\n"
        "nonce := make([]byte, 12)\n", "go")
    # a zero-length buffer with spare capacity is a salt that is appended to
    assert "static-iv" not in keys(
        "salt := make([]byte, 0, len(ourPublicKey)+len(theirPublicKey))\n", "go")
    # a field sized once and filled per message is storage, not a value
    assert "static-iv" not in keys("c.nonce = make([]byte, Nn)\n", "go")
    assert "static-iv" in keys("c.iv = []byte{0, 0, 0, 0}\n", "go")


def test_scrypt_uses_one_pbkdf2_iteration_by_definition():
    # RFC 7914 § 4 drives PBKDF2 with c = 1 inside scrypt itself
    assert "pbkdf2-low-iterations" not in keys(
        "package scrypt\n\nfunc Key(password, salt []byte) []byte {\n"
        "\tb := pbkdf2.Key(password, salt, 1, 128, sha256.New)\n"
        "\treturn b\n}\n", "go")
    assert "pbkdf2-low-iterations" in keys(
        "package main\n\nfunc f(pw, salt []byte) []byte {\n"
        "\treturn pbkdf2.Key(pw, salt, 1, 32, sha256.New)\n}\n", "go")


def test_disabled_verification_idioms_of_each_language():
    assert "tls-verify-disabled" in keys(
        "curl_easy_setopt(h, CURLOPT_SSL_VERIFYPEER, 0);\n", "c")
    assert "tls-verify-disabled" in keys(
        "curl_easy_setopt(h, CURLOPT_SSL_VERIFYHOST, 0);\n", "c")
    assert "tls-verify-disabled" not in keys(
        "curl_easy_setopt(h, CURLOPT_SSL_VERIFYPEER, 1L);\n", "c")
    assert "tls-verify-disabled" in keys(
        "conn.setDefaultHostnameVerifier((h, s) -> true);\n", "java")
    assert "tls-verify-disabled" in keys(
        "public void checkServerTrusted(X509Certificate[] c, String a) {\n}\n",
        "java")
    assert "tls-verify-disabled" not in keys(
        "public void checkServerTrusted(X509Certificate[] c, String a) {\n"
        "    c[0].checkValidity();\n}\n", "java")


def test_pkcs1_padding_is_reported_only_on_the_encrypt_path():
    assert "rsa-pkcs1-encrypt" in keys(
        'Cipher c = Cipher.getInstance("RSA/ECB/PKCS1Padding");\n'
        "c.init(Cipher.ENCRYPT_MODE, key);\n", "java")
    assert "rsa-pkcs1-encrypt" not in keys(
        'Cipher c = Cipher.getInstance("RSA/ECB/PKCS1Padding");\n'
        "sig.initSign(priv);\n", "java")
    assert "rsa-pkcs1-encrypt" in keys(
        'var c = CipherUtilities.GetCipher("RSA/ECB/PKCS1Padding");\n'
        "c.Init(true, key);\n", "cs")
    assert "rsa-pkcs1-encrypt" not in keys(
        'var c = CipherUtilities.GetCipher("RSA/ECB/PKCS1Padding");\n'
        "c.Init(false, key);\n", "cs")


def test_ecb_through_the_bouncycastle_factory_is_a_mode():
    assert "ecb-mode" in keys(
        'var c = CipherUtilities.GetCipher("AES/ECB/PKCS7");\n', "cs")
    assert "rsa-no-padding" not in keys(
        'var c = CipherUtilities.GetCipher("AES/GCM/NoPadding");\n', "cs")


def test_weak_randomness_is_read_in_the_idiom_of_the_language():
    assert "weak-random-key" in keys(
        "unsigned char key[16]; srand(time(NULL)); key[0] = rand();\n", "c")
    assert "weak-random-key" in keys(
        "byte[] key = new byte[16];\nnew Random(1).nextBytes(key);\n", "java")
    assert "weak-random-key" not in keys(
        "byte[] key = new byte[16];\nnew SecureRandom().nextBytes(key);\n", "java")
    assert "weak-random-key" in keys(
        'import "math/rand"\nfunc f() { key := make([]byte, 32); rand.Read(key) }\n',
        "go")
    # the same call from crypto/rand is the correct one
    assert "weak-random-key" not in keys(
        'import "crypto/rand"\nfunc f() { key := make([]byte, 32); rand.Read(key) }\n',
        "go")
    # an aliased import is how math/rand is normally kept apart from crypto/rand
    assert "weak-random-key" in keys(
        'import mrand "math/rand"\nfunc f() { key := make([]byte, 32); mrand.Read(key) }\n',
        "go")
    assert "weak-random-key" in keys(
        'import (\n\tmrand "math/rand"\n)\nfunc f() { key := mrand.Intn(256) }\n', "go")
    assert "weak-random-key" not in keys(
        'import crand "crypto/rand"\nfunc f() { key := make([]byte, 32); crand.Read(key) }\n',
        "go")
    # a dot import binds the bare names in file scope
    assert "weak-random-key" in keys(
        'import . "math/rand"\nfunc f() { key := Intn(256) }\n', "go")
    assert "weak-random-key" in keys(
        'import . "math/rand"\nfunc f() { key := make([]byte, 32); Read(key) }\n', "go")
    assert "weak-random-key" not in keys(
        "func f() { key := Intn(256) }\n", "go")
    # an unimported selector named after crypto/rand is not math/rand
    assert "weak-random-key" not in keys(
        "func f() { nonce := make([]byte, 12); cryptorand.Read(nonce) }\n", "go")
    # a dot-imported io or crypto/rand also binds a bare Read, and v2 has none
    assert "weak-random-key" not in keys(
        'import (\n\t. "io"\n\t. "math/rand"\n)\n'
        'func f(r Reader) { key := make([]byte, 8); Read(key) }\n', "go")
    assert "weak-random-key" not in keys(
        'import (\n\t. "crypto/rand"\n\t. "math/rand"\n)\n'
        'func f() { key := make([]byte, 8); Read(key) }\n', "go")
    assert "weak-random-key" not in keys(
        'import . "math/rand/v2"\nfunc f() { key := make([]byte, 8); Read(key) }\n',
        "go")
    assert "weak-random-key" in keys(
        'import (\n\t. "io"\n\t. "math/rand"\n)\nfunc f(r Reader) { key := Intn(256) }\n',
        "go")
    # a Random built once and reused: the receiver is the instance, not the call
    assert "weak-random-key" in keys(
        "Random rng = new Random();\nrng.nextBytes(key);\n", "java")
    assert "weak-random-key" not in keys(
        "SecureRandom rng = new SecureRandom();\nrng.nextBytes(key);\n", "java")
    assert "weak-random-key" in keys(
        "var rng = new Random();\nrng.NextBytes(key);\n", "cs")
    assert "weak-random-key" not in keys(
        "var rng = RandomNumberGenerator.Create();\nrng.GetBytes(key);\n", "cs")
    assert "weak-random-key" in keys("key = random.randbytes(32)\n", "py")
    # ThreadRng is a ChaCha12 CSPRNG seeded from the OS (rand docs, Security);
    # SmallRng is the non-cryptographic one
    assert "weak-random-key" not in keys(
        "use rand::RngCore;\n"
        "let mut key = [0u8; 32];\n"
        "rand::thread_rng().fill_bytes(&mut key);\n", "rs")
    assert "weak-random-key" in keys(
        "use rand::RngCore;\n"
        "let mut key = [0u8; 32];\n"
        "let mut rng = SmallRng::from_entropy();\n"
        "rng.fill_bytes(&mut key);\n", "rs")
    assert "weak-random-key" not in keys(
        "let mut key = [0u8; 32];\nOsRng.fill_bytes(&mut key);\n", "rs")


def test_a_nonce_inside_a_header_string_is_data_not_an_iv():
    assert "static-iv" not in keys(
        'b\'WWW-Authenticate: Digest nonce="6bf5d6e4da1ce66918800195d6b9130d"\'\n',
        "py")
    assert "static-iv" in keys("iv = b'0000000000000000'\n", "py")


def test_strcmp_on_a_config_name_is_not_a_secret_comparison():
    assert "constant-time-compare" not in keys(
        'if (strcmp(p, "trunc_hmac") == 0) { }\n', "c")
    assert "constant-time-compare" in keys(
        "if (memcmp(tag, expected_tag, 16) == 0) { }\n", "c")


def test_java_compares_a_mac_with_arrays_equals_not_message_digest():
    assert "mac-compare-non-constant" in keys(
        "if (Arrays.equals(mac, expectedMac)) { return true; }\n", "java")
    assert "mac-compare-non-constant" not in keys(
        "if (MessageDigest.isEqual(mac, expected)) { return true; }\n", "java")
    # an object null check is not a MAC comparison
    assert "mac-compare-non-constant" not in keys(
        "if (digest != null && other != digest) { return; }\n", "java")
    # a DER/ASN.1 tag is not a MAC
    assert "mac-compare-non-constant" not in keys(
        "if (tag != expectedTag) { throw new Asn1ParserException(); }\n", "java")
    assert "mac-compare-non-constant" not in keys(
        "if (tag == TAG_CONTEXT_SPECIFIC_0) { return 1; }\n", "java")
    assert "mac-compare-non-constant" in keys(
        "if (mac != expectedMac) { return false; }\n", "java")


def test_csharp_and_rust_mac_comparisons_are_language_aware():
    assert "mac-compare-non-constant" in keys(
        "if (tag.SequenceEqual(expectedTag)) { return true; }\n", "cs")
    assert "mac-compare-non-constant" not in keys(
        "if (FixedTimeEquals(mac, expected)) { return true; }\n", "cs")
    assert "mac-compare-non-constant" in keys("if mac == expected { return }\n", "rs")
    assert "mac-compare-non-constant" not in keys(
        "if mac.ct_eq(&expected).into() { return }\n", "rs")
    # a public digest/commitment comparison in a ZK prover is not a MAC
    assert "mac-compare-non-constant" not in keys(
        "MaybePruned::Pruned(digest) => digest == &Digest::ZERO,\n", "rs")
    # an upper-case constant is not the word `mac`
    assert "mac-compare-non-constant" not in keys(
        "if base == MACHINE_REGS_ADDR.waddr() { return }\n", "rs")
    assert "mac-compare-non-constant" not in keys(
        "if self.trace.cycles.last().unwrap().machine_mode != 0 { return }\n", "rs")
    assert "mac-compare-non-constant" in keys(
        "if computed_hmac != received_hmac { return }\n", "rs")


def test_a_fixed_hkdf_salt_is_a_domain_separator_not_an_iv():
    assert "static-iv" not in keys(
        "salt := []byte{0x00, 0x01}\nhkdf.New(sha256.New, secret, salt, nil)\n", "go")
    assert "static-iv" in keys("salt := []byte{0x00, 0x01}\n", "go")


def test_go_cgo_rsa_pkcs1_encrypt_is_flagged():
    assert "rsa-pkcs1-encrypt" in keys(
        "C.RSA_public_encrypt(n, in, out, key, C.RSA_PKCS1_PADDING)\n", "go")
    assert "rsa-pkcs1-encrypt" in keys(
        "rsa.EncryptPKCS1v15(rand.Reader, pub, msg)\n", "go")


def test_go_tls_with_a_peer_callback_is_certificate_pinning():
    assert "tls-verify-disabled" not in keys(
        "cfg := &tls.Config{InsecureSkipVerify: true, VerifyPeerCertificate: pin}\n", "go")
    assert "tls-verify-disabled" in keys(
        "cfg := &tls.Config{InsecureSkipVerify: true}\n", "go")




def test_a_test_vectors_memcmp_is_not_a_timing_finding():
    text = "if (memcmp(expected_tag, computed_tag, 32) != 0) return 0;\n"
    in_test = [info.key for info, _line, _snippet
               in scan_file("test/default/codecs.c", text, "c")]
    in_prod = [info.key for info, _line, _snippet
               in scan_file("src/codecs.c", text, "c")]
    assert "constant-time-compare" not in in_test
    assert "constant-time-compare" in in_prod
    allocation = "buf = malloc(n);\nmemcpy(buf, src, n);\n"
    assert not [info.key for info, _l, _s in scan_file("test/alloc.c", allocation, "c")]
    assert [info.key for info, _l, _s in scan_file("src/alloc.c", allocation, "c")]
    scheme = 'Cipher.getInstance("AES/ECB/PKCS5Padding");\n'
    assert "ecb-mode" in [info.key for info, _l, _s in scan_file("test/A.java", scheme, "java")]


def test_c_allocation_null_checks_are_recognised_in_every_usual_shape():
    def keys(code):
        return [info.key for info, _line, _snippet in scan_file("src/x.c", code, "c")]

    assert "unchecked-allocation" not in keys(
        "if ((p = malloc(n)) == NULL) { return -1; }\n")
    assert "unchecked-allocation" not in keys(
        "*region = (block *) malloc(sizeof(block) * m);\nif (*region == NULL) { return -1; }\n")
    assert "unchecked-allocation" not in keys(
        "ctx.ad = (uint8_t *) malloc(n);\nctx.salt = (uint8_t *) malloc(n);\n"
        "if (!ctx.salt || !ctx.ad) { return -1; }\n")
    assert "unchecked-allocation" not in keys(
        "if ((instance->pseudo_rands = (uint64_t *) malloc(n)) == NULL) { return -1; }\n")
    assert "unchecked-allocation" in keys(
        "buf = malloc(n);\nmemcpy(buf, src, n);\n")


def test_an_empty_protobuf_slice_is_not_a_fixed_iv():
    assert "static-iv" not in keys("m.Salt = []byte{}\n", "go")
    assert "static-iv" in keys("m.Salt = []byte{0, 0, 0, 0}\n", "go")


def test_a_token_amount_is_not_a_secret_token():
    assert "weak-random-key" not in keys(
        "val.Tokens = sdkmath.NewInt(rand.Int63())\n", "go")
    assert "weak-random-key" in keys("token := rand.Int63()\n", "go")
    assert "weak-random-key" in keys("req.Nonce = rand.Int63()\n", "go")


def test_a_curve25519_public_key_is_not_a_bls_point():
    assert keys("let pk = PublicKey::deserialize(bytes)?;\n", "rs") == []
    assert "bls-unchecked-point" in keys(
        "use blst::min_pk::PublicKey;\nlet pk = PublicKey::deserialize(bytes)?;\n", "rs")


def test_rust_nonce_filled_by_try_fill_bytes_is_storage():
    assert "static-iv" not in keys(
        "let mut iv = [0u8; 12];\nrng.try_fill_bytes(&mut iv).expect(\"rng\");\n", "rs")


def test_rust_unit_tests_inside_the_source_file_are_left_alone():
    code = ("fn prod() { let iv = [0u8; 12]; cipher(iv); }\n"
            "#[cfg(test)]\nmod tests {\n"
            "    #[test]\n    fn roundtrip() { let iv = [0u8; 12]; cipher(iv); }\n}\n")
    found = [(info.key, line) for info, line, _s in scan_file("src/x.rs", code, "rs")
             if info.key == "static-iv"]
    assert [line for _k, line in found] == [1]


def test_scalar_guard_only_covers_calls_near_it():
    text = ("blst_scalar_from_bendian(&a, x);\n"
            "if (!blst_scalar_fr_check(&a)) return 0;\n"
            "use(&a);\nuse(&a);\nuse(&a);\nuse(&a);\nuse(&a);\nuse(&a);\n"
            "blst_scalar_from_bendian(&b, y);\n")
    found = [(info.key, line) for info, line, _s in scan_file("src/x.c", text, "c")]
    assert found == [("bls-unchecked-scalar", 9)]


def test_rust_cfg_test_impl_is_silent_for_mac_compare():
    text = ("pub struct K { mac: [u8; 32] }\n"
            "#[cfg(test)]\nimpl PartialEq for K {\n"
            "    fn eq(&self, other: &Self) -> bool {\n"
            "        self.mac == other.mac\n"
            "    }\n}\n")
    # Same code without the cfg(test) attribute does fire.
    assert "mac-compare-non-constant" in keys(text.replace("#[cfg(test)]\n", ""), "rs")
    assert keys(text, "rs") == []


def test_check_before_parse_does_not_guard_the_new_value():
    # A check of the old value says nothing about a value written after it.
    text = ("blst_scalar_from_bendian(&s, old);\n"
            "if (!blst_scalar_fr_check(&s)) return 0;\n"
            "blst_scalar_from_bendian(&s, bytes);\n")
    assert keys(text).count("bls-unchecked-scalar") == 1


def test_unnamed_parse_gets_no_protection_from_a_foreign_guard():
    # No variable to bind a guard to: any check elsewhere in the file proves
    # nothing, so the parse stays unchecked.
    text = ("if (!blst_scalar_fr_check(&s)) return 0;\n"
            "blst_scalar_from_bendian(ctx + 4, bytes);\n")
    assert "bls-unchecked-scalar" in keys(text)


    text = ("blst_scalar_from_bendian(&s, bytes1);\n"
            "if (!blst_scalar_fr_check(&s)) return 0;\n"
            "blst_scalar_from_bendian(&s, bytes2);\n")
    assert "bls-unchecked-scalar" in keys(text)


def test_check_of_one_variable_does_not_cover_another():
    text = ("blst_scalar_from_bendian(&a, bytes_a);\n"
            "if (!blst_scalar_fr_check(&a)) return 0;\n"
            "blst_scalar_from_bendian(&b, bytes_b);\n")
    found = [(info.key, line) for info, line, _ in scan_file("x.c", text, "c")]
    assert found == [("bls-unchecked-scalar", 3)]


def test_write_after_the_check_leaves_the_value_unchecked():
    # The check saw the parsed value; the assignment gives the variable a new
    # one that no check has seen.
    text = ("blst_scalar_from_bendian(&s, bytes);\n"
            "if (!blst_scalar_fr_check(&s)) return 0;\n"
            "s = attacker_value;\n")
    assert "bls-unchecked-scalar" in keys(text)


def test_check_after_the_write_clears_the_finding():
    text = ("blst_scalar_from_bendian(&s, bytes);\n"
            "if (!blst_scalar_fr_check(&s)) return 0;\n"
            "s = value_from_network;\n"
            "if (!blst_scalar_fr_check(&s)) return 0;\n")
    assert keys(text) == []


def test_write_after_the_check_on_an_expression_destination():
    text = ("blst_scalar_from_bendian(&x->scalar, bytes);\n"
            "if (!blst_scalar_fr_check(&x->scalar)) return 0;\n"
            "x->scalar = attacker_value;\n")
    assert "bls-unchecked-scalar" in keys(text)


def test_python_parse_path_keeps_bug_classes(tmp_path: Path):
    # The AST branch of scan_path must not drop misuse classes: ecb-mode and
    # static-iv are found by misuse.scan_file, the walker only knows algorithms.
    (tmp_path / "bad.py").write_text(
        "from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes\n"
        "IV = b'\\x00' * 16\n"
        "def enc(key, plaintext):\n"
        "    c = Cipher(algorithms.AES(key), modes.ECB())\n"
        "    e = c.encryptor()\n"
        "    return e.update(plaintext)\n",
        encoding="utf-8")
    result = ScanResult()

    scan_path(tmp_path, result)

    got = [asset.algorithm.key for asset in result.assets]
    assert "ecb-mode" in got
    assert "static-iv" in got


def test_aead_nonce_literal_is_reuse():
    text = ("from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n"
            'AESGCM(key).encrypt(b"00112233445566778899aabb", msg, aad)\n')
    assert "aead-nonce-reuse" in keys(text, "py")


def test_aead_zero_nonce_is_reuse_once_per_statement():
    text = ("package c\nfunc f() { g, _ := cipher.NewGCM(block); "
            "g.Seal(nil, make([]byte, 12), msg, nil) }\n")
    assert keys(text, "go").count("aead-nonce-reuse") == 1


def test_aead_nonce_from_a_clock_is_weak():
    text = ("import time\n"
            "from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n"
            "nonce = int(time.time())\n"
            'AESGCM(key).encrypt(nonce.to_bytes(12, "big"), msg, aad)\n')
    assert "aead-nonce-reuse" in keys(text, "py")


def test_aead_nonce_from_date_now_is_weak():
    text = "const nonce = Date.now();\nseal(key, nonce, msg);\n"
    assert "aead-nonce-reuse" in keys(text, "js")


def test_aead_nonce_from_os_urandom_is_left_alone():
    text = ("from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n"
            "nonce = os.urandom(12)\nAESGCM(key).encrypt(nonce, msg, aad)\n")
    assert "aead-nonce-reuse" not in keys(text, "py")


def test_aead_bare_nonce_variable_is_not_a_finding():
    text = ("from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n"
            "AESGCM(key).encrypt(nonce, msg, aad)\n")
    assert "aead-nonce-reuse" not in keys(text, "py")


def test_aead_nonce_from_kms_is_left_alone():
    text = ("package c\nfunc f() { g, _ := cipher.NewGCM(block); "
            "g.Seal(nil, nonceFromKMS(), msg, nil) }\n")
    assert "aead-nonce-reuse" not in keys(text, "go")


def test_aead_const_nonce_with_a_review_note_is_left_alone():
    text = ("from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n"
            "# nosec: nonce for the self-test vector only\n"
            'AESGCM(key).encrypt(b"00112233445566778899aabb", msg, aad)\n')
    assert "aead-nonce-reuse" not in keys(text, "py")


def test_cbc_iv_is_not_an_aead_nonce():
    text = "iv = os.urandom(16)\nCipher(AES(key), CBC(iv))\n"
    assert "aead-nonce-reuse" not in keys(text, "py")


def test_ecdsa_literal_nonce_passed_at_the_call_is_reuse():
    text = ("from ecdsa import SigningKey\n"
            "sig = sk.sign(b\"msg\", k=1234567890123456789)\n")
    assert "ecdsa-nonce-reuse" in keys(text, "py")


def test_ecdsa_literal_nonce_argument_is_reuse():
    text = ("k = 0x1234567890abcdef1234567890abcdef\n"
            "sig = key.sign(msg, k)\n")
    assert "ecdsa-nonce-reuse" in keys(text, "py")


def test_ecdsa_module_level_nonce_is_proven_reuse():
    text = ("nonce = 1\n"
            "def sign(msg):\n"
            "    return key.sign(msg, nonce)\n")
    assert "ecdsa-nonce-reuse" in keys(text, "py")


def test_ecdsa_nonce_from_the_clock_is_weak():
    text = ("nonce = int(time.time())\n"
            "sig = key.sign(msg, nonce)\n")
    assert "ecdsa-nonce-weak" in keys(text, "py")


def test_ecdsa_nonce_hashed_from_the_key_alone_is_weak():
    text = ("nonce = hashlib.sha256(priv).digest()\n"
            "sig = key.sign(msg, nonce)\n")
    assert "ecdsa-nonce-weak" in keys(text, "py")


def test_go_ecdsa_with_a_seeded_reader_is_weak():
    text = ("r := rand.New(rand.NewSource(1))\n"
            "r2, s, err := ecdsa.Sign(r, priv, hash)\n")
    assert "ecdsa-nonce-weak" in keys(text, "go")


def test_js_ecdsa_literal_k_option_is_reuse():
    text = "const sig = ec.sign(msgHash, priv, {k: 1234567890});\n"
    assert "ecdsa-nonce-reuse" in keys(text, "js")


def test_ecdsa_nonce_from_a_csprng_is_left_alone():
    text = ("nonce = os.urandom(32)\n"
            "sig = key.sign(msg, nonce)\n")
    assert not any(key.startswith("ecdsa-nonce") for key in keys(text, "py"))


def test_go_ecdsa_with_crypto_rand_is_left_alone():
    text = "r, s, err := ecdsa.Sign(rand.Reader, priv, hash)\n"
    assert "ecdsa-nonce-weak" not in keys(text, "go")


def test_library_derived_nonce_needs_no_finding():
    text = ("from cryptography.hazmat.primitives.asymmetric import ec\n"
            "sig = private_key.sign(data, ec.ECDSA(hashes.SHA256()))\n")
    assert not any(key.startswith("ecdsa-nonce") for key in keys(text, "py"))


def test_ecdsa_nonce_without_an_origin_is_insufficient_evidence():
    text = ("def sign(msg, nonce):\n"
            "    return key.sign(msg, nonce)\n")
    assert not any(key.startswith("ecdsa-nonce") for key in keys(text, "py"))


def test_ecdsa_reuse_and_weakness_are_separate_keys():
    reuse = "k = 7\nsig = key.sign(msg, k)\n"
    weak = "k = int(time.time())\nsig = key.sign(msg, k)\n"
    assert keys(reuse, "py").count("ecdsa-nonce-reuse") == 1
    assert keys(weak, "py").count("ecdsa-nonce-weak") == 1
    assert "ecdsa-nonce-weak" not in keys(reuse, "py")


def test_ecdsa_nonce_with_a_nosec_comment_is_skipped():
    text = ("# nosec: test vector from the RFC, nonce is fixed on purpose\n"
            "sig = key.sign(msg, 1234567890)\n")
    assert not any(key.startswith("ecdsa-nonce") for key in keys(text, "py"))


def test_java_signature_verify_result_is_ignored():
    text = ("Signature verifier = Signature.getInstance(\"SHA256withECDSA\");\n"
            "signature.verify(sigBytes);\n"
            "return true;\n")
    assert "sigverify-result-ignored" in keys(text, "java")


def test_go_ecdsa_verify_result_is_ignored():
    text = ("func handle(pub *ecdsa.PublicKey, hash []byte, r, s *big.Int) bool {\n"
            "\tecdsa.Verify(pub, hash, r, s)\n"
            "\treturn true\n"
            "}\n")
    assert "sigverify-result-ignored" in keys(text, "go")


def test_node_crypto_verify_result_is_ignored():
    text = ("function accept(key, data, sig) {\n"
            "  crypto.verify(\"sha256\", data, key, sig);\n"
            "  return true;\n"
            "}\n")
    assert "sigverify-result-ignored" in keys(text, "js")


def test_guarded_verify_is_not_reported():
    text = ("if (!crypto.verify(\"sha256\", data, key, sig)) {\n"
            "  throw new Error(\"bad signature\");\n"
            "}\n")
    assert "sigverify-result-ignored" not in keys(text, "js")


def test_verify_result_kept_in_a_variable_is_not_reported():
    text = ("ok = ecdsa.Verify(pub, hash, r, s)\n"
            "if not ok:\n"
            "    raise ValueError(\"bad signature\")\n")
    assert "sigverify-result-ignored" not in keys(text, "py")


def test_raising_verify_call_is_not_a_finding():
    text = ("from cryptography.hazmat.primitives.asymmetric import ec\n"
            "public_key.verify(signature, message, ec.ECDSA(hashes.SHA256()))\n")
    assert "sigverify-result-ignored" not in keys(text, "py")


def test_swallowed_signature_error_fails_open():
    text = ("def accept(public_key, signature, message):\n"
            "    try:\n"
            "        public_key.verify(signature, message, ec.ECDSA(hashes.SHA256()))\n"
            "    except InvalidSignature:\n"
            "        log.warning(\"bad signature\")\n"
            "    return process(message)\n")
    assert "sigverify-fail-open" in keys(text, "py")


def test_handler_that_reraises_fails_closed():
    text = ("def accept(public_key, signature, message):\n"
            "    try:\n"
            "        public_key.verify(signature, message, ec.ECDSA(hashes.SHA256()))\n"
            "    except InvalidSignature:\n"
            "        raise\n"
            "    return process(message)\n")
    assert "sigverify-fail-open" not in keys(text, "py")


def test_handler_that_returns_fails_closed():
    text = ("def accept(public_key, signature, message):\n"
            "    try:\n"
            "        public_key.verify(signature, message, ec.ECDSA(hashes.SHA256()))\n"
            "    except InvalidSignature:\n"
            "        return False\n"
            "    return process(message)\n")
    assert "sigverify-fail-open" not in keys(text, "py")


def test_swallowed_error_with_a_nosec_comment_is_skipped():
    text = ("try:\n"
            "    # nosec: the signature is checked by the transport layer above\n"
            "    vk.verify(signature, message)\n"
            "except InvalidSignature:\n"
            "    pass\n")
    assert "sigverify-fail-open" not in keys(text, "py")


def test_c_point_parsed_without_infinity_check():
    text = ("if (blst_p1_uncompress(&sig, bytes, len) != BLST_SUCCESS) return -1;\n"
            "return verify_aggregate(&sig);\n")
    assert "bls-infinity-point" in keys(text, "c")


def test_c_point_with_infinity_check_is_left_alone():
    text = ("if (blst_p1_uncompress(&sig, bytes, len) != BLST_SUCCESS) return -1;\n"
            "if (blst_p1_is_inf(&sig)) return -1;\n"
            "return verify_aggregate(&sig);\n")
    assert "bls-infinity-point" not in keys(text, "c")


def test_go_parse_with_key_validation_but_no_infinity_check():
    text = ("var pk blst.PublicKey\n"
            "if err := pk.Uncompress(buf); err != nil {\n"
            "\treturn false\n"
            "}\n"
            "return pk.KeyValidate()\n")
    assert "bls-infinity-point" in keys(text, "go")
    assert "bls-unchecked-point" not in keys(text, "go")


def test_go_aggregate_verify_without_a_count_guard():
    text = ("func check(pubs []*blst.PublicKey, msgs [][]byte, sig *blstSignature) bool {\n"
            "\treturn bls.AggregateVerify(pubs, msgs, sig)\n"
            "}\n")
    assert "bls-empty-aggregate" in keys(text, "go")


def test_go_aggregate_verify_with_a_count_guard_is_quiet():
    text = ("func check(pubs []*blst.PublicKey, msgs [][]byte, sig *blstSignature) bool {\n"
            "\tif len(pubs) == 0 || len(pubs) != len(msgs) {\n"
            "\t\treturn false\n"
            "\t}\n"
            "\treturn bls.AggregateVerify(pubs, msgs, sig)\n"
            "}\n")
    assert "bls-empty-aggregate" not in keys(text, "go")


def test_go_aggregate_verify_is_flagged_as_batch_verification():
    assert "batch-verification" in keys("AggregateVerify(sig, msgs, pks)\n", "go")


def test_rust_multiple_aggregate_without_an_empty_guard():
    text = ("pub fn check(pks: &[PublicKey], sigs: &[Signature]) -> bool {\n"
            "    verify_multiple_aggregate_signatures(pks, sigs, &[], &[], &[], &[])\n"
            "}\n")
    assert "bls-empty-aggregate" in keys(text, "rs")


def test_rust_multiple_aggregate_with_an_empty_guard_is_quiet():
    text = ("pub fn check(pks: &[PublicKey], sigs: &[Signature]) -> bool {\n"
            "    if pks.is_empty() {\n"
            "        return false;\n"
            "    }\n"
            "    verify_multiple_aggregate_signatures(pks, sigs, &[], &[], &[], &[])\n"
            "}\n")
    assert "bls-empty-aggregate" not in keys(text, "rs")


def test_aggregate_without_a_guard_and_a_nosec_comment_is_skipped():
    text = ("// nosec: the caller rejects an empty batch before this helper\n"
            "return bls.AggregateVerify(pubs, msgs, sig)\n")
    assert "bls-empty-aggregate" not in keys(text, "go")


def test_two_untagged_hash_calls_share_one_domain():
    text = ("sig_challenge = sha256(message)\n"
            "commitment = sha256(state)\n")
    assert "hash-domain-separation" in keys(text, "py")


def test_tagged_hash_calls_are_left_alone():
    text = ("sig_challenge = sha256(b\"sig-challenge\" + message)\n"
            "commitment = sha256(b\"commitment\" + state)\n")
    assert "hash-domain-separation" not in keys(text, "py")


def test_a_single_hash_call_is_never_reported():
    text = "digest = sha256(message)\n"
    assert "hash-domain-separation" not in keys(text, "py")


def test_hashlib_calls_without_a_label_are_caught():
    text = ("a = hashlib.sha256(payload).digest()\n"
            "b = hashlib.sha256(state).digest()\n")
    assert "hash-domain-separation" in keys(text, "py")


def test_go_and_js_hash_calls_without_a_label_are_caught():
    go = ("a := sha256.Sum256(payload)\n"
          "b := sha256.Sum256(state)\n")
    js = ("const a = crypto.createHash(\"sha256\").update(payload).digest();\n"
          "const b = crypto.createHash(\"sha256\").update(state).digest();\n")
    assert "hash-domain-separation" in keys(go, "go")
    assert "hash-domain-separation" in keys(js, "js")


def test_challenge_hash_without_a_protocol_label():
    text = ("challenge = sha256(commitment + statement)\n"
            "return challenge\n")
    assert "fiat-shamir-transcript-tag" in keys(text, "py")


def test_challenge_hash_with_a_label_is_left_alone():
    text = ("challenge = sha256(b\"sigma-protocol/v1\" + commitment + statement)\n"
            "return challenge\n")
    assert "fiat-shamir-transcript-tag" not in keys(text, "py")


def test_transcript_hash_with_a_dst_argument_is_left_alone():
    text = ("challenge = hash_to_field(transcript, DST_SIGMA)\n"
            "return challenge\n")
    assert "fiat-shamir-transcript-tag" not in keys(text, "py")


def test_ordinary_content_hash_is_not_a_fiat_shamir_finding():
    text = "file_digest = sha256(content)\n"
    assert "fiat-shamir-transcript-tag" not in keys(text, "py")


def test_domain_rules_with_a_nosec_comment_are_skipped():
    text = ("# nosec: both hashes carry the protocol tag in the caller above\n"
            "a = sha256(payload)\n"
            "b = sha256(state)\n")
    assert "hash-domain-separation" not in keys(text, "py")


def test_challenge_over_commitment_and_statement_is_left_alone():
    text = ("def prove(secret, statement):\n"
            "    commitment = g ** secret\n"
            "    challenge = sha256(commitment + statement)\n"
            "    return commitment, challenge\n")
    assert "fs-challenge-missing-statement" not in keys(text, "py")


def test_challenge_hashing_only_the_commitment_is_flagged():
    text = ("def prove(secret, statement):\n"
            "    commitment = g ** secret\n"
            "    challenge = sha256(commitment)\n"
            "    return commitment, challenge\n")
    assert "fs-challenge-missing-statement" in keys(text, "py")


def test_challenge_from_public_params_and_t_value_is_left_alone():
    text = ("def prove(witness, pk):\n"
            "    t = g ** witness\n"
            "    c = sha256(t + pk)\n"
            "    return t, c\n")
    assert "fs-challenge-missing-statement" not in keys(text, "py")


def test_challenge_hashing_a_constant_is_flagged():
    text = ("def prove(witness, pk, params):\n"
            "    t = g ** witness\n"
            "    challenge = sha256(b\"challenge\")\n"
            "    return t, challenge\n")
    assert "fs-challenge-missing-statement" in keys(text, "py")


def test_file_without_a_statement_is_never_flagged():
    text = ("def download(url):\n"
            "    challenge = sha256(url)\n"
            "    return challenge\n")
    assert "fs-challenge-missing-statement" not in keys(text, "py")


def test_challenge_rule_with_a_nosec_comment_is_skipped():
    text = ("def prove(secret, statement):\n"
            "    # nosec: challenge is bound by the wrapper protocol\n"
            "    challenge = sha256(b\"challenge\")\n"
            "    return challenge\n")
    assert "fs-challenge-missing-statement" not in keys(text, "py")





def test_hkdf_split_into_encrypt_and_mac_without_info_is_flagged():
    text = ("from cryptography.hazmat.primitives.kdf.hkdf import HKDF\n"
            "def derive_keys(secret, salt):\n"
            "    okm = HKDF(hashes.SHA256(), 64, salt, None).derive(secret)\n"
            "    return encrypt(okm[:32]), mac(okm[32:])\n")
    assert "hkdf-missing-info" in keys(text, "py")


def test_hkdf_with_distinct_info_per_purpose_is_left_alone():
    text = ("from cryptography.hazmat.primitives.kdf.hkdf import HKDF\n"
            "def derive_keys(secret, salt):\n"
            "    enc = HKDF(hashes.SHA256(), 32, salt, info=b'enc').derive(secret)\n"
            "    mac = HKDF(hashes.SHA256(), 32, salt, info=b'mac').derive(secret)\n"
            "    return encrypt(enc), mac_secret(mac)\n")
    assert "hkdf-missing-info" not in keys(text, "py")


def test_hkdf_single_purpose_without_info_is_left_alone():
    text = ("from cryptography.hazmat.primitives.kdf.hkdf import HKDF\n"
            "def wrap_key(secret, salt):\n"
            "    return HKDF(hashes.SHA256(), 32, salt, None).derive(secret)\n")
    assert "hkdf-missing-info" not in keys(text, "py")


def test_go_hkdf_new_with_nil_info_is_flagged():
    text = ("func deriveKeys(secret, salt []byte) ([]byte, []byte) {\n"
            "\tokm := hkdf.New(sha256.New, secret, salt, nil)\n"
            "\treturn encryptKey(okm[:16]), macKey(okm[16:])\n"
            "}\n")
    assert "hkdf-missing-info" in keys(text, "go")


def test_go_hkdf_with_info_is_left_alone():
    text = ("func deriveKeys(secret, salt []byte) ([]byte, []byte) {\n"
            "\tokm := hkdf.New(sha256.New, secret, salt, []byte(\"keys\"))\n"
            "\treturn encryptKey(okm[:16]), macKey(okm[16:])\n"
            "}\n")
    assert "hkdf-missing-info" not in keys(text, "go")
def test_jwt_decode_without_signature_verification_is_flagged():
    text = ("import jwt\n"
            "def whoami(token):\n"
            "    return jwt.decode(token, options={'verify_signature': False})\n")
    assert "jwt-unverified-decode" in keys(text, "py")


def test_go_parse_unverified_is_flagged():
    text = ("func claims(raw string) jwt.MapClaims {\n"
            "\ttok, _ := jwt.ParseUnverified(raw, jwt.MapClaims{})\n"
            "\treturn tok.Claims.(jwt.MapClaims)\n"
            "}\n")
    assert "jwt-unverified-decode" in keys(text, "go")


def test_jwt_alg_none_is_flagged():
    text = ("import jwt\n"
            "def read(token, key):\n"
            "    return jwt.decode(token, key, algorithms=['none'])\n")
    assert "jwt-unverified-decode" in keys(text, "py")


def test_jwt_decode_with_fixed_algorithm_is_left_alone():
    text = ("import jwt\n"
            "def read(token, key):\n"
            "    return jwt.decode(token, key, algorithms=['RS256'])\n")
    assert "jwt-unverified-decode" not in keys(text, "py")


def test_jwt_algorithm_list_from_the_token_header_is_flagged():
    text = ("import jwt\n"
            "def read(token, key):\n"
            "    header = jwt.get_unverified_header(token)\n"
            "    return jwt.decode(token, key, algorithms=[header['alg']])\n")
    assert "jwt-alg-from-token" in keys(text, "py")


def test_jwt_kid_used_as_a_file_path_is_flagged():
    text = ("import json\n"
            "def key_for(kid, keys_dir):\n"
            "    with open(keys_dir + '/' + kid, 'rb') as f:\n"
            "        return json.load(f)\n")
    assert "jwt-kid-key-lookup" in keys(text, "py")


def test_jwt_kid_lookup_in_a_fixed_map_is_left_alone():
    text = ("KEYS = {'a': b'k1', 'b': b'k2'}\n"
            "def key_for(kid):\n"
            "    return KEYS[kid]\n")
    assert "jwt-kid-key-lookup" not in keys(text, "py")
def test_mac_verified_with_a_literal_key_is_flagged():
    text = ("import hmac\n"
            "def sign(msg, key):\n"
            "    return hmac.new(key, msg, 'sha256').digest()\n"
            "def verify(msg, tag):\n"
            "    return hmac.compare_digest(hmac.new(b'hardcoded', msg, 'sha256').digest(), tag)\n")
    assert "mac-verify-key-mismatch" in keys(text, "py")


def test_mac_verified_with_a_key_the_signer_never_gets_is_flagged():
    text = ("import hmac\n"
            "def sign(msg, mac_key):\n"
            "    return hmac.new(mac_key, msg, 'sha256').digest()\n"
            "def verify(msg, tag, verify_key):\n"
            "    return hmac.compare_digest(hmac.new(verify_key, msg, 'sha256').digest(), tag)\n")
    assert "mac-verify-key-mismatch" in keys(text, "py")


def test_mac_verified_with_the_signing_key_is_left_alone():
    text = ("import hmac\n"
            "def sign(msg, mac_key):\n"
            "    return hmac.new(mac_key, msg, 'sha256').digest()\n"
            "def verify(msg, tag, mac_key):\n"
            "    return hmac.compare_digest(hmac.new(mac_key, msg, 'sha256').digest(), tag)\n")
    assert "mac-verify-key-mismatch" not in keys(text, "py")


def test_hmac_outside_a_verify_function_is_left_alone():
    text = ("import hmac\n"
            "def audit_line(entry, key):\n"
            "    return hmac.new(key, entry, 'sha256').hexdigest()\n")
    assert "mac-verify-key-mismatch" not in keys(text, "py")
def test_private_key_printed_is_flagged():
    text = ("def dump(key):\n"
            "    print(private_key)\n")
    assert "secret-logged" in keys(text, "py")


def test_secret_in_logger_call_is_flagged():
    text = ("def audit(secret):\n"
            "    logger.info('key material: %s', secret)\n")
    assert "secret-logged" in keys(text, "py")


def test_logging_a_key_fingerprint_is_left_alone():
    text = ("def audit(key_id):\n"
            "    logger.info('loaded key id %s', key_id)\n")
    assert "secret-logged" not in keys(text, "py")


def test_print_of_unrelated_value_is_left_alone():
    text = ("def report(count):\n"
            "    print(count)\n")
    assert "secret-logged" not in keys(text, "py")
def test_secret_embedded_in_raised_exception_is_flagged():
    text = ("def load(path, cfg):\n"
            "    if not path:\n"
            "        raise ValueError(f'bad key material: {private_key}')\n")
    assert "secret-in-exception" in keys(text, "py")


def test_raise_over_static_text_is_left_alone():
    text = ("def load(path):\n"
            "    if not path:\n"
            "        raise ValueError('missing key path')\n")
    assert "secret-in-exception" not in keys(text, "py")


def test_exception_about_a_secret_without_its_value_is_left_alone():
    text = ("def load(cfg):\n"
            "    raise KeyError(f'section {name!r} missing from config')\n")
    assert "secret-in-exception" not in keys(text, "py")


def test_token_counters_and_budgets_in_exception_are_not_secrets():
    for expr in ("{tokens}", "{token_budget}", "{budget.max_tokens}", "{max_tokens}", "{token_count}",
                 "{n_tokens}", "{token_limit}"):
        text = ("def check(tokens, token_budget, max_tokens, token_count, n_tokens, token_limit):\n"
                f"    raise LLMError(f'token budget exceeded: {expr} > limit')\n")
        assert "secret-in-exception" not in keys(text, "py"), expr


def test_auth_tokens_and_api_keys_in_exception_are_still_flagged():
    for expr in ("{auth_token}", "{access_token}", "{api_key}", "{self.api_key}"):
        text = ("def check(auth_token, access_token, api_key):\n"
                f"    raise AuthError(f'bad credential: {expr}')\n")
        assert "secret-in-exception" in keys(text, "py"), expr


def test_token_counters_in_log_are_not_secrets():
    text = ("def report(tokens, token_budget, max_tokens):\n"
            "    logger.info('request used %s of %s (max %s)', tokens, token_budget, max_tokens)\n")
    assert "secret-logged" not in keys(text, "py")


def test_access_token_in_log_is_still_flagged():
    text = ("def report(access_token):\n"
            "    logger.info('auth failed: %s', access_token)\n")
    assert "secret-logged" in keys(text, "py")
