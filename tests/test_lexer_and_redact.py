import json

from pqreadiness import registry
from pqreadiness.cbom import build_cbom
from pqreadiness.detect import patterns
from pqreadiness.detect.source import looks_like_test
from pqreadiness.models import CryptoAsset, ScanResult
from pqreadiness.redact import mask_secrets
from pqreadiness.report import to_markdown
from pqreadiness.score import score

HEX = "2e7802500c6c2f1d8f7dd0a15d9f34b0f3c4b1c9b8a55e0e1c0d7a1b2c3d4e5f60718293a4b5c6"
SECRET_LINE = f'  "validator:secret:bls12_381:{HEX}": Secret::new(key),'


def labels(text: str, ext: str) -> set[str]:
    return {info.label for info, _, _ in patterns.scan_text("sample." + ext, text, ext)}


def test_secret_line_is_masked_but_keeps_a_prefix():
    masked = mask_secrets(SECRET_LINE)
    assert HEX not in masked
    assert f"2e78\u2026<masked {len(HEX)} chars>" in masked
    assert "validator:secret:bls12_381:" in masked


def test_plain_code_is_untouched():
    line = "from cryptography.hazmat.primitives.asymmetric import rsa"
    assert mask_secrets(line) == line


def test_long_identifier_next_to_the_word_token_is_untouched():
    line = "token = TokenizerInterfaceConfigurationFactory.build()"
    assert "TokenizerInterfaceConfigurationFactory" in mask_secrets(line)


def test_stored_evidence_is_masked():
    result = ScanResult()
    result.add(CryptoAsset(registry.lookup("bls12-381"), "source", "a.rs", line=131,
                           evidence=SECRET_LINE))
    assert HEX not in result.assets[0].evidence


def test_reports_never_carry_the_secret():
    result = ScanResult()
    result.add(CryptoAsset(registry.lookup("bls12-381"), "source", "a.rs", line=131,
                           evidence=SECRET_LINE))
    report = score(result)
    markdown = to_markdown(result, report, target="t")
    cbom = json.dumps(build_cbom(result, report, target="t"))
    assert HEX not in markdown
    assert HEX not in cbom


def test_commented_out_code_is_not_a_finding():
    assert "ECDSA" not in labels("// let secret_key = k256::SecretKey::random(&mut rng);\n", "rs")
    assert "MD5" not in labels("/* legacy md5 path */\nint f(void);\n", "c")
    assert "MD5" not in labels("# md5 was used here\n", "py")


def test_code_after_a_comment_still_counts():
    assert "ECDSA" in labels("// note\nuse k256::SecretKey;\n", "rs")


def test_provenance_comment_is_not_a_finding():
    # P13: a header comment citing the upstream source is evidence, not a call.
    assert "RSA" not in labels(
        "// https://cs.opensource.google/go/go/+/refs/tags/go1.18.3:src/crypto/rsa/rsa.go", "go")
    assert "RSA" in labels(
        "// https://cs.opensource.google/go/go/+/refs/tags/go1.18.3:src/crypto/rsa/rsa.go\n"
        "rsa.GenerateKey(rand.Reader, 2048)\n", "go")
    assert "MD5" not in labels(
        "// copied from https://example.org/a.js: crypto.createHash('md5')", "js")


def test_prose_in_a_string_is_not_a_finding():
    assert "MD5" not in labels('let msg = "MD5 is broken";\n', "rs")


def test_a_rule_that_looks_inside_a_string_still_matches():
    assert "MD5" in labels('MessageDigest.getInstance("MD5");', "java")


def test_rust_raw_string_hides_identifiers():
    assert "MD5" not in labels('let s = r#"sha3 only"#;\nlet t = "MD5";\n', "rs")


def test_pairing_curve_has_no_signature_replacement():
    info = registry.lookup("bn254")
    assert info.primitive == "pairing"
    assert "ML-DSA-65 + ECDSA" not in info.replacement
    assert "ML-DSA is a signature scheme" in info.replacement
    assert "ML-DSA-65 + ECDSA" not in registry.lookup("bls12-381").replacement


def test_halo2curves_secp256k1_is_not_a_pairing_curve():
    assert "BN254" not in labels(
        "use halo2curves::secp256k1::{Fp as Fp_K1, Secp256k1Affine};", "rs")
    assert "ECDSA" in labels("use halo2curves::secp256k1::{Fp as Fp_K1};", "rs")
    assert "BN254" in labels("use halo2curves::bn256::{Fr, G1Affine};", "rs")


def test_zk_test_layouts_are_skipped():
    assert looks_like_test("crates/x/src/test.rs")
    assert looks_like_test("testool/src/lib.rs")
    assert looks_like_test("patch-testing/src/lib.rs")
    assert not looks_like_test("zkevm-circuits/src/sig_circuit.rs")
