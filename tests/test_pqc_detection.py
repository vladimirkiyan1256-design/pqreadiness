from __future__ import annotations

from pqreadiness import registry
from pqreadiness.detect import patterns, python_ast


def _keys(path: str, text: str, extension: str) -> set[str]:
    found = [hit[0] if isinstance(hit, tuple) else hit
             for hit in patterns.scan_text(path, text, extension)]
    if extension == "py":
        found += [info for info, _line, _snippet in python_ast.scan_python(path, text)]
    return {info.key for info in found}


def test_registry_knows_every_cnsa_2_0_algorithm():
    for key in ("ml-kem", "ml-dsa", "slh-dsa", "hashml-dsa", "fn-dsa", "lms", "xmss"):
        assert registry.lookup(key) is not None, key


def test_sizes_and_library_spellings_map_to_the_family():
    assert registry.pqc_info("ML-KEM-768").key == "ml-kem"
    assert registry.pqc_info("Kyber512").key == "ml-kem"
    assert registry.pqc_info("ml_dsa_65").key == "ml-dsa"
    assert registry.pqc_info("dilithium5").key == "ml-dsa"
    assert registry.pqc_info("SLH-DSA-SHA2-128s").key == "slh-dsa"
    assert registry.pqc_info("sphincsplus").key == "slh-dsa"
    assert registry.pqc_info("Falcon-1024").key == "fn-dsa"
    assert registry.pqc_info("HashML-DSA-65").key == "hashml-dsa"
    assert registry.pqc_info("circl/sign/lms").key == "lms"


def test_liboqs_c_macros_are_detected():
    text = "#define ALG OQS_SIG_alg_ml_dsa_65\n#define KEM OQS_KEM_alg_ml_kem_768\n"
    assert _keys("a.c", text, "c") == {"ml-dsa", "ml-kem"}


def test_rust_crate_paths_are_detected():
    text = "use ml_kem::MlKem768;\nuse pqcrypto_sphincsplus::fips205;\nuse lms::Lms;\n"
    assert {"ml-kem", "slh-dsa", "lms"} <= _keys("a.rs", text, "rs")


def test_go_circl_packages_are_detected():
    text = 'import "github.com/cloudflare/circl/sign/dilithium"\n'
    assert _keys("a.go", text, "go") == {"ml-dsa"}


def test_javascript_post_quantum_packages_are_detected():
    text = "import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';\n"
    assert _keys("a.js", text, "js") == {"ml-kem"}
    assert _keys("b.js", "require('crystals-kyber');", "js") == {"ml-kem"}


def test_java_pqc_transformation_is_named_after_its_family():
    text = 'KeyPairGenerator g = KeyPairGenerator.getInstance("ML-KEM-768");\n'
    assert _keys("A.java", text, "java") == {"ml-kem"}


def test_java_slh_dsa_is_not_reported_as_classical_dsa():
    keys = _keys("A.java", 'Signature s = Signature.getInstance("SLH-DSA");\n', "java")
    assert "slh-dsa" in keys
    assert "dsa" not in keys


def test_python_pqcrypto_import_is_detected():
    text = "from pqcrypto.kem.ml_kem_768 import generate_keypair\ngenerate_keypair()\n"
    assert _keys("a.py", text, "py") == {"ml-kem"}


def test_python_liboqs_binding_is_detected_from_its_algorithm_string():
    text = 'import oqs\nk = oqs.KeyEncapsulation("ML-KEM-768")\n'
    assert _keys("a.py", text, "py") == {"ml-kem"}


def test_short_names_are_not_detected_outside_a_qualified_path():
    assert _keys("a.rs", "let xmss_count = 3;\n", "rs") == set()
    assert _keys("a.c", "int lms = 1;\n", "c") == set()
    assert _keys("a.js", 'const tag = "LMS";\n', "js") == set()
    assert _keys("a.py", "from falcon import API\n", "py") == set()


def test_plain_english_words_do_not_become_post_quantum_findings():
    text = "# fetch the lms catalog\nlet count = xmss_total + 1;\n"
    assert _keys("a.rs", text, "rs") == set()
