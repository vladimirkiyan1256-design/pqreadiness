import json
from pathlib import Path

from pqreadiness.cli import main
from pqreadiness.detect import source
from pqreadiness.models import ScanResult

LEGACY = """
import hashlib
import ssl

def digest(data):
    return hashlib.md5(data).hexdigest()

def legacy_context():
    return ssl.SSLContext(ssl.PROTOCOL_TLSv1)

def sign_key():
    from cryptography.hazmat.primitives.asymmetric import rsa
    return rsa.generate_private_key(public_exponent=65537, key_size=1024)
"""

CLEAN = """
import hashlib

def digest(data):
    return hashlib.sha256(data).hexdigest()
"""


def write_project(tmp_path: Path, body: str, name: str = "app.py") -> Path:
    project = tmp_path / "project"
    project.mkdir()
    (project / name).write_text(body, encoding="utf-8")
    return project


def test_python_scan_finds_expected_assets(tmp_path):
    project = write_project(tmp_path, LEGACY)
    result = source.scan_path(project)
    labels = {asset.algorithm.label for asset in result.assets}
    assert {"MD5", "TLS 1.0", "RSA-1024"} <= labels
    assert result.scanned_files == 1


def test_clean_project_has_no_findings_above_info(tmp_path):
    project = write_project(tmp_path, CLEAN)
    result = source.scan_path(project)
    severities = {asset.algorithm.severity for asset in result.assets}
    assert severities <= {"info"}


def test_scan_skips_node_modules(tmp_path):
    project = write_project(tmp_path, CLEAN)
    vendor = project / "node_modules" / "pkg"
    vendor.mkdir(parents=True)
    (vendor / "weak.js").write_text("crypto.createHash('md5')", encoding="utf-8")
    result = source.scan_path(project)
    assert result.scanned_files == 1
    assert all("node_modules" not in asset.location for asset in result.assets)


def test_scan_missing_path_raises():
    import pytest
    with pytest.raises(FileNotFoundError):
        source.scan_path("/nonexistent/path/for/pqreadiness")


def test_cli_writes_all_artifacts(tmp_path):
    project = write_project(tmp_path, LEGACY)
    out = tmp_path / "out"
    code = main(["scan", str(project), "--out", str(out)])
    assert code == 0
    for name in ("cbom.json", "sarif.json", "report.md", "report.html"):
        assert (out / name).exists(), name
    cbom = json.loads((out / "cbom.json").read_text())
    assert cbom["specVersion"] == "1.6"
    sarif = json.loads((out / "sarif.json").read_text())
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["results"]
    markdown = (out / "report.md").read_text()
    assert "MD5" in markdown and "План миграции" in markdown


def test_cli_fail_on_returns_one_for_bad_grade(tmp_path):
    project = write_project(tmp_path, LEGACY)
    code = main(["scan", str(project), "--out", str(tmp_path / "o"), "--fail-on", "A"])
    assert code == 1


def test_cli_passes_clean_project(tmp_path):
    project = write_project(tmp_path, CLEAN)
    code = main(["scan", str(project), "--out", str(tmp_path / "o"), "--fail-on", "A"])
    assert code == 0


def test_cli_missing_path_returns_two(tmp_path):
    code = main(["scan", str(tmp_path / "absent"), "--out", str(tmp_path / "o")])
    assert code == 2


def test_cli_json_summary(tmp_path, capsys):
    project = write_project(tmp_path, LEGACY)
    code = main(["scan", str(project), "--out", str(tmp_path / "o"), "--json"])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["grade"] in {"A", "B", "C", "D", "F"}
    assert payload["assets"] >= 3


def test_sarif_region_lines_present(tmp_path):
    project = write_project(tmp_path, LEGACY)
    out = tmp_path / "out"
    main(["scan", str(project), "--out", str(out)])
    sarif = json.loads((out / "sarif.json").read_text())
    regions = [
        result["locations"][0]["physicalLocation"].get("region", {}).get("startLine")
        for result in sarif["runs"][0]["results"]
    ]
    assert any(regions)
    for result in sarif["runs"][0]["results"]:
        location = result["locations"][0]["physicalLocation"]["artifactLocation"]
        assert "region" not in location, "SARIF 2.1.0 keeps region in physicalLocation"


def test_cli_cloud_import_reaches_cbom(tmp_path):
    project = write_project(tmp_path, LEGACY)
    inventory = tmp_path / "kms.json"
    inventory.write_text(json.dumps({
        "KeyMetadata": {"KeyId": "k1", "Arn": "arn:aws:kms:eu-west-1:1:key/k1",
                        "KeySpec": "RSA_2048", "KeyUsage": "SIGN_VERIFY"},
    }), encoding="utf-8")
    out = tmp_path / "out"
    code = main(["scan", str(project), "--import-cloud", str(inventory), "--out", str(out)])
    assert code == 0
    document = json.loads((out / "cbom.json").read_text(encoding="utf-8"))
    locations = [component["evidence"]["occurrences"][0]["location"]
                 for component in document["components"]]
    assert "arn:aws:kms:eu-west-1:1:key/k1" in locations


def test_exclude_tests_skips_test_files(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "app.py").write_text("import hashlib\nhashlib.md5(b'x')\n")
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_app.py").write_text("import hashlib\nhashlib.sha1(b'x')\n")
    (tmp_path / "src" / "app_test.go").write_text('package src\nvar _ = "sha1"\n')

    with_tests = source.scan_path(tmp_path)
    without = source.scan_path(tmp_path, exclude_tests=True)

    assert {a.algorithm.label for a in without.assets} == {"MD5"}
    assert without.skipped_tests == 2
    assert len(with_tests.assets) > len(without.assets)


def test_hybrid_mlkem_hides_classical_half(tmp_path):
    (tmp_path / "kex_mlkem.py").write_text(
        "MLKEM768_X25519 = 'mlkem768x25519-sha256'\n"
        "key = X25519PrivateKey.generate()\n"
    )
    (tmp_path / "kex_curve25519.py").write_text("key = X25519PrivateKey.generate()\n")

    result = source.scan_path(tmp_path)

    assert {a.location for a in result.assets} == {"kex_curve25519.py"}
    assert result.hybrid_covered == 1


def test_trait_bound_and_module_declaration_are_not_assets(tmp_path):
    (tmp_path / "field.rs").write_text(
        "use k256::elliptic_curve::PrimeField;\n"
        "pub mod bn254;\n"
        "pub mod bls12_381;\n"
        "fn f<T: PrimeField>(x: T) -> T { x }\n",
        encoding="utf-8",
    )
    (tmp_path / "curve.rs").write_text("let g = bn254::G1Projective::generator();\n",
                                       encoding="utf-8")
    result = source.scan_path(tmp_path)

    assert {a.location for a in result.assets} == {"curve.rs"}


def test_layer_names_accept_plural_and_reject_typos():
    from pqreadiness.cli import _resolve_layers

    available = {"regulator": 72, "cve": 316}

    assert _resolve_layers("regulators", available) == {"regulator"}
    assert _resolve_layers("cve,regulator", available) == {"cve", "regulator"}
    assert _resolve_layers(None, available) == set()

    try:
        _resolve_layers("cve,pytest", available)
    except ValueError as exc:
        assert "pytest" in str(exc) and "regulator" in str(exc)
    else:
        raise AssertionError("unknown layer must raise")


def test_cli_skips_unit_tests_by_default(tmp_path):
    project = tmp_path / "proj"
    (project / "src").mkdir(parents=True)
    (project / "tests").mkdir()
    (project / "src" / "app.py").write_text("import hashlib\nhashlib.md5(b'x')\n")
    (project / "tests" / "test_app.py").write_text("import hashlib\nhashlib.sha1(b'x')\n")

    default_out = tmp_path / "default"
    assert main(["scan", str(project), "--out", str(default_out)]) == 0
    report = (default_out / "report.md").read_text()
    assert "Пропущено тестовых файлов (юнит-тесты, по умолчанию): 1" in report
    assert "tests/test_app.py" not in report

    with_tests = tmp_path / "with-tests"
    assert main(["scan", str(project), "--out", str(with_tests), "--include-tests"]) == 0
    report = (with_tests / "report.md").read_text()
    assert "Пропущено тестовых файлов" not in report
    assert "tests/test_app.py" in report


def test_test_harness_paths_are_treated_as_tests():
    looks = source.looks_like_test
    assert looks("bogo/src/main.rs")
    assert looks("rustls-test/src/lib.rs")
    assert looks("authority/testdata/ca.pem")
    assert looks("fuzz/fuzzers/client.rs")
    assert not looks("rustls/src/crypto/ring/mod.rs")
    assert not looks("examples/demo.js")


def test_vendored_code_is_scanned_but_not_penalised(tmp_path):
    project = tmp_path / "proj"
    (project / "src").mkdir(parents=True)
    (project / "vendor" / "lib").mkdir(parents=True)
    (project / "src" / "app.py").write_text("import hashlib\nhashlib.md5(b'x')\n")
    (project / "vendor" / "lib" / "copy.py").write_text("import hashlib\nhashlib.md5(b'x')\n")

    out = tmp_path / "out"
    assert main(["scan", str(project), "--out", str(out)]) == 0
    report = (out / "report.md").read_text()
    assert "Вендорный код: 1 актив" in report
    assert "код (вендор) | vendor/lib/copy.py" in report
    assert "критично 1" in report

    bom = json.loads((out / "cbom.json").read_text())
    vendored = [c for c in bom["components"]
                if {"name": "pqreadiness:vendored", "value": "true"} in (c.get("properties") or [])]
    assert len(vendored) == 1


RUST_ZK = """
use ark_bn254::{Bn254, Fr};
use bls12_381::pairing;
use blst::min_pk::SecretKey;
use sp1_curves::bn254::pairing_check;
"""

SOLIDITY_VERIFIER = """
pragma solidity ^0.8.0;

contract Verifier {
    uint16 constant pPairing = 128;

    function recover(bytes32 h, uint8 v, bytes32 r, bytes32 s) public pure returns (address) {
        return ecrecover(h, v, r, s);
    }
}
"""


def test_rust_pairing_curves_are_detected(tmp_path):
    project = tmp_path / "proj"
    (project / "prover" / "src").mkdir(parents=True)
    (project / "prover" / "src" / "curve.rs").write_text(RUST_ZK, encoding="utf-8")
    result = source.scan_path(project)
    labels = {asset.algorithm.label for asset in result.assets}
    assert {"BN254", "BLS12-381"} <= labels


def test_solidity_contracts_are_scanned(tmp_path):
    project = tmp_path / "proj"
    (project / "contracts").mkdir(parents=True)
    (project / "contracts" / "Verifier.sol").write_text(SOLIDITY_VERIFIER, encoding="utf-8")
    result = source.scan_path(project)
    labels = {asset.algorithm.label for asset in result.assets}
    assert {"ECDSA", "BN254"} <= labels
    assert result.scanned_files == 1
