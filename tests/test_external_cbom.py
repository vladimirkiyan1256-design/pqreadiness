import json

import pytest

from pqreadiness.external import import_cbom, load_cbom
from pqreadiness.models import ScanResult


def cbom(components):
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "components": components,
    }


def algorithm_component(name, parameter=None, location="src/main/java/A.java", line=12):
    properties = {"assetType": "algorithm", "algorithmProperties": {}}
    if parameter is not None:
        properties["algorithmProperties"]["parameterSetIdentifier"] = parameter
    return {
        "type": "cryptographic-asset",
        "bom-ref": f"crypto/algorithm/{name}",
        "name": name,
        "cryptoProperties": properties,
        "evidence": {"occurrences": [{"location": location, "line": line, "additionalContext": "evidence"}]},
    }


def protocol_component(version):
    return {
        "type": "cryptographic-asset",
        "bom-ref": f"crypto/protocol/tls/{version}",
        "name": f"TLSv{version}",
        "cryptoProperties": {
            "assetType": "protocol",
            "protocolProperties": {"type": "tls", "version": version},
        },
        "evidence": {"occurrences": [{"location": "file:///app/server.go", "line": 44}]},
    }


def write(tmp_path, document):
    path = tmp_path / "cbom.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def test_imports_algorithm_and_protocol(tmp_path):
    path = write(tmp_path, cbom([
        algorithm_component("RSA", "2048"),
        algorithm_component("MD5"),
        protocol_component("1.0"),
    ]))
    result = ScanResult()
    imported, skipped = import_cbom(path, result)
    assert imported == 3
    assert skipped == []
    labels = {asset.algorithm.label for asset in result.assets}
    assert {"RSA-2048", "MD5", "TLS 1.0"} <= labels
    rsa = next(asset for asset in result.assets if asset.algorithm.key == "rsa")
    assert rsa.surface == "external"
    assert rsa.location == "src/main/java/A.java"
    assert rsa.line == 12


def test_rsa_name_with_number(tmp_path):
    path = write(tmp_path, cbom([algorithm_component("RSA-2048")]))
    result = ScanResult()
    imported, _ = import_cbom(path, result)
    assert imported == 1
    assert result.assets[0].algorithm.label == "RSA-2048"


@pytest.mark.parametrize("name,label", [
    ("RSA-3072", "RSA-3072"),
    ("RSA-8192", "RSA-8192"),
    ("SHA-256", "SHA-256"),
    ("AES-256", "AES-256"),
])
def test_parameter_suffix_is_general(tmp_path, name, label):
    path = write(tmp_path, cbom([algorithm_component(name)]))
    result = ScanResult()
    assert import_cbom(path, result)[0] == 1
    assert result.assets[0].algorithm.label == label


def test_unknown_and_unsupported_are_reported(tmp_path):
    path = write(tmp_path, cbom([
        algorithm_component("Fernet"),
        {"type": "library", "name": "openssl"},
        {"type": "cryptographic-asset", "name": "Weird",
         "cryptoProperties": {"assetType": "related-crypto-material"}},
    ]))
    result = ScanResult()
    imported, skipped = import_cbom(path, result)
    assert imported == 0
    assert len(skipped) == 2
    assert any("Fernet" in message for message in skipped)
    assert any("related-crypto-material" in message for message in skipped)
    assert len(result.errors) == 2


def test_component_without_location(tmp_path):
    component = algorithm_component("SHA-1")
    del component["evidence"]
    path = write(tmp_path, cbom([component]))
    result = ScanResult()
    assert import_cbom(path, result)[0] == 1
    assert result.assets[0].location == "(no location)"
    assert result.assets[0].line is None


def test_missing_file(tmp_path):
    with pytest.raises(FileNotFoundError):
        load_cbom(tmp_path / "nope.json")


def test_invalid_json(tmp_path):
    path = tmp_path / "broken.json"
    path.write_text("{not json", encoding="utf-8")
    with pytest.raises(ValueError, match="not valid JSON"):
        load_cbom(path)


def test_wrong_format(tmp_path):
    path = write(tmp_path, {"bomFormat": "SPDX", "components": []})
    with pytest.raises(ValueError, match="unsupported bomFormat"):
        load_cbom(path)
