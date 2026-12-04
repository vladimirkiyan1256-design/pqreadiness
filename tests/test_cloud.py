import json

import pytest

from pqreadiness.cloud import CloudError, detect_provider, import_cloud
from pqreadiness.models import ScanResult


def aws_key(spec, usage="ENCRYPT_DECRYPT", key_id="key-1"):
    return {
        "KeyMetadata": {
            "AWSAccountId": "123456789012",
            "KeyId": key_id,
            "Arn": f"arn:aws:kms:eu-west-1:123456789012:key/{key_id}",
            "CreationDate": "2024-01-01T00:00:00+00:00",
            "Enabled": True,
            "Description": "",
            "KeyUsage": usage,
            "KeyState": "Enabled",
            "Origin": "AWS_KMS",
            "KeyManager": "CUSTOMER",
            "KeySpec": spec,
            "MultiRegion": False,
        }
    }


def gcp_key(algorithm, name="projects/p/locations/eu/keyRings/r/cryptoKeys/k"):
    return {
        "name": name,
        "purpose": "ASYMMETRIC_SIGN",
        "versionTemplate": {"algorithm": algorithm, "protectionLevel": "SOFTWARE"},
    }


def azure_key(kid, kty, crv=None):
    key = {"kid": kid, "kty": kty, "key_ops": ["sign"], "attributes": {"enabled": True}}
    if crv:
        key["crv"] = crv
    return key


def write(tmp_path, document, name="cloud.json"):
    path = tmp_path / name
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def labels(result):
    return {asset.algorithm.label for asset in result.assets}


def test_aws_describe_key(tmp_path):
    result = ScanResult()
    path = write(tmp_path, aws_key("RSA_3072"))
    imported, skipped = import_cloud(path, result)
    assert (imported, skipped) == (1, [])
    assert labels(result) == {"RSA-3072"}
    asset = result.assets[0]
    assert asset.surface == "cloud"
    assert asset.location.startswith("arn:aws:kms:")


def test_aws_list_of_responses_and_symmetric(tmp_path):
    result = ScanResult()
    path = write(tmp_path, [aws_key("SYMMETRIC_DEFAULT"), aws_key("ECC_NIST_P256", key_id="k2")])
    assert import_cloud(path, result)[0] == 2
    assert {"AES-256", "ECDSA-P-256"} <= labels(result)


def test_aws_post_quantum_spec(tmp_path):
    result = ScanResult()
    assert import_cloud(write(tmp_path, aws_key("ML_DSA_65")), result)[0] == 1
    assert labels(result) == {"ML-DSA-65"}


def test_aws_unsupported_spec_is_reported(tmp_path):
    result = ScanResult()
    imported, skipped = import_cloud(write(tmp_path, aws_key("HMAC_256")), result)
    assert imported == 0
    assert any("HMAC_256" in message for message in skipped)


def test_gcp_crypto_key_list(tmp_path):
    result = ScanResult()
    document = {"keys": [gcp_key("RSA_SIGN_PKCS1_2048_SHA256"), gcp_key("EC_SIGN_P384_SHA384")]}
    assert import_cloud(write(tmp_path, document), result)[0] == 2
    assert {"RSA-2048", "ECDSA-P-384"} <= labels(result)


def test_gcp_single_key_and_symmetric(tmp_path):
    result = ScanResult()
    assert import_cloud(write(tmp_path, gcp_key("GOOGLE_SYMMETRIC_ENCRYPTION")), result)[0] == 1
    assert labels(result) == {"AES-256"}


def test_azure_keys(tmp_path):
    result = ScanResult()
    document = {"value": [
        azure_key("https://vault.vault.azure.net/keys/a", "RSA"),
        azure_key("https://vault.vault.azure.net/keys/b", "EC", "P-384"),
        azure_key("https://vault.vault.azure.net/keys/c", "oct"),
    ]}
    assert import_cloud(write(tmp_path, document), result)[0] == 3
    assert {"RSA", "ECDSA-P-384", "AES-256"} <= labels(result)


def test_azure_unsupported_type(tmp_path):
    result = ScanResult()
    imported, skipped = import_cloud(
        write(tmp_path, {"value": [azure_key("kid", "RSA-HSM")]}), result)
    assert imported == 0
    assert any("RSA-HSM" in message for message in skipped)


def test_provider_detection_and_errors(tmp_path):
    assert detect_provider(aws_key("RSA_2048")) == "aws"
    assert detect_provider(gcp_key("EC_SIGN_P256_SHA256")) == "gcp"
    assert detect_provider({"value": [azure_key("kid", "RSA")]}) == "azure"
    with pytest.raises(CloudError):
        detect_provider({"foo": 1})
    with pytest.raises(CloudError, match="not valid JSON"):
        bad = tmp_path / "bad.json"
        bad.write_text("{oops", encoding="utf-8")
        import_cloud(bad, ScanResult())
    with pytest.raises(FileNotFoundError):
        import_cloud(tmp_path / "missing.json", ScanResult())
