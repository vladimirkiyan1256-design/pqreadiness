from __future__ import annotations

import json
from pathlib import Path

from . import registry
from .models import CryptoAsset, ScanResult

AWS_SPECS = {
    "SYMMETRIC_DEFAULT": ("aes-256", None),
    "RSA_2048": ("rsa", "2048"),
    "RSA_3072": ("rsa", "3072"),
    "RSA_4096": ("rsa", "4096"),
    "ECC_NIST_P256": ("ecdsa", "P-256"),
    "ECC_NIST_P384": ("ecdsa", "P-384"),
    "ECC_NIST_P521": ("ecdsa", "P-521"),
    "ECC_SECG_P256K1": ("ecdsa", "secp256k1"),
    "ML_DSA_44": ("ml-dsa", "44"),
    "ML_DSA_65": ("ml-dsa", "65"),
    "ML_DSA_87": ("ml-dsa", "87"),
}

GCP_ALGORITHMS = {
    "GOOGLE_SYMMETRIC_ENCRYPTION": ("aes-256", None),
    "RSA_SIGN_PKCS1_2048_SHA256": ("rsa", "2048"),
    "RSA_SIGN_PKCS1_3072_SHA256": ("rsa", "3072"),
    "RSA_SIGN_PKCS1_4096_SHA256": ("rsa", "4096"),
    "RSA_DECRYPT_OAEP_2048_SHA256": ("rsa", "2048"),
    "RSA_DECRYPT_OAEP_3072_SHA256": ("rsa", "3072"),
    "RSA_DECRYPT_OAEP_4096_SHA256": ("rsa", "4096"),
    "EC_SIGN_P256_SHA256": ("ecdsa", "P-256"),
    "EC_SIGN_P384_SHA384": ("ecdsa", "P-384"),
    "EC_SIGN_SECP256K1_SHA256": ("ecdsa", "secp256k1"),
    "EC_SIGN_ED25519": ("ed25519", None),
}

AZURE_CURVES = {
    "P-256": "P-256",
    "P-256K": "secp256k1",
    "P-384": "P-384",
    "P-521": "P-521",
}


class CloudError(ValueError):
    pass


def _asset(key: str, parameter: str | None, location: str, evidence: str) -> CryptoAsset:
    info = registry.parameterized(key, parameter) if parameter else registry.lookup(key)
    if info is None:
        raise CloudError(f"unknown algorithm {key!r}")
    return CryptoAsset(info, "cloud", location, None, evidence)


def _aws_key(metadata: dict) -> CryptoAsset:
    spec = str(metadata.get("KeySpec") or "")
    location = str(metadata.get("Arn") or metadata.get("KeyId") or "(no arn)")
    if spec not in AWS_SPECS:
        raise CloudError(f"{location}: unsupported KeySpec {spec!r}")
    key, parameter = AWS_SPECS[spec]
    usage = str(metadata.get("KeyUsage") or "")
    return _asset(key, parameter, location, f"AWS KMS {spec} ({usage})".strip())


def _aws_components(document) -> list:
    if isinstance(document, list):
        return document
    if isinstance(document, dict):
        if "KeyMetadata" in document:
            return [document]
        keys = document.get("Keys")
        if isinstance(keys, list):
            return [item for item in keys if isinstance(item, dict)]
    raise CloudError("unrecognised AWS KMS export: expected DescribeKey responses")


def _gcp_component(document) -> list:
    if isinstance(document, list):
        return document
    if isinstance(document, dict):
        if "keys" in document and isinstance(document["keys"], list):
            return document["keys"]
        if "name" in document and ("versionTemplate" in document or "purpose" in document):
            return [document]
    raise CloudError("unrecognised GCP KMS export: expected CryptoKey or {keys: [...]}")


def _gcp_key(key: dict) -> CryptoAsset:
    name = str(key.get("name") or "(no name)")
    template = key.get("versionTemplate") or {}
    algorithm = str(template.get("algorithm") or key.get("algorithm") or "")
    if algorithm not in GCP_ALGORITHMS:
        raise CloudError(f"{name}: unsupported algorithm {algorithm!r}")
    base, parameter = GCP_ALGORITHMS[algorithm]
    return _asset(base, parameter, name, f"GCP KMS {algorithm}")


def _azure_component(document) -> list:
    if isinstance(document, dict) and isinstance(document.get("value"), list):
        return document["value"]
    if isinstance(document, list):
        return document
    raise CloudError("unrecognised Azure export: expected {value: [...]}")


def _azure_key(key: dict) -> CryptoAsset:
    kid = str(key.get("kid") or "(no kid)")
    kty = str(key.get("kty") or "").upper()
    if kty == "RSA":
        return _asset("rsa", None, kid, "Azure Key Vault RSA")
    if kty == "EC":
        curve = str(key.get("crv") or "")
        mapped = AZURE_CURVES.get(curve)
        if mapped is None:
            raise CloudError(f"{kid}: unsupported curve {curve!r}")
        return _asset("ecdsa", mapped, kid, f"Azure Key Vault EC {curve}")
    if kty == "OCT":
        return _asset("aes-256", None, kid, "Azure Key Vault OCT")
    raise CloudError(f"{kid}: unsupported key type {kty or '?'}")


def detect_provider(document) -> str:
    first = document[0] if isinstance(document, list) and document else document
    if isinstance(first, dict):
        if "KeyMetadata" in first:
            return "aws"
        if "kid" in first or (isinstance(document, dict) and "value" in document
                              and isinstance(document.get("value"), list)
                              and document["value"] and "kid" in document["value"][0]):
            return "azure"
        if "versionTemplate" in first or "purpose" in first:
            return "gcp"
        if isinstance(document, dict) and isinstance(document.get("keys"), list):
            return "gcp"
    raise CloudError("cannot detect cloud provider in this export")


def import_cloud(path: str | Path, result: ScanResult) -> tuple[int, list[str]]:
    file = Path(path)
    if not file.exists():
        raise FileNotFoundError(f"cloud inventory not found: {path}")
    try:
        document = json.loads(file.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise CloudError(f"{path}: not valid JSON ({exc.msg} at line {exc.lineno})") from exc

    provider = detect_provider(document)
    if provider == "aws":
        components = [
            item["KeyMetadata"] if isinstance(item, dict) and "KeyMetadata" in item else item
            for item in _aws_components(document)
        ]
        parser = _aws_key
    elif provider == "gcp":
        components = _gcp_component(document)
        parser = _gcp_key
    else:
        components = _azure_component(document)
        parser = _azure_key

    imported = 0
    skipped: list[str] = []
    for component in components:
        if not isinstance(component, dict):
            continue
        try:
            asset = parser(component)
        except CloudError as exc:
            skipped.append(f"{path}: {exc}")
            continue
        result.add(asset)
        imported += 1
    result.errors.extend(skipped)
    return imported, skipped
