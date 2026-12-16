from __future__ import annotations

import hashlib
import json
import uuid

from . import __version__, timestamps
from .models import CryptoAsset, ScanResult
from .registry import PROTOCOLS
from .score import ScoreReport

CLASSICAL_LEVELS = {
    "rsa": [(15360, 256), (7680, 192), (3072, 128), (2048, 112), (1024, 80)],
    "ec": {"P-256": 128, "P-384": 192, "P-521": 256, "secp256k1": 128},
    "hash": {"MD5": 0, "SHA-1": 80, "SHA-256": 128, "SHA-384": 192, "SHA-512": 256, "SHA-3": 128},
    "symmetric": {"AES-128": 128, "AES-256": 256, "ChaCha20": 256, "3DES": 112, "DES": 56, "RC4": 0},
}


def _rsa_level(bits: int | None) -> int | None:
    if not bits:
        return None
    for threshold, level in CLASSICAL_LEVELS["rsa"]:
        if bits >= threshold:
            return level
    return 80


def _classical_level(asset: CryptoAsset) -> int | None:
    info = asset.algorithm
    family = info.family
    if family == "hash":
        return CLASSICAL_LEVELS["hash"].get(info.label, None)
    if family in {"signature", "key-agreement"}:
        if info.key == "rsa":
            return _rsa_level(int(info.parameter) if info.parameter and info.parameter.isdigit() else None)
        if info.key in {"ecdsa", "ecdh"} and info.parameter:
            return CLASSICAL_LEVELS["ec"].get(info.parameter)
        return None
    if family == "symmetric":
        return CLASSICAL_LEVELS["symmetric"].get(info.label)
    return None


def _primitive(info) -> str:
    return info.primitive if info.primitive in {
        "hash", "signature", "pke", "key-agree", "kem", "block-cipher",
        "stream-cipher", "mac", "kdf",
    } else "other"


def _algorithm_component(asset: CryptoAsset, index: int) -> dict:
    info = asset.algorithm
    algorithm_properties: dict = {"primitive": _primitive(info)}
    if info.parameter:
        algorithm_properties["parameterSetIdentifier"] = info.parameter
    level = _classical_level(asset)
    if level is not None:
        algorithm_properties["classicalSecurityLevel"] = level
    if info.key in {"ml-kem", "ml-dsa", "slh-dsa"}:
        algorithm_properties["nistQuantumSecurityLevel"] = 3
    elif info.quantum_vulnerable:
        algorithm_properties["nistQuantumSecurityLevel"] = 0

    component = {
        "type": "cryptographic-asset",
        "bom-ref": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, asset.asset_id + str(index))}",
        "name": info.label,
        "cryptoProperties": {
            "assetType": "algorithm",
            "algorithmProperties": algorithm_properties,
        },
    }
    occurrence = {"location": asset.location}
    if asset.line:
        occurrence["line"] = asset.line
    if asset.evidence:
        occurrence["additionalContext"] = asset.evidence
    component["evidence"] = {"occurrences": [occurrence]}
    if asset.vendored:
        component["properties"] = [{"name": "pqreadiness:vendored", "value": "true"}]
    return component


def _protocol_component(asset: CryptoAsset, index: int) -> dict:
    info = asset.algorithm
    version = info.label.split(" ")[-1]
    component = {
        "type": "cryptographic-asset",
        "bom-ref": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, asset.asset_id + str(index))}",
        "name": info.label,
        "cryptoProperties": {
            "assetType": "protocol",
            "protocolProperties": {"type": "tls", "version": version},
        },
    }
    occurrence = {"location": asset.location}
    if asset.evidence:
        occurrence["additionalContext"] = asset.evidence
    component["evidence"] = {"occurrences": [occurrence]}
    if asset.vendored:
        component["properties"] = [{"name": "pqreadiness:vendored", "value": "true"}]
    return component


def _dependency_component(dep, index: int) -> dict:
    component = {
        "type": "library",
        "bom-ref": f"dependency-{index}",
        "name": dep.name,
        "version": dep.version,
        "purl": dep.purl,
        "properties": [
            {"name": "pqreadiness:ecosystem", "value": dep.ecosystem},
            {"name": "pqreadiness:manifest", "value": dep.location},
        ],
    }
    if dep.line is not None:
        component["properties"].append(
            {"name": "pqreadiness:line", "value": str(dep.line)})
    scope = getattr(dep, "scope", "runtime")
    if scope != "runtime":
        component["properties"].append({"name": "pqreadiness:scope", "value": scope})
    return component


def _serial_number(target: str, components: list[dict], properties: list[dict]) -> str:
    payload = json.dumps(
        {"target": target, "components": components, "properties": properties},
        sort_keys=True, ensure_ascii=False, separators=(",", ":"),
    ).encode("utf-8")
    digest = hashlib.sha256(payload).hexdigest()
    return f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, f'pqreadiness:cbom:{digest}')}"


def build_cbom(result: ScanResult, report: ScoreReport, *, target: str,
               timestamp: str | None = None) -> dict:
    components = []
    for index, asset in enumerate(result.assets):
        if asset.algorithm.key in PROTOCOLS:
            components.append(_protocol_component(asset, index))
        else:
            components.append(_algorithm_component(asset, index))
    for index, dep in enumerate(getattr(result, "dependencies", []) or []):
        components.append(_dependency_component(dep, index))

    counts = report.counts
    properties = [
        {"name": "pqreadiness:grade", "value": report.grade},
        {"name": "pqreadiness:score", "value": str(report.score)},
        {"name": "pqreadiness:pq_grade", "value": report.pq_grade},
        {"name": "pqreadiness:pq_score", "value": str(report.pq_score)},
        {"name": "pqreadiness:critical", "value": str(counts.get("critical", 0))},
        {"name": "pqreadiness:high", "value": str(counts.get("high", 0))},
        {"name": "pqreadiness:quantum_vulnerable", "value": str(report.quantum_vulnerable)},
        *[{"name": f"pqreadiness:{key}", "value": str(value)}
          for key, value in (result.manifest or {}).items()
          if key not in {"config"}],
    ]
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": _serial_number(target, components, properties),
        "version": 1,
        "metadata": {
            "timestamp": timestamps.iso(timestamp),
            "tools": {
                "components": [
                    {"type": "application", "name": "pqreadiness", "version": __version__}
                ]
            },
            "component": {"type": "application", "name": target},
        },
        "components": components,
        "properties": properties,
    }
