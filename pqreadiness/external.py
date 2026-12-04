from __future__ import annotations

import json
from pathlib import Path

from . import registry
from .detect import patterns
from .models import AlgorithmInfo, CryptoAsset, ScanResult

PROTOCOL_KEYS = {
    "1.0": "tlsv1.0",
    "1.1": "tlsv1.1",
    "1.2": "tlsv1.2",
    "1.3": "tlsv1.3",
    "3.0": "sslv3",
}

PARAMETERISED = {"rsa", "aes", "ecdsa", "ecdh", "dh", "dsa"}


def _split_parameter(name: str) -> tuple[str, str | None]:
    head, _, tail = name.rpartition("-")
    if not head or not tail.isdigit():
        return name, None
    if registry.lookup(head.lower()) is None:
        return name, None
    return head, tail


def _algorithm(name: str, parameter: str | None) -> AlgorithmInfo | None:
    cleaned = name.strip().replace("_", "-")
    if not cleaned:
        return None
    info = patterns.algorithm_by_name(cleaned)
    if info is None:
        base, digits = _split_parameter(cleaned)
        if digits:
            info = patterns.algorithm_by_name(base)
            parameter = parameter or digits
    if info is None:
        return None
    if parameter and info.key in PARAMETERISED and not info.parameter:
        return registry.parameterized(info.key, parameter)
    return info


def _occurrence(component: dict) -> tuple[str, int | None, str]:
    evidence = component.get("evidence") or {}
    occurrences = evidence.get("occurrences") or []
    if not isinstance(occurrences, list) or not occurrences:
        return "", None, ""
    first = occurrences[0] if isinstance(occurrences[0], dict) else {}
    location = str(first.get("location") or "")
    if location.startswith("file://"):
        location = location[len("file://"):]
    line = first.get("line")
    line = line if isinstance(line, int) and line > 0 else None
    context = str(first.get("additionalContext") or "")
    return location, line, context


def component_asset(component: dict) -> CryptoAsset | None:
    if not isinstance(component, dict) or component.get("type") != "cryptographic-asset":
        return None
    properties = component.get("cryptoProperties") or {}
    if not isinstance(properties, dict):
        return None
    asset_type = properties.get("assetType")
    name = str(component.get("name") or "").strip()

    if asset_type == "protocol":
        protocol = properties.get("protocolProperties") or {}
        kind = str(protocol.get("type") or "").lower()
        version = str(protocol.get("version") or "")
        if kind != "tls":
            raise LookupError(f"{name or kind}: unsupported protocol {kind!r}")
        key = PROTOCOL_KEYS.get(version)
        info = registry.lookup(key) if key else None
        if info is None:
            raise LookupError(f"{name or 'TLS'}: unknown TLS version {version!r}")
    elif asset_type == "algorithm":
        algorithm = properties.get("algorithmProperties") or {}
        parameter = algorithm.get("parameterSetIdentifier")
        parameter = str(parameter) if parameter not in (None, "") else None
        info = _algorithm(name, parameter)
        if info is None:
            raise LookupError(f"{name or 'component'}: unknown algorithm")
    else:
        raise LookupError(f"{name or 'component'}: unsupported assetType {asset_type!r}")

    location, line, context = _occurrence(component)
    evidence = context or f"imported: {name}"
    if not location:
        location = "(no location)"
    return CryptoAsset(info, "external", location, line, evidence)


def load_cbom(path: str | Path) -> dict:
    file = Path(path)
    if not file.exists():
        raise FileNotFoundError(f"CBOM not found: {path}")
    try:
        document = json.loads(file.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"{path}: not valid JSON ({exc.msg} at line {exc.lineno})") from exc
    if not isinstance(document, dict):
        raise ValueError(f"{path}: CBOM must be a JSON object")
    if str(document.get("bomFormat") or "CycloneDX") != "CycloneDX":
        raise ValueError(f"{path}: unsupported bomFormat {document.get('bomFormat')!r}")
    return document


def import_cbom(path: str | Path, result: ScanResult) -> tuple[int, list[str]]:
    document = load_cbom(path)
    components = document.get("components") or []
    if not isinstance(components, list):
        raise ValueError(f"{path}: components must be a list")
    imported = 0
    skipped: list[str] = []
    for component in components:
        try:
            asset = component_asset(component)
        except LookupError as exc:
            skipped.append(f"{path}: {exc}")
            continue
        if asset is None:
            continue
        result.add(asset)
        imported += 1
    result.errors.extend(skipped)
    return imported, skipped
