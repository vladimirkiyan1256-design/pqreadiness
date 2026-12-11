"""Declared compliance scope: which frameworks apply and where.

The scanner can see the cipher, never the client's audit scope. This module
takes the scope as a declared input file (JSON, or a small flat YAML subset:
``key: value`` lines with inline ``[a, b]`` lists or ``- item`` dashes) and
gates each requirement on it. Without a scope file every finding stays
"needs your decision" — the pre-scope behaviour of the report.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

APPLIES = "applies"
OUT_OF_SCOPE = "out_of_scope"
NEEDS_DECISION = "needs_decision"

VERDICT_RU = {
    APPLIES: "применяется",
    OUT_OF_SCOPE: "вне охвата",
    NEEDS_DECISION: "нужно решение",
}


@dataclass(frozen=True)
class Verdict:
    state: str
    reason: str


@dataclass
class Scope:
    pci_dss: bool = True
    dora: bool = True
    cra: bool = True  # CRA covers products placed on the EU market; opt out per product
    fips140_3: bool = False  # US federal CMVP validation: opt in
    hipaa: bool = False  # US health data: opt in
    saq: str = ""
    entity_size: str = ""  # "small"/"micro" enables the DORA simplified note
    cde_paths: list[str] = field(default_factory=list)
    cde_hosts: list[str] = field(default_factory=list)
    public_endpoints: list[str] = field(default_factory=list)
    critical_functions: list[str] = field(default_factory=list)

    # --- asset placement -------------------------------------------------
    def _host(self, asset) -> str:
        if asset.host:
            return asset.host.lower()
        return asset.location.lower()

    def in_cde(self, asset) -> bool:
        if not self.cde_paths and not self.cde_hosts:
            return False
        host = self._host(asset)
        if asset.surface in {"tls", "certificate"}:
            return any(host == h or host.endswith("." + h) for h in self.cde_hosts)
        location = asset.location.replace("\\", "/").lower()
        # "." or "/" declares the whole scan target as the CDE
        if any(p.strip().strip("/") in {".", "", "*"} for p in self.cde_paths):
            return True
        return any(location.startswith(p.rstrip("/").lower() + "/") for p in self.cde_paths)

    def in_public(self, asset) -> bool:
        if not self.public_endpoints:
            return False
        host = self._host(asset)
        return any(host == h or host.endswith("." + h) for h in self.public_endpoints)

    def in_critical(self, asset) -> bool:
        if not self.critical_functions:
            return False
        location = asset.location.replace("\\", "/").lower()
        return any(location.startswith(p.rstrip("/").lower() + "/") for p in self.critical_functions)

    # --- verdicts --------------------------------------------------------
    def evaluate(self, requirement, asset) -> Verdict:
        key = _framework_key(requirement)
        if key == "pci":
            if not self.pci_dss:
                return Verdict(OUT_OF_SCOPE, "PCI DSS исключён заявленной областью охвата")
            if not self.cde_paths and not self.cde_hosts:
                return Verdict(NEEDS_DECISION, "граница CDE не объявлена в области охвата")
            if not self.in_cde(asset):
                return Verdict(OUT_OF_SCOPE, "актив вне заявленной границы CDE")
            if requirement.transmission:
                if not self.public_endpoints:
                    return Verdict(NEEDS_DECISION, "не объявлено, публичный ли этот канал")
                if not self.in_public(asset):
                    return Verdict(OUT_OF_SCOPE, "канал не в списке публичных сетей")
                if self.saq and self.saq.upper() == "A":
                    return Verdict(OUT_OF_SCOPE, f"SAQ {self.saq}: 4.2.1 не отчётный пункт")
            return Verdict(APPLIES, "актив в границе CDE по заявленной области охвата")
        if key == "cra":
            if not self.cra:
                return Verdict(OUT_OF_SCOPE, "CRA исключён заявленной областью охвата")
            return Verdict(APPLIES, "продукт с цифровыми элементами на рынке ЕС")
        if key == "fips":
            if not self.fips140_3:
                return Verdict(OUT_OF_SCOPE, "FIPS 140-3 не заявлен в области охвата")
            return Verdict(APPLIES, "модуль заявлен на валидацию FIPS 140-3 (CMVP)")
        if key == "hipaa":
            if not self.hipaa:
                return Verdict(OUT_OF_SCOPE, "HIPAA не заявлен в области охвата")
            return Verdict(APPLIES, "ePHI обрабатывается системой по заявленной области охвата")
        # DORA
        if not self.dora:
            return Verdict(OUT_OF_SCOPE, "DORA исключена заявленной областью охвата")
        if self.in_critical(asset):
            note = "система критической или важной функции"
        elif self.entity_size in {"small", "micro"}:
            note = "упрощённый режим для малых организаций (Art. 16)"
        else:
            note = "система ИКТ финансовой организации"
        return Verdict(APPLIES, note)


def _framework_key(requirement) -> str:
    """The scope flag a requirement is gated by; older callers without a key fall back to name."""
    key = getattr(requirement, "key", "")
    if key:
        return key
    return "pci" if requirement.framework.startswith("PCI DSS") else "dora"


def _split_pair(line: str) -> tuple[str, str] | None:
    if ":" not in line:
        return None
    key, value = line.split(":", 1)
    return key.strip(), value.strip()


def _parse_value(value: str):
    value = value.strip()
    if value.startswith("[") and value.endswith("]"):
        inner = value[1:-1].strip()
        return [item.strip().strip("\"'") for item in inner.split(",") if item.strip()]
    if value in {"true", "yes"}:
        return True
    if value in {"false", "no"}:
        return False
    return value.strip("\"'")


def parse(text: str) -> Scope:
    """JSON, or the flat YAML subset: ``key: value`` and ``- item`` lists."""
    stripped = text.strip()
    if stripped.startswith("{"):
        return from_mapping(json.loads(stripped))
    fields: dict = {}
    current: str | None = None
    for raw in stripped.splitlines():
        line = raw.split("#", 1)[0].rstrip() if not raw.lstrip().startswith("#") else ""
        if not line.strip():
            continue
        if line.lstrip().startswith("- ") and current:
            item = line.lstrip()[2:].strip().strip("\"'")
            fields.setdefault(current, [])
            if isinstance(fields[current], list):
                fields[current].append(item)
            continue
        pair = _split_pair(line)
        if not pair:
            continue
        key, value = pair
        if value:
            fields[key] = _parse_value(value)
            current = key
        else:
            fields[key] = []
            current = key
    return from_mapping(fields)


def from_mapping(data: dict) -> Scope:
    known = {f for f in Scope.__dataclass_fields__}
    unknown = set(data) - known
    if unknown:
        raise ValueError(f"unknown scope keys: {', '.join(sorted(unknown))}")
    lists = {k: (v if isinstance(v, list) else [str(v)]) for k, v in data.items()
             if k in {"cde_paths", "cde_hosts", "public_endpoints", "critical_functions"}}
    flags = {k: bool(v) for k, v in data.items()
             if k in {"pci_dss", "dora", "cra", "fips140_3", "hipaa"}}
    strings = {k: str(v) for k, v in data.items() if k in {"saq", "entity_size"}}
    return Scope(**{**lists, **flags, **strings})


def load(path: str | Path) -> Scope:
    return parse(Path(path).read_text(encoding="utf-8"))
