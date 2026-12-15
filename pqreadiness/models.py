from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from . import redact


@dataclass(frozen=True)
class AlgorithmInfo:
    key: str
    label: str
    family: str
    primitive: str
    quantum_vulnerable: bool = False
    deprecated: bool = False
    severity: str = "info"
    replacement: str = ""
    note: str = ""
    parameter: Optional[str] = None
    redesign: bool = False   # no drop-in swap: the scheme around the algorithm changes


@dataclass
class CryptoAsset:
    algorithm: AlgorithmInfo
    surface: str
    location: str
    line: Optional[int] = None
    evidence: str = ""
    host: Optional[str] = None
    port: Optional[int] = None
    vendored: bool = False
    reachability: str = ""   # "" not analysed, "reachable", "unreachable", "unknown"
    reach_entry: str = ""
    tainted: bool = False
    reach_targets: list[str] = field(default_factory=list)
    reach_unknown_reason: str = ""
    # §7.3 paths that end in this call site, filled by xmodule.flow.
    data_flow_paths: list[dict] = field(default_factory=list)
    # §7.5 generated tests and their outcomes, filled by xmodule.integration.
    validation: list[dict] = field(default_factory=list)
    # §2.2 adapter inputs: stated by the analyzer, never inferred from its type.
    confidence: str = ""
    analysis_completeness: str = ""
    exploitability: str = ""

    @property
    def asset_id(self) -> str:
        parts = [self.surface, self.location, self.algorithm.label]
        if self.line is not None:
            parts.append(str(self.line))
        return "|".join(parts)

    @property
    def id(self) -> str:
        """Stable across file order and line shifts; see ``identity``."""
        from .identity import finding_id

        return finding_id(
            surface=self.surface,
            location=self.location,
            algorithm=self.algorithm.label,
            parameter="" if self.algorithm.parameter is None
            else str(self.algorithm.parameter),
            evidence=self.evidence,
            extra=self.reach_entry or "",
        )


@dataclass
class ScanResult:
    assets: list[CryptoAsset] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    scanned_files: int = 0
    scanned_endpoints: int = 0
    suppressed: int = 0
    hybrid_covered: int = 0
    skipped_tests: int = 0
    excluded: int = 0
    # §7.5 generated tests: mode and counts, empty when they did not run.
    integration: dict = field(default_factory=dict)
    exclude_patterns: list = field(default_factory=list)
    default_exclude: list = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    dependencies: list = field(default_factory=list)
    manifest_files: list[str] = field(default_factory=list)
    chunked_files: list[str] = field(default_factory=list)
    suppressed_fingerprints: list[str] = field(default_factory=list)
    duplicates: int = 0
    manifest: dict = field(default_factory=dict)
    project_rules: list = field(default_factory=list)
    policy: object | None = None
    _findings: list = field(default_factory=list, init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        self._sync_findings()

    def _sync_findings(self) -> None:
        from .finding import from_crypto_asset

        if len(self.assets) != len(self._findings) or any(
                record.legacy_asset is not asset
                for record, asset in zip(self._findings, self.assets)):
            existing = {
                id(record.legacy_asset): record for record in self._findings
                if record.legacy_asset is not None
            }
            rebuilt = []
            for asset in self.assets:
                record = existing.get(id(asset))
                if record is None:
                    record = from_crypto_asset(asset)
                else:
                    record.refresh_from_crypto_asset(asset)
                rebuilt.append(record)
            self._findings = rebuilt
            return
        for record, asset in zip(self._findings, self.assets):
            record.refresh_from_crypto_asset(asset)

    @property
    def findings(self) -> list:
        """The unified §2.2 records; ``assets`` is the legacy view of them."""
        self._sync_findings()
        return self._findings

    def add(self, asset: CryptoAsset) -> None:
        from .finding import from_crypto_asset

        if asset.evidence:
            asset.evidence = redact.mask_secrets(asset.evidence)
        self.assets.append(asset)
        self._findings.append(from_crypto_asset(asset))

    def dedupe(self) -> None:
        seen: set[tuple] = set()
        unique: list[CryptoAsset] = []
        for asset in self.assets:
            key = (asset.algorithm.label, asset.location, asset.line, asset.surface)
            if key in seen:
                continue
            seen.add(key)
            unique.append(asset)
        self.duplicates += len(self.assets) - len(unique)
        self.assets = unique
