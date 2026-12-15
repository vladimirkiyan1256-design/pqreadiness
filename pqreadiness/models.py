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
            parameter=self.algorithm.parameter or "",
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

    def add(self, asset: CryptoAsset) -> None:
        if asset.evidence:
            asset.evidence = redact.mask_secrets(asset.evidence)
        self.assets.append(asset)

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
