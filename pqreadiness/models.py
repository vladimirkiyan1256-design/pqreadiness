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
    # Directory asset.location is relative to (the scan target: a directory,
    # or the parent of a single file); set by run_scan, not serialized.
    scan_base: str = ""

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


def _project_to_asset(record, asset: CryptoAsset) -> None:
    """Make the legacy asset view show the Finding's current values."""
    asset.evidence = record.evidence
    if record.file:
        asset.location = record.file
    if record.line_start is not None:
        asset.line = record.line_start
    if record.surface:
        asset.surface = record.surface
    if record.reachability != "unknown" or asset.reachability:
        asset.reachability = record.reachability
    flow = record.data_flow
    if flow.entry or asset.reach_entry:
        asset.reach_entry = flow.entry
    if flow.tainted or asset.tainted:
        asset.tainted = flow.tainted
    asset.reach_targets = list(flow.targets)
    asset.reach_unknown_reason = flow.unknown_reason
    asset.data_flow_paths = list(flow.paths)
    asset.validation = list(record.tests)
    if record.confidence != "unknown" or asset.confidence:
        asset.confidence = record.confidence
    if record.exploitability != "unknown" or asset.exploitability:
        asset.exploitability = record.exploitability
    if record.analysis_completeness != "unknown" or asset.analysis_completeness:
        asset.analysis_completeness = record.analysis_completeness


@dataclass(init=False)
class ScanResult:
    """A scan outcome whose primary storage is ``findings``.

    ``Finding`` records are the single source of truth (§2.2).  ``assets`` is
    a compatibility view for legacy components that still read and mutate
    ``CryptoAsset``: every asset is the ``legacy_asset`` of one finding.
    Attributes set on an asset by a legacy stage (reachability, data-flow
    paths, validation) are folded into its finding, while a field already
    changed on the ``Finding`` itself is never overwritten from the asset.
    """
    errors: list[str]
    scanned_files: int
    scanned_endpoints: int
    suppressed: int
    hybrid_covered: int
    skipped_tests: int
    excluded: int
    integration: dict
    exclude_patterns: list
    default_exclude: list
    warnings: list[str]
    dependencies: list
    manifest_files: list[str]
    chunked_files: list[str]
    suppressed_fingerprints: list[str]
    suppression_records: list[dict]
    duplicates: int
    manifest: dict
    project_rules: list
    policy: object | None
    _findings: list
    _baselines: dict
    _owned: dict

    def __init__(self, assets: list[CryptoAsset] | None = None, *,
                 errors: list[str] | None = None, scanned_files: int = 0,
                 scanned_endpoints: int = 0, suppressed: int = 0,
                 hybrid_covered: int = 0, skipped_tests: int = 0,
                 excluded: int = 0, integration: dict | None = None,
                 semantic: dict | None = None,
                 exclude_patterns: list | None = None,
                 default_exclude: list | None = None,
                 warnings: list[str] | None = None,
                 dependencies: list | None = None,
                 manifest_files: list[str] | None = None,
                 chunked_files: list[str] | None = None,
                 suppressed_fingerprints: list[str] | None = None,
                 duplicates: int = 0, manifest: dict | None = None,
                 project_rules: list | None = None,
                 policy: object | None = None) -> None:
        self.errors = list(errors) if errors is not None else []
        self.scanned_files = scanned_files
        self.scanned_endpoints = scanned_endpoints
        self.suppressed = suppressed
        self.hybrid_covered = hybrid_covered
        self.skipped_tests = skipped_tests
        self.excluded = excluded
        self.integration = dict(integration) if integration is not None else {}
        self.semantic = dict(semantic) if semantic is not None else {}
        self.exclude_patterns = list(exclude_patterns) if exclude_patterns is not None else []
        self.default_exclude = list(default_exclude) if default_exclude is not None else []
        self.warnings = list(warnings) if warnings is not None else []
        self.dependencies = list(dependencies) if dependencies is not None else []
        self.manifest_files = list(manifest_files) if manifest_files is not None else []
        self.chunked_files = list(chunked_files) if chunked_files is not None else []
        self.suppressed_fingerprints = (
            list(suppressed_fingerprints) if suppressed_fingerprints is not None else [])
        self.suppression_records = []
        self.duplicates = duplicates
        self.manifest = dict(manifest) if manifest is not None else {}
        self.project_rules = list(project_rules) if project_rules is not None else []
        self.policy = policy
        self._findings = []
        self._baselines = {}
        self._owned = {}
        if assets:
            self.assets = list(assets)

    def _remember(self, record) -> None:
        from .finding import FIELDS

        self._baselines[id(record)] = {
            name: getattr(record, name) for name in FIELDS}
        self._owned.setdefault(id(record), set())

    def _forget(self, record) -> None:
        self._baselines.pop(id(record), None)
        self._owned.pop(id(record), None)

    def _sync(self) -> None:
        """Fold legacy asset edits into findings; keep finding edits intact."""
        from .finding import FIELDS, from_crypto_asset

        for record in self._findings:
            asset = record.legacy_asset
            if asset is None:
                continue
            if id(record) not in self._baselines:
                self._remember(record)
            baseline = self._baselines[id(record)]
            owned = self._owned.setdefault(id(record), set())
            fresh = from_crypto_asset(asset)
            for name in FIELDS:
                current = getattr(record, name)
                if name not in owned:
                    if current != baseline.get(name):
                        owned.add(name)
                    else:
                        incoming = getattr(fresh, name)
                        if incoming != current:
                            setattr(record, name, incoming)
                baseline[name] = getattr(record, name)
            _project_to_asset(record, asset)

    @property
    def assets(self) -> list[CryptoAsset]:
        """Legacy view derived from ``findings`` (one asset per finding)."""
        self._sync()
        return [record.legacy_asset for record in self._findings
                if record.legacy_asset is not None]

    @assets.setter
    def assets(self, value: list[CryptoAsset]) -> None:
        from .finding import from_crypto_asset

        existing = {
            id(record.legacy_asset): record for record in self._findings
            if record.legacy_asset is not None
        }
        rebuilt = []
        for asset in value:
            record = existing.pop(id(asset), None)
            if record is None:
                record = from_crypto_asset(asset)
                self._remember(record)
            rebuilt.append(record)
        kept = {id(record) for record in rebuilt}
        for record in self._findings:
            if id(record) not in kept and record.legacy_asset is not None:
                self._forget(record)
        detached = [record for record in self._findings
                    if record.legacy_asset is None]
        self._findings = rebuilt + detached

    @property
    def findings(self) -> list:
        """The unified §2.2 records, the primary storage of the result."""
        self._sync()
        return self._findings

    def add(self, asset: CryptoAsset) -> None:
        from .finding import from_crypto_asset

        if asset.evidence:
            asset.evidence = redact.mask_secrets(asset.evidence)
        record = from_crypto_asset(asset)
        self._remember(record)
        self._findings.append(record)

    def add_finding(self, record, asset: CryptoAsset | None = None) -> None:
        """Add a Finding produced by an adapter; ``assets`` follows it."""
        if asset is not None:
            record.legacy_asset = asset
        self._remember(record)
        self._findings.append(record)

    def remove_finding(self, record) -> None:
        self._findings.remove(record)
        self._forget(record)

    def dedupe(self) -> None:
        seen: set[tuple] = set()
        kept = []
        dropped = 0
        for record in self._findings:
            asset = record.legacy_asset
            if asset is None:
                kept.append(record)
                continue
            key = (asset.algorithm.label, asset.location, asset.line, asset.surface)
            if key in seen:
                dropped += 1
                self._forget(record)
                continue
            seen.add(key)
            kept.append(record)
        self.duplicates += dropped
        self._findings = kept
