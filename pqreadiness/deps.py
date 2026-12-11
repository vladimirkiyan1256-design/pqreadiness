"""Version findings: a dependency version inside a CVE or advisory range.

The report already showed these in prose; SARIF and the CI gate need them as
findings with a rule id, a CVSS score and a file/line the code host can point at.

Two bases answer the question. NVD/CVE ranges (dataset or the offline snapshot)
cover C libraries; the OSV extract covers package ecosystems, where NVD has
almost nothing.
"""
from __future__ import annotations

import os
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

LEVELS = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}

GIT_ORIGIN_RE = re.compile(
    r"^git\+(?P<url>[^?#]+)(?:\?(?P<query>[^#]*))?(?:#(?P<sha>[0-9a-f]{7,40}))?$")
CARGO_VERSION_RE = re.compile(r'^\s*version\s*=\s*"([^"]+)"', re.MULTILINE)
# Full vendor of the zk workspaces is gigabytes; --verify-git-deps fetches one commit
# each, and only for crates that actually carry cryptography.
CRYPTO_CRATE_RE = re.compile(
    r"crypto|curve|bls|bn254|bn256|secp|ed25519|ecc|kzg|snark|zk|cuda|poseidon|keccak|sha|"
    r"aes|rsa|field|halo|groth|plonk|frost|cipher|hash|digest|signature", re.IGNORECASE)
MAX_VERIFIED_GIT_DEPS = 20


@dataclass(frozen=True)
class VersionFinding:
    ref_id: str
    dependency: str
    version: str
    ecosystem: str
    location: str
    line: int | None
    severity: str
    cvss: float | None
    kev: bool
    title: str
    url: str
    exact: bool = True
    fixed: str = ""
    source: str = ""
    scope: str = "runtime"

    @property
    def scope_label(self) -> str:
        return {"dev": "dev", "build": "build", "lock": "lock"}.get(self.scope, "")

    @property
    def level(self) -> str:
        return LEVELS.get(self.severity, "warning")

    @property
    def label(self) -> str:
        bound = "" if self.exact else "≥ "
        return f"{self.dependency} {bound}{self.version}"


@dataclass
class DependencyCheck:
    findings: list[VersionFinding] = field(default_factory=list)
    checked: bool = False
    source: str = "none"
    base: dict = field(default_factory=dict)


def collect(result, dataset=None, *, offline: bool = True,
            snapshot_path=None, verify_git: bool = False) -> DependencyCheck:
    """Every dependency whose version falls inside a stated range.

    With a dataset, C-library ranges come from it; without one, from the
    snapshot shipped in the package. Package ecosystems are matched against the
    shipped OSV extract. ``checked`` says whether a comparison actually
    happened, and ``base`` says which slice of which base it was.
    """
    from . import ecosystems, snapshot
    from .bankdata import BankDataset, match_versions

    dependencies = getattr(result, "dependencies", []) or []
    if not dependencies:
        return DependencyCheck(source="none")

    # A crate pinned to a git fork says nothing about the upstream version, so it is
    # never matched by version: it gets an explicit "source not verified" record.
    git_dependencies = [dep for dep in dependencies if getattr(dep, "origin", "")]
    dependencies = [dep for dep in dependencies if not getattr(dep, "origin", "")]

    budget = [MAX_VERIFIED_GIT_DEPS]

    def git_record(dep):
        # Fetch a commit only for a crate that carries crypto, and only up to the cap:
        # these workspaces pin dozens of git forks, most of them unrelated to crypto.
        wanted = (verify_git and bool(CRYPTO_CRATE_RE.search(dep.name)) and budget[0] > 0)
        if wanted:
            budget[0] -= 1
        return _git_finding(dep, verify=wanted)

    if not dependencies:
        # Nothing to match by version: do not load the advisory bases for it.
        return DependencyCheck(findings=[git_record(dep) for dep in git_dependencies],
                               checked=False, source="none")

    pairs: list[tuple] = []
    source = "none"
    checked = False
    if dataset:
        pairs = BankDataset.open(dataset).version_findings(dependencies)
        source, checked = "dataset", True
    elif offline and snapshot.available(snapshot_path):
        pairs = match_versions(snapshot.load(snapshot_path), dependencies)
        source, checked = "snapshot", True

    findings = [_finding(dep, ref) for dep, ref in pairs]

    base = ecosystems.describe() if offline else {}
    compares = [dep for dep in dependencies if ecosystems.available(dep.ecosystem)]
    if compares:
        checked = True
        source = "osv" if source == "none" else f"{source}+osv"
        findings += [_advisory_finding(dep, advisory)
                     for dep, advisory in ecosystems.findings(dependencies)]

    seen: set[tuple] = set()
    unique: list[VersionFinding] = []
    for finding in findings:
        key = (finding.ref_id, finding.dependency, finding.version, finding.location)
        if key in seen:
            continue
        seen.add(key)
        unique.append(finding)
    unique += [git_record(dep) for dep in git_dependencies]
    unique.sort(key=lambda item: (item.location, -(item.cvss or 0), item.ref_id))
    return DependencyCheck(findings=unique, checked=checked, source=source, base=base)


def describe_base(check: DependencyCheck | None) -> str:
    """Name the bases and their slice, so "no vulnerable versions" is readable.

    A zero against one shipped slice means "not in this base"; the label makes
    that explicit in the summary instead of leaving it ambiguous.
    """
    if check is None or not check.checked:
        return ""
    parts = []
    if check.source.startswith("dataset"):
        parts.append("датасет CVE")
    elif "snapshot" in check.source:
        from . import snapshot

        count = snapshot.describe().get("count", 0)
        parts.append(f"снимок CVE: {count} записей")
    if check.base:
        from . import ecosystems

        records = sum(meta.get("count", 0) for meta in check.base.values())
        parts.append(f"OSV, срез {ecosystems.slice_date() or 'без даты'}: "
                     f"{len(check.base)} экосистем, {records} записей")
    return "; ".join(parts)


def git_meta(origin: str) -> tuple[str, str]:
    """(repository url, pinned sha) from a Cargo.lock git source; ("", "") if unknown."""
    match = GIT_ORIGIN_RE.match(origin or "")
    if not match:
        return "", ""
    url = match.group("url")
    query = dict(part.split("=", 1) for part in (match.group("query") or "").split("&") if "=" in part)
    return url, match.group("sha") or query.get("rev", "")


def verify_git_origin(origin: str, crate: str = "", *, timeout: int = 120) -> tuple[str, str]:
    """Shallow-fetch the pinned commit and read the crate version from its Cargo.toml.

    Returns (sha, manifest version); ("", "") when the commit cannot be fetched (no
    network, private fork) so the caller keeps the "source not verified" status.
    A full `cargo vendor` of a workspace this size is gigabytes; one commit is not.
    """
    url, sha = git_meta(origin)
    if not url or not sha:
        return "", ""
    cache = Path(os.environ.get("PQREADINESS_GIT_CACHE",
                                Path.home() / ".cache" / "pqreadiness" / "git"))
    checkout = cache / sha[:12]
    try:
        if not (checkout / ".git").exists():
            checkout.mkdir(parents=True, exist_ok=True)
            run = {"capture_output": True, "text": True, "timeout": timeout}
            subprocess.run(["git", "init", "-q", str(checkout)], check=True, **run)
            subprocess.run(["git", "-C", str(checkout), "fetch", "-q", "--depth", "1",
                            url, sha], check=True, **run)
        for path in ("Cargo.toml", f"{crate}/Cargo.toml"):
            shown = subprocess.run(["git", "-C", str(checkout), "show", f"FETCH_HEAD:{path}"],
                                   capture_output=True, text=True, timeout=timeout)
            match = CARGO_VERSION_RE.search(shown.stdout or "") if shown.returncode == 0 else None
            if match:
                return sha, match.group(1)
    except (OSError, subprocess.SubprocessError):
        return "", ""
    return sha, ""


def _git_finding(dep, *, verify: bool = False) -> VersionFinding:
    url, sha = git_meta(dep.origin)
    short = sha[:12]
    title = f"источник не проверен: git-зависимость {url or dep.origin}"
    if short:
        title = f"источник не проверен: git-зависимость {url}@{short}"
    if verify:
        verified_sha, manifest_version = verify_git_origin(dep.origin, dep.name)
        if verified_sha:
            found = (f", в Cargo.toml версия {manifest_version}" if manifest_version
                     else ", версия в Cargo.toml не указана (workspace)")
            title = (f"источник проверен: {url}@{verified_sha[:12]}{found}; "
                     f"версия форка с базой уязвимостей не сверяется")
        else:
            title += " (загрузить коммит не удалось)"
    return VersionFinding(
        ref_id=f"git@{short}" if short else "git",
        dependency=dep.name,
        version=dep.version,
        ecosystem=dep.ecosystem,
        location=dep.location,
        line=dep.line,
        severity="info",
        cvss=None,
        kev=False,
        title=title,
        url=url,
        exact=True,
        source="git",
        scope=getattr(dep, "scope", "runtime"),
    )


def _finding(dep, ref) -> VersionFinding:
    return VersionFinding(
        ref_id=ref.id,
        dependency=dep.name,
        version=dep.version,
        ecosystem=dep.ecosystem,
        location=dep.location,
        line=dep.line,
        severity=ref.severity or "medium",
        cvss=ref.score,
        kev=ref.kev,
        title=ref.title,
        url=ref.url,
        exact=getattr(dep, "exact", True),
        source="cve",
        scope=getattr(dep, "scope", "runtime"),
    )


def _advisory_finding(dep, advisory) -> VersionFinding:
    return VersionFinding(
        ref_id=advisory.id,
        dependency=dep.name,
        version=dep.version,
        ecosystem=dep.ecosystem,
        location=dep.location,
        line=dep.line,
        severity=advisory.severity or "medium",
        cvss=advisory.cvss,
        kev=False,
        title=advisory.summary,
        url=advisory.url,
        exact=getattr(dep, "exact", True),
        fixed=advisory.fix_for(dep.version),
        source="osv",
        scope=getattr(dep, "scope", "runtime"),
    )
