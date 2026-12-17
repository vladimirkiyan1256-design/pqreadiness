"""The unified finding model (master specification §2.2).

``Finding`` is the internal contract every analyzer is adapted into: the asset
scanners, dependency advisories, verification records, the cross-module engine
(§7.3 paths, §7.4 state checks, §7.5 integration tests) and LLM hypotheses
that survived the verification engine.  Adapters live in this module and are
the only place that knows the shape of an analyzer's own record.

The contract keeps six things apart instead of deriving one from another:

* ``reachability`` — whether the call site can execute (reachability analysis);
* ``data_flow_status`` — whether a source-to-sink path was found (data-flow
  analysis);
* ``analysis_completeness`` — how much of the program the analysis covered;
* ``confidence`` — detector confidence, only ever stated by the analyzer;
* ``exploitability`` — reachability plus taint, never a verification result;
* ``verification_status`` — what executed evidence supports (§6.2).

None of these is inferred from the analyzer type alone: a missing value stays
``"unknown"`` (or ``"not_analyzed"`` for data-flow status), and
``data_flow.complete`` is true only when actual confirmed paths exist — a
reachable/unreachable verdict by itself does not prove that a data-flow
analysis ran or was complete.

Serialization is one-way (``to_dict`` produces the §2.2 record).  Deserializing
a record back into ``Finding`` is not implemented, so no roundtrip is claimed.
"""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import Any, Iterable, Mapping

from . import verify
from .context import category, risk_text
from .identity import finding_id
from .registry import BUG_KEYS

FIELDS = (
    "id", "rule_id", "title", "category", "algorithm", "surface", "language",
    "file", "line_start", "line_end", "evidence", "related_locations",
    "data_flow", "attack_preconditions", "impact", "severity", "exploitability",
    "confidence", "verification_status", "detection_method", "references",
    "remediation", "validation", "tests",
    "reachability", "data_flow_status", "analysis_completeness",
)

REACHABILITY_VALUES = ("reachable", "unreachable", "unknown")
DATA_FLOW_STATUSES = (
    "confirmed_path", "hypothetical_path", "unreachable_path",
    "no_path_found", "not_analyzed", "inconclusive", "unsupported",
)
COMPLETENESS_VALUES = ("complete", "partial", "unknown")
CONFIDENCE_VALUES = ("high", "medium", "low", "unknown")
EXPLOITABILITY_VALUES = ("likely", "possible", "unlikely", "unknown")

CONFIG_SURFACES = frozenset(
    {"config", "tls", "endpoint", "cloud", "certificate"})

LANGUAGES = {
    ".py": "python", ".pyi": "python",
    ".go": "go", ".rs": "rust",
    ".c": "c", ".h": "c", ".cc": "c++", ".cpp": "c++", ".cxx": "c++",
    ".hpp": "c++", ".hh": "c++", ".hxx": "c++",
    ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript",
    ".jsx": "javascript", ".ts": "typescript", ".tsx": "typescript",
    ".java": "java", ".kt": "kotlin", ".kts": "kotlin",
    ".cs": "csharp", ".scala": "scala", ".rb": "ruby", ".php": "php",
    ".sol": "solidity", ".swift": "swift", ".m": "objective-c",
    ".sh": "shell", ".sql": "sql", ".tf": "terraform",
}


def language_of(location: str) -> str:
    """Language of a finding, or "" for manifests and config files."""
    name = (location or "").rsplit("/", 1)[-1]
    suffix = ""
    if "." in name:
        suffix = "." + name.rsplit(".", 1)[-1].lower()
    return LANGUAGES.get(suffix, "")


def detection_method(asset) -> str:
    """How the finding was produced, named the way §2.2 expects it."""
    key = asset.algorithm.key
    surface = (asset.surface or "").lower()
    if key in BUG_KEYS:
        return "misuse"
    if surface in ("dependency", "sbom", "lock"):
        return "manifest"
    if language_of(asset.location) == "python":
        return "ast"
    if language_of(asset.location):
        return "pattern"
    if surface in CONFIG_SURFACES:
        return "config"
    return "pattern"


def _checked(value: Any, allowed: tuple[str, ...], default: str, field_name: str) -> str:
    raw = "" if value is None else str(value).strip().lower()
    if not raw:
        return default
    if raw not in allowed:
        raise ValueError(f"invalid {field_name}: {value!r}; expected one of {allowed}")
    return raw


def _reachability(asset) -> str:
    return _checked(getattr(asset, "reachability", ""), REACHABILITY_VALUES,
                    "unknown", "reachability")


def _data_flow_status(paths: list[dict]) -> str:
    if not paths:
        return "not_analyzed"
    statuses = {(item.get("status") or "").lower() for item in paths}
    if "confirmed" in statuses:
        return "confirmed_path"
    if "hypothetical" in statuses:
        return "hypothetical_path"
    if statuses and statuses <= {"unreachable"}:
        return "unreachable_path"
    return "inconclusive"


def _exploitability(asset, reach: str, *, override: Any = None) -> str:
    if override:
        return _checked(override, EXPLOITABILITY_VALUES, "unknown", "exploitability")
    stated = getattr(asset, "exploitability", "")
    if stated:
        return _checked(stated, EXPLOITABILITY_VALUES, "unknown", "exploitability")
    if reach == "reachable" and asset.tainted:
        return "likely"
    if reach == "reachable":
        return "possible"
    if reach == "unreachable":
        return "unlikely"
    return "unknown"


def exploitability(asset) -> str:
    """How realistic exploitation is, from reachability plus taint only."""
    return _exploitability(asset, _reachability(asset))


@dataclass(frozen=True)
class Location:
    """One site of a finding or of a data-flow path."""
    file: str = ""
    line: int | None = None
    function: str = ""
    channel: str = ""
    role: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "file": self.file,
            "line": self.line,
            "function": self.function,
            "channel": self.channel,
            "role": self.role,
        }


@dataclass(frozen=True)
class DataFlow:
    """Data-flow facts of the call site (kept as a nested structure)."""
    tainted: bool = False
    entry: str = ""
    targets: tuple[str, ...] = ()
    reachability: str = "unknown"
    unknown_reason: str = ""
    paths: tuple[dict[str, Any], ...] = ()
    complete: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "tainted": bool(self.tainted),
            "entry": self.entry,
            "targets": list(self.targets),
            "reachability": self.reachability,
            "unknown_reason": self.unknown_reason,
            "paths": [dict(item) for item in self.paths],
            "complete": bool(self.complete),
        }


def _related_locations(paths: Iterable[Mapping[str, Any]]) -> list[Location]:
    found: list[Location] = []
    for path in paths:
        for step in path.get("steps", ()):
            location = Location(
                file=str(step.get("file", "")),
                line=step.get("line"),
                function=str(step.get("function", "")),
                channel=str(step.get("channel", "")),
                role="sink" if step.get("channel") == "sink" else "flow",
            )
            if location not in found:
                found.append(location)
    return found


def _data_flow(asset, reach: str, paths: list[dict]) -> DataFlow:
    # Complete only when actual confirmed paths exist.  A reachable/unreachable
    # verdict says whether the call runs; it does not prove that a data-flow
    # analysis traversed the program.
    complete = bool(paths and all(
        (item.get("status") or "").lower() == "confirmed" for item in paths))
    return DataFlow(
        tainted=bool(getattr(asset, "tainted", False)),
        entry=getattr(asset, "reach_entry", "") or "",
        targets=tuple(getattr(asset, "reach_targets", ()) or ()),
        reachability=reach,
        unknown_reason=getattr(asset, "reach_unknown_reason", "") or "",
        paths=tuple(dict(item) for item in paths),
        complete=complete,
    )


@dataclass
class Finding:
    """The internal finding contract of the master specification §2.2."""
    id: str
    rule_id: str
    title: str
    category: str
    algorithm: str
    surface: str
    language: str
    file: str
    line_start: int | None
    line_end: int | None
    evidence: str
    related_locations: list[Location]
    data_flow: DataFlow
    attack_preconditions: list[str]
    impact: str
    severity: str
    exploitability: str
    confidence: str
    verification_status: str
    detection_method: str
    references: list[dict[str, Any]]
    remediation: str
    validation: str
    tests: list[dict[str, Any]]
    reachability: str
    data_flow_status: str
    analysis_completeness: str
    # The legacy asset a record was adapted from; not part of the contract
    # and never serialized.
    legacy_asset: Any = field(default=None, compare=False, repr=False, init=False)

    def __post_init__(self) -> None:
        _checked(self.reachability, REACHABILITY_VALUES, "unknown", "reachability")
        _checked(self.data_flow_status, DATA_FLOW_STATUSES, "not_analyzed",
                 "data_flow_status")
        _checked(self.analysis_completeness, COMPLETENESS_VALUES, "unknown",
                 "analysis_completeness")
        _checked(self.confidence, CONFIDENCE_VALUES, "unknown", "confidence")
        _checked(self.exploitability, EXPLOITABILITY_VALUES, "unknown",
                 "exploitability")
        if not isinstance(self.data_flow, DataFlow):
            raise TypeError("data_flow must be a DataFlow")
        if not all(isinstance(item, Location) for item in self.related_locations):
            raise TypeError("related_locations must hold Location records")

    def to_dict(self) -> dict[str, Any]:
        """The §2.2 record in documented field order (one-way serialization)."""
        return {
            "id": self.id,
            "rule_id": self.rule_id,
            "title": self.title,
            "category": self.category,
            "algorithm": self.algorithm,
            "surface": self.surface,
            "language": self.language,
            "file": self.file,
            "line_start": self.line_start,
            "line_end": self.line_end,
            "evidence": self.evidence,
            "related_locations": [item.to_dict() for item in self.related_locations],
            "data_flow": self.data_flow.to_dict(),
            "attack_preconditions": list(self.attack_preconditions),
            "impact": self.impact,
            "severity": self.severity,
            "exploitability": self.exploitability,
            "confidence": self.confidence,
            "verification_status": self.verification_status,
            "detection_method": self.detection_method,
            "references": [dict(item) for item in self.references],
            "remediation": self.remediation,
            "validation": self.validation,
            "tests": [dict(item) for item in self.tests],
            "reachability": self.reachability,
            "data_flow_status": self.data_flow_status,
            "analysis_completeness": self.analysis_completeness,
        }

    def refresh_from_crypto_asset(self, asset) -> "Finding":
        """Re-read contract fields after a legacy stage mutated the asset."""
        fresh = from_crypto_asset(asset)
        for name in FIELDS:
            setattr(self, name, getattr(fresh, name))
        self.legacy_asset = asset
        return self


def from_crypto_asset(asset, *, confidence: Any = None,
                      analysis_completeness: Any = None,
                      exploitability: Any = None,
                      verification: Iterable[Mapping[str, Any]] | None = None
                      ) -> Finding:
    """Adapter for the legacy ``CryptoAsset`` records of the detectors."""
    info = asset.algorithm
    method = detection_method(asset)
    line = asset.line
    paths = [dict(item) for item in (getattr(asset, "data_flow_paths", ()) or ())]
    reach = _reachability(asset)
    flow_status = _data_flow_status(paths)
    conf_source = confidence if confidence not in (None, "") else \
        getattr(asset, "confidence", "")
    complete_source = analysis_completeness if analysis_completeness not in (None, "") \
        else getattr(asset, "analysis_completeness", "")
    records = list(verification) if verification is not None else \
        list(getattr(asset, "validation", ()) or ())
    problem = "implementation_bug" if info.key in BUG_KEYS else category(asset)
    record = Finding(
        id=asset.id,
        rule_id=info.key,
        title=info.label,
        category=problem,
        algorithm=info.label,
        surface=asset.surface,
        language=language_of(asset.location),
        file=asset.location,
        line_start=line,
        line_end=line,
        evidence=asset.evidence,
        related_locations=_related_locations(paths),
        data_flow=_data_flow(asset, reach, paths),
        attack_preconditions=[],
        impact=risk_text(asset),
        severity=info.severity,
        exploitability=_exploitability(asset, reach, override=exploitability),
        confidence=_checked(conf_source, CONFIDENCE_VALUES, "unknown", "confidence"),
        verification_status=verify.status(records),
        detection_method=method,
        references=[],
        remediation=info.replacement,
        validation="",
        tests=[dict(item) for item in records if isinstance(item, Mapping)],
        reachability=reach,
        data_flow_status=flow_status,
        analysis_completeness=_checked(complete_source, COMPLETENESS_VALUES,
                                       "unknown", "analysis_completeness"),
    )
    record.legacy_asset = asset
    return record


def from_dependency(finding, *, confidence: Any = None,
                    analysis_completeness: Any = None) -> Finding:
    """Adapter for ``deps.VersionFinding`` (a version inside an advisory range)."""
    location = finding.location or finding.dependency
    exact = bool(getattr(finding, "exact", True))
    conf = confidence if confidence not in (None, "") else ("medium" if exact else "low")
    complete = analysis_completeness if analysis_completeness not in (None, "") \
        else "unknown"
    references = []
    if finding.url:
        references.append({"title": finding.ref_id, "url": finding.url})
    remediation = f"Upgrade {finding.dependency} to {finding.fixed}" \
        if finding.fixed else ""
    return Finding(
        id=finding_id(
            surface="dependency",
            location=location,
            algorithm=finding.ref_id,
            parameter=f"{finding.dependency}@{finding.version}",
        ),
        rule_id=finding.ref_id,
        title=finding.title,
        category="supply_chain",
        algorithm="",
        surface="dependency",
        language="",
        file=location,
        line_start=finding.line,
        line_end=finding.line,
        evidence=finding.label,
        related_locations=[],
        data_flow=DataFlow(),
        attack_preconditions=[],
        impact=finding.title,
        severity=finding.severity or "info",
        exploitability="likely" if getattr(finding, "kev", False) else "unknown",
        confidence=_checked(conf, CONFIDENCE_VALUES, "unknown", "confidence"),
        verification_status=verify.status(()),
        detection_method="manifest",
        references=references,
        remediation=remediation,
        validation="",
        tests=[],
        reachability="unknown",
        data_flow_status="not_analyzed",
        analysis_completeness=_checked(complete, COMPLETENESS_VALUES,
                                       "unknown", "analysis_completeness"),
    )


def apply_verification(finding: Finding,
                       validation: Iterable[Mapping[str, Any]]) -> Finding:
    """Adapter for the verification engine: only status and tests change."""
    records = [dict(item) for item in validation if isinstance(item, Mapping)]
    return replace(finding, verification_status=verify.status(records),
                   tests=records)


def from_verification(finding: Finding,
                      validation: Iterable[Mapping[str, Any]]) -> Finding:
    """The verification adapter under its explicit name."""
    return apply_verification(finding, validation)


def from_xmodule(path: Mapping[str, Any], *, id: str = "",
                 rule_id: str = "xmodule-data-flow",
                 title: str = "Cross-module data flow",
                 category: str = "implementation_bug",
                 algorithm: str = "", severity: str = "info",
                 confidence: Any = None,
                 analysis_completeness: Any = None,
                 validation: Iterable[Mapping[str, Any]] = (),
                 detection_method_name: str = "xmodule") -> Finding:
    """Adapter for one §7.3 path record produced by ``xmodule.flow.record``."""
    paths = [dict(path)]
    sink = path.get("sink") or {}
    status = (path.get("status") or "").lower()
    if status == "confirmed":
        flow_status = "confirmed_path"
    elif status == "hypothetical":
        flow_status = "hypothetical_path"
    elif status == "unreachable":
        flow_status = "unreachable_path"
    elif status == "unsupported":
        flow_status = "unsupported"
    else:
        flow_status = "inconclusive"
    reach = "unreachable" if status == "unreachable" else "unknown"
    # Based on what the path record itself shows: one confirmed static path
    # is partial coverage, anything else is unknown.
    complete = analysis_completeness if analysis_completeness not in (None, "") \
        else ("partial" if status == "confirmed" else "unknown")
    if confidence in (None, ""):
        conf = {"confirmed": "medium", "hypothetical": "low"}.get(status, "unknown")
    else:
        conf = confidence
    material = str(path.get("material", ""))
    location = str(sink.get("file", ""))
    evidence = str(path.get("reason", "") or material)
    line = sink.get("line")
    record_id = id or finding_id(
        surface="xmodule", location=location, algorithm=rule_id,
        parameter=material, evidence=evidence,
    )
    records = [dict(item) for item in validation if isinstance(item, Mapping)]
    return Finding(
        id=record_id,
        rule_id=rule_id,
        title=title,
        category=category,
        algorithm=algorithm,
        surface="source",
        language=language_of(location),
        file=location,
        line_start=line,
        line_end=line,
        evidence=evidence,
        related_locations=_related_locations(paths),
        data_flow=DataFlow(
            tainted=False, entry=str((path.get("source") or {}).get("function", "")),
            targets=(), reachability=reach, unknown_reason=str(path.get("reason", "")),
            paths=tuple(paths), complete=bool(status == "confirmed"),
        ),
        attack_preconditions=[],
        impact="",
        severity=severity,
        exploitability="unknown",
        confidence=_checked(conf, CONFIDENCE_VALUES, "unknown", "confidence"),
        verification_status=verify.status(records),
        detection_method=detection_method_name,
        references=[],
        remediation="",
        validation="",
        tests=records,
        reachability=reach,
        data_flow_status=flow_status,
        analysis_completeness=_checked(complete, COMPLETENESS_VALUES,
                                       "unknown", "analysis_completeness"),
    )


def from_hypothesis(hypothesis, *, validation: Iterable[Mapping[str, Any]] | None = None,
                    id: str = "", confidence: Any = None,
                    analysis_completeness: Any = None,
                    severity: str = "info") -> Finding:
    """Adapter for an LLM discovery hypothesis.

    A hypothesis enters the finding contract only with verification evidence
    from the verification engine: without records, with only ``not-run``
    records, or with a refutation it raises ``ValueError``.  The hypothesis
    status itself is never promoted to ``confirmed`` here.
    """
    records = [dict(item) for item in (validation or ()) if isinstance(item, Mapping)]
    status = verify.status(records)
    if not records or status in (verify.NOT_VERIFIED, verify.REJECTED):
        raise ValueError(
            "an LLM hypothesis becomes a finding only after verification "
            f"evidence supports it (got {status})")
    locations = list(getattr(hypothesis, "affected_locations", ()) or ())
    first = locations[0] if locations else {}
    related = [Location(
        file=str(item.get("file", "")), line=item.get("line"),
        function="", channel="", role="location",
    ) for item in locations[1:]]
    evidence_items = list(getattr(hypothesis, "evidence", ()) or ())
    snippet = str(evidence_items[0].get("snippet", "")) if evidence_items else ""
    location = str(first.get("file", ""))
    line = first.get("line")
    hyp_id = str(getattr(hypothesis, "hypothesis_id", "") or "")
    record_id = id or finding_id(
        surface="llm", location=location, algorithm=hyp_id,
        parameter=str(getattr(hypothesis, "vulnerability_class", "")),
        evidence=snippet,
    )
    references = [dict(item) for item in
                  (getattr(hypothesis, "recommended_references", ()) or ())]
    return Finding(
        id=record_id,
        rule_id=hyp_id,
        title=str(getattr(hypothesis, "title", "")),
        category=str(getattr(hypothesis, "vulnerability_class", "")),
        algorithm="",
        surface="source",
        language=language_of(location),
        file=location,
        line_start=line,
        line_end=line,
        evidence=snippet,
        related_locations=related,
        data_flow=DataFlow(),
        attack_preconditions=[str(item) for item in
                              (getattr(hypothesis, "attack_preconditions", ()) or ())],
        impact=str(getattr(hypothesis, "potential_impact", "")),
        severity=severity,
        exploitability="unknown",
        confidence=_checked(confidence, CONFIDENCE_VALUES, "unknown", "confidence"),
        verification_status=status,
        detection_method="llm",
        references=references,
        remediation="",
        validation="",
        tests=records,
        reachability="unknown",
        data_flow_status="not_analyzed",
        analysis_completeness=_checked(analysis_completeness, COMPLETENESS_VALUES,
                                       "unknown", "analysis_completeness"),
    )


def from_semantic(rule_id: str, *, title: str, category: str,
                  surface: str = "source", location: str = "",
                  line: int | None = None, function: str = "",
                  evidence: str = "", message: str = "",
                  severity: str = "info", confidence: Any = None,
                  analysis_completeness: Any = None,
                  reachability: str = "unknown",
                  data_flow: DataFlow | None = None,
                  data_flow_status: str = "not_analyzed",
                  exploitability: Any = None,
                  detection_method_name: str = "ast",
                  remediation: str = "",
                  impact: str = "",
                  steps: Iterable[Mapping[str, Any]] = (),
                  legacy: bool = True) -> Finding:
    """Adapter for the §4 semantic analyzers (call graph, taint, state).

    The analyzer states what it proved and what it did not; nothing here is
    derived from the analyzer's type.  With ``legacy=True`` a linked
    ``CryptoAsset`` view is attached so the record flows through the existing
    reports without changing their shape.
    """
    flow = data_flow if data_flow is not None else DataFlow()
    step_list = [dict(item) for item in steps]
    related = _related_locations(({"steps": step_list},)) if step_list else []
    record_id = finding_id(
        surface="semantic", location=location, algorithm=rule_id,
        parameter=function or "", evidence=evidence or message)
    record = Finding(
        id=record_id,
        rule_id=rule_id,
        title=title,
        category=category,
        algorithm=title,
        surface=surface,
        language=language_of(location),
        file=location,
        line_start=line,
        line_end=line,
        evidence=evidence or message,
        related_locations=related,
        data_flow=flow,
        attack_preconditions=[],
        impact=impact,
        severity=severity,
        exploitability=_checked(
            exploitability if exploitability not in (None, "") else "unknown",
            EXPLOITABILITY_VALUES, "unknown", "exploitability"),
        confidence=_checked(confidence, CONFIDENCE_VALUES, "unknown", "confidence"),
        verification_status=verify.status(()),
        detection_method=detection_method_name,
        references=[],
        remediation=remediation,
        validation="",
        tests=[],
        reachability=_checked(reachability, REACHABILITY_VALUES, "unknown",
                              "reachability"),
        data_flow_status=_checked(data_flow_status, DATA_FLOW_STATUSES,
                                  "not_analyzed", "data_flow_status"),
        analysis_completeness=_checked(analysis_completeness, COMPLETENESS_VALUES,
                                       "unknown", "analysis_completeness"),
    )
    if legacy:
        from .models import AlgorithmInfo, CryptoAsset

        primitive = "configuration" if category == "configuration_risk" else "misuse"
        info = AlgorithmInfo(
            key=rule_id, label=title, family="semantic", primitive=primitive,
            severity=severity, replacement=remediation,
            note=impact or message)
        asset = CryptoAsset(
            algorithm=info, surface=surface, location=location, line=line,
            evidence=record.evidence, reachability=record.reachability,
            tainted=bool(flow.tainted), reach_entry=flow.entry,
            reach_targets=list(flow.targets), data_flow_paths=list(flow.paths),
            reach_unknown_reason=flow.unknown_reason,
            confidence=record.confidence,
            analysis_completeness=record.analysis_completeness,
            exploitability=record.exploitability,
        )
        record.refresh_from_crypto_asset(asset)
        record.legacy_asset = asset
    return record


def _relative(name: str, root: str) -> str:
    if not root:
        return name
    from pathlib import Path

    try:
        return str(Path(name).resolve().relative_to(Path(root).resolve()))
    except (ValueError, OSError):
        return Path(name).name


def from_taint_path(path, *, root: str = "",
                    title: str = "Untrusted input reaches a cryptographic sink",
                    **kwargs: Any) -> Finding:
    """Adapter for one ``detect.py_taint.TaintPath``."""
    steps = [{
        "file": _relative(step.file, root), "line": step.line,
        "function": step.function, "channel": step.channel,
        "name": step.name, "status": step.status,
    } for step in path.steps]
    status = "confirmed" if all(step["status"] == "confirmed" for step in steps) \
        else "hypothetical"
    flow = DataFlow(
        tainted=True,
        entry=path.source.function,
        targets=(path.sink.name,),
        reachability="unknown",
        unknown_reason="" if status == "confirmed"
        else "inferred through an unresolved call or an unknown receiver",
        paths=({"status": status, "steps": steps,
                "source": {"file": steps[0]["file"], "line": path.source.line,
                           "function": path.source.function},
                "sink": {"file": steps[-1]["file"], "line": path.sink.line,
                         "function": path.sink.function},
                "reason": path.category},),
        complete=status == "confirmed",
    )
    return from_semantic(
        "taint-flow",
        title=title,
        category=path.category,
        location=steps[-1]["file"],
        line=path.sink.line,
        function=path.sink.function,
        evidence=f"{path.source.function} -> {path.sink.function}: {path.sink.name}",
        message=f"поток данных ({path.category}) от {path.source.function} "
                f"достигает криптографического стока {path.sink.name}",
        data_flow=flow,
        data_flow_status="confirmed_path" if status == "confirmed"
        else "hypothetical_path",
        confidence="medium" if status == "confirmed" else "low",
        analysis_completeness="partial",
        steps=steps,
        **kwargs)


_STATE_TITLES = {
    "nonce-counter-restart": "Nonce counter restarts from a fixed value",
    "rng-reseeded-deterministic": "RNG reseeded with a deterministic constant",
    "cipher-context-reinitialized": "Cipher context reinitialized, losing state",
    "verification-state-overwritten": "Verification result overwritten before use",
    "key-lifecycle-static-secret": "Secret key material is a hardcoded literal",
    "key-lifecycle-overwritten": "Generated key overwritten before use",
    "tls-verification-disabled": "TLS certificate or hostname verification disabled",
    "tls-weak-protocol-configured": "Weak TLS/SSL protocol configured",
    "session-state-cookie-insecure": "Session cookie security flag disabled",
}
_STATE_SEVERITY = {
    "nonce-counter-restart": "medium",
    "verification-state-overwritten": "medium",
    "rng-reseeded-deterministic": "low",
    "cipher-context-reinitialized": "low",
    "key-lifecycle-static-secret": "high",
    "key-lifecycle-overwritten": "medium",
    "tls-verification-disabled": "high",
    "tls-weak-protocol-configured": "medium",
    "session-state-cookie-insecure": "medium",
}


_STATE_CATEGORIES = {
    "tls-verification-disabled": "configuration_risk",
    "tls-weak-protocol-configured": "configuration_risk",
    "session-state-cookie-insecure": "configuration_risk",
}
_STATE_REMEDIATION = {
    "tls-weak-protocol-configured": (
        "Разрешить только TLS 1.2 и TLS 1.3: задать минимальную версию "
        "ssl.TLSVersion.TLSv1_2 в SSLContext и отключить SSLv3/TLS 1.0/1.1."),
    "tls-verification-disabled": (
        "Не отключать проверку сертификата и имени хоста; использовать "
        "ssl.create_default_context() с системным хранилищем доверия."),
}


def from_state(finding, *, root: str = "") -> Finding:
    """Adapter for one ``detect.py_state.StateFinding``."""
    return from_semantic(
        finding.rule,
        title=_STATE_TITLES.get(finding.rule, finding.rule),
        category=_STATE_CATEGORIES.get(finding.rule, "implementation_bug"),
        location=_relative(finding.file, root),
        line=finding.line,
        function=finding.function or "",
        evidence=finding.message,
        message=finding.message,
        severity=_STATE_SEVERITY.get(finding.rule, "low"),
        remediation=_STATE_REMEDIATION.get(finding.rule, ""),
        confidence="medium" if finding.certainty == "confirmed" else "low",
        analysis_completeness="partial",
    )


def finding(asset) -> dict[str, Any]:
    """One asset as a §2.2 record, in the documented field order."""
    return from_crypto_asset(asset).to_dict()
