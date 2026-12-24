"""Policy as code: ``.pqreadiness.yaml``.

One file carries what a team decides instead of remembers: the profile, the
grade thresholds that fail CI, extra exclusions, suppressions with a reason and
an expiry date, and project-specific rules.  The file is read with
``yaml.safe_load`` (no custom tags, no object construction) and validated
strictly: an unknown key, a suppression without a reason, an expired
suppression or a pattern that does not compile is reported instead of being
silently ignored.

An expired suppression is *not* applied: the finding comes back, which is the
point of an expiry date.  A suppression without a reason is kept in the file
but counted as incomplete and not applied either.
"""
from __future__ import annotations

import datetime
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from .rulepack import canonical_hash

POLICY_VERSION = 1
SEVERITIES = ("info", "low", "medium", "high", "critical")
GRADES = ("A", "B", "C", "D", "F")
FILENAMES = (".pqreadiness.yaml", ".pqreadiness.yml", ".pqreadiness.json")

TOP_KEYS = {
    "version", "profile", "fail_on", "fail_on_pq", "fail_on_new", "exclude",
    "suppressions", "rules", "analyzers", "languages", "library_profiles",
    "llm", "verification", "research", "confidence",
}
ANALYZERS = ("static", "semantic", "deep", "llm", "verification", "research")
LLM_KEYS = {"provider", "mode", "model", "endpoint", "max_tokens", "max_cost_usd",
            "timeout", "retries", "allow_external"}
VERIFICATION_KEYS = {"policy", "test_assisted"}
RESEARCH_KEYS = {"db", "corpus_version", "rule_pack_version"}
CONFIDENCE_KEYS = {"low", "medium", "high"}
SUPPRESSION_KEYS = {"id", "fingerprint", "rule", "path", "reason", "expires"}
RULE_KEYS = {"id", "algorithm", "pattern", "languages", "reason"}
SECRET_KEYS = {"token", "password", "secret", "api_key", "apikey", "private_key",
               "passphrase", "credentials", "auth"}


class PolicyError(ValueError):
    """The configuration is invalid; the message names every problem found."""


@dataclass(frozen=True)
class Suppression:
    id: str = ""
    fingerprint: str = ""
    rule: str = ""
    path: str = ""
    reason: str = ""
    expires: str = ""
    active: bool = True
    note: str = ""

    def matches(self, asset) -> bool:
        from .identity import finding_id
        from .waivers import fingerprint

        if self.id and asset.id == self.id:
            return True
        if self.fingerprint and fingerprint(asset) == self.fingerprint:
            return True
        if not (self.rule and self.path):
            return False
        if asset.algorithm.key != self.rule.lower():
            return False
        return _under(asset.location, self.path)

    def to_json(self) -> dict:
        out = {"reason": self.reason, "expires": self.expires, "active": self.active}
        for key in ("id", "fingerprint", "rule", "path"):
            if getattr(self, key):
                out[key] = getattr(self, key)
        if self.note:
            out["note"] = self.note
        return out


@dataclass(frozen=True)
class ProjectRule:
    """A project-specific detector: a regex that names an algorithm it knows."""

    algorithm: str
    pattern: Any  # compiled re.Pattern
    languages: frozenset[str] = frozenset()
    reason: str = ""

    def to_json(self) -> dict:
        return {
            "algorithm": self.algorithm,
            "pattern": self.pattern.pattern,
            "languages": sorted(self.languages),
            "reason": self.reason,
        }


@dataclass
class Policy:
    path: str = ""
    version: int = POLICY_VERSION
    profile: str = ""
    fail_on: str = ""
    fail_on_pq: str = ""
    fail_on_new: str = ""
    exclude: list[str] = field(default_factory=list)
    suppressions: list[Suppression] = field(default_factory=list)
    rules: list[ProjectRule] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    source_hash: str = ""
    settings: dict = field(default_factory=dict)

    @property
    def active(self) -> list[Suppression]:
        return [item for item in self.suppressions if item.active]

    def to_json(self) -> dict:
        return {
            "path": self.path,
            "hash": self.source_hash,
            "version": self.version,
            "profile": self.profile,
            "fail_on": self.fail_on,
            "fail_on_pq": self.fail_on_pq,
            "fail_on_new": self.fail_on_new,
            "exclude": list(self.exclude),
            "suppressions": {
                "total": len(self.suppressions),
                "active": len(self.active),
                "expired": sum(1 for item in self.suppressions
                               if item.expires and not item.active),
                "incomplete": sum(1 for item in self.suppressions if item.note
                                  and not item.active and not item.expires),
                "entries": [item.to_json() for item in self.suppressions],
            },
            "rules": [rule.to_json() for rule in self.rules],
            "warnings": list(self.warnings),
        }

    def suppress(self, result) -> int:
        """Drop suppressed assets from the result; expired ones stay."""
        active = self.active
        if not active:
            return 0
        from .waivers import fingerprint

        kept = []
        removed = 0
        for asset in result.assets:
            match = next((item for item in active if item.matches(asset)), None)
            if match is None:
                kept.append(asset)
                continue
            removed += 1
            mark = fingerprint(asset)
            result.suppressed_fingerprints.append(mark)
            result.suppression_records.append({
                "fingerprint": mark,
                "source": "policy",
                "reason": match.reason,
                "rule": match.rule,
                "asset_id": getattr(asset, "id", ""),
                "reachability": getattr(asset, "reachability", "") or "",
            })
        result.assets = kept
        result.suppressed += removed
        return removed


def discover(root: str | Path) -> Path | None:
    """The policy file for a scan target, if one sits at its top level."""
    base = Path(root)
    if not base.is_dir():
        base = base.parent
    for name in FILENAMES:
        candidate = base / name
        if candidate.is_file():
            return candidate
    return None


def _secret_problem(value: Any, path: str = "") -> str:
    if isinstance(value, dict):
        for key, item in value.items():
            name = str(key).lower()
            if name in SECRET_KEYS:
                return f"{path}{key}: secrets must not be stored in the policy file"
            found = _secret_problem(item, f"{path}{key}.")
            if found:
                return found
    elif isinstance(value, list):
        for index, item in enumerate(value):
            found = _secret_problem(item, f"{path}[{index}].")
            if found:
                return found
    elif isinstance(value, str) and "-----BEGIN" in value and "PRIVATE KEY" in value:
        return f"{path.rstrip('.')}: a private key must not be stored in the policy file"
    return ""


def _under(location: str, path: str) -> bool:
    """Is ``location`` inside the directory ``path``?  ``src`` is not ``src-legacy``."""
    location = _normalise(location)
    path = _normalise(path)
    if path in ("", "."):
        return True
    return location == path or location.startswith(path + "/")


def _normalise(text: str) -> str:
    text = text.replace("\\", "/").strip()
    while text.startswith("./"):
        text = text[2:]
    return text.strip("/")


def _date(value: Any, where: str, errors: list[str]) -> str:
    if value in (None, ""):
        return ""
    if isinstance(value, (datetime.date, datetime.datetime)):
        return value.strftime("%Y-%m-%d")
    text = str(value).strip()
    try:
        return datetime.date.fromisoformat(text).isoformat()
    except ValueError:
        errors.append(f"{where}: expires must be an ISO date (YYYY-MM-DD), got {text!r}")
        return ""


def _suppression(item: Any, index: int, today: datetime.date, errors: list[str],
                 warnings: list[str]) -> Suppression:
    where = f"suppressions[{index}]"
    if not isinstance(item, dict):
        errors.append(f"{where}: must be a mapping")
        return Suppression(active=False, note="invalid")
    unknown = set(item) - SUPPRESSION_KEYS
    if unknown:
        errors.append(f"{where}: unknown keys {', '.join(sorted(unknown))}")
    target = {key: str(item.get(key) or "").strip()
              for key in ("id", "fingerprint", "rule", "path")}
    if not any(target.values()):
        errors.append(f"{where}: needs an id, a fingerprint, or rule+path")
        return Suppression(active=False, note="invalid")
    if bool(target["rule"]) != bool(target["path"]):
        missing = "path" if target["rule"] else "rule"
        present = "rule" if target["rule"] else "path"
        errors.append(f"{where}: {present} without {missing} would suppress every "
                      f"{present}; rule and path are required together")
        return Suppression(active=False, note="invalid")
    reason = str(item.get("reason") or "").strip()
    expires = _date(item.get("expires"), where, errors)
    note = ""
    if not reason:
        note = "no reason given: suppression is incomplete and not applied"
        warnings.append(f"{where}: {note}")
    elif expires and expires < today.isoformat():
        note = f"suppression expired on {expires}; finding is active again"
        warnings.append(f"{where}: {note}")
    elif not expires:
        warnings.append(f"{where}: no expiry date; a suppression without one never expires")
    return Suppression(
        id=target["id"], fingerprint=target["fingerprint"],
        rule=target["rule"].lower(), path=target["path"],
        reason=reason, expires=expires, active=not note, note=note,
    )


def _rule(item: Any, index: int, errors: list[str]) -> ProjectRule | None:
    import re

    from . import registry

    where = f"rules[{index}]"
    if not isinstance(item, dict):
        errors.append(f"{where}: must be a mapping")
        return None
    unknown = set(item) - RULE_KEYS
    if unknown:
        errors.append(f"{where}: unknown keys {', '.join(sorted(unknown))}")
    algorithm = str(item.get("algorithm") or "").strip()
    if not algorithm:
        errors.append(f"{where}: algorithm is required")
        return None
    known = registry.lookup(algorithm) or registry.lookup(algorithm.lower())
    if known is None:
        errors.append(f"{where}: unknown algorithm {algorithm!r}")
        return None
    raw = item.get("pattern")
    if not raw:
        errors.append(f"{where}: pattern is required")
        return None
    try:
        compiled = re.compile(str(raw))
    except re.error as exc:
        errors.append(f"{where}: pattern does not compile ({exc})")
        return None
    languages = item.get("languages") or ()
    if not isinstance(languages, (list, tuple)):
        errors.append(f"{where}: languages must be a list")
        languages = ()
    return ProjectRule(algorithm=known.key, pattern=compiled,
                       languages=frozenset(str(lang).lower() for lang in languages),
                       reason=str(item.get("reason") or "").strip())


def load_policy(path: str | Path, *, today: datetime.date | None = None) -> Policy:
    import json

    import yaml

    target = Path(path)
    try:
        text = target.read_text(encoding="utf-8")
    except OSError as exc:
        raise PolicyError(f"{target}: cannot read policy ({exc})") from exc
    try:
        if target.suffix.lower() == ".json":
            payload = json.loads(text)
        else:
            payload = yaml.safe_load(text)
    except (yaml.YAMLError, ValueError) as exc:
        raise PolicyError(f"{target}: invalid policy syntax ({exc})") from exc

    errors: list[str] = []
    warnings: list[str] = []
    today = today or datetime.date.today()

    secret = _secret_problem(payload)
    if secret:
        errors.append(secret)
    if payload is None:
        payload = {}
    if not isinstance(payload, dict):
        raise PolicyError(f"{target}: the policy must be a mapping, got {type(payload).__name__}")
    unknown = set(payload) - TOP_KEYS
    if unknown:
        errors.append(f"unknown keys: {', '.join(sorted(unknown))}")

    version = payload.get("version", POLICY_VERSION)
    if version != POLICY_VERSION:
        errors.append(f"version: unsupported policy version {version!r}")

    from . import profiles

    profile = str(payload.get("profile") or "").strip()
    if profile and profile not in profiles.keys():
        errors.append(f"profile: unknown profile {profile!r}; "
                      f"available: {', '.join(sorted(profiles.keys()))}")

    thresholds: dict[str, str] = {}
    for key, allowed in (("fail_on", GRADES), ("fail_on_pq", GRADES)):
        value = payload.get(key)
        if value in (None, ""):
            continue
        text_value = str(value).strip().upper()
        if text_value not in allowed:
            errors.append(f"{key}: {value!r} is not one of {', '.join(allowed)}")
            continue
        thresholds[key] = text_value

    fail_on_new = str(payload.get("fail_on_new") or "").strip().lower()
    if fail_on_new and fail_on_new not in ("none", "critical", "high", "medium", "low"):
        errors.append(f"fail_on_new: {fail_on_new!r} is not one of none, critical, high, medium, low")
        fail_on_new = ""

    exclude: list[str] = []
    raw_exclude = payload.get("exclude") or []
    if not isinstance(raw_exclude, list):
        errors.append("exclude: must be a list of glob patterns")
    else:
        for index, item in enumerate(raw_exclude):
            pattern = str(item or "").strip()
            if not pattern:
                errors.append(f"exclude[{index}]: empty pattern")
            elif Path(pattern).is_absolute():
                errors.append(f"exclude[{index}]: {pattern!r} must be relative to the scan target")
            else:
                exclude.append(pattern)

    suppressions: list[Suppression] = []
    raw_suppressions = payload.get("suppressions") or []
    if not isinstance(raw_suppressions, list):
        errors.append("suppressions: must be a list")
        raw_suppressions = []
    seen_targets: dict[str, Suppression] = {}
    for index, item in enumerate(raw_suppressions):
        suppression = _suppression(item, index, today, errors, warnings)
        key = suppression.id or suppression.fingerprint or f"{suppression.rule}:{suppression.path}"
        previous = seen_targets.get(key)
        if previous is not None:
            if previous.reason != suppression.reason or previous.expires != suppression.expires:
                errors.append(f"suppressions: conflicting entries for {key!r}")
        else:
            seen_targets[key] = suppression
        suppressions.append(suppression)

    rules: list[ProjectRule] = []
    raw_rules = payload.get("rules") or []
    if not isinstance(raw_rules, list):
        errors.append("rules: must be a list")
        raw_rules = []
    for index, item in enumerate(raw_rules):
        rule = _rule(item, index, errors)
        if rule is not None:
            if any(existing.algorithm == rule.algorithm
                   and existing.pattern.pattern == rule.pattern.pattern for existing in rules):
                errors.append(f"rules[{index}]: duplicate rule for {rule.algorithm}")
                continue
            rules.append(rule)

    settings = _settings(payload, errors)

    from .excludes import matches

    for suppression in suppressions:
        if suppression.path and exclude and matches(suppression.path, exclude):
            warnings.append(
                f"suppression for {suppression.path!r} overlaps an exclusion; "
                "the exclusion applies first")

    if errors:
        raise PolicyError(f"{target}: " + "; ".join(errors))

    policy = Policy(
        path=str(target), version=version, profile=profile,
        fail_on=thresholds.get("fail_on", ""),
        fail_on_pq=thresholds.get("fail_on_pq", ""),
        fail_on_new=fail_on_new,
        exclude=exclude, suppressions=suppressions, rules=rules,
        warnings=warnings, source_hash=hash_policy(payload),
        settings=settings,
    )
    return policy


def _settings(payload: dict, errors: list[str]) -> dict:
    """The §12 analyzer/LLM/verification/research/confidence configuration."""
    out: dict[str, Any] = {}
    analyzers = payload.get("analyzers")
    if analyzers is not None:
        if not isinstance(analyzers, list) or not all(isinstance(item, str) for item in analyzers):
            errors.append("analyzers: must be a list of names "
                          f"({', '.join(ANALYZERS)})")
        else:
            unknown = sorted(set(analyzers) - set(ANALYZERS))
            if unknown:
                errors.append(f"analyzers: unknown analyzer(s) {', '.join(unknown)}")
            else:
                out["analyzers"] = list(dict.fromkeys(analyzers))
    languages = payload.get("languages")
    if languages is not None:
        if not isinstance(languages, list) or not all(
                isinstance(item, str) and item.strip() for item in languages):
            errors.append("languages: must be a list of non-empty language names")
        else:
            out["languages"] = [item.strip().lower() for item in languages]
    library_profiles = payload.get("library_profiles")
    if library_profiles is not None:
        if not isinstance(library_profiles, (list, dict)):
            errors.append("library_profiles: must be a list or a mapping")
        else:
            out["library_profiles"] = library_profiles
    llm = payload.get("llm")
    if llm is not None:
        if not isinstance(llm, dict):
            errors.append("llm: must be a mapping")
        else:
            unknown = sorted(set(llm) - LLM_KEYS)
            if unknown:
                errors.append(f"llm: unknown keys {', '.join(unknown)}")
            mode = llm.get("mode")
            if mode is not None and mode not in ("local", "external"):
                errors.append("llm.mode: must be local or external")
            if mode == "external" and llm.get("allow_external") is not True:
                errors.append("llm.mode: external requires allow_external: true "
                              "(explicit consent to send data out)")
            for key in ("max_tokens", "retries"):
                value = llm.get(key)
                if value is not None and (not isinstance(value, int) or isinstance(value, bool)
                                          or value < 0):
                    errors.append(f"llm.{key}: must be a non-negative integer")
            for key in ("max_cost_usd", "timeout"):
                value = llm.get(key)
                if value is not None and (not isinstance(value, (int, float))
                                          or isinstance(value, bool) or value < 0):
                    errors.append(f"llm.{key}: must be a non-negative number")
            out["llm"] = dict(llm)
    verification = payload.get("verification")
    if verification is not None:
        if not isinstance(verification, dict):
            errors.append("verification: must be a mapping")
        else:
            unknown = sorted(set(verification) - VERIFICATION_KEYS)
            if unknown:
                errors.append(f"verification: unknown keys {', '.join(unknown)}")
            policy_mode = verification.get("policy")
            if policy_mode is not None and policy_mode not in ("static-only", "test-assisted"):
                errors.append("verification.policy: must be static-only or test-assisted")
            if policy_mode == "test-assisted" and verification.get("test_assisted") is not True:
                errors.append("verification.policy: test-assisted requires "
                              "test_assisted: true (explicit consent to run probes)")
            out["verification"] = dict(verification)
    research = payload.get("research")
    if research is not None:
        if not isinstance(research, dict):
            errors.append("research: must be a mapping")
        else:
            unknown = sorted(set(research) - RESEARCH_KEYS)
            if unknown:
                errors.append(f"research: unknown keys {', '.join(unknown)}")
            out["research"] = dict(research)
    confidence = payload.get("confidence")
    if confidence is not None:
        if not isinstance(confidence, dict):
            errors.append("confidence: must be a mapping")
        else:
            unknown = sorted(set(confidence) - CONFIDENCE_KEYS)
            if unknown:
                errors.append(f"confidence: unknown keys {', '.join(unknown)}")
            values = {}
            for key in ("low", "medium", "high"):
                value = confidence.get(key)
                if value is None:
                    continue
                if (not isinstance(value, (int, float)) or isinstance(value, bool)
                        or not 0.0 <= float(value) <= 1.0):
                    errors.append(f"confidence.{key}: must be a number between 0 and 1")
                else:
                    values[key] = float(value)
            if all(key in values for key in ("low", "medium", "high")) and not (
                    values["low"] <= values["medium"] <= values["high"]):
                errors.append("confidence: thresholds must satisfy low <= medium <= high")
            if values:
                out["confidence"] = values
    return out


def hash_policy(payload: dict) -> str:
    """A stable hash of the configuration's meaning, not its whitespace."""
    return canonical_hash(payload)


def language_rules(policy: Policy | None, extension: str) -> Iterable[ProjectRule]:
    if policy is None:
        return ()
    return [rule for rule in policy.rules
            if not rule.languages or extension in rule.languages]
