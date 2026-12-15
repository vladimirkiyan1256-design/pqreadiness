"""Rule pack identity and the scan manifest every report carries.

Two runs may only be compared when both sides describe the same rules, the
same configuration and the same source commit.  This module names that triple:

* ``RULE_PACK_VERSION`` — a human-readable version, bumped when the detection
  or scoring rules change in a way that moves findings;
* ``rule_pack_hash()`` — a hash of the rule material itself (every compiled
  pattern in ``detect/patterns.py`` and ``detect/misuse.py`` plus the algorithm
  registry), so a rule edited without a version bump still changes the hash;
* ``config_hash`` — a hash over the scan configuration (profile, exclusions,
  suppressions, dataset base), canonicalised so key order and whitespace in a
  config file do not change it.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any

from . import __version__

RULE_PACK_VERSION = "2026.12.1"


def canonical_json(value: Any) -> str:
    """Deterministic serialisation: sorted keys, no insignificant spaces."""
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def canonical_hash(value: Any) -> str:
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


def _pattern_table(module) -> dict[str, str]:
    table: dict[str, str] = {}
    for name in dir(module):
        if name.startswith("_"):
            continue
        value = getattr(module, name)
        if isinstance(value, re.Pattern):
            table[name] = value.pattern
        elif isinstance(value, dict) and value and all(
                isinstance(key, str) and isinstance(item, (re.Pattern, str))
                for key, item in value.items()):
            table[name] = canonical_json(
                {key: (item.pattern if isinstance(item, re.Pattern) else item)
                 for key, item in value.items()})
    return table


def _rules_payload() -> dict:
    from . import registry
    from .detect import misuse, patterns

    text_rules = []
    for languages, pattern, _resolver in patterns.RULES:
        text_rules.append({"languages": sorted(languages), "pattern": pattern.pattern})
    algorithms = {
        key: [info.label, info.primitive, info.severity, info.quantum_vulnerable,
              info.deprecated, info.redesign]
        for key, info in registry.ALGORITHMS.items()
    }
    return {
        "rule_pack_version": RULE_PACK_VERSION,
        "text_rules": text_rules,
        "pattern_table": _pattern_table(patterns),
        "misuse_table": _pattern_table(misuse),
        "algorithms": algorithms,
        "bug_keys": sorted(registry.BUG_KEYS),
    }


_RULE_PACK_HASH: str | None = None


def rule_pack_hash() -> str:
    global _RULE_PACK_HASH
    if _RULE_PACK_HASH is None:
        _RULE_PACK_HASH = canonical_hash(_rules_payload())
    return _RULE_PACK_HASH


def config_payload(*, profile: str, exclusions=(), default_exclusions=(),
                   suppressions=(), dataset_base: str = "",
                   fresh_as_of: str = "", scope_name: str = "",
                   policy: dict | None = None) -> dict:
    """The inputs that change what a scan reports, canonicalised.

    ``fresh_as_of`` — дата запуска, а не настройка: она попадает в манифест
    (``ScanManifest.fresh_as_of``) и в отчёты, но не в ``config_hash`` — иначе
    хеш меняется каждый день и закоммиченные отчёты расходятся с любым
    прогоном, сделанным не в день сборки.
    """
    suppressed = sorted(set(suppressions or ()))
    return {
        "profile": profile,
        "exclusions": sorted(set(exclusions or ())),
        "default_exclusions": sorted(set(default_exclusions or ())),
        "suppressions": {"count": len(suppressed),
                         "hash": canonical_hash(suppressed)[:32] if suppressed else ""},
        "dataset_base": dataset_base or "",
        "scope": scope_name or "",
        "policy": policy or {},
    }


@dataclass(frozen=True)
class ScanManifest:
    rule_pack_version: str
    rule_pack_hash: str
    config_hash: str
    scanner_version: str = __version__
    project_commit: str = ""
    fresh_as_of: str = ""
    profile: str = ""
    config: dict = field(default_factory=dict)

    def to_json(self) -> dict:
        return {
            "scanner": "pqreadiness",
            "scanner_version": self.scanner_version,
            "rule_pack": self.rule_pack_version,
            "rule_pack_hash": self.rule_pack_hash,
            "config_hash": self.config_hash,
            "profile": self.profile,
            "project_commit": self.project_commit,
            "fresh_as_of": self.fresh_as_of,
            "config": self.config,
        }


def build_manifest(*, profile: str, project_commit: str = "", **config_kwargs) -> ScanManifest:
    payload = config_payload(profile=profile, **config_kwargs)
    return ScanManifest(
        rule_pack_version=RULE_PACK_VERSION,
        rule_pack_hash=rule_pack_hash(),
        config_hash=canonical_hash(payload),
        project_commit=project_commit,
        fresh_as_of=config_kwargs.get("fresh_as_of", ""),
        profile=profile,
        config=payload,
    )
