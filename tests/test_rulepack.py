from __future__ import annotations

import json

from pqreadiness import rulepack
from pqreadiness.canonical import SCAN_SCHEMA, canonical_scan
from pqreadiness.detect.source import scan_path
from pqreadiness.report import to_html, to_markdown
from pqreadiness.sarif import build_sarif
from pqreadiness.score import score


def test_rule_pack_hash_is_stable_and_describes_the_rules():
    first = rulepack.rule_pack_hash()
    assert first == rulepack.rule_pack_hash()
    assert len(first) == 64
    assert rulepack.RULE_PACK_VERSION


def test_rule_pack_hash_changes_when_a_rule_changes(monkeypatch):
    from pqreadiness.detect import misuse

    monkeypatch.setattr(misuse, "POINT_PARSE", __import__("re").compile(r"blst_other\s*\("))
    monkeypatch.setattr(rulepack, "_RULE_PACK_HASH", None)
    changed = rulepack.rule_pack_hash()
    monkeypatch.undo()
    monkeypatch.setattr(rulepack, "_RULE_PACK_HASH", None)
    assert changed != rulepack.rule_pack_hash()


def test_config_hash_ignores_key_order_and_duplicates():
    one = rulepack.build_manifest(profile="enterprise", exclusions=["b", "a", "a"],
                                  dataset_base="base")
    two = rulepack.build_manifest(profile="enterprise", exclusions=["a", "b"],
                                  dataset_base="base")
    three = rulepack.build_manifest(profile="web3", exclusions=["a", "b"],
                                    dataset_base="base")
    assert one.config_hash == two.config_hash
    assert one.config_hash != three.config_hash


def test_config_hash_ignores_fresh_as_of():
    """Дата запуска меняется каждый день: хеш от неё зависеть не должен."""
    today = rulepack.build_manifest(profile="enterprise", fresh_as_of="2026-12-15")
    tomorrow = rulepack.build_manifest(profile="enterprise", fresh_as_of="2026-12-16")
    assert today.config_hash == tomorrow.config_hash
    assert today.fresh_as_of == "2026-12-15"
    assert tomorrow.fresh_as_of == "2026-12-16"


def test_config_hash_moves_with_suppressions():
    empty = rulepack.build_manifest(profile="enterprise")
    with_suppressions = rulepack.build_manifest(
        profile="enterprise", suppressions=["check|pyproject.toml|SHA-1", "abc"])
    assert empty.config_hash != with_suppressions.config_hash
    assert with_suppressions.config["suppressions"]["count"] == 2


def _scan(tmp_path):
    target = tmp_path / "app"
    target.mkdir()
    (target / "server.go").write_text(
        'package main\nimport "crypto/md5"\nvar _ = md5.New\n', encoding="utf-8")
    return target, scan_path(str(target))


def test_every_report_carries_the_same_manifest(tmp_path, monkeypatch):
    target, result = _scan(tmp_path)
    monkeypatch.setattr("pqreadiness.cli.source_commit", lambda path: None)
    from pqreadiness.cli import _manifest_target

    result.manifest = _manifest_target(result, str(target), profile="enterprise")
    report = score(result, [])
    markdown = to_markdown(result, report, target=str(target))
    page = to_html(result, report, target=str(target))
    sarif = build_sarif(result, target=str(target))
    scan = canonical_scan(result, report, target=str(target))

    digest = result.manifest["config_hash"]
    assert result.manifest["rule_pack_hash"] in markdown
    assert digest[:16] in markdown
    assert digest[:16] in page
    assert sarif["runs"][0]["properties"]["pqreadiness"]["config_hash"] == digest
    assert scan["manifest"]["config_hash"] == digest
    assert scan["schema"] == SCAN_SCHEMA


def test_canonical_scan_is_json_serialisable_and_counts_match(tmp_path):
    target, result = _scan(tmp_path)
    report = score(result, [])
    scan = canonical_scan(result, report, target=str(target))
    json.dumps(scan, ensure_ascii=False)
    assert scan["summary"]["findings"] == len(scan["findings"])
    assert scan["summary"]["findings"] == len(result.assets)
    assert all(finding["id"].startswith("PQ-") for finding in scan["findings"])
