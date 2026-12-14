"""Policy-as-code: valid, invalid and expired configurations, and their effect."""
import datetime

import pytest

from pqreadiness import identity, policy
from pqreadiness.detect import source
from pqreadiness.models import ScanResult


def write(tmp_path, text: str):
    path = tmp_path / ".pqreadiness.yaml"
    path.write_text(text, encoding="utf-8")
    return path


def scan(tmp_path, text: str, name: str = "app.py"):
    (tmp_path / name).write_text(text, encoding="utf-8")
    result = ScanResult()
    source.scan_path(tmp_path, result)
    return result


def test_policy_loads_every_section(tmp_path):
    path = write(tmp_path, """
version: 1
profile: enterprise
fail_on: B
fail_on_pq: C
fail_on_new: high
exclude:
  - "vendor/**"
suppressions:
  - rule: md5
    path: legacy/
    reason: "tracked in JIRA-42"
    expires: "2099-01-01"
rules:
  - algorithm: sha1
    pattern: "legacy_digest\\\\("
    languages: [py]
    reason: "in-house wrapper"
""")
    loaded = policy.load_policy(path)
    assert loaded.profile == "enterprise"
    assert (loaded.fail_on, loaded.fail_on_pq, loaded.fail_on_new) == ("B", "C", "high")
    assert loaded.exclude == ["vendor/**"]
    assert [item.active for item in loaded.suppressions] == [True]
    assert loaded.rules[0].algorithm == "sha1"
    assert len(loaded.source_hash) == 64
    assert policy.load_policy(path).source_hash == loaded.source_hash


def test_unknown_key_is_an_error(tmp_path):
    path = write(tmp_path, "version: 1\nprofil: enterprise\n")
    with pytest.raises(policy.PolicyError, match="unknown keys: profil"):
        policy.load_policy(path)


def test_bad_threshold_names_the_value(tmp_path):
    path = write(tmp_path, "version: 1\nfail_on: Z\n")
    with pytest.raises(policy.PolicyError, match="fail_on: 'Z'"):
        policy.load_policy(path)


def test_secret_in_policy_is_refused(tmp_path):
    path = write(tmp_path, "version: 1\nsuppressions:\n  - rule: md5\n    token: abc\n")
    with pytest.raises(policy.PolicyError, match="secrets must not be stored"):
        policy.load_policy(path)


def test_yaml_code_execution_tag_is_refused(tmp_path):
    path = write(tmp_path, "version: !!python/object/apply:os.system ['echo pwned']\n")
    with pytest.raises(policy.PolicyError, match="invalid policy syntax"):
        policy.load_policy(path)


def test_suppression_without_reason_is_incomplete_and_not_applied(tmp_path):
    path = write(tmp_path, """
version: 1
suppressions:
  - rule: md5
    path: app.py
""")
    loaded = policy.load_policy(path)
    assert loaded.active == []
    assert any("no reason given" in message for message in loaded.warnings)


def test_expired_suppression_reactivates_the_finding(tmp_path):
    path = write(tmp_path, """
version: 1
suppressions:
  - rule: md5
    path: app.py
    reason: "old waiver"
    expires: "2020-01-01"
""")
    loaded = policy.load_policy(path, today=datetime.date(2026, 12, 14))
    assert loaded.active == []
    assert any("expired on 2020-01-01" in message for message in loaded.warnings)


def test_conflicting_suppressions_are_an_error(tmp_path):
    path = write(tmp_path, """
version: 1
suppressions:
  - id: PQ-abc
    reason: "first"
    expires: "2099-01-01"
  - id: PQ-abc
    reason: "second"
    expires: "2099-01-01"
""")
    with pytest.raises(policy.PolicyError, match="conflicting entries for 'PQ-abc'"):
        policy.load_policy(path)


def test_bad_rule_pattern_and_unknown_algorithm_are_errors(tmp_path):
    path = write(tmp_path, """
version: 1
rules:
  - algorithm: sha1
    pattern: "(["
  - algorithm: not-an-algorithm
    pattern: "x"
""")
    with pytest.raises(policy.PolicyError) as excinfo:
        policy.load_policy(path)
    message = str(excinfo.value)
    assert "pattern does not compile" in message
    assert "unknown algorithm 'not-an-algorithm'" in message


def test_policy_suppresses_by_id_and_keeps_others(tmp_path):
    result = scan(tmp_path, "import hashlib\nhashlib.md5(b'x')\n")
    assert result.assets, "the scan must find the md5 use"
    target = result.assets[0]
    path = write(tmp_path, f"""
version: 1
suppressions:
  - id: {target.id}
    reason: "reviewed"
    expires: "2099-01-01"
""")
    loaded = policy.load_policy(path)
    removed = loaded.suppress(result)
    assert removed == 1
    assert result.assets == []
    assert result.suppressed_fingerprints


def test_excluded_and_project_rule_apply_to_a_scan(tmp_path):
    (tmp_path / "vendor").mkdir()
    (tmp_path / "vendor" / "old.py").write_text("import hashlib\nhashlib.md5(b'x')\n",
                                                encoding="utf-8")
    (tmp_path / "app.py").write_text("import hashlib\nlegacy_digest(data)\n", encoding="utf-8")
    path = write(tmp_path, """
version: 1
exclude:
  - "vendor/**"
rules:
  - algorithm: sha1
    pattern: "legacy_digest\\\\("
    languages: [py]
""")
    loaded = policy.load_policy(path)
    result = ScanResult()
    result.project_rules = list(loaded.rules)
    source.scan_path(tmp_path, result, exclude=loaded.exclude)
    assert not [asset for asset in result.assets if asset.location.startswith("vendor/")]
    assert any(asset.algorithm.key == "sha1" for asset in result.assets)


def test_manifest_carries_the_policy_hash(tmp_path):
    from pqreadiness.cli import _manifest_target

    result = scan(tmp_path, "import hashlib\nhashlib.md5(b'x')\n")
    path = write(tmp_path, "version: 1\nprofile: enterprise\n")
    result.policy = policy.load_policy(path)
    manifest = _manifest_target(result, str(tmp_path), profile="enterprise")
    assert manifest["config"]["policy"]["hash"] == result.policy.source_hash
    assert manifest["config"]["policy"]["path"].endswith(".pqreadiness.yaml")


def test_suppression_needs_rule_and_path_together(tmp_path):
    rule_only = write(tmp_path, """
version: 1
suppressions:
  - rule: md5
    reason: "x"
    expires: "2099-01-01"
""")
    with pytest.raises(policy.PolicyError, match="rule without path"):
        policy.load_policy(rule_only)
    path_only = write(tmp_path, """
version: 1
suppressions:
  - path: legacy/
    reason: "x"
    expires: "2099-01-01"
""")
    with pytest.raises(policy.PolicyError, match="path without rule"):
        policy.load_policy(path_only)


def test_suppression_by_rule_and_path_needs_both(tmp_path):
    result = scan(tmp_path, "import hashlib\nhashlib.md5(b'x')\n")
    wrong_path = policy.Suppression(rule="md5", path="other/", reason="x", active=True)
    assert not any(wrong_path.matches(asset) for asset in result.assets)
    right_path = policy.Suppression(rule="md5", path=".", reason="x", active=True)
    assert all(right_path.matches(asset) for asset in result.assets)
    rule_only = policy.Suppression(rule="md5", reason="x", active=True)
    assert not any(rule_only.matches(asset) for asset in result.assets)


def test_suppression_path_stops_at_a_directory_boundary(tmp_path):
    for name in ("src/a.py", "src-legacy/b.py"):
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("import hashlib\nhashlib.md5(b'x')\n", encoding="utf-8")
    result = ScanResult()
    source.scan_path(tmp_path, result)
    assert sorted(asset.location for asset in result.assets) == ["src-legacy/b.py", "src/a.py"]
    suppression = policy.Suppression(rule="md5", path="src", reason="x", active=True)
    matched = sorted(asset.location for asset in result.assets if suppression.matches(asset))
    assert matched == ["src/a.py"]
    trailing = policy.Suppression(rule="md5", path="src/", reason="x", active=True)
    assert sorted(asset.location for asset in result.assets if trailing.matches(asset)) == ["src/a.py"]
    assert not policy.Suppression(rule="md5", path="src-core", reason="x",
                                  active=True).matches(result.assets[0])

