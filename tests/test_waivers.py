import json
from pathlib import Path

import pytest

from pqreadiness import registry
from pqreadiness.cli import main
from pqreadiness.models import CryptoAsset, ScanResult
from pqreadiness.waivers import (
    Baseline,
    apply_baseline,
    fingerprint,
    load_baseline,
    write_baseline,
)

LEGACY = """
import hashlib

def digest(data):
    return hashlib.md5(data).hexdigest()
"""

NEW_ISSUE = LEGACY + """
import ssl

def ctx():
    return ssl.SSLContext(ssl.PROTOCOL_TLSv1)
"""


def asset(label: str, location: str = "a.py", line: int = 3, surface: str = "source") -> CryptoAsset:
    info = registry.lookup(label) if registry.lookup(label) else registry.parameterized(label, None, label)
    return CryptoAsset(info, surface, location, line=line, evidence="x")


def project(tmp_path: Path, body: str) -> Path:
    root = tmp_path / "project"
    root.mkdir()
    (root / "app.py").write_text(body, encoding="utf-8")
    return root


def test_fingerprint_ignores_line_numbers():
    first = asset("MD5", line=3)
    moved = asset("MD5", line=99)
    assert fingerprint(first) == fingerprint(moved)


def test_fingerprint_differs_by_algorithm_and_location():
    assert fingerprint(asset("MD5")) != fingerprint(asset("SHA-1"))
    assert fingerprint(asset("MD5", "a.py")) != fingerprint(asset("MD5", "b.py"))


def test_baseline_roundtrip(tmp_path):
    result = ScanResult()
    result.add(asset("MD5"))
    result.add(asset("sha1"))
    path = tmp_path / "baseline.json"
    written = write_baseline(result, path, "2026-01-01T00:00:00Z")
    loaded = load_baseline(path)
    assert loaded.fingerprints == written.fingerprints
    assert len(loaded.fingerprints) == 2


def test_bad_baseline_version_rejected(tmp_path):
    path = tmp_path / "baseline.json"
    path.write_text(json.dumps({"version": 99, "fingerprints": []}))
    with pytest.raises(ValueError):
        load_baseline(path)


def test_apply_baseline_suppresses_matches():
    result = ScanResult()
    result.add(asset("MD5"))
    result.add(asset("SHA-1"))
    baseline = Baseline(fingerprints={fingerprint(asset("MD5"))})
    apply_baseline(result, baseline)
    assert result.suppressed == 1
    assert [item.algorithm.label for item in result.assets] == ["SHA-1"]


def test_cli_baseline_command_writes_file(tmp_path):
    root = project(tmp_path, LEGACY)
    out = tmp_path / "baseline.json"
    assert main(["baseline", str(root), "--out", str(out)]) == 0
    payload = json.loads(out.read_text())
    assert payload["version"] == 1
    assert len(payload["fingerprints"]) == 1


def test_cli_scan_with_baseline_passes_gate(tmp_path):
    root = project(tmp_path, LEGACY)
    baseline = tmp_path / "baseline.json"
    main(["baseline", str(root), "--out", str(baseline)])
    code = main(["scan", str(root), "--out", str(tmp_path / "o"), "--baseline", str(baseline),
                 "--fail-on", "A"])
    assert code == 0
    report = (tmp_path / "o" / "report.md").read_text()
    assert "Подавлено по базе исключений: 1" in report


def test_cli_baseline_does_not_hide_new_findings(tmp_path):
    root = project(tmp_path, LEGACY)
    baseline = tmp_path / "baseline.json"
    main(["baseline", str(root), "--out", str(baseline)])
    (root / "app.py").write_text(NEW_ISSUE, encoding="utf-8")
    code = main(["scan", str(root), "--out", str(tmp_path / "o"), "--baseline", str(baseline),
                 "--fail-on", "A"])
    assert code == 1


def test_baseline_creates_missing_directories(tmp_path):
    root = project(tmp_path, LEGACY)
    out = tmp_path / "nested" / "dir" / "baseline.json"
    assert main(["baseline", str(root), "--out", str(out)]) == 0
    assert out.exists()


def test_missing_baseline_returns_two(tmp_path):
    root = project(tmp_path, LEGACY)
    code = main(["scan", str(root), "--out", str(tmp_path / "o"),
                 "--baseline", str(tmp_path / "absent.json")])
    assert code == 2
