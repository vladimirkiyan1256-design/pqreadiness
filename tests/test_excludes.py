import json

import pytest

from pqreadiness import excludes
from pqreadiness.cli import main
from pqreadiness.detect import source
from pqreadiness.manifests import scan_path as scan_manifests
from pqreadiness.models import ScanResult


@pytest.mark.parametrize("path, pattern, expected", [
    ("examples/demo-app/app.py", "examples/**", True),
    ("examples/app.py", "examples/**", True),
    ("examples", "examples/**", True),
    ("src/examples/app.py", "examples/**", False),
    ("vendor/lib/x.py", "vendor", True),
    ("src/vendor/lib/x.py", "vendor", True),
    ("src/vendored/x.py", "vendor", False),
    ("examples/app.py", "*.py", True),
    ("examples/app.py", "examples/*.py", True),
    ("examples/legacy-java/A.java", "examples/*.py", False),
    ("third_party/a/b/c.py", "third_party/**", True),
    ("a/b/c.py", "**/c.py", True),
    ("c.py", "**/c.py", True),
    ("examples/app.py", "", False),
])
def test_pattern_semantics(path, pattern, expected):
    assert excludes.matches(path, [pattern]) is expected


def test_no_patterns_excludes_nothing():
    assert excludes.matches("examples/app.py", []) is False


def test_several_patterns_are_combined():
    assert excludes.matches("tests/test_a.py", ["examples/**", "tests"])
    assert not excludes.matches("pqreadiness/cli.py", ["examples/**", "tests"])


def test_source_scan_skips_excluded_files(tmp_path):
    (tmp_path / "examples").mkdir()
    (tmp_path / "examples" / "app.py").write_text("import hashlib\nhashlib.md5(b'x')\n")
    (tmp_path / "service.py").write_text("import hashlib\nhashlib.sha1(b'x')\n")

    full = source.scan_path(tmp_path)
    filtered = source.scan_path(tmp_path, exclude=["examples/**"])

    assert {asset.location.split(":")[0] for asset in full.assets} == {"examples/app.py", "service.py"}
    assert [asset.location.split(":")[0] for asset in filtered.assets] == ["service.py"]
    assert filtered.excluded == 1


def test_manifest_scan_skips_excluded_manifests(tmp_path):
    (tmp_path / "examples").mkdir()
    (tmp_path / "examples" / "requirements.txt").write_text("cryptography==3.3.2\n")
    (tmp_path / "requirements.txt").write_text("pyOpenSSL==20.0.1\n")

    full = scan_manifests(tmp_path)
    filtered = scan_manifests(tmp_path, exclude=["examples/**"])

    assert {dependency.location for dependency in full} == {
        "examples/requirements.txt", "requirements.txt"}
    assert [dependency.location for dependency in filtered] == ["requirements.txt"]


def test_cli_reports_what_it_excluded(tmp_path, capsys):
    root = tmp_path / "repo"
    root.mkdir()
    (root / "examples").mkdir()
    (root / "examples" / "app.py").write_text("import hashlib\nhashlib.md5(b'x')\n")
    (root / "service.py").write_text("import hashlib\nhashlib.sha1(b'x')\n")
    out = tmp_path / "out"

    code = main(["scan", str(root), "--out", str(out), "--exclude", "examples/**", "--json"])

    assert code == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["excluded"] == 1
    assert summary["exclude"] == ["examples/**"]
    markdown = (out / "report.md").read_text(encoding="utf-8")
    assert "Исключено по --exclude: 1 файлов (`examples/**`)" in markdown


def test_cli_without_exclude_counts_nothing(tmp_path, capsys):
    root = tmp_path / "repo"
    root.mkdir()
    (root / "service.py").write_text("import hashlib\nhashlib.sha1(b'x')\n")

    code = main(["scan", str(root), "--out", str(tmp_path / "out"), "--json"])

    assert code == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["excluded"] == 0 and summary["exclude"] == []


@pytest.mark.parametrize("path", [
    "programs/fuzz/corpuses/client",
    "programs/fuzz/corpus/client",
    "test-ca/ecdsa-p256/client.der",
    "bogo/keys/rsa_1024_cert.pem",
])
def test_unnamed_test_corpora_variants_are_skipped(path):
    assert excludes.matches(path, excludes.DEFAULT_PATTERNS) is True


def test_test_corpora_are_skipped_by_default(tmp_path, capsys):
    root = tmp_path / "repo"
    (root / "rustls-test" / "benches" / "data").mkdir(parents=True)
    (root / "rustls-test" / "benches" / "data" / "cert.pem").write_text(
        "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n")
    (root / "testdata").mkdir()
    (root / "testdata" / "weak.py").write_text("import hashlib\nhashlib.md5(b'x')\n")
    (root / "service.py").write_text("import hashlib\nhashlib.sha1(b'x')\n")

    code = main(["scan", str(root), "--out", str(tmp_path / "out"), "--json"])

    assert code == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["excluded"] == 2
    assert summary["exclude"] == []
    assert "**/benches/data" in summary["exclude_default"]
    assert summary["assets"] == 1


def test_include_test_data_scans_corpora(tmp_path, capsys):
    root = tmp_path / "repo"
    (root / "testdata").mkdir(parents=True)
    (root / "testdata" / "weak.py").write_text("import hashlib\nhashlib.md5(b'x')\n")
    (root / "service.py").write_text("import hashlib\nhashlib.sha1(b'x')\n")

    code = main(["scan", str(root), "--out", str(tmp_path / "out"),
                 "--include-test-data", "--json"])

    assert code == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["excluded"] == 0 and summary["exclude_default"] == []
    assert summary["assets"] >= 2


def test_report_names_default_excludes_without_a_flag(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    (root / "benches" / "data").mkdir(parents=True)
    (root / "benches" / "data" / "ca.pem").write_text("x")
    (root / "service.py").write_text("import hashlib\nhashlib.sha1(b'x')\n")
    out = tmp_path / "out"

    code = main(["scan", str(root), "--out", str(out)])

    assert code == 0
    markdown = (out / "report.md").read_text(encoding="utf-8")
    assert "Исключено по умолчанию: 1 файлов (тестовые корпуса, примеры и бенчмарки " \
           "по умолчанию)" in markdown


def test_examples_and_benches_are_skipped_unless_asked(tmp_path, capsys):
    root = tmp_path / "repo"
    (root / "examples").mkdir(parents=True)
    (root / "examples" / "demo.py").write_text("import hashlib\nhashlib.md5(b'x')\n")
    (root / "benches").mkdir()
    (root / "benches" / "bench.py").write_text("import hashlib\nhashlib.md5(b'x')\n")
    (root / "service.py").write_text("import hashlib\nhashlib.sha1(b'x')\n")

    assert main(["scan", str(root), "--out", str(tmp_path / "out"), "--json"]) == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["assets"] == 1
    assert "examples" in summary["exclude_default"]

    assert main(["scan", str(root), "--out", str(tmp_path / "out2"),
                 "--include-test-data", "--json"]) == 0
    with_corpora = json.loads(capsys.readouterr().out)
    assert with_corpora["assets"] == 3
