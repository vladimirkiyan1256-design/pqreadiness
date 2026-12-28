import subprocess
from pathlib import Path

import pytest

from pqreadiness.git import (
    GitError,
    head_commit,
    source_commit,
    history_report,
    introduced_commit,
    is_repo,
    repo_root,
    tracked_files,
)

git = pytest.mark.skipif(
    subprocess.run(["git", "--version"], capture_output=True).returncode != 0,
    reason="git is not installed",
)


def make_repo(path: Path) -> Path:
    path.mkdir()
    run(path, "init", "-q", "-b", "main")
    run(path, "config", "user.email", "dev@example.com")
    run(path, "config", "user.name", "Dev")
    return path


def run(path: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(path), *args], check=True,
                          capture_output=True, text=True).stdout


def commit(path: Path, message: str) -> str:
    run(path, "add", "-A")
    run(path, "commit", "-q", "-m", message)
    return run(path, "rev-parse", "HEAD").strip()


@git
def test_repo_root_and_tracked_files(tmp_path):
    repo = make_repo(tmp_path / "repo")
    (repo / "a.py").write_text("import hashlib\nhashlib.md5(b'x')\n")
    (repo / "ignored.txt").write_text("x")
    (repo / ".gitignore").write_text("ignored.txt\n")
    commit(repo, "init")
    assert is_repo(repo)
    assert repo_root(repo / "a.py") == repo
    names = {path.name for path in tracked_files(repo)}
    assert names == {"a.py", ".gitignore"}


@git
def test_not_a_repo(tmp_path):
    plain = tmp_path / "plain"
    plain.mkdir()
    assert not is_repo(plain)
    assert repo_root(plain) is None
    with pytest.raises(GitError):
        tracked_files(plain)


@git
def test_introduced_commit_finds_first_occurrence(tmp_path):
    repo = make_repo(tmp_path / "repo")
    (repo / "app.py").write_text("x = 1\n")
    first = commit(repo, "start")
    (repo / "app.py").write_text("x = 1\nimport hashlib\nhashlib.md5(b'x')\n")
    second = commit(repo, "add md5")
    (repo / "app.py").write_text("x = 1\nimport hashlib\nhashlib.sha256(b'x')\n")
    commit(repo, "replace md5")

    found = introduced_commit(repo, "hashlib.md5", "app.py")
    assert found is not None
    assert found.sha == second
    assert found.author == "Dev"
    assert introduced_commit(repo, "no-such-line", "app.py") is None


@git
def test_head_and_history_report(tmp_path):
    repo = make_repo(tmp_path / "repo")
    (repo / "app.py").write_text("import hashlib\nhashlib.md5(b'x')\n")
    sha = commit(repo, "add md5")
    assert head_commit(repo).sha == sha

    report_dir = repo / "pqreadiness-out"
    report_dir.mkdir()
    (report_dir / "scan.json").write_text("{}\n")
    report_only = commit(repo, "resync reports")
    assert head_commit(repo).sha == report_only
    assert source_commit(repo).sha == sha

    benchmarks = repo / "benchmarks"
    benchmarks.mkdir()
    (benchmarks / "report.json").write_text("{}\n")
    (benchmarks / "report.md").write_text("# Benchmark report\n")
    benchmark_only = commit(repo, "resync benchmark report")
    assert head_commit(repo).sha == benchmark_only
    assert source_commit(repo).sha == sha

    (benchmarks / "dataset.json").write_text("{}\n")
    dataset_commit = commit(repo, "change benchmark dataset")
    assert source_commit(repo).sha == dataset_commit

    rows = history_report(repo, [
        {"algorithm": "MD5", "severity": "critical", "location": str(repo / "app.py"),
         "line": 2, "evidence": "hashlib.md5(b'x')"},
    ])
    assert rows[0]["commit"] == sha
    assert rows[0]["algorithm"] == "MD5"
    assert Path(rows[0]["location"]) == repo / "app.py"


@git
def test_history_report_caches_and_tolerates_unknown(tmp_path):
    repo = make_repo(tmp_path / "repo")
    (repo / "a.py").write_text("hashlib.md5()\n")
    commit(repo, "one")
    rows = history_report(repo, [
        {"algorithm": "MD5", "severity": "critical", "location": str(repo / "a.py"),
         "line": 1, "evidence": "hashlib.md5()"},
        {"algorithm": "TLS 1.0", "severity": "high", "location": "", "line": None,
         "evidence": "no-such-line"},
    ])
    assert rows[0]["commit"] is not None
    assert rows[1]["commit"] is None
    assert rows[1]["date"] is None


@git
def test_introduced_commit_ignores_unrelated_branch(tmp_path):
    repo = make_repo(tmp_path / "repo")
    (repo / "app.py").write_text("x = 1\n")
    commit(repo, "base")
    run(repo, "checkout", "-q", "-b", "side")
    (repo / "side.py").write_text("hashlib.md5(b'side-only')\n")
    side_sha = commit(repo, "side adds md5")
    run(repo, "checkout", "-q", "main")
    (repo / "app.py").write_text("x = 1\nhashlib.md5(b'main')\n")
    main_sha = commit(repo, "main adds md5")

    assert introduced_commit(repo, "hashlib.md5", "side.py") is None
    found = introduced_commit(repo, "hashlib.md5", "app.py")
    assert found is not None and found.sha == main_sha
    rows = history_report(repo, [
        {"algorithm": "MD5", "severity": "critical", "location": "side.py",
         "line": 1, "evidence": "hashlib.md5(b'side-only')"},
    ])
    assert rows[0]["commit"] is None
    assert side_sha not in {row["commit"] for row in rows if row["commit"]}


@git
def test_history_report_resolves_relative_to_repo_root(tmp_path, monkeypatch):
    repo = make_repo(tmp_path / "repo")
    (repo / "top.py").write_text("x = 1\n")
    commit(repo, "base")
    sub = repo / "sub"
    sub.mkdir()
    (sub / "a.py").write_text("hashlib.md5(b'x')\n")
    sub_sha = commit(repo, "add md5 in sub/a.py")

    item = [{"algorithm": "MD5", "severity": "critical", "location": "sub/a.py",
             "line": 1, "evidence": "hashlib.md5(b'x')"}]
    outside = tmp_path / "elsewhere"
    outside.mkdir()
    monkeypatch.chdir(outside)
    from_cwd = history_report(repo, item)[0]["commit"]
    monkeypatch.chdir(repo)
    from_root = history_report(repo, item)[0]["commit"]
    assert from_cwd == sub_sha
    assert from_root == sub_sha

    absolute = [dict(item[0], location=str(sub / "a.py"))]
    assert history_report(repo, absolute)[0]["commit"] == sub_sha


@git
def test_history_report_skips_locations_outside_repo(tmp_path, monkeypatch):
    repo = make_repo(tmp_path / "repo")
    (repo / "app.py").write_text("hashlib.md5(b'x')\n")
    commit(repo, "add md5")
    outside = tmp_path / "elsewhere"
    outside.mkdir()
    (outside / "stray.py").write_text("hashlib.md5(b'x')\n")

    rows = history_report(repo, [
        {"algorithm": "MD5", "severity": "critical", "location": str(outside / "stray.py"),
         "line": 1, "evidence": "hashlib.md5(b'x')"},
        {"algorithm": "MD5", "severity": "critical", "location": "../stray.py",
         "line": 1, "evidence": "hashlib.md5(b'x')"},
        {"algorithm": "MD5", "severity": "critical", "location": "",
         "line": 1, "evidence": "hashlib.md5(b'x')"},
    ])
    assert all(row["commit"] is None for row in rows)


@git
def test_history_report_and_cli_resolve_subdir_scan_locations(tmp_path):
    import json

    from pqreadiness.cli import main

    repo = make_repo(tmp_path / "repo")
    (repo / "a.py").write_text("import hashlib\nhashlib.md5(b'x')\n")
    commit(repo, "root a.py adds md5")
    sub = repo / "sub"
    sub.mkdir()
    (sub / "a.py").write_text("import hashlib\nhashlib.md5(b'x')\n")
    sub_sha = commit(repo, "sub/a.py adds md5")

    item = [{"algorithm": "MD5", "severity": "critical", "location": "a.py",
             "line": 2, "evidence": "hashlib.md5(b'x')"}]
    assert history_report(repo, item, base=sub)[0]["commit"] == sub_sha

    out = tmp_path / "out"
    assert main(["scan", str(sub), "--out", str(out), "--git-history"]) == 0
    rows = json.loads((out / "git-history.json").read_text(encoding="utf-8"))
    assert rows[0]["location"] == "a.py"
    assert rows[0]["commit"] == sub_sha


@git
def test_history_report_cli_resolves_multiple_targets(tmp_path):
    import json

    from pqreadiness.cli import main

    repo = make_repo(tmp_path / "repo")
    (repo / "a.py").write_text("import hashlib\nhashlib.md5(b'x')\n")
    root_sha = commit(repo, "root a.py adds md5")
    sub = repo / "sub"
    sub.mkdir()
    (sub / "b.py").write_text("import hashlib\nhashlib.md5(b'x')\n")
    sub_sha = commit(repo, "sub/b.py adds md5")

    out = tmp_path / "out"
    assert main(["scan", str(repo / "a.py"), str(sub), "--out", str(out),
                 "--git-history"]) == 0
    rows = json.loads((out / "git-history.json").read_text(encoding="utf-8"))
    by_location = {row["location"]: row["commit"] for row in rows}
    assert by_location["a.py"] == root_sha
    assert by_location["b.py"] == sub_sha
