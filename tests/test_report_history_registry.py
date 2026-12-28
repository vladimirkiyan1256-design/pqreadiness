"""A2: реестр отчётной истории, активная цепочка и миграция T -> S2 -> R2."""
from __future__ import annotations

import copy
import importlib.util
import json
import os
import subprocess
from pathlib import Path

import pytest


SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "check_reports.py"


@pytest.fixture(scope="module")
def check_reports():
    spec = importlib.util.spec_from_file_location("pqr_check_reports_a2", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def _git(root: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(root), *args], check=True, capture_output=True,
        text=True, env={**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@e",
                        "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@e"},
    ).stdout.strip()


def _commit(root: Path, files: dict[str, str], message: str) -> str:
    for rel, text in files.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    _git(root, "add", "-A")
    _git(root, "commit", "-q", "-m", message)
    return _git(root, "rev-parse", "HEAD")


def _repo(tmp_path: Path, tip_value: str = "4e6d37fa22eb81d3c4e89edc7873ff616f3b5492") -> Path:
    root = tmp_path / "repo"
    root.mkdir()
    _git(root, "init", "-q")
    _git(root, "remote", "add", "origin", "https://github.com/vladimirkiyan1256-design/pqreadiness.git")
    _commit(root, {"README.md": "base\n"}, "root")
    _commit(root, {"scripts/x.py": "one\n"}, "source")
    _commit(root, {"pqreadiness-out/scan.json": "{}\n", "src/a.py": "one\n"}, "mixed")
    _commit(root, {"pqreadiness-out/snapshot.json": "{}\n"}, "incomplete")
    _commit(root, {
        "pqreadiness-out/scan.json": '{"complete": 1}\n',
        "pqreadiness-out/snapshot.json": '{"complete": 1}\n',
        "pqreadiness-out/sarif.json": '{"complete": 1}\n',
        "pqreadiness-out/cbom.json": '{"complete": 1}\n',
        "pqreadiness-out/vex.json": '{"complete": 1}\n',
        "pqreadiness-out/report.md": "complete\n",
        "pqreadiness-out/report.html": "<p>complete</p>\n",
        "pqreadiness-out/report.pdf": "%PDF-1.4 complete\n",
    }, "complete")
    _commit(root, {"src/b.py": "two\n"}, "source after complete")
    _commit(root, {"pqreadiness-out/scan.json": '{"mixed": 2}\n', "src/c.py": "three\n"}, "mixed 2")
    _commit(root, {"pqreadiness-out/snapshot.json": '{"incomplete": 3}\n'}, "incomplete 2")
    return root


def _registry_for(check_reports, root: Path, tip: str) -> dict:
    records, _complete = check_reports.derive_history(root, tip)
    aliases: dict[tuple[str, ...], str] = {}
    for index, record in enumerate(records, start=1):
        record["row"] = index
        key = tuple(record["changed_paths"])
        if key not in aliases:
            aliases[key] = f"SET{len(aliases) + 1:02d}"
        record["path_set_alias"] = aliases[key]
    return {
        "schema_version": 1,
        "audit_scope": {
            "tip": tip,
            "traversal": check_reports.TRAVERSAL_TEXT,
            "report_paths": list(check_reports.REPORT_PATHS),
            "source_excludes": ["pqreadiness-out", "benchmarks/report.json", "benchmarks/report.md"],
            "grandfathered_through": tip,
        },
        "records": records,
    }


def test_real_registry_is_valid_and_has_63_records(check_reports):
    data = check_reports.load_registry(
        Path(__file__).resolve().parent.parent / "pqreadiness/data/report_history_registry.json")
    assert len(data["records"]) == 63
    assert check_reports.registry_problems(Path(__file__).resolve().parent.parent, data) == []
    assert len({record["commit"] for record in data["records"]}) == 63


def test_registry_tampering_fails_closed(check_reports, tmp_path):
    root = _repo(tmp_path)
    tip = _git(root, "rev-parse", "HEAD")
    registry = _registry_for(check_reports, root, tip)
    assert check_reports.registry_problems(root, registry, expected_tip=tip) == []

    mutations = {
        "abbrev commit": lambda r: r["records"][0].__setitem__("commit", r["records"][0]["commit"][:12]),
        "parent": lambda r: r["records"][0]["parents"].append("0" * 40),
        "date": lambda r: r["records"][0].__setitem__("committed_at", "2000-01-01T00:00:00+00:00"),
        "class": lambda r: r["records"][0].__setitem__("class", "MERGE_MIXED"),
        "path": lambda r: r["records"][0]["changed_paths"].append("src/fake.py"),
        "count": lambda r: r["records"][0].__setitem__("report_count", 99),
        "wildcard": lambda r: r["records"][0]["changed_paths"].__setitem__(0, "src/*.py"),
        "duplicate path": lambda r: r["records"][0]["changed_paths"].append(
            r["records"][0]["changed_paths"][0]),
        "missing record": lambda r: r["records"].pop(),
        "extra record": lambda r: r["records"].append(copy.deepcopy(r["records"][0])),
        "reorder": lambda r: r["records"].reverse(),
        "alias": lambda r: r["records"][1].__setitem__("path_set_alias", r["records"][0]["path_set_alias"]),
        "scope path": lambda r: r["audit_scope"]["report_paths"].append("pqreadiness-out/extra.json"),
        "scope tip": lambda r: r["audit_scope"].__setitem__("tip", "0" * 40),
        "scope grandfathered_through": lambda r: r["audit_scope"].__setitem__(
            "grandfathered_through", "0" * 40),
        "grandfathered marked active": lambda r: r["records"][0].update(
            active=True, grandfathered=False, grandfathering_reason=None),
        "active with reason": lambda r: r["records"][0].update(
            active=False, grandfathered=False, grandfathering_reason="x"),
    }
    for name, mutate in mutations.items():
        candidate = copy.deepcopy(registry)
        mutate(candidate)
        assert check_reports.registry_problems(root, candidate, expected_tip=tip), name


def test_registry_rejects_wrong_or_missing_origin(check_reports, tmp_path):
    root = _repo(tmp_path)
    tip = _git(root, "rev-parse", "HEAD")
    registry = _registry_for(check_reports, root, tip)
    _git(root, "remote", "set-url", "origin", "/tmp/local-repo")
    assert check_reports.origin_problems(root)
    assert check_reports.registry_problems(root, registry, expected_tip=tip)


def test_origin_git_suffix_and_trailing_slash_are_equivalent(check_reports, tmp_path):
    root = _repo(tmp_path)
    canonical = check_reports.CANONICAL_ORIGIN
    for url in (canonical, canonical[:-4], canonical[:-4] + "/", canonical + "/"):
        _git(root, "remote", "set-url", "origin", url)
        assert check_reports.origin_problems(root) == [], url
    for url in ("https://github.com/vladimirkiyan1256-design/other.git",
                "https://github.com/vladimirkiyan1256-design/pqreadiness-fork",
                "https://github.com/vladimirkiyan1256-design/other",
                "https://user:pass@github.com/vladimirkiyan1256-design/pqreadiness.git",
                "https://github.com:8443/vladimirkiyan1256-design/pqreadiness.git",
                "https://github.com/vladimirkiyan1256-design/pqreadiness.git?ref=main",
                "https://github.com/vladimirkiyan1256-design/pqreadiness.git#frag",
                "https://evil.example/vladimirkiyan1256-design/pqreadiness.git",
                "http://github.com/vladimirkiyan1256-design/pqreadiness.git",
                "/tmp/local-repo"):
        _git(root, "remote", "set-url", "origin", url)
        assert check_reports.origin_problems(root), url


def test_derive_history_classifies_and_orders(check_reports, tmp_path):
    root = _repo(tmp_path)
    tip = _git(root, "rev-parse", "HEAD")
    records, complete = check_reports.derive_history(root, tip)
    assert [r["class"] for r in records] == [
        "REPORT_ONLY_INCOMPLETE", "MIXED", "REPORT_ONLY_INCOMPLETE", "MIXED"]
    assert [r["active"] for r in records] == [False, False, False, False]
    assert [r["grandfathered"] for r in records] == [True, True, True, True]
    assert all(r["grandfathering_reason"] == check_reports.GRANDFATHER_REASON
               for r in records)
    assert records[0]["parents"] == [_git(root, "rev-parse", tip + "^")]
    assert len(complete) == 1
    boundary = complete[0]
    newer, newer_complete = check_reports.derive_history(root, tip, boundary=boundary)
    assert [r["class"] for r in newer] == [
        "REPORT_ONLY_INCOMPLETE", "MIXED", "REPORT_ONLY_INCOMPLETE", "MIXED"]
    assert [r["active"] for r in newer] == [True, True, False, False]
    assert [r["grandfathered"] for r in newer] == [False, False, True, True]
    assert [r["grandfathering_reason"] for r in newer] == [
        None, None, check_reports.GRANDFATHER_REASON, check_reports.GRANDFATHER_REASON]
    assert newer_complete == complete


def test_independent_extraction_matches_derived_set(check_reports, tmp_path):
    root = _repo(tmp_path)
    tip = _git(root, "rev-parse", "HEAD")
    records, complete = check_reports.derive_history(root, tip)
    extracted = check_reports.independent_report_touching(root, tip)
    assert set(extracted) == {r["commit"] for r in records} | set(complete)
    registry = _registry_for(check_reports, root, tip)
    assert check_reports.registry_problems(root, registry, expected_tip=tip) == []


def test_independent_extraction_mismatch_fails_closed(check_reports, tmp_path, monkeypatch):
    root = _repo(tmp_path)
    tip = _git(root, "rev-parse", "HEAD")
    registry = _registry_for(check_reports, root, tip)
    monkeypatch.setattr(check_reports, "independent_report_touching",
                        lambda r, t: check_reports._first_parent_chain(r, t)[:1])
    problems = check_reports.registry_problems(root, registry, expected_tip=tip)
    assert any("независим" in p and "извлечен" in p for p in problems)


def test_active_chain_counts_only_violations_after_boundary(check_reports, tmp_path):
    root = _repo(tmp_path)
    tip = _git(root, "rev-parse", "HEAD")
    _records, complete = check_reports.derive_history(root, tip)
    boundary = complete[0]
    assert check_reports.active_chain_violations(root, tip, boundary=tip) == []
    violations = check_reports.active_chain_violations(root, tip, boundary=boundary)
    assert [v["class"] for v in violations] == ["REPORT_ONLY_INCOMPLETE", "MIXED"]
    new_source = _commit(root, {"src/d.py": "four\n"}, "source after tip")
    assert [v["class"] for v in
            check_reports.active_chain_violations(root, new_source, boundary=boundary)] == [
                "REPORT_ONLY_INCOMPLETE", "MIXED"]
    bad = _commit(root, {"pqreadiness-out/scan.json": "{}\n", "src/e.py": "5\n"},
                  "mixed after boundary")
    after = check_reports.active_chain_violations(root, bad, boundary=tip)
    assert [(v["commit"], v["class"]) for v in after] == [(bad, "MIXED")]
    assert check_reports.active_chain_problems(root, bad, boundary=tip)
    with pytest.raises(check_reports.CheckError):
        check_reports.active_chain_violations(root, tip, boundary="0" * 40)


def test_active_chain_empty_after_complete_report_only(check_reports, tmp_path):
    root = _repo(tmp_path)
    tip = _git(root, "rev-parse", "HEAD")
    fixed = _commit(root, {
        "pqreadiness-out/report.html": "<p>h</p>\n", "pqreadiness-out/report.md": "m\n",
        "pqreadiness-out/report.pdf": "%PDF-1.4 p\n", "pqreadiness-out/sarif.json": '{"fixed": 1}\n',
        "pqreadiness-out/cbom.json": '{"fixed": 1}\n', "pqreadiness-out/vex.json": '{"fixed": 1}\n',
        "pqreadiness-out/snapshot.json": '{"fixed": 1}\n',
        "pqreadiness-out/scan.json": '{"fixed": 1}\n',
    }, "report only complete")
    assert check_reports.active_chain_violations(root, fixed, boundary=tip) == []
    assert check_reports.active_chain_problems(root, fixed, boundary=tip) == []
    incomplete = _commit(root, {"pqreadiness-out/scan.json": '{"again": 1}\n'},
                         "incomplete after complete")
    assert check_reports.active_chain_problems(root, incomplete, boundary=tip)


def test_dirty_guards_and_leftover_publication(check_reports, tmp_path):
    root = _repo(tmp_path)
    report = root / "pqreadiness-out"
    assert check_reports.dirty_source_problems(root, report) == []
    assert check_reports.dirty_report_problems(root, report) == []
    (root / "pqreadiness-out/scan.json").write_text('{"x": 1}\n', encoding="utf-8")
    assert check_reports.dirty_report_problems(root, report) != []
    _git(root, "add", "pqreadiness-out/scan.json")
    _git(root, "commit", "-q", "-m", "report")
    assert check_reports.dirty_report_problems(root, report) == []
    (root / "src/untracked.py").write_text("u\n", encoding="utf-8")
    assert check_reports.dirty_source_problems(root, report) == []
    (root / "src/a.py").write_text("changed\n", encoding="utf-8")
    assert check_reports.dirty_source_problems(root, report)
    (root / "pqreadiness-out/extra.json").write_text("{}\n", encoding="utf-8")
    assert check_reports.dirty_report_problems(root, report)
    (root / (check_reports.STAGE_PREFIX + "left")).mkdir()
    assert check_reports.leftover_publication_problems(root)
    (root / (check_reports.BACKUP_PREFIX + "left")).mkdir()
    assert len(check_reports.leftover_publication_problems(root)) == 2


def test_migration_state_and_no_s2_no_writes(check_reports, tmp_path):
    root = _repo(tmp_path)
    tip = _git(root, "rev-parse", "HEAD")
    assert check_reports.migration_state(root, tip)[0] == "NO_S2"
    status, message = check_reports.migrate_reports(root, root / "pqreadiness-out", tip=tip)
    assert status == 1
    assert "S2 отсутствует" in message
    s2 = _commit(root, {"README.md": "registry\n"}, "S2")
    assert check_reports.migration_state(root, tip)[0] == "S2_ONLY"
    mixed = _commit(root, {"pqreadiness-out/scan.json": "{}\n", "src/z.py": "z\n"}, "bad R2")
    assert check_reports.migration_state(root, tip)[0] == "AMBIGUOUS"
    assert mixed


def test_migration_ambiguous_mixed_s2_and_invalid_r2(check_reports, tmp_path):
    root = _repo(tmp_path)
    tip = _git(root, "rev-parse", "HEAD")
    _commit(root, {"pqreadiness-out/scan.json": "{}\n", "README.md": "x\n"}, "mixed S2")
    assert check_reports.migration_state(root, tip)[0] == "AMBIGUOUS"
    status, message = check_reports.migrate_reports(root, root / "pqreadiness-out", tip=tip)
    assert status == 1 and "неоднозначное" in message


def test_validate_staged_reports_rejects_extra_or_partial(check_reports, tmp_path):
    staging = tmp_path / "staging"
    staging.mkdir()
    (staging / "scan.json").write_text("{}\n", encoding="utf-8")
    problems = check_reports.validate_staged_reports(staging, "a" * 40)
    assert problems
    for name in check_reports.REQUIRED:
        (staging / name).write_text("{}\n", encoding="utf-8")
    problems = check_reports.validate_staged_reports(staging, "a" * 40)
    assert problems
    (staging / "extra.txt").write_text("x\n", encoding="utf-8")
    assert check_reports._staged_file_problems(staging)


def test_publish_is_not_called_when_validation_fails(check_reports, tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    report = root / "pqreadiness-out"
    report.mkdir()
    (report / "old.txt").write_text("old\n", encoding="utf-8")

    def bad_generator(out: Path) -> None:
        (out / "scan.json").write_text("{}\n", encoding="utf-8")

    with pytest.raises(check_reports.CheckError):
        check_reports._stage_and_publish(root, report, "a" * 40, generator=bad_generator)
    assert (report / "old.txt").is_file()
    assert not list(root.glob(check_reports.STAGE_PREFIX + "*"))


def test_check_clean_head_fails_closed_on_registry_and_chain(check_reports, tmp_path):
    root = _repo(tmp_path)
    tip = _git(root, "rev-parse", "HEAD")
    report = root / "pqreadiness-out"
    problems, head, findings = check_reports.check_clean_head(root, report, tip=tip)
    assert problems and "реестра" in problems[0]
    _commit(root, {"pqreadiness/data/report_history_registry.json": "{}\n"}, "S2 registry")
    problems, head, findings = check_reports.check_clean_head(root, report, tip=tip)
    assert problems and head is None


def _report_tree(root: Path) -> dict[str, str]:
    report = root / "pqreadiness-out"
    return {path.name: path.read_text(encoding="utf-8") for path in sorted(report.iterdir())}


def test_publish_second_rename_exception_restores_backup_and_keeps_staging(
        check_reports, tmp_path, monkeypatch):
    root = tmp_path / "root"
    root.mkdir()
    report = root / "pqreadiness-out"
    report.mkdir()
    (report / "old.txt").write_text("old\n", encoding="utf-8")
    staging = root / "staging"
    staging.mkdir()
    (staging / "scan.json").write_text("{}\n", encoding="utf-8")
    real_replace = os.replace
    calls = []

    def flaky(src, dst):
        calls.append((Path(src), Path(dst)))
        if Path(src) == staging:
            raise OSError(5, "simulated second rename failure")
        return real_replace(src, dst)

    monkeypatch.setattr(check_reports.os, "replace", flaky)
    with pytest.raises(OSError):
        check_reports.publish_reports(root, report, staging)
    assert (report / "old.txt").read_text(encoding="utf-8") == "old\n"
    assert not (report / "scan.json").exists()
    assert (staging / "scan.json").is_file()
    assert not list(root.glob(check_reports.BACKUP_PREFIX + "*"))
    assert calls[0][1].name.startswith(check_reports.BACKUP_PREFIX)
    assert calls[1][0] == staging
    assert calls[2][0].name.startswith(check_reports.BACKUP_PREFIX)
    assert calls[2][1] == report


def test_publish_rollback_failure_keeps_backup_and_blocks_next_publish(
        check_reports, tmp_path, monkeypatch):
    root = tmp_path / "root"
    root.mkdir()
    report = root / "pqreadiness-out"
    report.mkdir()
    (report / "old.txt").write_text("old\n", encoding="utf-8")
    staging = root / "staging"
    staging.mkdir()
    (staging / "scan.json").write_text("{}\n", encoding="utf-8")
    real_replace = os.replace
    backup_seen = {}

    def flaky(src, dst):
        src = Path(src)
        dst = Path(dst)
        if src == staging:
            raise OSError(5, "simulated second rename failure")
        if src.name.startswith(check_reports.BACKUP_PREFIX) and dst == report:
            backup_seen["backup"] = src
            raise OSError(5, "simulated rollback failure")
        return real_replace(src, dst)

    monkeypatch.setattr(check_reports.os, "replace", flaky)
    with pytest.raises(check_reports.CheckError) as excinfo:
        check_reports.publish_reports(root, report, staging)
    backup = backup_seen["backup"]
    assert backup.is_dir() and (backup / "old.txt").read_text(encoding="utf-8") == "old\n"
    assert not report.exists()
    assert (staging / "scan.json").is_file()
    assert backup.name in str(excinfo.value)
    assert "не удалён" in str(excinfo.value)
    with pytest.raises(check_reports.CheckError):
        check_reports.publish_reports(root, report, staging)
    assert backup.is_dir() and (backup / "old.txt").exists()
    assert not report.exists()
    assert (staging / "scan.json").is_file()


def test_stage_and_publish_keeps_temporary_staging_after_publication_error(
        check_reports, tmp_path, monkeypatch):
    root = tmp_path / "root"
    root.mkdir()
    report = root / "pqreadiness-out"
    report.mkdir()
    (report / "old.txt").write_text("old\n", encoding="utf-8")
    real_replace = os.replace
    calls = []

    def flaky(src, dst):
        src, dst = Path(src), Path(dst)
        calls.append((src, dst))
        if src.name == "report" and dst == report:
            raise OSError(5, "simulated second rename failure")
        return real_replace(src, dst)

    monkeypatch.setattr(check_reports.os, "replace", flaky)
    monkeypatch.setattr(check_reports, "validate_staged_reports", lambda *a, **k: [])
    with pytest.raises(OSError):
        check_reports._stage_and_publish(
            root, report, "a" * 40,
            generator=lambda out: (out / "scan.json").write_text("{}\n", encoding="utf-8"))
    assert (report / "old.txt").read_text(encoding="utf-8") == "old\n"
    assert not (report / "scan.json").exists()
    assert not list(root.glob(check_reports.BACKUP_PREFIX + "*"))
    holders = list(root.glob(check_reports.STAGE_PREFIX + "*"))
    assert len(holders) == 1
    staging = holders[0] / "report"
    assert (staging / "scan.json").is_file()
    assert calls[0][0] == report and calls[0][1].name.startswith(check_reports.BACKUP_PREFIX)
    assert calls[1] == (staging, report)
    assert calls[2][0].name.startswith(check_reports.BACKUP_PREFIX) and calls[2][1] == report
    problems = check_reports.leftover_publication_problems(root)
    assert len(problems) == 1 and holders[0].name in problems[0]
    called = []
    with pytest.raises(check_reports.CheckError):
        check_reports._stage_and_publish(
            root, report, "a" * 40, generator=lambda out: called.append(out))
    assert called == []


def test_stage_and_publish_keeps_backup_and_staging_when_rollback_fails(
        check_reports, tmp_path, monkeypatch):
    root = tmp_path / "root"
    root.mkdir()
    report = root / "pqreadiness-out"
    report.mkdir()
    (report / "old.txt").write_text("old\n", encoding="utf-8")
    real_replace = os.replace
    backups = []

    def flaky(src, dst):
        src, dst = Path(src), Path(dst)
        if src.name == "report" and dst == report:
            raise OSError(5, "simulated second rename failure")
        if src.name.startswith(check_reports.BACKUP_PREFIX) and dst == report:
            backups.append(src)
            raise OSError(5, "simulated rollback failure")
        return real_replace(src, dst)

    monkeypatch.setattr(check_reports.os, "replace", flaky)
    monkeypatch.setattr(check_reports, "validate_staged_reports", lambda *a, **k: [])
    with pytest.raises(check_reports.CheckError) as excinfo:
        check_reports._stage_and_publish(
            root, report, "a" * 40,
            generator=lambda out: (out / "scan.json").write_text("{}\n", encoding="utf-8"))
    assert len(backups) == 1
    backup = backups[0]
    assert backup.is_dir() and (backup / "old.txt").read_text(encoding="utf-8") == "old\n"
    assert not report.exists()
    holders = list(root.glob(check_reports.STAGE_PREFIX + "*"))
    assert len(holders) == 1
    assert (holders[0] / "report" / "scan.json").is_file()
    assert backup.name in str(excinfo.value)
    assert "не удалён" in str(excinfo.value)
    problems = check_reports.leftover_publication_problems(root)
    assert len(problems) == 2
    assert any(backup.name in line for line in problems)
    assert any(holders[0].name in line for line in problems)
    with pytest.raises(check_reports.CheckError):
        check_reports._stage_and_publish(root, report, "a" * 40, generator=lambda out: None)


def test_stage_and_publish_publishes_and_removes_temporary_holder(
        check_reports, tmp_path, monkeypatch):
    root = tmp_path / "root"
    root.mkdir()
    report = root / "pqreadiness-out"
    report.mkdir()
    (report / "old.txt").write_text("old\n", encoding="utf-8")
    monkeypatch.setattr(check_reports, "validate_staged_reports", lambda *a, **k: [])
    check_reports._stage_and_publish(
        root, report, "a" * 40,
        generator=lambda out: (out / "scan.json").write_text("{}\n", encoding="utf-8"))
    assert (report / "scan.json").is_file()
    assert not (report / "old.txt").exists()
    assert not list(root.glob(check_reports.STAGE_PREFIX + "*"))
    assert not list(root.glob(check_reports.BACKUP_PREFIX + "*"))
    assert check_reports.leftover_publication_problems(root) == []


def test_publish_reports_ignores_only_the_active_holder(check_reports, tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    report = root / "pqreadiness-out"
    report.mkdir()
    (report / "old.txt").write_text("old\n", encoding="utf-8")
    holder = root / (check_reports.STAGE_PREFIX + "active")
    staging = holder / "report"
    staging.mkdir(parents=True)
    (staging / "scan.json").write_text("{}\n", encoding="utf-8")
    other = root / (check_reports.STAGE_PREFIX + "other")
    other.mkdir()
    with pytest.raises(check_reports.CheckError) as excinfo:
        check_reports.publish_reports(root, report, staging, holder=holder)
    assert other.name in str(excinfo.value)
    assert holder.name not in str(excinfo.value)
    assert (report / "old.txt").exists()


def test_publish_success_replaces_report_and_removes_backup(check_reports, tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    report = root / "pqreadiness-out"
    report.mkdir()
    (report / "old.txt").write_text("old\n", encoding="utf-8")
    staging = root / "staging"
    staging.mkdir()
    (staging / "scan.json").write_text("{}\n", encoding="utf-8")
    check_reports.publish_reports(root, report, staging)
    assert (report / "scan.json").is_file()
    assert not (report / "old.txt").exists()
    assert not staging.exists()
    assert check_reports.leftover_publication_problems(root) == []


def test_crash_between_two_renames_leftover_refuses_and_no_auto_repair(check_reports, tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    report = root / "pqreadiness-out"
    backup = root / (check_reports.BACKUP_PREFIX + "crash")
    backup.mkdir()
    (backup / "old.txt").write_text("old\n", encoding="utf-8")
    holder = root / (check_reports.STAGE_PREFIX + "crash")
    staging = holder / "report"
    staging.mkdir(parents=True)
    (staging / "scan.json").write_text("{}\n", encoding="utf-8")
    problems = check_reports.leftover_publication_problems(root)
    assert len(problems) == 2
    assert all("rename(2)" in problem for problem in problems)
    with pytest.raises(check_reports.CheckError):
        check_reports.publish_reports(root, report, staging)
    called = []
    with pytest.raises(check_reports.CheckError):
        check_reports._stage_and_publish(
            root, report, "a" * 40, generator=lambda out: called.append(out))
    assert called == []
    assert backup.is_dir() and (backup / "old.txt").is_file()
    assert staging.is_dir() and (staging / "scan.json").is_file()
    assert not report.exists()

    mig_tmp = tmp_path / "mig"
    mig_tmp.mkdir()
    mig_root = _repo(mig_tmp)
    leftover = mig_root / (check_reports.BACKUP_PREFIX + "left")
    leftover.mkdir()
    with pytest.raises(check_reports.CheckError):
        check_reports.migrate_reports(mig_root, mig_root / "pqreadiness-out")
    assert leftover.is_dir()


def test_s2_precondition_source_commit_equals_s2(check_reports, tmp_path):
    root = _repo(tmp_path)
    tip = _git(root, "rev-parse", "HEAD")
    s2 = _commit(root, {"README.md": "registry\n"}, "S2 source")
    assert check_reports.source_commit_in_rev(root, s2) == s2
    assert check_reports.s2_commit_problems(root, s2, tip=tip) == []
    assert check_reports.migration_state(root, tip) == ("S2_ONLY", s2, None)


def test_s2_precondition_rejects_empty_commit_and_blocks_r2(check_reports, tmp_path):
    root = _repo(tmp_path)
    tip = _git(root, "rev-parse", "HEAD")
    before = _report_tree(root)
    _git(root, "commit", "-q", "--allow-empty", "-m", "empty S2")
    s2 = _git(root, "rev-parse", "HEAD")
    problems = check_reports.s2_commit_problems(root, s2, tip=tip)
    assert any("source_commit(S2)" in problem for problem in problems), problems
    assert any("source-несущих" in problem for problem in problems), problems
    assert check_reports.migration_state(root, tip)[0] == "AMBIGUOUS"
    status, message = check_reports.migrate_reports(root, root / "pqreadiness-out", tip=tip)
    assert status == 1 and "неоднозначное" in message
    assert _report_tree(root) == before
    assert not list(root.glob(check_reports.STAGE_PREFIX + "*"))
    assert not list(root.glob(check_reports.BACKUP_PREFIX + "*"))


def test_s2_precondition_rejects_excluded_only_change(check_reports, tmp_path):
    root = _repo(tmp_path)
    tip = _git(root, "rev-parse", "HEAD")
    before = _report_tree(root)
    s2 = _commit(root, {"benchmarks/report.json": "{}\n"}, "report benchmark only")
    assert check_reports.source_commit_in_rev(root, s2) != s2
    problems = check_reports.s2_commit_problems(root, s2, tip=tip)
    assert any("source_commit(S2)" in problem for problem in problems), problems
    assert check_reports.migration_state(root, tip)[0] == "AMBIGUOUS"
    status, message = check_reports.migrate_reports(root, root / "pqreadiness-out", tip=tip)
    assert status == 1 and "неоднозначное" in message
    assert _report_tree(root) == before
    assert not list(root.glob(check_reports.STAGE_PREFIX + "*"))
    assert not list(root.glob(check_reports.BACKUP_PREFIX + "*"))


def test_s2_precondition_rejects_report_path_touch(check_reports, tmp_path):
    root = _repo(tmp_path)
    tip = _git(root, "rev-parse", "HEAD")
    before = _report_tree(root)
    s2 = _commit(root, {"pqreadiness-out/scan.json": '{"mixed": 9}\n'}, "report touching")
    (root / "pqreadiness-out" / "scan.json").write_text(before["scan.json"], encoding="utf-8")
    problems = check_reports.s2_commit_problems(root, s2, tip=tip)
    assert any("отчётные артефакты" in problem for problem in problems), problems
    assert check_reports.migration_state(root, tip)[0] == "AMBIGUOUS"
    status, message = check_reports.migrate_reports(root, root / "pqreadiness-out", tip=tip)
    assert status == 1 and "неоднозначное" in message
    assert _report_tree(root) == before
    assert not list(root.glob(check_reports.STAGE_PREFIX + "*"))
    assert not list(root.glob(check_reports.BACKUP_PREFIX + "*"))


def test_s2_precondition_rejects_merge_commit(check_reports, tmp_path):
    root = _repo(tmp_path)
    tip = _git(root, "rev-parse", "HEAD")
    branch = _git(root, "rev-parse", "--abbrev-ref", "HEAD")
    before = _report_tree(root)
    _git(root, "checkout", "-q", "-b", "side")
    _commit(root, {"src/side.py": "side\n"}, "side source")
    _git(root, "checkout", "-q", branch)
    _git(root, "merge", "--no-ff", "-q", "-m", "merge side", "side")
    s2 = _git(root, "rev-parse", "HEAD")
    problems = check_reports.s2_commit_problems(root, s2, tip=tip)
    assert any("единственного родителя" in problem for problem in problems), problems
    assert check_reports.migration_state(root, tip)[0] == "AMBIGUOUS"
    status, message = check_reports.migrate_reports(root, root / "pqreadiness-out", tip=tip)
    assert status == 1 and "неоднозначное" in message
    assert _report_tree(root) == before
    assert not list(root.glob(check_reports.STAGE_PREFIX + "*"))
    assert not list(root.glob(check_reports.BACKUP_PREFIX + "*"))


def test_s2_precondition_rejects_wrong_parent(check_reports, tmp_path):
    root = _repo(tmp_path)
    tip = _git(root, "rev-parse", "HEAD")
    _git(root, "checkout", "-q", tip + "~1")
    s2 = _commit(root, {"src/wrong_parent.py": "x\n"}, "wrong parent S2")
    assert _git(root, "rev-parse", s2 + "^") != tip
    before = _report_tree(root)
    problems = check_reports.s2_commit_problems(root, s2, tip=tip)
    assert any("единственного родителя" in problem for problem in problems), problems
    assert not any("source_commit(S2)" in problem for problem in problems), problems
    with pytest.raises(check_reports.CheckError):
        check_reports.migrate_reports(root, root / "pqreadiness-out", tip=tip)
    assert _report_tree(root) == before
    assert not list(root.glob(check_reports.STAGE_PREFIX + "*"))
    assert not list(root.glob(check_reports.BACKUP_PREFIX + "*"))


@pytest.fixture(autouse=True)
def _isolate_actions_event(monkeypatch):
    monkeypatch.delenv("GITHUB_EVENT_NAME", raising=False)
    monkeypatch.delenv("GITHUB_EVENT_PATH", raising=False)


def _write_event(tmp_path: Path, payload: object) -> Path:
    event = tmp_path / "event.json"
    event.write_text(json.dumps(payload), encoding="utf-8")
    return event


def _pr_repo(check_reports, tmp_path: Path):
    root = tmp_path / "repo"
    root.mkdir()
    _git(root, "init", "-q")
    _git(root, "remote", "add", "origin", "https://github.com/vladimirkiyan1256-design/pqreadiness.git")
    _commit(root, {"README.md": "base\n"}, "root")
    _commit(root, {"src/a.py": "one\n"}, "source")
    _commit(root, {"pqreadiness-out/scan.json": "{}\n", "src/a.py": "one\n"}, "mixed")
    _commit(root, {"pqreadiness-out/report.md": "{}\n"}, "incomplete")
    _commit(root, {f"pqreadiness-out/{name}": f"old {name}\n"
                   for name in check_reports.REQUIRED}, "complete")
    tip = _commit(root, {"src/b.py": "two\n"}, "tip source")
    _git(root, "checkout", "-q", "--detach", tip)
    base_tip = _commit(root, {"src/base.py": "base advance\n"}, "base advance")
    _git(root, "checkout", "-q", "--detach", tip)
    _git(root, "checkout", "-q", "-b", "pr")
    s_pr = _commit(root, {"src/c.py": "three\n"}, "pr source")
    r_commit = _commit(root, {f"pqreadiness-out/{name}": f"new {name}\n"
                              for name in check_reports.REQUIRED}, "pr reports")
    registry = _registry_for(check_reports, root, tip)
    pr_head = _commit(root, {"pqreadiness/data/report_history_registry.json":
                             json.dumps(registry, indent=1) + "\n"}, "pr registry")
    _git(root, "checkout", "-q", "--detach", base_tip)
    _git(root, "merge", "--no-ff", "-q", "-m", "synthetic merge", pr_head)
    merge = _git(root, "rev-parse", "HEAD")
    return {
        "root": root, "tip": tip, "base_tip": base_tip, "s_pr": s_pr,
        "r_commit": r_commit, "pr_head": pr_head, "merge": merge,
    }


def test_pull_request_context_requires_exact_event_name(check_reports, tmp_path, monkeypatch):
    scenario = _pr_repo(check_reports, tmp_path)
    payload = {"pull_request": {"base": {"sha": scenario["base_tip"]},
                                "head": {"sha": scenario["pr_head"]}}}
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(_write_event(tmp_path, payload)))
    monkeypatch.delenv("GITHUB_EVENT_NAME", raising=False)
    assert check_reports._pull_request_context(scenario["root"]) is None
    for name in ("push", "workflow_dispatch", "Pull_Request", "", "pull_request "):
        monkeypatch.setenv("GITHUB_EVENT_NAME", name)
        assert check_reports._pull_request_context(scenario["root"]) is None
    monkeypatch.setenv("GITHUB_EVENT_NAME", "pull_request")
    assert check_reports._pull_request_context(scenario["root"]) == (
        scenario["base_tip"], scenario["pr_head"])


def test_pull_request_context_rejects_bad_input_fail_closed(check_reports, tmp_path, monkeypatch):
    scenario = _pr_repo(check_reports, tmp_path)
    root = scenario["root"]
    monkeypatch.setenv("GITHUB_EVENT_NAME", "pull_request")

    monkeypatch.delenv("GITHUB_EVENT_PATH", raising=False)
    with pytest.raises(check_reports.CheckError):
        check_reports._pull_request_context(root)

    monkeypatch.setenv("GITHUB_EVENT_PATH", str(tmp_path / "missing.json"))
    with pytest.raises(check_reports.CheckError):
        check_reports._pull_request_context(root)

    broken = tmp_path / "broken.json"
    broken.write_text("{not json", encoding="utf-8")
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(broken))
    with pytest.raises(check_reports.CheckError):
        check_reports._pull_request_context(root)

    bad_payloads = [
        [],
        {},
        {"pull_request": "x"},
        {"pull_request": {"base": {}, "head": {"sha": scenario["pr_head"]}}},
        {"pull_request": {"base": {"sha": scenario["base_tip"]}, "head": {}}},
        {"pull_request": {"base": {"sha": scenario["base_tip"][:12]},
                          "head": {"sha": scenario["pr_head"]}}},
        {"pull_request": {"base": {"sha": "B" * 40},
                          "head": {"sha": scenario["pr_head"]}}},
        {"pull_request": {"base": {"sha": scenario["base_tip"]},
                          "head": {"sha": scenario["pr_head"] + "0"}}},
        {"pull_request": {"base": {"sha": scenario["base_tip"]}, "head": {"sha": 42}}},
    ]
    for payload in bad_payloads:
        monkeypatch.setenv("GITHUB_EVENT_PATH", str(_write_event(tmp_path, payload)))
        with pytest.raises(check_reports.CheckError):
            check_reports._pull_request_context(root)


def test_pull_request_context_rejects_non_commit_objects(check_reports, tmp_path, monkeypatch):
    scenario = _pr_repo(check_reports, tmp_path)
    root = scenario["root"]
    pr_head = scenario["pr_head"]
    blob = _git(root, "rev-parse", f"{pr_head}:README.md")
    tree = _git(root, "rev-parse", f"{pr_head}^{{tree}}")
    monkeypatch.setenv("GITHUB_EVENT_NAME", "pull_request")
    for bad in (blob, tree, "0" * 40):
        payload = {"pull_request": {"base": {"sha": bad}, "head": {"sha": pr_head}}}
        monkeypatch.setenv("GITHUB_EVENT_PATH", str(_write_event(tmp_path, payload)))
        with pytest.raises(check_reports.CheckError):
            check_reports._pull_request_context(root)
    payload = {"pull_request": {"base": {"sha": scenario["base_tip"]},
                                "head": {"sha": blob}}}
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(_write_event(tmp_path, payload)))
    with pytest.raises(check_reports.CheckError, match="commit"):
        check_reports._pull_request_context(root)


def test_synthetic_merge_requires_exact_two_parent_order(check_reports, tmp_path, monkeypatch):
    scenario = _pr_repo(check_reports, tmp_path)
    root = scenario["root"]
    assert check_reports._synthetic_merge_problems(
        root, scenario["base_tip"], scenario["pr_head"]) == []
    swapped = check_reports._synthetic_merge_problems(
        root, scenario["pr_head"], scenario["base_tip"])
    assert swapped and "не равны" in swapped[0]

    _git(root, "checkout", "-q", "--detach", scenario["pr_head"])
    single = check_reports._synthetic_merge_problems(
        root, scenario["base_tip"], scenario["pr_head"])
    assert single and "двумя родителями" in single[0]

    _git(root, "checkout", "-q", "--detach", scenario["tip"])
    extra = _commit(root, {"src/extra.py": "extra\n"}, "extra")
    _git(root, "checkout", "-q", "--detach", scenario["base_tip"])
    _git(root, "merge", "-q", "-m", "octopus", scenario["pr_head"], extra)
    octopus = check_reports._synthetic_merge_problems(
        root, scenario["base_tip"], scenario["pr_head"])
    assert octopus and "двумя родителями" in octopus[0]


def test_pr_context_uses_pr_head_history_boundary_and_provenance(check_reports, tmp_path, monkeypatch):
    scenario = _pr_repo(check_reports, tmp_path)
    root = scenario["root"]
    tip = scenario["tip"]
    assert scenario["base_tip"] != scenario["s_pr"]
    assert check_reports.active_chain_problems(root, scenario["pr_head"], boundary=tip) == []
    strict = check_reports.active_chain_problems(root, "HEAD", boundary=tip)
    assert any("MERGE_MIXED" in problem for problem in strict), strict
    expected = check_reports.expected_source_commit_in_rev(
        root, scenario["pr_head"], "pqreadiness-out", first_parent=True)
    assert expected == scenario["s_pr"]
    assert expected != scenario["base_tip"]
    registry = check_reports.load_registry_from_rev(root, scenario["pr_head"])
    assert check_reports.registry_problems(root, registry, expected_tip=tip) == []
    complete_before_tip = _git(root, "rev-parse", tip + "^")
    with pytest.raises(check_reports.CheckError, match="не находится в первой родительской цепочке"):
        check_reports.active_chain_problems(root, complete_before_tip, boundary=tip)
