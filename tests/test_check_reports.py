"""Тесты сверки отчётов с генератором (scripts/check_reports.py)."""
from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "check_reports.py"


@pytest.fixture(scope="module")
def check_reports():
    spec = importlib.util.spec_from_file_location("check_reports", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def snapshot(**overrides):
    data = {
        "version": 1,
        "created": "2026-12-14 21:00 UTC",
        "target": ".",
        "grade": "A",
        "score": 100.0,
        "pq_grade": "A",
        "pq_score": 100.0,
        "profile": "enterprise",
        "zk_curve_count": 0,
        "findings": {
            "abc#0": {"algorithm": "SHA-1", "surface": "source",
                      "location": "a.py", "line": 3, "severity": "info"},
        },
        "dependencies": {},
    }
    data.update(overrides)
    return data


def test_projection_drops_the_timestamp(check_reports):
    assert "created" not in check_reports.projection(snapshot())


def test_same_findings_a_day_later_are_not_a_difference(check_reports):
    old = check_reports.projection(snapshot())
    new = check_reports.projection(snapshot(created="2026-12-15 09:00 UTC"))
    assert check_reports.differences(old, new) == []


def test_a_line_shift_is_not_a_difference(check_reports):
    old = check_reports.projection(snapshot())
    data = snapshot()
    data["findings"]["abc#0"]["line"] = 42
    assert check_reports.differences(old, check_reports.projection(data)) == []


def test_changed_severity_is_reported(check_reports):
    old = check_reports.projection(snapshot())
    data = snapshot()
    data["findings"]["abc#0"]["severity"] = "high"
    new = check_reports.projection(data)
    assert any("изменилась" in line for line in check_reports.differences(old, new))


def test_new_finding_and_grade_drop_are_reported(check_reports):
    old = check_reports.projection(snapshot())
    data = snapshot(grade="C", score=55.0)
    data["findings"]["def#0"] = {"algorithm": "MD5", "surface": "source",
                                 "location": "b.py", "line": 9, "severity": "critical"}
    lines = check_reports.differences(old, check_reports.projection(data))
    assert any(line.startswith("новая находка: def#0") for line in lines)
    assert any(line.startswith("grade:") for line in lines)


def test_missing_snapshot_is_an_error(check_reports, tmp_path, monkeypatch):
    monkeypatch.setattr(check_reports, "REPORT_DIR", tmp_path / "empty")
    with pytest.raises(SystemExit):
        check_reports.main([])
