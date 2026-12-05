import sqlite3
from dataclasses import dataclass

from pqreadiness.cli import main
from pqreadiness.memory import Memory, fingerprint


@dataclass(frozen=True)
class StubFinding:
    algorithm: str
    surface: str
    location: str
    line: int | None
    severity: str


def finding(algorithm="MD5", surface="source", location="app.py", line=6,
            severity="high") -> StubFinding:
    return StubFinding(algorithm, surface, location, line, severity)


def test_first_scan_is_all_new(tmp_path):
    with Memory(tmp_path / "m.sqlite3") as memory:
        recall = memory.remember_scan("s1", "app.py", [finding()], created="2026-01-01T00:00:00Z")
        assert len(recall.new) == 1
        assert not recall.closed
        assert recall.still_open == 1
        assert [item.algorithm for item in memory.open_findings("app.py")] == ["MD5"]


def test_distinct_findings_get_distinct_fingerprints(tmp_path):
    with Memory(tmp_path / "m.sqlite3") as memory:
        memory.remember_scan(
            "s1", "app.py",
            [finding(algorithm="MD5", line=8), finding(algorithm="SHA-1", line=12)],
            created="2026-01-01T00:00:00Z",
        )
        opened = memory.open_findings("app.py")
        assert len(opened) == 2
        assert len({item.fingerprint for item in opened}) == 2
        assert {item.algorithm for item in opened} == {"MD5", "SHA-1"}


def test_missing_finding_is_closed_but_stays_in_past(tmp_path):
    with Memory(tmp_path / "m.sqlite3") as memory:
        memory.remember_scan("s1", "app.py", [finding()], created="2026-01-01T00:00:00Z")
        recall = memory.remember_scan("s2", "app.py", [], created="2026-02-01T00:00:00Z")
        assert len(recall.closed) == 1
        assert memory.open_findings("app.py") == []
        still_open = memory.open_findings("app.py", as_of="2026-01-15T00:00:00Z")
        assert len(still_open) == 1


def test_returning_finding_opens_a_second_window(tmp_path):
    with Memory(tmp_path / "m.sqlite3") as memory:
        memory.remember_scan("s1", "app.py", [finding()], created="2026-01-01T00:00:00Z")
        memory.remember_scan("s2", "app.py", [], created="2026-02-01T00:00:00Z")
        recall = memory.remember_scan("s3", "app.py", [finding()], created="2026-03-01T00:00:00Z")
        assert recall.reopened and not recall.new
        fp = fingerprint("MD5", "source", "app.py", 0)
        history = memory.history(f"finding:{fp}")
        windows = [(fact.valid_at, fact.invalid_at) for fact in history
                   if fact.rel == "contains"]
        assert windows == [
            ("2026-01-01T00:00:00Z", "2026-02-01T00:00:00Z"),
            ("2026-03-01T00:00:00Z", None),
        ]


def test_line_move_is_returning_not_new(tmp_path):
    with Memory(tmp_path / "m.sqlite3") as memory:
        memory.remember_scan("s1", "app.py", [finding(line=6)], created="2026-01-01T00:00:00Z")
        recall = memory.remember_scan("s2", "app.py", [finding(line=9)],
                                      created="2026-02-01T00:00:00Z")
        assert recall.returning and not recall.new
        assert memory.open_findings("app.py")[0].line == 9


def test_severity_change_is_recorded(tmp_path):
    with Memory(tmp_path / "m.sqlite3") as memory:
        memory.remember_scan("s1", "app.py", [finding(severity="high")],
                             created="2026-01-01T00:00:00Z")
        recall = memory.remember_scan("s2", "app.py", [finding(severity="critical")],
                                      created="2026-02-01T00:00:00Z")
        assert recall.changed and not recall.new
        assert memory.open_findings("app.py")[0].severity == "critical"


def test_timeline_orders_open_and_close_events(tmp_path):
    with Memory(tmp_path / "m.sqlite3") as memory:
        memory.remember_scan("s1", "app.py", [finding()], created="2026-01-01T00:00:00Z")
        memory.remember_scan("s2", "app.py", [], created="2026-02-01T00:00:00Z")
        events = memory.timeline("app.py")
        assert [event[1] for event in events] == ["opened", "closed"]


def test_memory_cli_reports_open_findings(tmp_path):
    with Memory(tmp_path / "work" / "memory.sqlite3") as memory:
        memory.remember_scan("s1", "app.py", [finding()], created="2026-01-01T00:00:00Z")

    code = main(["memory", "--workdir", str(tmp_path / "work"), "--json"])
    assert code == 0


def test_memory_cli_without_memory_file_fails(tmp_path, capsys):
    code = main(["memory", "--workdir", str(tmp_path / "empty")])
    assert code == 1
    assert "no memory recorded" in capsys.readouterr().err


def test_agent_remembers_across_runs(tmp_path):
    project = tmp_path / "project"
    project.mkdir()
    source = project / "app.py"
    source.write_text(
        "import hashlib\n\ndef digest(data):\n    return hashlib.md5(data).hexdigest()\n",
        encoding="utf-8",
    )
    memory_db = tmp_path / "memory.sqlite3"
    out = tmp_path / "out"

    assert main(["agent", str(project), "--out", str(out), "--json",
                 "--memory", str(memory_db)]) == 0
    assert main(["agent", str(project), "--out", str(out), "--json",
                 "--memory", str(memory_db)]) == 0

    conn = sqlite3.connect(memory_db)
    try:
        scans = conn.execute("SELECT COUNT(*) FROM edges WHERE rel = 'scanned'").fetchone()[0]
        windows = conn.execute(
            "SELECT COUNT(*) FROM edges WHERE rel = 'contains'").fetchone()[0]
    finally:
        conn.close()
    assert scans == 2
    assert windows == 1

    code = main(["memory", "--workdir", str(tmp_path), "--json"])
    assert code == 0
