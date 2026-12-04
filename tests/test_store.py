from pathlib import Path

from pqreadiness.store import ScanRow, Store
from pqreadiness.web import Panel, render_index


def row(scan_id="abc123", grade="C", score=61.5):
    return ScanRow(
        id=scan_id,
        target="/tmp/project",
        grade=grade,
        score=score,
        findings=4,
        created="2026-12-03 10:00 UTC",
        out_dir=Path("/tmp/work") / scan_id,
        files=["report.html", "cbom.json"],
    )


def test_store_roundtrip(tmp_path):
    store = Store(tmp_path / "history.sqlite3")
    store.add(row())
    loaded = store.get("abc123")
    assert loaded is not None
    assert loaded.grade == "C"
    assert loaded.files == ["report.html", "cbom.json"]
    assert store.get("missing") is None
    store.close()


def test_store_newest_first_and_limit(tmp_path):
    store = Store(tmp_path / "history.sqlite3")
    for index in range(3):
        store.add(row(scan_id=f"id{index}"))
    ids = [item.id for item in store.all()]
    assert ids == ["id2", "id1", "id0"]
    assert [item.id for item in store.all(limit=1)] == ["id2"]
    store.close()


def test_panel_history_survives_restart(tmp_path):
    work = tmp_path / "work"
    first = Panel(work)
    first.store.add(row("kept"))
    assert len(first.history) == 1
    second = Panel(work)
    assert [item.id for item in second.history] == ["kept"]
    assert second.find("kept") is not None


def test_panel_renders_persisted_record(tmp_path):
    work = tmp_path / "work"
    Panel(work).store.add(row("persisted"))
    body = render_index(Panel(work))
    assert "persisted" in body
    assert "/report/persisted" in body


def test_pq_grade_survives_restart(tmp_path):
    store = Store(tmp_path / "history.sqlite3")
    keep = row("pq1")
    keep.pq_grade = "D"
    keep.pq_score = 47.8
    store.add(keep)
    loaded = Store(tmp_path / "history.sqlite3").get("pq1")
    assert loaded is not None
    assert (loaded.pq_grade, loaded.pq_score) == ("D", 47.8)


def test_old_database_gets_new_columns(tmp_path):
    import sqlite3

    path = tmp_path / "history.sqlite3"
    old = sqlite3.connect(str(path))
    old.execute(
        "CREATE TABLE scans (id TEXT PRIMARY KEY, target TEXT NOT NULL, grade TEXT NOT NULL, "
        "score REAL NOT NULL, findings INTEGER NOT NULL, created TEXT NOT NULL, "
        "out_dir TEXT NOT NULL, files TEXT NOT NULL)"
    )
    old.execute("INSERT INTO scans VALUES ('old', '/tmp/x', 'C', 61.5, 4, 'then', '/tmp/o', '[]')")
    old.commit()
    old.close()

    store = Store(path)
    loaded = store.get("old")
    assert loaded is not None
    assert loaded.grade == "C"
    assert loaded.pq_grade == ""
    store.add(row("new"))
    assert store.get("new").pq_score == 0.0
    store.close()
