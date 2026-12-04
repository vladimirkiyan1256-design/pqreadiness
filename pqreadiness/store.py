from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY,
    target TEXT NOT NULL,
    grade TEXT NOT NULL,
    score REAL NOT NULL,
    pq_grade TEXT NOT NULL DEFAULT '',
    pq_score REAL NOT NULL DEFAULT 0,
    findings INTEGER NOT NULL,
    created TEXT NOT NULL,
    out_dir TEXT NOT NULL,
    files TEXT NOT NULL
)
"""

COLUMNS = (("pq_grade", "TEXT NOT NULL DEFAULT ''"), ("pq_score", "REAL NOT NULL DEFAULT 0"))


@dataclass
class ScanRow:
    id: str
    target: str
    grade: str
    score: float
    findings: int
    created: str
    out_dir: Path
    files: list[str]
    pq_grade: str = ""
    pq_score: float = 0.0


class Store:
    """Scan history in a SQLite file next to the panel workdir."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.path), check_same_thread=False)
        self._conn.execute(SCHEMA)
        self._migrate()
        self._conn.commit()

    def _migrate(self) -> None:
        """Старые базы получают новые колонки на месте, история не теряется."""
        present = {row[1] for row in self._conn.execute("PRAGMA table_info(scans)")}
        for name, declaration in COLUMNS:
            if name not in present:
                self._conn.execute(f"ALTER TABLE scans ADD COLUMN {name} {declaration}")

    def add(self, row: ScanRow) -> None:
        self._conn.execute(
            "INSERT INTO scans (id, target, grade, score, pq_grade, pq_score, findings, created, "
            "out_dir, files) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (row.id, row.target, row.grade, row.score, row.pq_grade, row.pq_score, row.findings,
             row.created, str(row.out_dir), json.dumps(row.files)),
        )
        self._conn.commit()

    def set_pq(self, scan_id: str, pq_grade: str, pq_score: float) -> None:
        self._conn.execute(
            "UPDATE scans SET pq_grade = ?, pq_score = ? WHERE id = ?",
            (pq_grade, pq_score, scan_id),
        )
        self._conn.commit()

    def all(self, limit: int = 200) -> list[ScanRow]:
        cursor = self._conn.execute(
            "SELECT id, target, grade, score, pq_grade, pq_score, findings, created, out_dir, files "
            "FROM scans ORDER BY rowid DESC LIMIT ?", (limit,),
        )
        return [self._row(values) for values in cursor.fetchall()]

    def get(self, scan_id: str) -> ScanRow | None:
        cursor = self._conn.execute(
            "SELECT id, target, grade, score, pq_grade, pq_score, findings, created, out_dir, files "
            "FROM scans WHERE id = ?", (scan_id,),
        )
        values = cursor.fetchone()
        return self._row(values) if values else None

    def close(self) -> None:
        self._conn.close()

    @staticmethod
    def _row(values) -> ScanRow:
        (scan_id, target, grade, score, pq_grade, pq_score, findings, created, out_dir,
         files) = values
        try:
            parsed = json.loads(files)
        except json.JSONDecodeError:
            parsed = []
        return ScanRow(
            id=scan_id,
            target=target,
            grade=grade,
            score=score,
            findings=findings,
            created=created,
            out_dir=Path(out_dir),
            files=[str(name) for name in parsed] if isinstance(parsed, list) else [],
            pq_grade=pq_grade or "",
            pq_score=pq_score or 0.0,
        )
