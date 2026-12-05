"""Память агента: битемпоральный граф фактов на SQLite.

Каждый факт — ребро ``src --rel--> dst`` с окном достоверности
``valid_at``/``invalid_at``. Факт не удаляется, когда перестаёт быть верным:
ему проставляется ``invalid_at``, поэтому на любой момент времени можно
спросить, что агент знал и что было верно тогда (как в Graphiti/Zep, но без
внешней графовой БД и без зависимостей).

Что запоминается при скане: цель сканирования, сам скан, находки и
алгоритмы, к которым они относятся. Находка опознаётся отпечатком
(алгоритм + поверхность + путь), номер строки в отпечаток не входит —
правка выше находки не должна делать её новой.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS entities (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    name TEXT NOT NULL,
    created TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS edges (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    src TEXT NOT NULL,
    rel TEXT NOT NULL,
    dst TEXT NOT NULL,
    valid_at TEXT NOT NULL,
    invalid_at TEXT,
    recorded_at TEXT NOT NULL,
    scan_id TEXT NOT NULL DEFAULT '',
    props TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS edges_src ON edges (src, rel, invalid_at);
CREATE INDEX IF NOT EXISTS edges_dst ON edges (dst, rel);
CREATE INDEX IF NOT EXISTS edges_time ON edges (valid_at, invalid_at);
"""


def now_utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def fingerprint(algorithm: str, surface: str, location: str, occurrence: int = 0) -> str:
    raw = f"{algorithm}|{surface}|{location}|{occurrence}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def _entity_id(kind: str, key: str) -> str:
    return f"{kind}:{key}"


def _slug(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]


@dataclass(frozen=True)
class Fact:
    src: str
    rel: str
    dst: str
    valid_at: str
    invalid_at: str | None
    scan_id: str
    props: dict = field(default_factory=dict)

    @property
    def open(self) -> bool:
        return self.invalid_at is None


@dataclass(frozen=True)
class OpenFinding:
    fingerprint: str
    name: str
    algorithm: str
    severity: str
    line: int | None
    valid_at: str


@dataclass(frozen=True)
class Recall:
    """Что память знает о текущем скане по сравнению с прошлыми."""

    new: tuple[str, ...] = ()
    reopened: tuple[str, ...] = ()
    returning: tuple[str, ...] = ()
    changed: tuple[str, ...] = ()
    closed: tuple[str, ...] = ()
    still_open: int = 0
    recorded_at: str = ""

    @property
    def empty(self) -> bool:
        return not (self.new or self.reopened or self.returning or self.changed or self.closed)


class Memory:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self.path)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.executescript(SCHEMA)
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> "Memory":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    # -- запись ---------------------------------------------------------

    def remember_scan(
        self,
        scan_id: str,
        target: str,
        findings,
        *,
        created: str | None = None,
    ) -> Recall:
        moment = created or now_utc()
        target_id = _entity_id("target", _slug(target))
        scan_entity = _entity_id("scan", scan_id)
        self._ensure_entity(target_id, "target", target, moment)
        self._ensure_entity(scan_entity, "scan", scan_id, moment)
        if not self._open_edges(src=scan_entity, rel="scanned"):
            self._add_edge(scan_entity, "scanned", target_id, moment, scan_id)

        current = {fact.dst: fact for fact in self._open_edges(src=target_id, rel="contains")}
        seen: set[str] = set()
        new: list[str] = []
        reopened: list[str] = []
        returning: list[str] = []
        changed: list[str] = []

        groups: dict[tuple[str, str, str], list] = {}
        for finding in findings:
            key = (str(finding.algorithm), str(finding.surface), str(finding.location))
            groups.setdefault(key, []).append(finding)
        entries: list[tuple[object, str, str, str, int]] = []
        for (algorithm, surface, location), items in groups.items():
            ordered = sorted(items, key=lambda item: item.line or 0)
            for occurrence, finding in enumerate(ordered):
                entries.append((finding, algorithm, surface, location, occurrence))

        for finding, algorithm, surface, location, occurrence in entries:
            props = {
                "algorithm": algorithm,
                "severity": str(finding.severity),
                "surface": surface,
                "line": finding.line,
            }
            fp = fingerprint(algorithm, surface, location, occurrence)
            finding_id = _entity_id("finding", fp)
            name = f"{algorithm} at {location}" + (f":{finding.line}" if finding.line else "")
            self._ensure_entity(finding_id, "finding", name, moment)
            algorithm_id = _entity_id("algorithm", algorithm.lower())
            self._ensure_entity(algorithm_id, "algorithm", algorithm, moment)
            if not self._open_edges(src=finding_id, rel="has_algorithm"):
                self._add_edge(finding_id, "has_algorithm", algorithm_id, moment, scan_id)
            seen.add(finding_id)

            existing = current.get(finding_id)
            if existing is None:
                seen_before = self._had_edge(target_id, "contains", finding_id)
                self._add_edge(target_id, "contains", finding_id, moment, scan_id, props=props)
                if seen_before:
                    reopened.append(name)
                else:
                    new.append(name)
                continue

            if existing.props.get("severity") != props["severity"]:
                self._close(existing, moment)
                self._add_edge(target_id, "contains", finding_id, moment, scan_id, props=props)
                changed.append(name)
            elif existing.props.get("line") != props["line"]:
                self._close(existing, moment)
                self._add_edge(target_id, "contains", finding_id, moment, scan_id, props=props)
                returning.append(name)
            else:
                returning.append(name)

        closed: list[str] = []
        for dst, fact in current.items():
            if dst not in seen:
                self._close(fact, moment)
                closed.append(self._entity_name(dst) or dst)

        self._conn.commit()
        return Recall(
            new=tuple(new),
            reopened=tuple(reopened),
            returning=tuple(returning),
            changed=tuple(changed),
            closed=tuple(closed),
            still_open=len(seen),
            recorded_at=moment,
        )

    def _ensure_entity(self, entity_id: str, kind: str, name: str, moment: str) -> None:
        self._conn.execute(
            "INSERT INTO entities (id, kind, name, created) VALUES (?, ?, ?, ?) "
            "ON CONFLICT(id) DO NOTHING",
            (entity_id, kind, name, moment),
        )

    def _add_edge(self, src: str, rel: str, dst: str, moment: str, scan_id: str,
                  props: dict | None = None) -> None:
        self._conn.execute(
            "INSERT INTO edges (src, rel, dst, valid_at, invalid_at, recorded_at, scan_id, props) "
            "VALUES (?, ?, ?, ?, NULL, ?, ?, ?)",
            (src, rel, dst, moment, moment, scan_id, json.dumps(props or {}, ensure_ascii=False)),
        )

    def _close(self, fact: Fact, moment: str) -> None:
        self._conn.execute(
            "UPDATE edges SET invalid_at = ? WHERE src = ? AND rel = ? AND dst = ? "
            "AND invalid_at IS NULL",
            (moment, fact.src, fact.rel, fact.dst),
        )

    def _had_edge(self, src: str, rel: str, dst: str) -> bool:
        cursor = self._conn.execute(
            "SELECT 1 FROM edges WHERE src = ? AND rel = ? AND dst = ? LIMIT 1",
            (src, rel, dst),
        )
        return cursor.fetchone() is not None

    # -- чтение ---------------------------------------------------------

    def _open_edges(self, src: str, rel: str) -> list[Fact]:
        cursor = self._conn.execute(
            "SELECT src, rel, dst, valid_at, invalid_at, scan_id, props FROM edges "
            "WHERE src = ? AND rel = ? AND invalid_at IS NULL ORDER BY id",
            (src, rel),
        )
        return [self._fact(row) for row in cursor.fetchall()]

    def _entity_name(self, entity_id: str) -> str | None:
        cursor = self._conn.execute("SELECT name FROM entities WHERE id = ?", (entity_id,))
        row = cursor.fetchone()
        return row[0] if row else None

    def target_id(self, target: str) -> str:
        return _entity_id("target", _slug(target))

    def open_findings(self, target: str | None = None, as_of: str | None = None) -> list[OpenFinding]:
        query = (
            "SELECT e.dst, u.name, e.props, e.valid_at FROM edges e "
            "JOIN entities u ON u.id = e.dst "
            "WHERE e.rel = 'contains'"
        )
        params: list[str] = []
        if target is not None:
            query += " AND e.src = ?"
            params.append(self.target_id(target))
        if as_of is None:
            query += " AND e.invalid_at IS NULL"
        else:
            query += " AND e.valid_at <= ? AND (e.invalid_at IS NULL OR e.invalid_at > ?)"
            params.extend([as_of, as_of])
        query += " ORDER BY e.valid_at, e.id"
        cursor = self._conn.execute(query, params)
        result = []
        for src, name, props, valid_at in cursor.fetchall():
            data = json.loads(props or "{}")
            result.append(OpenFinding(
                fingerprint=src.split(":", 1)[1],
                name=name,
                algorithm=str(data.get("algorithm") or ""),
                severity=str(data.get("severity") or ""),
                line=data.get("line"),
                valid_at=valid_at,
            ))
        return result

    def history(self, finding: str) -> list[Fact]:
        entity = self._resolve_finding(finding)
        cursor = self._conn.execute(
            "SELECT src, rel, dst, valid_at, invalid_at, scan_id, props FROM edges "
            "WHERE (src = ? OR dst = ?) AND rel IN ('contains', 'has_algorithm') "
            "ORDER BY valid_at, id",
            (entity, entity),
        )
        return [self._fact(row) for row in cursor.fetchall()]

    def _resolve_finding(self, finding: str) -> str:
        key = finding if finding.startswith("finding:") else f"finding:{finding}"
        cursor = self._conn.execute(
            "SELECT id FROM entities WHERE kind = 'finding' AND id LIKE ? LIMIT 2",
            (f"{key}%",),
        )
        rows = cursor.fetchall()
        return rows[0][0] if len(rows) == 1 else key

    def timeline(self, target: str) -> list[tuple[str, str, str]]:
        """События цели: (дата, что произошло, находка)."""
        target_id = self.target_id(target)
        cursor = self._conn.execute(
            "SELECT valid_at, invalid_at, dst FROM edges WHERE src = ? AND rel = 'contains' "
            "ORDER BY valid_at, id",
            (target_id,),
        )
        events: list[tuple[str, str, str]] = []
        for valid_at, invalid_at, dst in cursor.fetchall():
            name = self._entity_name(dst) or dst
            events.append((valid_at, "opened", name))
            if invalid_at:
                events.append((invalid_at, "closed", name))
        events.sort(key=lambda item: item[0])
        return events

    def summary(self, target: str | None = None) -> dict:
        open_findings = self.open_findings(target)
        by_severity: dict[str, int] = {}
        for item in open_findings:
            by_severity[item.severity] = by_severity.get(item.severity, 0) + 1
        return {
            "path": str(self.path),
            "target": target,
            "open": len(open_findings),
            "by_severity": by_severity,
            "edges": self._conn.execute("SELECT COUNT(*) FROM edges").fetchone()[0],
            "entities": self._conn.execute("SELECT COUNT(*) FROM entities").fetchone()[0],
        }

    @staticmethod
    def _fact(row) -> Fact:
        src, rel, dst, valid_at, invalid_at, scan_id, props = row
        try:
            parsed = json.loads(props or "{}")
        except json.JSONDecodeError:
            parsed = {}
        return Fact(src=src, rel=rel, dst=dst, valid_at=valid_at, invalid_at=invalid_at,
                    scan_id=scan_id, props=parsed)


__all__ = ["Memory", "Fact", "OpenFinding", "Recall", "fingerprint", "now_utc"]
