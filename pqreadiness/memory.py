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


# Темы датасета (bankdata.TOPICS) и то, как они видны в находках сканера.
ALGORITHM_TOPICS = (
    ("md5", "md5"),
    ("sha-1", "sha1"), ("sha1", "sha1"), ("sha 1", "sha1"),
    ("tls 1.0", "tls1"), ("tls1.0", "tls1"), ("tls 1.1", "tls1"),
    ("tlsv1", "tls1"), ("sslv", "tls1"), ("ssl 3", "tls1"),
    ("3des", "des"), ("triple des", "des"), ("des", "des"),
    ("rc4", "rc4"), ("arc4", "rc4"),
    ("rsa-512", "weak-key"), ("rsa-1024", "weak-key"), ("weak key", "weak-key"),
    ("x.509", "certificate"), ("certificate", "certificate"),
)

_UNKNOWN_NAMES = {"", "-", "n/a", "na", "none", "unknown", "нет данных"}


def topic_for(algorithm: str, surface: str = "") -> str | None:
    """Тема датасета для находки: md5, sha1, tls1, des, rc4, weak-key, certificate."""
    label = f"{algorithm} {surface}".lower()
    if surface in {"der", "x509"} and "certificate" not in label:
        label += " certificate"
    for needle, topic in ALGORITHM_TOPICS:
        if needle in label:
            return topic
    return None


def _known_name(value: str | None) -> str | None:
    text = (value or "").strip()
    return None if text.lower() in _UNKNOWN_NAMES else text


def topic_label(topic: str) -> str:
    from .bankdata import TOPICS

    return TOPICS.get(topic, (topic,))[0]


def _load_props(raw: str | None) -> dict:
    try:
        return json.loads(raw or "{}")
    except json.JSONDecodeError:
        return {}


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


@dataclass(frozen=True)
class VendorDefects:
    """Вендор в датасете и его крипто-записи: у кого дефекты повторяются."""

    vendor: str
    records: int
    kev: int
    topics: tuple[tuple[str, int], ...] = ()
    samples: tuple[str, ...] = ()

    def as_dict(self) -> dict:
        return {
            "vendor": self.vendor, "records": self.records, "kev": self.kev,
            "topics": [{"topic": name, "records": count} for name, count in self.topics],
            "samples": list(self.samples),
        }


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
            topic = topic_for(algorithm, surface)
            if topic:
                topic_id = _entity_id("topic", topic)
                self._ensure_entity(topic_id, "topic", topic_label(topic), moment)
                if not self._open_edges(src=finding_id, rel="has_topic"):
                    self._add_edge(finding_id, "has_topic", topic_id, moment, scan_id)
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

    # -- датасет --------------------------------------------------------

    def remember_records(self, refs, *, created: str | None = None,
                         scan_id: str = "dataset") -> dict[str, int]:
        """Связывает записи датасета (CVE/GHSA/KEV) с вендором, продуктом и темой.

        Факты датасета не зависят от цели скана, поэтому повторный импорт
        рёбра не дублирует: оно добавляется, только если его ещё не было.
        """
        moment = created or now_utc()
        seen_vendors: set[str] = set()
        seen_products: set[str] = set()
        seen_topics: set[str] = set()
        counts = {"records": 0, "vendors": 0, "products": 0, "topics": 0, "kev": 0}

        for ref in refs:
            record_id = _entity_id("record", f"{ref.kind}:{ref.id}")
            self._ensure_entity(record_id, "record", ref.id, moment)
            counts["records"] += 1
            props = {"kind": ref.kind, "title": ref.title, "date": ref.date,
                     "score": ref.score, "url": ref.url, "kev": ref.kev}

            vendor = _known_name(ref.vendor)
            if vendor:
                vendor_id = _entity_id("vendor", vendor.lower())
                self._ensure_entity(vendor_id, "vendor", vendor, moment)
                if not self._had_edge(record_id, "reported_by", vendor_id):
                    self._add_edge(record_id, "reported_by", vendor_id, moment, scan_id, props=props)
                seen_vendors.add(vendor_id)

            product = _known_name(ref.product)
            if product:
                product_id = _entity_id("product", product.lower())
                self._ensure_entity(product_id, "product", product, moment)
                if not self._had_edge(record_id, "affects", product_id):
                    self._add_edge(record_id, "affects", product_id, moment, scan_id, props=props)
                seen_products.add(product_id)

            for topic in ref.topics:
                topic_id = _entity_id("topic", topic)
                self._ensure_entity(topic_id, "topic", topic_label(topic), moment)
                if not self._had_edge(record_id, "has_topic", topic_id):
                    self._add_edge(record_id, "has_topic", topic_id, moment, scan_id)
                seen_topics.add(topic_id)

            if ref.kev:
                kev_id = _entity_id("source", "kev")
                self._ensure_entity(kev_id, "source", "CISA KEV", moment)
                if not self._had_edge(record_id, "listed_in", kev_id):
                    self._add_edge(record_id, "listed_in", kev_id, moment, scan_id)
                counts["kev"] += 1

        self._conn.commit()
        counts["vendors"] = len(seen_vendors)
        counts["products"] = len(seen_products)
        counts["topics"] = len(seen_topics)
        return counts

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

    def open_topics(self, target: str | None = None) -> list[str]:
        """Темы крипто-дефектов, открытых у цели (или у всех целей)."""
        query = (
            "SELECT DISTINCT t.name FROM edges c "
            "JOIN edges h ON h.src = c.dst AND h.rel = 'has_topic' AND h.invalid_at IS NULL "
            "JOIN entities t ON t.id = h.dst "
            "WHERE c.rel = 'contains' AND c.invalid_at IS NULL"
        )
        params: list[str] = []
        if target is not None:
            query += " AND c.src = ?"
            params.append(self.target_id(target))
        return [row[0] for row in self._conn.execute(query + " ORDER BY t.name", params)]

    def vendors(self, *, min_records: int = 2, topics=None,
                limit: int | None = None) -> list[VendorDefects]:
        """У каких вендоров датасета крипто-дефекты повторяются.

        ``topics`` — названия тем (как в :meth:`open_topics`); тогда считаются
        только записи, совпадающие с тем, что открыто у проверяемой цели.
        """
        wanted = set(topics or ())
        record_topics: dict[str, set[str]] = {}
        for record_id, name in self._conn.execute(
            "SELECT e.src, t.name FROM edges e JOIN entities t ON t.id = e.dst "
            "WHERE e.rel = 'has_topic' AND e.invalid_at IS NULL"
        ):
            record_topics.setdefault(record_id, set()).add(name)
        kev_records = {row[0] for row in self._conn.execute(
            "SELECT src FROM edges WHERE rel = 'listed_in' AND invalid_at IS NULL")}

        groups: dict[str, dict] = {}
        for vendor_id, vendor, record_id, props in self._conn.execute(
            "SELECT e.dst, v.name, e.src, e.props FROM edges e "
            "JOIN entities v ON v.id = e.dst "
            "WHERE e.rel = 'reported_by' AND e.invalid_at IS NULL"
        ):
            entry = groups.setdefault(vendor_id, {"vendor": vendor, "records": {}})
            entry["records"].setdefault(record_id, _load_props(props))

        found: list[VendorDefects] = []
        for entry in groups.values():
            records = entry["records"]
            if wanted:
                records = {rid: props for rid, props in records.items()
                           if record_topics.get(rid, set()) & wanted}
            if len(records) < max(1, min_records):
                continue
            topic_counts: dict[str, int] = {}
            for record_id in records:
                for name in record_topics.get(record_id, set()):
                    topic_counts[name] = topic_counts.get(name, 0) + 1
            ordered = sorted(records, key=lambda rid: (
                rid not in kev_records, -(records[rid].get("score") or 0.0)))
            found.append(VendorDefects(
                vendor=entry["vendor"],
                records=len(records),
                kev=sum(1 for rid in records if rid in kev_records),
                topics=tuple(sorted(topic_counts.items(), key=lambda item: (-item[1], item[0]))),
                samples=tuple(self._entity_name(rid) or rid for rid in ordered[:3]),
            ))
        found.sort(key=lambda item: (-item.records, -item.kev, item.vendor.lower()))
        return found[:limit] if limit else found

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
