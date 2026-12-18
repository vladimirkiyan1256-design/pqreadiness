"""Source ingestion connectors (master specification §8.2).

A connector turns a local file or an explicitly fetched URL into a raw source
record that :func:`pqreadiness.research.sources.ingest` validates: identity,
title, URL, publisher, type, dates, version, checksum, trust, related
algorithms and vulnerability classes.  Nothing fetches the network implicitly:
the URL connector needs a ``fetch`` callable passed by the caller, so a test
or an operator decides which hosts are contacted.
"""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping

from . import sources


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _iso_mtime(path: Path) -> str:
    try:
        stamp = path.stat().st_mtime
    except OSError:
        return ""
    return datetime.fromtimestamp(stamp, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _record(meta: Mapping[str, Any], data: bytes, source_id: str,
            file_modified_at: str = "") -> dict[str, Any]:
    return {
        "source_id": source_id,
        "title": str(meta.get("title") or source_id),
        "url": str(meta.get("url") or ""),
        "publisher": str(meta.get("publisher") or ""),
        "source_type": str(meta.get("source_type") or ""),
        "published_at": str(meta.get("published_at") or ""),
        "updated_at": str(meta.get("updated_at") or ""),
        "file_modified_at": file_modified_at,
        "version": str(meta.get("version") or ""),
        "retrieved_at": str(meta.get("retrieved_at") or _now()),
        "checksum": sources.checksum(data),
        "related_algorithms": list(meta.get("related_algorithms") or ()),
        "related_vulnerability_classes": list(
            meta.get("related_vulnerability_classes") or ()),
        "content": data,
    }


def from_file(path: str | Path, *, source_id: str | None = None, title: str = "",
              url: str = "", publisher: str = "", source_type: str = "",
              version: str = "", published_at: str = "", updated_at: str = "",
              related_algorithms: Iterable[str] = (),
              related_vulnerability_classes: Iterable[str] = ()) -> dict[str, Any]:
    file_path = Path(path)
    data = file_path.read_bytes()
    sid = source_id or f"file-{file_path.name}"
    meta = {
        "title": title or file_path.name,
        "url": url,
        "publisher": publisher,
        "source_type": source_type,
        "version": version,
        # Publication dates describe the source itself and are never guessed
        # from the local file: the mtime is local metadata, kept apart.
        "published_at": published_at,
        "updated_at": updated_at,
        "related_algorithms": related_algorithms,
        "related_vulnerability_classes": related_vulnerability_classes,
    }
    return _record(meta, data, sid, file_modified_at=_iso_mtime(file_path))


def from_directory(directory: str | Path, *, pattern: str = "*",
                   recursive: bool = False, source_type: str = "",
                   publisher: str = "", version: str = "",
                   related_algorithms: Iterable[str] = (),
                   related_vulnerability_classes: Iterable[str] = ()) -> list[dict[str, Any]]:
    root = Path(directory)
    if not root.is_dir():
        raise ValueError(f"not a directory: {root}")
    paths = sorted((root.rglob(pattern) if recursive else root.glob(pattern)))
    records = []
    for path in paths:
        if not path.is_file():
            continue
        rel = path.relative_to(root)
        # The id is the relative path itself, so distinct paths (a-b.txt vs
        # a/b.txt) can never collide.
        records.append(from_file(
            path, source_id=f"file-{rel.as_posix()}", title=rel.as_posix(),
            publisher=publisher, source_type=source_type, version=version,
            related_algorithms=related_algorithms,
            related_vulnerability_classes=related_vulnerability_classes,
        ))
    return records


def from_url(entry: Mapping[str, Any], *,
             fetch: Callable[[str], Any] | None = None) -> dict[str, Any]:
    source_id = str(entry.get("source_id") or "").strip()
    url = str(entry.get("url") or "").strip()
    if not source_id:
        raise ValueError("source_id is required")
    if not url:
        raise ValueError(f"{source_id}: url is required")
    if fetch is None:
        raise ValueError("an explicit fetch callable is required: "
                         "the connector never uses the network implicitly")
    fetched = fetch(url)
    extra: Mapping[str, Any] = {}
    if isinstance(fetched, Mapping):
        extra = fetched
        raw = fetched.get("content", fetched.get("body"))
    else:
        raw = fetched
    if isinstance(raw, str):
        data = raw.encode("utf-8")
    elif isinstance(raw, (bytes, bytearray)):
        data = bytes(raw)
    else:
        raise ValueError(f"{source_id}: fetcher returned no content")
    expected = str(extra.get("checksum") or entry.get("checksum") or "")
    computed = sources.checksum(data)
    if expected and expected != computed:
        raise ValueError(f"{source_id}: checksum does not match fetched content")
    meta = dict(entry)
    for key in ("title", "publisher", "source_type", "version",
                "published_at", "updated_at", "retrieved_at"):
        if extra.get(key) and not meta.get(key):
            meta[key] = extra[key]
    return _record(meta, data, source_id)


def from_urls(entries: Iterable[Mapping[str, Any]], *,
              fetch: Callable[[str], Any] | None = None) -> list[dict[str, Any]]:
    return [from_url(entry, fetch=fetch) for entry in entries]
