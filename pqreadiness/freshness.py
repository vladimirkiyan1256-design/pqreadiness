"""How much was actually checked, and how old the bases behind it are.

A grade is only as good as its coverage: a scan that skipped a 3 MB generated
file, could not read a source, matched against a 400-day-old advisory slice or
ran without its advisory base has to say so next to the result.  One function
turns what the scan recorded into that statement, and every format renders the
same structure.
"""
from __future__ import annotations

import datetime
from pathlib import Path

STALE_AFTER_DAYS = 90


def _date_of(path: str | Path | None) -> str:
    if not path:
        return ""
    target = Path(path)
    try:
        if target.is_dir():
            stamps = [item.stat().st_mtime for item in target.iterdir() if item.is_file()]
            if not stamps:
                return ""
            stamp = max(stamps)
        else:
            stamp = target.stat().st_mtime
    except OSError:
        return ""
    return datetime.datetime.fromtimestamp(stamp, datetime.timezone.utc).strftime("%Y-%m-%d")


def _age_days(stamp: str, today: datetime.date) -> int | None:
    if not stamp:
        return None
    try:
        then = datetime.date.fromisoformat(stamp)
    except ValueError:
        return None
    return (today - then).days


def scope_and_freshness(result, *, manifest: dict | None = None,
                        dataset: str | None = None,
                        snapshot: str | Path | None = None,
                        dependencies_checked: bool | None = None,
                        label: str = "",
                        today: datetime.date | None = None) -> dict:
    """Coverage, what was left out and why, and the age of every base."""
    today = today or datetime.date.today()
    manifest = manifest if manifest is not None else (getattr(result, "manifest", None) or {})
    config = (manifest or {}).get("config", {}) or {}

    problems: list[str] = []
    degraded: list[str] = []
    partial: list[str] = []

    for message in result.errors:
        partial.append(message)

    base = ""
    # ``dataset_base`` in the manifest and ``report.dependency_base`` are labels
    # written by deps.describe_base ("датасет CVE", "снимок CVE: N записей"),
    # never paths: treating them as paths lost the date of the real base.
    label = str(label or config.get("dataset_base") or "")
    if dataset:
        base = str(dataset)
        stamp = _date_of(dataset)
        source = label or "датасет CVE"
    elif snapshot:
        base = str(snapshot)
        stamp = _date_of(snapshot)
        source = label or "офлайн-снимок CVE"
        try:
            from . import snapshot as snapshot_module

            stamp = str(snapshot_module.generated_date(Path(snapshot)) or stamp)
        except Exception:  # noqa: BLE001 - an unreadable snapshot is reported as unknown
            pass
    else:
        stamp = ""
        source = label

    age = _age_days(stamp, today)
    if not source:
        freshness = "unknown"
    elif age is None:
        freshness = "unknown"
    elif age > STALE_AFTER_DAYS:
        freshness = "stale"
        degraded.append(f"{source}: базе {age} дн., порог {STALE_AFTER_DAYS}")
    else:
        freshness = "fresh"

    if dependencies_checked is False and result.dependencies:
        degraded.append("зависимости найдены, но база advisories не проверялась")

    status = "degraded" if degraded else ("partial" if partial else "complete")
    problems.extend(degraded)
    problems.extend(message for message in partial if message not in problems)

    endpoints = [asset.location for asset in result.assets if asset.surface == "tls"]
    return {
        "status": status,
        "status_reason": degraded or partial,
        "target": (manifest or {}).get("target", ""),
        "files": {
            "scanned": result.scanned_files,
            "excluded": result.excluded,
            "skipped_tests": result.skipped_tests,
            "endpoints": result.scanned_endpoints,
            "tls_in_scope": sorted({item.split("/")[0] for item in endpoints}),
        },
        "exclusions": {
            "patterns": list(result.exclude_patterns),
            "defaults": list(result.default_exclude),
        },
        "suppressed": {
            "assets": result.suppressed,
            "policy": (config.get("policy") or {}).get("suppressions", {}).get("active", 0),
        },
        "base": {
            "source": source,
            "path": base,
            "date": stamp,
            "age_days": age,
            "freshness": freshness,
        },
        "limits": {
            "text_bytes": _limit("MAX_TEXT_BYTES"),
            "binary_bytes": _limit("MAX_BINARY_BYTES"),
            "note": "файлы крупнее лимита пропускаются и перечислены выше",
        },
        "problems": problems,
    }


def _limit(name: str) -> int:
    from .detect import source

    return int(getattr(source, name, 0))


def for_report(result, report) -> dict:
    """The scope line for a report, from the scan and its score together."""
    from . import snapshot

    return scope_and_freshness(
        result,
        manifest=getattr(result, "manifest", None) or {},
        snapshot=snapshot.SNAPSHOT if snapshot.available() else None,
        dependencies_checked=getattr(report, "dependencies_checked", None),
        label=getattr(report, "dependency_base", "") or "",
    )


def status_word(status: str) -> str:    return {"complete": "полный", "partial": "частичный", "degraded": "деградированный"} \
        .get(status, status)


def summary_lines(summary: dict) -> list[str]:
    """Two or three sentences every format can print as they are."""
    files = summary["files"]
    base = summary["base"]
    lines = [
        f"Статус проверки: {status_word(summary['status'])}. "
        f"Файлов просмотрено {files['scanned']}, исключено {files['excluded']}, "
        f"тестовых пропущено {files['skipped_tests']}.",
    ]
    if base["source"]:
        freshness = {"fresh": "свежая", "stale": "устарела", "unknown": "возраст неизвестен"}
        lines.append(
            f"База: {base['source']}, {base['date'] or 'без даты'} "
            f"({freshness.get(base['freshness'], base['freshness'])}).")
    else:
        lines.append("База advisories не подключена: проверены только правила и локальные данные.")
    if summary["problems"]:
        lines.append("Проблемы покрытия: " + "; ".join(summary["problems"][:4]))
    return lines
