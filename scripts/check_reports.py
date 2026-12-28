"""Сверка закоммиченных отчётов со свежим прогоном сканера.

Отчёты в ``pqreadiness-out/`` лежат в репозитории: если изменился генератор,
правила или код, который он читает, отчёт обязан быть пересобран. Скрипт
пересобирает все восемь артефактов во временный каталог теми же флагами, какими
они собираются в репозиторий, и сравнивает каждый файл с закоммиченным:

* JSON (snapshot, scan, sarif, cbom, vex) — по структуре, после нормализации
  только документированно нестабильных полей (метки времени, случайные UUID,
  SHA снимка, номера строк и производные от них идентификаторы);
* report.md и report.html — по тексту, после нормализации дат, SHA и пробелов;
* report.pdf — по текстовому слою, а не по байтам: PDF содержит метку времени
  сборки, поэтому побайтное сравнение ложно срабатывало бы на каждом прогоне.

Дополнительно метрики (грейд, баллы, число находок, профиль, SHA снимка,
набор правил, зависимости) сверяются между форматами: рассинхронизация одного
файла с остальными — ошибка, даже если этот файл случайно совпал со свежим
прогоном по своей проекции.
"""
from __future__ import annotations

import argparse
import collections
import copy
import difflib
import html as html_module
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REPORT_DIR = ROOT / "pqreadiness-out"
PROFILE = "enterprise"
VOLATILE = ("created",)

JSON_FILES = ("snapshot.json", "scan.json", "sarif.json", "cbom.json", "vex.json")
TEXT_FILES = ("report.md", "report.html", "report.pdf")
REQUIRED = JSON_FILES + TEXT_FILES
MAX_DIFFS = 25


class CheckError(RuntimeError):
    """Файл не удалось прочитать или разобрать."""


# --------------------------------------------------------------------------
# Нормализация JSON
# --------------------------------------------------------------------------

def projection(snapshot: dict) -> dict:
    """Снимок без полей, которые меняются от прогона к прогону."""
    return {key: value for key, value in snapshot.items() if key not in VOLATILE}


def normalize_findings(findings: dict) -> dict:
    """Находки без номеров строк: правка выше по файлу сдвигает их, а суть не меняет."""
    return {fid: {k: v for k, v in finding.items() if k not in ("line", "column")}
            for fid, finding in (findings or {}).items()}


def differences(committed: dict, fresh: dict) -> list[str]:
    """Человекочитаемые расхождения двух проекций снимка."""
    out: list[str] = []
    for key in sorted(set(committed) | set(fresh)):
        if key == "findings":
            continue
        if committed.get(key) != fresh.get(key):
            out.append(f"{key}: в репозитории {committed.get(key)!r}, "
                       f"свежий прогон {fresh.get(key)!r}")
    old = normalize_findings(committed.get("findings"))
    new = normalize_findings(fresh.get("findings"))
    for fid in sorted(set(old) - set(new)):
        out.append(f"находка исчезла: {fid} ({old[fid].get('location')})")
    for fid in sorted(set(new) - set(old)):
        out.append(f"новая находка: {fid} ({new[fid].get('location')})")
    for fid in sorted(set(old) & set(new)):
        if old[fid] != new[fid]:
            out.append(f"находка изменилась: {fid}: {old[fid]} -> {new[fid]}")
    return out


COMMIT_PLACEHOLDER = "<commit>"


def _mask_commit(value):
    """SHA коммита сверяется отдельно с исходной ревизией.

    В структурном сравнении со свежим прогоном он заменяется меткой: пересборка
    отчёта в следующем коммите меняет HEAD, но не то, что описывает отчёт.
    """
    return COMMIT_PLACEHOLDER if isinstance(value, str) and value else value


def _volatile_manifest_keys(manifest: dict) -> None:
    manifest.pop("fresh_as_of", None)
    if "project_commit" in manifest:
        manifest["project_commit"] = _mask_commit(manifest["project_commit"])
    config = manifest.get("config")
    if isinstance(config, dict):
        config.pop("fresh_as_of", None)


def _sort_items(items) -> list:
    """Массив объектов как набор: порядок находок зависит от обхода файлов."""
    return sorted(items, key=lambda item: json.dumps(item, ensure_ascii=False,
                                                      sort_keys=True))


def normalize_scan(data: dict) -> dict:
    """scan.json: SHA снимка, свежесть и производные от строки идентификаторы."""
    data = copy.deepcopy(data)
    manifest = data.get("manifest")
    if isinstance(manifest, dict):
        _volatile_manifest_keys(manifest)
    for finding in data.get("findings") or []:
        for key in ("id", "asset_id", "line", "column"):
            finding.pop(key, None)
    if isinstance(data.get("findings"), list):
        data["findings"] = _sort_items(data["findings"])
    scope = data.get("scope")
    base = scope.get("base") if isinstance(scope, dict) else None
    if isinstance(base, dict) and isinstance(base.get("path"), str):
        # Абсолютный путь к файлу базы зависит от машины и каталога клона.
        base["path"] = base["path"].replace("\\", "/").rsplit("/", 1)[-1]
    if isinstance(base, dict):
        # Возраст базы считается от дня запуска: закоммиченный отчёт собран
        # вчера, свежий прогон — сегодня, и «6 против 7» ничего не значит.
        base.pop("age_days", None)
    return data


SARIF_REGION_KEYS = ("startLine", "startColumn", "endLine", "endColumn")
# Ссылка «путь:строка» — номер строки, а не содержание: сдвиг кода выше её меняет.
PATH_LINE_REF = re.compile(r"([\w./-]+):\d+\b")


def _strip_line_refs(value):
    """Строки SARIF (сообщения и свойства) без номеров строк в ссылках."""
    if isinstance(value, str):
        return PATH_LINE_REF.sub(r"\1:<строка>", value)
    if isinstance(value, list):
        return [_strip_line_refs(item) for item in value]
    if isinstance(value, dict):
        return {key: _strip_line_refs(item) for key, item in value.items()}
    return value


def normalize_sarif(data: dict) -> dict:
    """sarif.json: SHA снимка, свежесть, отпечатки и номера строк."""
    data = copy.deepcopy(data)
    for run in data.get("runs") or []:
        properties = (run.get("properties") or {}).get("pqreadiness")
        if isinstance(properties, dict):
            _volatile_manifest_keys(properties)
        for result in run.get("results") or []:
            result.pop("partialFingerprints", None)
            result_props = result.get("properties")
            if isinstance(result_props, dict):
                result_props.pop("finding_id", None)
            result.update(_strip_line_refs(
                {key: value for key, value in result.items()
                 if key != "locations"}))
            for location in result.get("locations") or []:
                physical = (location or {}).get("physicalLocation") or {}
                region = physical.get("region")
                if isinstance(region, dict):
                    for key in SARIF_REGION_KEYS:
                        region.pop(key, None)
        if isinstance(run.get("results"), list):
            run["results"] = _sort_items(run["results"])
    return data


CBOM_VOLATILE_PROPERTIES = ("pqreadiness:fresh_as_of",)


def normalize_cbom(data: dict) -> dict:
    """cbom.json: случайный serialNumber, метка времени, bom-ref и номера строк."""
    data = copy.deepcopy(data)
    data.pop("serialNumber", None)
    metadata = data.get("metadata")
    if isinstance(metadata, dict):
        metadata.pop("timestamp", None)
    if isinstance(data.get("properties"), list):
        data["properties"] = [item for item in data["properties"]
                              if item.get("name") not in CBOM_VOLATILE_PROPERTIES]
        for item in data["properties"]:
            if item.get("name") == "pqreadiness:project_commit":
                item["value"] = _mask_commit(item.get("value"))
    for component in data.get("components") or []:
        component.pop("bom-ref", None)
        evidence = component.get("evidence") or {}
        for occurrence in evidence.get("occurrences") or []:
            occurrence.pop("line", None)
            occurrence.pop("offset", None)
    if isinstance(data.get("components"), list):
        data["components"] = _sort_items(data["components"])
    return data


def normalize_vex(data: dict) -> dict:
    """vex.json: метка времени и идентификаторы утверждений (они привязаны к строке)."""
    data = copy.deepcopy(data)
    data.pop("timestamp", None)
    for statement in data.get("statements") or []:
        statement.pop("@id", None)
        vulnerability = statement.get("vulnerability")
        if isinstance(vulnerability, dict):
            vulnerability.pop("@id", None)
    if isinstance(data.get("statements"), list):
        data["statements"] = _sort_items(data["statements"])
    return data


JSON_NORMALIZERS = {
    "snapshot.json": projection,
    "scan.json": normalize_scan,
    "sarif.json": normalize_sarif,
    "cbom.json": normalize_cbom,
    "vex.json": normalize_vex,
}


# --------------------------------------------------------------------------
# Структурное сравнение
# --------------------------------------------------------------------------

def _brief(value, limit: int = 160) -> str:
    try:
        text = json.dumps(value, ensure_ascii=False)
    except (TypeError, ValueError):
        text = repr(value)
    return text if len(text) <= limit else text[:limit] + "…"


def structural_differences(committed, fresh, path: str = "") -> list[str]:
    """Расхождения двух JSON-значений с путём до поля и без потери массивов."""
    if type(committed) is not type(fresh):
        return [f"{path or '<корень>'}: тип {type(committed).__name__} "
                f"в репозитории, {type(fresh).__name__} в свежем прогоне"]
    if isinstance(committed, dict):
        out: list[str] = []
        for key in sorted(set(committed) | set(fresh)):
            here = f"{path}.{key}" if path else key
            if key not in committed:
                out.append(f"{here}: поле есть только в свежем прогоне ({_brief(fresh[key])})")
            elif key not in fresh:
                out.append(f"{here}: поле есть только в репозитории ({_brief(committed[key])})")
            else:
                out.extend(structural_differences(committed[key], fresh[key], here))
        return out
    if isinstance(committed, list):
        out = []
        if len(committed) != len(fresh):
            out.append(f"{path or '<корень>'}: элементов {len(committed)} "
                       f"в репозитории, {len(fresh)} в свежем прогоне")
        for index, (old, new) in enumerate(zip(committed, fresh)):
            out.extend(structural_differences(old, new, f"{path}[{index}]"))
        return out
    if committed != fresh:
        return [f"{path or '<корень>'}: в репозитории {_brief(committed)}, "
                f"в свежем прогоне {_brief(fresh)}"]
    return []


# --------------------------------------------------------------------------
# Текст отчётов
# --------------------------------------------------------------------------

HEADER_TIME = re.compile(r"(?m)^(Дата:\s*)\d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC")
TIMESTAMP = re.compile(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC")
COMMIT_IN_TEXT = re.compile(
    r"(версия:\s*`?)[0-9a-f]{7,40}(`?\s*\()\d{4}-\d{2}-\d{2}(\))")
FRESH_IN_TEXT = re.compile(r"(Свежесть данных:\s*)\d{4}-\d{2}-\d{2}")
# Возраст базы считается от дня запуска: «(6 дн.)» в PDF-паспорте завтра станет
# «(7 дн.)», хотя данные и находки те же.
BASE_AGE_IN_TEXT = re.compile(r"\b\d+(?=\s*дн\.)")
# Строка находки — часть отчёта, но сдвиг кода выше не меняет сути находки,
# поэтому номера строк нормализуются так же, как в snapshot.json.
MD_TABLE_LINE = re.compile(r"(?m)^(\|[^|\n]*\|[^|\n]*\|\s*)\d+(\s*\|)")
HYPHEN_LIKE = re.compile(r"[\u00ad\u2011]")
HTML_TABLE = re.compile(r"<table\b[^>]*>.*?</table>", re.IGNORECASE | re.DOTALL)
HTML_TABLE_ROW = re.compile(r"<tr\b[^>]*>.*?</tr>", re.IGNORECASE | re.DOTALL)
HTML_TABLE_CELL = re.compile(r"<t([hd])\b[^>]*>.*?</t\1>",
                             re.IGNORECASE | re.DOTALL)
HTML_TD_NUMBER = re.compile(r"(<td\b[^>]*>)\s*\d+\s*(</td>)", re.IGNORECASE)


def normalize_html_markup(markup: str) -> str:
    """Нормализуются только номера строк находок: числовая ячейка в столбце
    «Строка» (по заголовку столбца). Числа в остальных столбцах — данные
    отчёта и сравниваются как есть."""

    def fix_table(table: re.Match[str]) -> str:
        fragment = table.group(0)
        line_col: int | None = None
        out: list[str] = []
        pos = 0
        for row in HTML_TABLE_ROW.finditer(fragment):
            cells = list(HTML_TABLE_CELL.finditer(row.group(0)))
            if line_col is None:
                for index, cell in enumerate(cells):
                    text = re.sub(r"<[^>]+>", "", cell.group(0)).strip()
                    if text == "Строка":
                        line_col = index
                        break
            new_row = row.group(0)
            if line_col is not None and line_col < len(cells):
                cell = cells[line_col]
                fixed = HTML_TD_NUMBER.sub(r"\1<строка>\2", cell.group(0))
                if fixed != cell.group(0):
                    start, end = cell.span()
                    new_row = new_row[:start] + fixed + new_row[end:]
            out.append(fragment[pos:row.start()] + new_row)
            pos = row.end()
        out.append(fragment[pos:])
        return "".join(out)

    return HTML_TABLE.sub(fix_table, markup)


def html_text(markup: str) -> str:
    """Видимый текст страницы: без скриптов, стилей и тегов."""
    markup = re.sub(r"(?is)<(script|style)\b.*?</\1>", " ", markup)
    text = re.sub(r"(?s)<[^>]+>", "\n", markup)
    text = html_module.unescape(text)
    lines = [re.sub(r"[ \t\u00a0]+", " ", line).strip() for line in text.splitlines()]
    return "\n".join(line for line in lines if line)


def pdf_text(path: Path) -> str:
    """Текстовый слой PDF; без него сравнение содержимого невозможно."""
    try:
        import pymupdf  # noqa: PLC0415 — необязательная зависимость только для проверки
    except ImportError as exc:  # pragma: no cover - зависит от окружения
        raise CheckError(
            "для сравнения PDF нужен pymupdf: pip install pymupdf") from exc
    try:
        document = pymupdf.open(path)
    except Exception as exc:  # pymupdf бросает разные типы на битых файлах
        raise CheckError(f"не открывается как PDF: {exc}") from exc
    try:
        text = "\n".join(page.get_text("text") for page in document)
    finally:
        document.close()
    if not text.strip():
        raise CheckError("в PDF нет текстового слоя")
    return text


def normalize_text(text: str) -> list[str]:
    """Строки текста без меток времени, даты снимка и SHA, без пустых строк."""
    out: list[str] = []
    for line in text.splitlines():
        line = line.replace("\u00a0", " ")
        line = HYPHEN_LIKE.sub("-", line)
        line = line.rstrip()
        line = HEADER_TIME.sub(r"\1<время>", line)
        line = COMMIT_IN_TEXT.sub(r"\1<commit>\2<дата>\3", line)
        line = FRESH_IN_TEXT.sub(r"\1<дата>", line)
        line = BASE_AGE_IN_TEXT.sub("<возраст>", line)
        line = TIMESTAMP.sub("<время>", line)
        line = MD_TABLE_LINE.sub(r"\1<строка>\2", line)
        line = PATH_LINE_REF.sub(r"\1:<строка>", line)
        line = re.sub(r"[ \t\u00a0]+", " ", line).strip()
        if line:
            out.append(line)
    return out


def plain_text(text: str) -> str:
    """Текст PDF для извлечения метрик: без неразрывных пробелов и мягких дефисов."""
    return HYPHEN_LIKE.sub("-", text.replace("\u00a0", " "))


def _words(counts: collections.Counter[str], order: list[str]) -> str:
    """Слова из счётчика в порядке появления: сообщение остаётся читаемым."""
    left = dict(counts)
    out: list[str] = []
    for word in order:
        if left.get(word, 0) > 0:
            out.append(word)
            left[word] -= 1
    return " ".join(out)


def word_differences(name: str, committed: list[str], fresh: list[str]) -> list[str]:
    """Расхождения текста PDF по словам.

    Ни переносы строк, ни порядок слов в PDF сравнивать нельзя: и то и другое
    зависит от шрифта и раскладки раннера — заголовки таблиц меняются местами
    между машинами. Сравнивается состав слов: лишние и недостающие.
    """
    out: list[str] = []
    extra = collections.Counter(committed) - collections.Counter(fresh)
    missing = collections.Counter(fresh) - collections.Counter(committed)
    if extra:
        out.append(f"{name}: в закоммиченном отчёте лишние слова: "
                   f"{_brief(_words(extra, committed), 200)}")
    if missing:
        out.append(f"{name}: в закоммиченном отчёте нет слов: "
                   f"{_brief(_words(missing, fresh), 200)}")
    return out


def text_differences(name: str, committed: list[str], fresh: list[str]) -> list[str]:
    """Построчные расхождения текста; каждая сторона называется явно."""
    out: list[str] = []
    matcher = difflib.SequenceMatcher(None, committed, fresh, autojunk=False)
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "equal":
            continue
        for line in committed[i1:i2]:
            out.append(f"{name}: в закоммиченном отчёте лишняя строка: {_brief(line, 200)}")
        for line in fresh[j1:j2]:
            out.append(f"{name}: в закоммиченном отчёте нет строки: {_brief(line, 200)}")
    return out


# --------------------------------------------------------------------------
# Метрики и сверка форматов
# --------------------------------------------------------------------------

GRADE_MD = re.compile(r"Риск сегодня:\s*([A-F])\s*\(([\d.]+) из 100\)")
PQ_MD = re.compile(r"Готовность к постквантовой миграции:\s*([A-F])\s*\(([\d.]+) из 100\)")
FINDINGS_MD = re.compile(
    r"Найдено активов:\s*(\d+)\s*\(критично (\d+), высоких (\d+), средних (\d+), низких (\d+)\)")
DEPS_MD = re.compile(r"Зависимостей в манифестах:\s*(\d+)")
# Строка печатается только когда уязвимые версии есть: её отсутствие — это ноль.
VULN_DEPS_MD = re.compile(r"Уязвимых версий в манифестах:\s*(\d+)")
PROFILE_MD = re.compile(r"профиль:\s*([\w-]+)")
VERSION_MD = re.compile(r"версия:\s*`?([0-9a-f]{7,40})")
FRESH_MD = re.compile(r"Свежесть данных:\s*(\d{4}-\d{2}-\d{2})")
RULEPACK_MD = re.compile(r"rule pack\s+([\w.-]+), хеш правил\s*`?([0-9a-f]{64})")
CONFIG_MD = re.compile(r"Конфигурация:\s*хеш\s*`?([0-9a-f]{64})")
PDF_SCORE = re.compile(r"Риск сегодня\s+([\d.]+) из 100 · PQ-готовность\s+([\d.]+) из 100")
PDF_FINDINGS = re.compile(r"активов\s+(\d+):\s*критично\s+(\d+),\s*высоких\s+(\d+),\s*средних\s+(\d+)")
PDF_DEPS = re.compile(r"зависимости:\s*(\d+) в манифестах")
# В PDF уязвимые зависимости показаны как «зависимости: N CVE», иначе строки нет.
PDF_VULN_DEPS = re.compile(r"зависимости:\s*(\d+)\s+CVE")


def _first(pattern: re.Pattern, text: str, group: int = 1):
    match = pattern.search(text)
    return match.group(group) if match else None


def _maybe_float(value):
    try:
        return float(value)
    except (TypeError, ValueError):
        return value


def _maybe_int(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return value


def _metrics_scan(data: dict) -> dict:
    summary = data.get("summary") or {}
    counts = summary.get("counts") or {}
    manifest = data.get("manifest") or {}
    return {
        "grade": summary.get("grade"),
        "score": summary.get("score"),
        "pq_grade": summary.get("pq_grade"),
        "pq_score": summary.get("pq_score"),
        "findings": len(data.get("findings") or []),
        "critical": counts.get("critical"),
        "high": counts.get("high"),
        "medium": counts.get("medium"),
        "low": counts.get("low"),
        "profile": manifest.get("profile"),
        "project_commit": manifest.get("project_commit"),
        "fresh_as_of": manifest.get("fresh_as_of"),
        "rule_pack": manifest.get("rule_pack"),
        "rule_pack_hash": manifest.get("rule_pack_hash"),
        "config_hash": manifest.get("config_hash"),
    }


def _metrics_snapshot(data: dict) -> dict:
    return {
        "grade": data.get("grade"),
        "score": data.get("score"),
        "pq_grade": data.get("pq_grade"),
        "pq_score": data.get("pq_score"),
        "profile": data.get("profile"),
        "findings": len(data.get("findings") or {}),
    }


def _metrics_sarif(data: dict) -> dict:
    runs = data.get("runs") or []
    results = [result for run in runs for result in (run.get("results") or [])]
    properties = next(((run.get("properties") or {}).get("pqreadiness") for run in runs
                       if (run.get("properties") or {}).get("pqreadiness")), {}) or {}
    return {
        "findings": len(results),
        "project_commit": properties.get("project_commit"),
        "fresh_as_of": properties.get("fresh_as_of"),
    }


def _metrics_cbom(data: dict) -> dict:
    properties = {item.get("name"): item.get("value")
                  for item in data.get("properties") or [] if isinstance(item, dict)}
    components = data.get("components") or []
    return {
        "findings": sum(1 for item in components
                        if item.get("type") == "cryptographic-asset"),
        "dependencies": sum(1 for item in components if item.get("type") == "library"),
        "grade": properties.get("pqreadiness:grade"),
        "score": _maybe_float(properties.get("pqreadiness:score")),
        "pq_grade": properties.get("pqreadiness:pq_grade"),
        "pq_score": _maybe_float(properties.get("pqreadiness:pq_score")),
        "critical": _maybe_int(properties.get("pqreadiness:critical")),
        "high": _maybe_int(properties.get("pqreadiness:high")),
        "profile": properties.get("pqreadiness:profile"),
        "project_commit": properties.get("pqreadiness:project_commit"),
        "fresh_as_of": properties.get("pqreadiness:fresh_as_of"),
        "rule_pack": properties.get("pqreadiness:rule_pack"),
        "rule_pack_hash": properties.get("pqreadiness:rule_pack_hash"),
        "config_hash": properties.get("pqreadiness:config_hash"),
    }


def _metrics_vex(data: dict) -> dict:
    # suppressed findings become not_affected (with justification) or
    # under_investigation (with status_notes): they are not findings in the
    # other formats, so they must not be counted as a mismatch.
    return {"findings": sum(
        1 for s in (data.get("statements") or [])
        if s.get("status") != "not_affected" and "status_notes" not in s)}


def _metrics_markdown(text: str) -> dict:
    grade = GRADE_MD.search(text)
    pq = PQ_MD.search(text)
    findings = FINDINGS_MD.search(text)
    rulepack = RULEPACK_MD.search(text)
    return {
        "grade": grade.group(1) if grade else None,
        "score": _maybe_float(grade.group(2)) if grade else None,
        "pq_grade": pq.group(1) if pq else None,
        "pq_score": _maybe_float(pq.group(2)) if pq else None,
        "findings": int(findings.group(1)) if findings else None,
        "critical": int(findings.group(2)) if findings else None,
        "high": int(findings.group(3)) if findings else None,
        "medium": int(findings.group(4)) if findings else None,
        "low": int(findings.group(5)) if findings else None,
        "dependencies": _maybe_int(_first(DEPS_MD, text)),
        "vulnerable_dependencies": int(VULN_DEPS_MD.search(text).group(1))
        if VULN_DEPS_MD.search(text) else 0,
        "profile": _first(PROFILE_MD, text),
        "project_commit": _first(VERSION_MD, text),
        "fresh_as_of": _first(FRESH_MD, text),
        "rule_pack": rulepack.group(1) if rulepack else None,
        "rule_pack_hash": rulepack.group(2) if rulepack else None,
        "config_hash": _first(CONFIG_MD, text),
    }


def _metrics_pdf(text: str) -> dict:
    score = PDF_SCORE.search(text)
    findings = PDF_FINDINGS.search(text)
    rulepack = RULEPACK_MD.search(text)
    return {
        "score": _maybe_float(score.group(1)) if score else None,
        "pq_score": _maybe_float(score.group(2)) if score else None,
        "findings": int(findings.group(1)) if findings else None,
        "critical": int(findings.group(2)) if findings else None,
        "high": int(findings.group(3)) if findings else None,
        "medium": int(findings.group(4)) if findings else None,
        "dependencies": _maybe_int(_first(PDF_DEPS, text)),
        "vulnerable_dependencies": int(PDF_VULN_DEPS.search(text).group(1))
        if PDF_VULN_DEPS.search(text) else 0,
        "profile": _first(PROFILE_MD, text),
        "project_commit": _first(VERSION_MD, text),
        "fresh_as_of": _first(FRESH_MD, text),
        "rule_pack": rulepack.group(1) if rulepack else None,
        "rule_pack_hash": rulepack.group(2) if rulepack else None,
        "config_hash": _first(CONFIG_MD, text),
    }


# Какие форматы по своему устройству несут это поле. Пропуск поля в формате,
# где его нет (грейд в PDF, SHA в snapshot), ошибкой не считается; разное
# значение в форматах, где поле есть, — считается.
CROSS_FIELDS = {
    "findings": ("scan", "snapshot", "sarif", "vex", "cbom", "md", "html", "pdf"),
    "grade": ("scan", "snapshot", "cbom", "md", "html"),
    "score": ("scan", "snapshot", "cbom", "md", "html", "pdf"),
    "pq_grade": ("scan", "snapshot", "cbom", "md", "html"),
    "pq_score": ("scan", "snapshot", "cbom", "md", "html", "pdf"),
    "critical": ("scan", "cbom", "md", "html", "pdf"),
    "high": ("scan", "cbom", "md", "html", "pdf"),
    "medium": ("scan", "md", "html", "pdf"),
    "low": ("scan", "md", "html"),
    "profile": ("scan", "snapshot", "cbom", "md", "html", "pdf"),
    "project_commit": ("scan", "sarif", "cbom", "md", "html", "pdf"),
    "fresh_as_of": ("scan", "sarif", "cbom", "md", "html", "pdf"),
    "rule_pack": ("scan", "cbom", "md", "html", "pdf"),
    "rule_pack_hash": ("scan", "cbom", "md", "html", "pdf"),
    "config_hash": ("scan", "cbom", "md", "html", "pdf"),
    "dependencies": ("cbom", "md", "html", "pdf"),
    "vulnerable_dependencies": ("md", "html", "pdf"),
}


def cross_format_differences(metrics: dict[str, dict]) -> list[str]:
    """Рассинхронизация метрик между форматами одного и того же прогона."""
    out: list[str] = []

    def normalized(field: str, value) -> str:
        # В JSON SHA снимка полный, в текстовых отчётах — первые 12 символов:
        # это один и тот же снимок, усечение задано генератором.
        text = str(value)
        if field == "project_commit":
            return text[:12]
        return text

    for field, formats in CROSS_FIELDS.items():
        values = {name: metrics[name].get(field) for name in formats
                  if name in metrics and metrics[name].get(field) not in (None, "")}
        if len({normalized(field, value) for value in values.values()}) <= 1:
            continue
        shown = ", ".join(f"{name}={value}" for name, value in values.items())
        out.append(f"рассинхронизация {field}: {shown}")
    return out


GIT_TIMEOUT = 10.0
SOURCE_EXCLUDES = (":(exclude)pqreadiness-out",
                   ":(exclude)benchmarks/report.json",
                   ":(exclude)benchmarks/report.md")
SHA_FORMAT = re.compile(r"^[0-9a-f]{7,40}$")
PROVENANCE_FORMATS = (
    ("scan", "scan.json"),
    ("sarif", "sarif.json"),
    ("cbom", "cbom.json"),
    ("md", "report.md"),
    ("html", "report.html"),
    ("pdf", "report.pdf"),
)


def _git(root: Path, *args: str) -> str:
    try:
        completed = subprocess.run(
            ["git", "-C", str(root), *args],
            capture_output=True, text=True, timeout=GIT_TIMEOUT, check=False,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
        raise CheckError(f"git: {exc}") from exc
    if completed.returncode != 0:
        message = completed.stderr.strip().splitlines()
        raise CheckError(message[-1] if message else f"git {args[0]} failed")
    return completed.stdout.strip()


def expected_source_commit(report_dir: Path) -> str:
    """Исходная ревизия, на которую обязаны ссылаться отчёты из ``report_dir``.

    Отчёт собирается до коммита, пока HEAD — родитель коммита с отчётами,
    поэтому project_commit равен ``source_commit`` родителя. Контракт тот же,
    что в ``pqreadiness/git.py:source_commit``: коммит, меняющий только
    отчётные артефакты, исходную ревизию не сдвигает. Текущий HEAD не
    подставляется: в CI он уже указывает на коммит с отчётами.
    """
    root = Path(_git(report_dir.resolve(), "rev-parse", "--show-toplevel"))
    relative = report_dir.resolve().relative_to(root.resolve()).as_posix()
    report_commit = _git(root, "log", "-1", "--format=%H", "--", relative)
    if not report_commit:
        raise CheckError(f"в каталоге {relative} нет коммитов с отчётами")
    try:
        parent = _git(root, "rev-parse", "--verify", f"{report_commit}^")
    except CheckError as exc:
        raise CheckError(f"у коммита отчётов {report_commit[:12]} нет родителя") from exc
    expected = _git(root, "log", "-1", "--format=%H", parent, "--", ".",
                    *SOURCE_EXCLUDES)
    if not expected:
        raise CheckError("не найдена исходная ревизия для отчётов")
    return expected


def commit_provenance_differences(metrics: dict[str, dict], expected: str) -> list[str]:
    """project_commit в каждом формате называет одну исходную ревизию."""
    out: list[str] = []
    for key, name in PROVENANCE_FORMATS:
        data = metrics.get(key)
        if data is None:
            continue
        value = data.get("project_commit")
        if value in (None, ""):
            out.append(f"{name}: project_commit не указан, "
                       f"ожидается исходная ревизия {expected[:12]}")
            continue
        text = str(value)
        if not SHA_FORMAT.fullmatch(text):
            out.append(f"{name}: project_commit {text!r} не является SHA коммита")
        elif not expected.startswith(text):
            out.append(f"{name}: project_commit {text} не соответствует "
                       f"исходной ревизии {expected[:12]}")
    return out


def _repeated(values) -> list[str]:
    counts = collections.Counter(values)
    return sorted(value for value, count in counts.items() if count > 1)


def identity_differences(documents: dict[str, dict]) -> list[str]:
    """Идентификаторы находок одни и те же во всех форматах одного прогона.

    Строки и производные от них ID при сравнении со свежим прогоном
    выбрасываются, поэтому здесь отдельно проверяется, что внутри
    закоммиченного набора: ID в scan.json уникальны и совпадают с вложенной
    записью §2.2; отпечатки SARIF уникальны (GitHub склеивает результаты с
    одинаковым partialFingerprints) и ведут на находки scan.json; @id
    утверждений VEX уникальны.
    """
    out: list[str] = []
    scan = documents.get("scan.json") or {}
    entries = [item for item in scan.get("findings") or [] if isinstance(item, dict)]
    scan_ids = [str(item.get("id")) for item in entries]
    for value in _repeated(scan_ids):
        out.append(f"scan.json: повторяется id находки {value}")
    for item in entries:
        nested = item.get("finding")
        if isinstance(nested, dict) and nested.get("id") != item.get("id"):
            out.append(f"scan.json: id {item.get('id')} не совпадает с finding.id {nested.get('id')}")

    sarif = documents.get("sarif.json") or {}
    results = [result for run in sarif.get("runs") or []
               for result in run.get("results") or [] if isinstance(result, dict)]
    fingerprints = [str((result.get("partialFingerprints") or {}).get("pqreadinessFinding"))
                    for result in results
                    if "pqreadinessFinding" in (result.get("partialFingerprints") or {})]
    for value in _repeated(fingerprints):
        out.append(f"sarif.json: повторяется partialFingerprints {value}")
    dependency_prints = [str((result.get("partialFingerprints") or {}).get("pqreadinessDependency"))
                         for result in results
                         if "pqreadinessDependency" in (result.get("partialFingerprints") or {})]
    for value in _repeated(dependency_prints):
        out.append(f"sarif.json: повторяется partialFingerprints зависимости {value}")
    for result in results:
        prints = result.get("partialFingerprints") or {}
        if "pqreadinessFinding" not in prints:
            continue
        finding_id = (result.get("properties") or {}).get("finding_id")
        if finding_id != prints["pqreadinessFinding"]:
            out.append(f"sarif.json: finding_id {finding_id} не совпадает с отпечатком "
                       f"{prints['pqreadinessFinding']}")
    if scan_ids:
        missing = sorted(set(fingerprints) - set(scan_ids))
        if missing:
            out.append(f"sarif.json: находок нет в scan.json: {', '.join(missing[:5])}")
        absent = sorted(set(scan_ids) - set(fingerprints))
        if absent:
            out.append(f"sarif.json: в SARIF нет находок из scan.json: {', '.join(absent[:5])}")

    vex = documents.get("vex.json") or {}
    statements = [item for item in vex.get("statements") or [] if isinstance(item, dict)]
    statement_ids = [str(item.get("@id")) for item in statements]
    for value in _repeated(statement_ids):
        out.append(f"vex.json: повторяется @id утверждения {value}")
    vulnerability_ids = []
    for item in statements:
        vulnerability = item.get("vulnerability")
        if not isinstance(vulnerability, dict) or not vulnerability.get("@id"):
            out.append(f"vex.json: у утверждения {item.get('@id')} нет vulnerability.@id")
            continue
        vulnerability_ids.append(str(vulnerability["@id"]))
    for value in _repeated(vulnerability_ids):
        out.append(f"vex.json: повторяется vulnerability.@id {value}")
    dependency_entries = [item for item in scan.get("dependencies") or []
                          if isinstance(item, dict) and item.get("id")]
    dependency_ids = [str(item["id"]) for item in dependency_entries
                      if item.get("advisory") and item.get("source") != "git"]
    for value in _repeated(dependency_ids):
        out.append(f"scan.json: повторяется id зависимости {value}")
    target = str(scan.get("target") or "")

    def has_waiver(item: dict) -> bool:
        if any(str(item.get(mark) or "").strip()
               for mark in ("justification", "impact_statement")):
            return True
        products = item.get("products")
        if not target or not isinstance(products, list) or not products:
            return False
        for product in products:
            if not isinstance(product, dict) or product.get("@id") != target:
                return False
            identifiers = product.get("identifiers")
            if isinstance(identifiers, dict) and identifiers.get("purl"):
                return False
        return bool(str(item.get("status_notes") or "").strip())

    known_ids = set(scan_ids) | set(dependency_ids)
    if known_ids:
        unknown = sorted(set(vulnerability_ids) - known_ids)
        unknown_findings = sorted({
            str(item["vulnerability"]["@id"])
            for item in statements
            if isinstance(item.get("vulnerability"), dict)
            and item["vulnerability"].get("@id")
            and str(item["vulnerability"]["@id"]) in unknown
            and not has_waiver(item)
        })
        if unknown_findings:
            out.append(f"vex.json: утверждение ссылается на неизвестную находку: "
                       f"{', '.join(unknown_findings[:5])}")
        uncovered = sorted(set(scan_ids) - set(vulnerability_ids))
        if uncovered:
            out.append(f"vex.json: нет утверждений для находок scan.json: "
                       f"{', '.join(uncovered[:5])}")
        uncovered_deps = sorted(set(dependency_ids) - set(vulnerability_ids))
        if uncovered_deps:
            out.append(f"vex.json: нет утверждений для зависимостей scan.json: "
                       f"{', '.join(uncovered_deps[:5])}")
    return out


# --------------------------------------------------------------------------
# A2: реестр отчётной истории, активная цепочка и миграция T -> S2 -> R2
# --------------------------------------------------------------------------

REGISTRY_RELATIVE = Path("pqreadiness/data/report_history_registry.json")
CANONICAL_ORIGIN = "https://github.com/vladimirkiyan1256-design/pqreadiness.git"
APPROVED_TIP = "4e6d37fa22eb81d3c4e89edc7873ff616f3b5492"
REPORT_PREFIX = "pqreadiness-out/"
REPORT_PATHS = tuple(sorted(f"{REPORT_PREFIX}{name}" for name in REQUIRED))
REPORT_PATHS_SET = frozenset(REPORT_PATHS)
REGISTRY_SCHEMA_VERSION = 1
GRANDFATHER_REASON = "historical_first_parent_violation_before_boundary"
TRAVERSAL_TEXT = "first-parent only: git rev-list --first-parent <tip>"
GRANDFATHERED_CLASSES = frozenset({"MIXED", "MERGE_MIXED", "REPORT_ONLY_INCOMPLETE"})
STAGE_PREFIX = ".pqr-report-stage-"
BACKUP_PREFIX = ".pqr-report-backup-"
SHA_FULL = re.compile(r"^[0-9a-f]{40}$")
WILDCARD_CHARS = frozenset("*?[]")


def _git_status(root: Path, *args: str) -> str:
    try:
        completed = subprocess.run(
            ["git", "-C", str(root), *args],
            capture_output=True, text=True, timeout=GIT_TIMEOUT, check=False,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
        raise CheckError(f"git: {exc}") from exc
    if completed.returncode != 0:
        message = completed.stderr.strip().splitlines()
        raise CheckError(message[-1] if message else f"git {args[0]} failed")
    return completed.stdout


def _git_bytes(root: Path, *args: str) -> bytes:
    completed = subprocess.run(
        ["git", "-C", str(root), *args],
        capture_output=True, timeout=GIT_TIMEOUT, check=False,
    )
    if completed.returncode != 0:
        message = completed.stderr.decode("utf-8", "replace").strip().splitlines()
        raise CheckError(message[-1] if message else f"git {args[0]} failed")
    return completed.stdout


def _commit_meta(root: Path, sha: str) -> tuple[list[str], str]:
    line = _git(root, "show", "-s", "--format=%H%x00%P%x00%ct", sha)
    parts = line.split("\x00")
    if len(parts) != 3 or parts[0] != sha:
        raise CheckError(f"не удалось разобрать метаданные коммита {sha}")
    try:
        committed_at = datetime.fromtimestamp(int(parts[2]), tz=timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ")
    except (TypeError, ValueError, OverflowError) as exc:
        raise CheckError(f"не удалось разобрать дату коммита {sha}: {parts[2]!r}") from exc
    return parts[1].split(), committed_at


def _commit_paths(root: Path, sha: str, parents: list[str]) -> list[str]:
    if not parents:
        output = _git(root, "ls-tree", "-r", "--name-only", sha)
    else:
        output = _git(root, "diff", "--name-only", "--no-renames", parents[0], sha)
    return sorted({line for line in output.splitlines() if line})


def _is_report_path(path: str) -> bool:
    return path == "pqreadiness-out" or path.startswith(REPORT_PREFIX)


def _classify(paths: list[str], parents: list[str]) -> str | None:
    report_paths = [path for path in paths if _is_report_path(path)]
    if not report_paths:
        return None
    if set(report_paths) - REPORT_PATHS_SET:
        return "UNCLASSIFIED_REPORT_PATH"
    other = [path for path in paths if path not in REPORT_PATHS_SET]
    if not parents:
        return "ROOT_REPORT_TOUCHING"
    if len(parents) > 1:
        return "MERGE_MIXED" if other else "MERGE_REPORT_ONLY"
    if not other:
        if set(paths) == REPORT_PATHS_SET:
            return "REPORT_ONLY_COMPLETE"
        return "REPORT_ONLY_INCOMPLETE"
    return "MIXED"


def _commit_path_set_problems(paths: list[str], label: str) -> list[str]:
    problems: list[str] = []
    if paths != sorted(paths):
        problems.append(f"{label}: пути не отсортированы")
    if len(paths) != len(set(paths)):
        problems.append(f"{label}: повторяются пути")
    for path in paths:
        if not isinstance(path, str) or not path:
            problems.append(f"{label}: пустой путь")
        elif path.startswith("/") or path.startswith("./") or "\\" in path:
            problems.append(f"{label}: неканонический путь {path!r}")
        elif ".." in path.split("/"):
            problems.append(f"{label}: путь выходит за root {path!r}")
        if any(ch in WILDCARD_CHARS for ch in str(path)):
            problems.append(f"{label}: шаблон вместо точного пути {path!r}")
    return problems


def _origin_key(url: str) -> str:
    normalized = url.strip().rstrip("/")
    if normalized.endswith(".git"):
        normalized = normalized[:-4].rstrip("/")
    return normalized


def origin_problems(root: Path) -> list[str]:
    try:
        origin = _git(root, "remote", "get-url", "origin").strip()
    except CheckError as exc:
        return [f"origin недоступен: {exc}"]
    if _origin_key(origin) != _origin_key(CANONICAL_ORIGIN):
        return [f"origin {origin!r} не совпадает с {CANONICAL_ORIGIN}"]
    return []


def _first_parent_chain(root: Path, revision: str) -> list[str]:
    return [line for line in _git(root, "rev-list", "--first-parent", revision).splitlines() if line]


def _grandfathered_commits(root: Path, boundary: str) -> set[str]:
    if not SHA_FULL.fullmatch(boundary):
        raise CheckError(f"граница grandfathered_through {boundary!r} не является полным SHA")
    return set(_first_parent_chain(root, boundary))


def derive_history(root: Path, tip: str, *,
                   boundary: str | None = None) -> tuple[list[dict], list[str]]:
    """Независимо от реестра выводит нарушения и полные report-only коммиты.

    Граница grandfathering — ``boundary`` (по умолчанию ``tip``, то есть
    ``audit_scope.grandfathered_through``): нарушение grandfathered тогда и
    только тогда, когда коммит лежит в first-parent цепочке границы; всё,
    что новее границы, — активное нарушение.
    """
    if not SHA_FULL.fullmatch(tip):
        raise CheckError(f"tip {tip!r} не является полным SHA")
    boundary = tip if boundary is None else boundary
    grandfathered_shas = _grandfathered_commits(root, boundary)
    commits = _first_parent_chain(root, tip)
    violations: list[dict] = []
    complete: list[str] = []
    for sha in commits:
        parents, committed_at = _commit_meta(root, sha)
        paths = _commit_paths(root, sha, parents)
        klass = _classify(paths, parents)
        if klass is None:
            continue
        if klass == "REPORT_ONLY_COMPLETE":
            complete.append(sha)
            continue
        report_paths = [path for path in paths if path in REPORT_PATHS_SET]
        other_paths = [path for path in paths if path not in REPORT_PATHS_SET]
        grandfathered = sha in grandfathered_shas
        violations.append({
            "commit": sha,
            "parents": parents,
            "committed_at": committed_at,
            "class": klass,
            "changed_paths": paths,
            "report_changed_paths": report_paths,
            "other_changed_paths": other_paths,
            "report_count": len(report_paths),
            "other_count": len(other_paths),
            "active": not grandfathered,
            "grandfathered": grandfathered,
            "grandfathering_reason": GRANDFATHER_REASON if grandfathered else None,
        })
    return violations, complete


def independent_report_touching(root: Path, tip: str) -> list[str]:
    """Независимое от ``derive_history`` извлечение report-touching коммитов.

    Идёт через ``git log --diff-merges=first-parent --name-only``, а не через
    ``show``/``diff`` по одному коммиту, и возвращает все коммиты first-parent
    цепочки ``tip``, чей дифф против первого родителя трогает pqreadiness-out.
    """
    output = _git(root, "log", "--first-parent", "--diff-merges=first-parent",
                  "--name-only", "--no-renames", "--format=%x01%H", tip)
    found: list[str] = []
    current: str | None = None
    touches = False
    for line in output.splitlines() + ["\x01"]:
        if line.startswith("\x01"):
            if current is not None and touches:
                found.append(current)
            current = line[1:].strip()
            touches = False
        elif current is not None and line.strip() and _is_report_path(line.strip()):
            touches = True
    return found


def _registry_alias_problems(records: list[dict]) -> list[str]:
    problems: list[str] = []
    alias_by_paths: dict[tuple[str, ...], str] = {}
    paths_by_alias: dict[str, tuple[str, ...]] = {}
    for record in records:
        paths = tuple(record.get("changed_paths") or [])
        alias = record.get("path_set_alias")
        if not isinstance(alias, str) or not re.fullmatch(r"SET[0-9]{2,}", alias):
            problems.append(f"строка {record.get('row')}: недопустимый path_set_alias {alias!r}")
            continue
        if paths in alias_by_paths and alias_by_paths[paths] != alias:
            problems.append(f"строка {record.get('row')}: одинаковый набор путей с разными алиасами")
        if alias in paths_by_alias and paths_by_alias[alias] != paths:
            problems.append(f"строка {record.get('row')}: алиас {alias} указывает на другой набор путей")
        alias_by_paths[paths] = alias
        paths_by_alias[alias] = paths
    return problems


def registry_problems(root: Path, data: object, *,
                      expected_tip: str = APPROVED_TIP,
                      require_origin: bool = True) -> list[str]:
    problems: list[str] = []
    if require_origin:
        problems.extend(origin_problems(root))
    if not isinstance(data, dict):
        return problems + ["реестр не является JSON-объектом"]
    if set(data) != {"schema_version", "audit_scope", "records"}:
        problems.append("реестр: неверный набор ключей верхнего уровня")
    if data.get("schema_version") != REGISTRY_SCHEMA_VERSION:
        problems.append("реестр: неверный schema_version")
    scope = data.get("audit_scope")
    expected_scope = {
        "tip": expected_tip,
        "traversal": TRAVERSAL_TEXT,
        "report_paths": list(REPORT_PATHS),
        "source_excludes": ["pqreadiness-out", "benchmarks/report.json", "benchmarks/report.md"],
        "grandfathered_through": expected_tip,
    }
    if not isinstance(scope, dict) or set(scope) != set(expected_scope):
        problems.append("реестр: неверный набор полей audit_scope")
    else:
        for key, value in expected_scope.items():
            if scope.get(key) != value:
                problems.append(f"реестр: audit_scope.{key} не совпадает с утверждённым контрактом")
    records = data.get("records")
    if not isinstance(records, list) or not records:
        return problems + ["реестр: records отсутствует или пуст"]
    try:
        derived, complete = derive_history(root, expected_tip)
    except CheckError as exc:
        return problems + [f"реестр: не удалось вывести историю: {exc}"]
    record_keys = {
        "row", "commit", "parents", "committed_at", "class",
        "changed_paths", "report_changed_paths", "other_changed_paths",
        "report_count", "other_count", "active", "grandfathered",
        "grandfathering_reason", "path_set_alias",
    }
    seen: dict[str, int] = {}
    for index, record in enumerate(records, start=1):
        if not isinstance(record, dict):
            problems.append(f"строка {index}: запись не является объектом")
            continue
        if set(record) != record_keys:
            problems.append(f"строка {index}: неверный набор полей записи")
            continue
        if record.get("row") != index:
            problems.append(f"строка {index}: номер row={record.get('row')!r}")
        sha = record.get("commit")
        if not isinstance(sha, str) or not SHA_FULL.fullmatch(sha):
            problems.append(f"строка {index}: commit не является полным SHA")
            continue
        if sha in seen:
            problems.append(f"строка {index}: коммит {sha[:12]} уже записан в строке {seen[sha]}")
        seen[sha] = index
        if not isinstance(record.get("parents"), list) or any(
                not isinstance(parent, str) or not SHA_FULL.fullmatch(parent)
                for parent in record.get("parents", [])):
            problems.append(f"строка {index}: parents не являются полными SHA")
        for field in ("changed_paths", "report_changed_paths", "other_changed_paths"):
            value = record.get(field)
            if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
                problems.append(f"строка {index}: {field} не список строк")
            else:
                problems.extend(_commit_path_set_problems(value, f"строка {index} {field}"))
        if not isinstance(record.get("report_count"), int) or not isinstance(record.get("other_count"), int):
            problems.append(f"строка {index}: счётчики должны быть целыми")
    if problems:
        return problems
    derived_by_sha = {record["commit"]: record for record in derived}
    recorded_shas = [record["commit"] for record in records]
    missing = sorted(set(derived_by_sha) - set(recorded_shas))
    extra = sorted(set(recorded_shas) - set(derived_by_sha))
    if missing:
        problems.append(f"реестр: пропущены report-touching коммиты: {', '.join(x[:12] for x in missing[:5])}")
    if extra:
        problems.append(f"реестр: лишние записи, не являющиеся подтверждёнными нарушениями: "
                        f"{', '.join(x[:12] for x in extra[:5])}")
    try:
        extracted = independent_report_touching(root, expected_tip)
    except CheckError as exc:
        problems.append(f"реестр: независимое извлечение report-touching коммитов не удалось: {exc}")
    else:
        classified = set(derived_by_sha) | set(complete)
        unclassified = sorted(set(extracted) - classified)
        if unclassified:
            problems.append("реестр: независимое извлечение нашло report-touching коммиты вне "
                            f"выведенной истории: {', '.join(x[:12] for x in unclassified[:5])}")
        unextracted = sorted(classified - set(extracted))
        if unextracted:
            problems.append("реестр: report-touching коммиты истории не найдены независимым "
                            f"извлечением: {', '.join(x[:12] for x in unextracted[:5])}")
    if recorded_shas != [record["commit"] for record in derived if record["commit"] in seen]:
        if not missing and not extra:
            problems.append("реестр: записи не упорядочены от нового к старому")
    for record in records:
        sha = record["commit"]
        expected = derived_by_sha.get(sha)
        if expected is None:
            continue
        row = record["row"]
        for field in ("parents", "committed_at", "class", "changed_paths",
                      "report_changed_paths", "other_changed_paths",
                      "report_count", "other_count", "active", "grandfathered",
                      "grandfathering_reason"):
            if record.get(field) != expected[field]:
                problems.append(f"строка {row} ({sha[:12]}): {field} не совпадает с Git")
        if record["class"] == "REPORT_ONLY_COMPLETE" or record["class"] not in GRANDFATHERED_CLASSES and record["class"] not in ("MERGE_REPORT_ONLY", "UNCLASSIFIED_REPORT_PATH", "ROOT_REPORT_TOUCHING"):
            problems.append(f"строка {row}: неизвестный класс {record['class']!r}")
        if record["report_count"] + record["other_count"] != len(record["changed_paths"]):
            problems.append(f"строка {row}: суммы счётчиков не совпадают с changed_paths")
        if record["active"] == record["grandfathered"]:
            problems.append(f"строка {row}: active и grandfathered должны быть взаимоисключающими")
        if record["grandfathered"] and record["grandfathering_reason"] != GRANDFATHER_REASON:
            problems.append(f"строка {row}: неверная причина grandfathering")
        if record["active"] and record["grandfathering_reason"] is not None:
            problems.append(f"строка {row}: у активной записи не должно быть причины grandfathering")
    problems.extend(_registry_alias_problems(records))
    for record in records:
        if record.get("class") not in GRANDFATHERED_CLASSES:
            problems.append(f"строка {record.get('row')}: класс {record.get('class')!r} не разрешён")
    return problems


def load_registry(path: Path) -> object:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CheckError(f"реестр не читается как JSON: {exc}") from exc


def load_registry_from_rev(root: Path, revision: str) -> object:
    try:
        text = _git(root, "show", f"{revision}:{REGISTRY_RELATIVE.as_posix()}")
    except CheckError as exc:
        raise CheckError(f"в {revision} нет реестра {REGISTRY_RELATIVE}: {exc}") from exc
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise CheckError(f"реестр в {revision} не читается как JSON: {exc}") from exc


def active_chain_violations(root: Path, revision: str = "HEAD", *,
                            boundary: str | None = None) -> list[dict]:
    """Нарушения строго после границы ``grandfathered_through``.

    Граница по умолчанию — ``APPROVED_TIP``. Строгая классификация: после
    границы допустимы только коммиты без путей отчётов и полные
    report-only коммиты; любой другой report-touching коммит — нарушение.
    """
    boundary = APPROVED_TIP if boundary is None else boundary
    commits = _first_parent_chain(root, revision)
    if boundary not in commits:
        raise CheckError(f"граница grandfathered_through {boundary[:12]} "
                         f"не находится в первой родительской цепочке {revision}")
    violations: list[dict] = []
    for sha in commits:
        if sha == boundary:
            break
        parents, committed_at = _commit_meta(root, sha)
        paths = _commit_paths(root, sha, parents)
        klass = _classify(paths, parents)
        if klass is None or klass == "REPORT_ONLY_COMPLETE":
            continue
        violations.append({
            "commit": sha, "class": klass, "parents": parents,
            "committed_at": committed_at, "changed_paths": paths,
        })
    return violations


def active_chain_problems(root: Path, revision: str = "HEAD", *,
                          boundary: str | None = None) -> list[str]:
    violations = active_chain_violations(root, revision, boundary=boundary)
    out = [
        f"{item['commit'][:12]} ({item['class']}): "
        f"активное нарушение отчётной цепочки, нужна одноразовая миграция T -> S2 -> R2"
        for item in violations
    ]
    return out


def dirty_source_problems(root: Path, report_dir: Path | None = None) -> list[str]:
    relative = None
    if report_dir is not None:
        try:
            relative = report_dir.resolve().relative_to(root.resolve()).as_posix()
        except ValueError:
            relative = None
    exclude = f":(exclude){relative}" if relative else ":(exclude)pqreadiness-out"
    output = _git_status(root, "status", "--porcelain=v1", "--untracked-files=no",
                         "--", ".", exclude)
    return [f"грязный tracked source: {line}" for line in output.splitlines() if line.strip()]


def dirty_report_problems(root: Path, report_dir: Path | None = None) -> list[str]:
    relative = None
    if report_dir is not None:
        try:
            relative = report_dir.resolve().relative_to(root.resolve()).as_posix()
        except ValueError:
            relative = None
    pathspec = relative or "pqreadiness-out"
    output = _git_status(root, "status", "--porcelain=v1", "--untracked-files=all",
                         "--", pathspec)
    return [f"грязный каталог отчётов: {line}" for line in output.splitlines() if line.strip()]


def leftover_publication_problems(root: Path, *, ignore: tuple[Path, ...] = ()) -> list[str]:
    ignored = {Path(path) for path in ignore}
    out: list[str] = []
    for prefix in (STAGE_PREFIX, BACKUP_PREFIX):
        for path in sorted(root.glob(prefix + "*")):
            if path in ignored:
                continue
            out.append(f"обнаружено незавершённое состояние публикации: {path.name} "
                       f"({LEFTOVER_PUBLICATION_HINT})")
    return out


def live_worktree_notice(root: Path) -> str | None:
    output = _git_status(root, "status", "--porcelain=v1", "--untracked-files=all")
    if not output.strip():
        return None
    head = _git(root, "rev-parse", "HEAD").strip()
    return ("живое рабочее дерево не проверялось: проверен только чистый "
            f"detached worktree закоммиченного HEAD {head[:12]} "
            "(в рабочем дереве есть незакоммиченные изменения)")


def pinned_generator(root: Path, revision: str) -> dict:
    try:
        raw = _git(root, "show", f"{revision}:pqreadiness-out/scan.json")
    except CheckError as exc:
        raise CheckError(f"нет scan.json в {revision}: {exc}") from exc
    try:
        manifest = (json.loads(raw).get("manifest") or {})
    except json.JSONDecodeError as exc:
        raise CheckError(f"scan.json в {revision} повреждён: {exc}") from exc
    pinned = {key: manifest.get(key) for key in
              ("scanner", "scanner_version", "rule_pack", "rule_pack_hash")}
    if any(not isinstance(value, str) or not value for value in pinned.values()):
        raise CheckError(f"в {revision} не заданы закреплённые версии генератора")
    return pinned


def _staged_file_problems(staging_dir: Path) -> list[str]:
    problems: list[str] = []
    if not staging_dir.is_dir():
        return ["staging-каталог отсутствует"]
    entries = sorted(staging_dir.iterdir())
    names = [path.name for path in entries]
    if names != sorted(REQUIRED):
        problems.append(f"staging должен содержать ровно {len(REQUIRED)} отчётов: "
                        f"{', '.join(sorted(REQUIRED))}; найдено {', '.join(names) or 'ничего'}")
    for path in entries:
        if not path.is_file() or path.is_symlink():
            problems.append(f"staging: {path.name} не обычный файл")
    return problems


def validate_staged_reports(staging_dir: Path, expected_commit: str,
                            pinned: dict | None = None) -> list[str]:
    problems = _staged_file_problems(staging_dir)
    if problems:
        return problems
    documents: dict[str, dict] = {}
    metrics: dict[str, dict] = {}
    for name in JSON_FILES:
        try:
            documents[name] = _read_json(staging_dir / name)
        except CheckError as exc:
            problems.append(f"{name}: {exc}")
    extractors = {
        "snapshot": _metrics_snapshot,
        "scan": _metrics_scan,
        "sarif": _metrics_sarif,
        "cbom": _metrics_cbom,
        "vex": _metrics_vex,
    }
    for key, extractor in extractors.items():
        data = documents.get(f"{key}.json")
        if data is None:
            continue
        try:
            metrics[key] = extractor(data)
        except (KeyError, TypeError, ValueError) as exc:
            problems.append(f"{key}.json: не удалось извлечь метрики: {exc}")
    if pinned is not None:
        manifest = (documents.get("scan.json") or {}).get("manifest") or {}
        actual = {key: manifest.get(key) for key in pinned}
        if actual != pinned:
            problems.append(f"staging: версии генератора {actual} не равны закреплённым {pinned}")
    for name in TEXT_FILES:
        path = staging_dir / name
        try:
            if name == "report.pdf":
                if not pdf_text(path).strip():
                    problems.append("report.pdf: пустой текстовый слой")
            else:
                text = path.read_text(encoding="utf-8")
                if not text.strip():
                    problems.append(f"{name}: пустой файл")
                if name == "report.html":
                    metrics["html"] = _metrics_markdown(text)
            if name == "report.md":
                metrics["md"] = _metrics_markdown(path.read_text(encoding="utf-8"))
            if name == "report.pdf":
                metrics["pdf"] = _metrics_pdf(" ".join(plain_text(pdf_text(path)).split()))
        except (OSError, UnicodeDecodeError, CheckError) as exc:
            problems.append(f"{name}: не читается: {exc}")
    if metrics and "snapshot" in metrics:
        problems.extend(cross_format_differences(metrics))
    problems.extend(commit_provenance_differences(metrics, expected_commit))
    problems.extend(identity_differences(documents))
    return problems


LEFTOVER_PUBLICATION_HINT = (
    "публикация прервана между rename(2); автоматическая починка запрещена, "
    "требуется ручное восстановление: проверьте backup и staging вручную")


def publish_reports(root: Path, report_dir: Path, staging_dir: Path,
                    *, holder: Path | None = None) -> None:
    """Публикация staging в report_dir двумя rename(2); не crash-атомарна.

    Гарантия ограничена обработкой исключений в процессе: если второй
    rename(2) (staging -> report_dir) завершился исключением, старый
    report_dir возвращается из backup, backup при неудаче не удаляется, а
    staging остаётся на месте. Если процесс аварийно завершился между двумя
    rename(2), остаются backup (и, возможно, staging) при отсутствующем
    report_dir; последующие publish/migrate/--write обнаруживают leftover и
    отказываются работать до ручного восстановления. Через
    _stage_and_publish() при ошибке публикации сохраняется его временный
    каталог-владелец (STAGE_PREFIX) со staging, и он также обнаруживается как
    leftover. ``holder`` — активный каталог-владелец, созданный
    _stage_and_publish() для этого вызова; только он не считается leftover.
    Атомарность при аварийном завершении процесса (crash-atomicity) не
    гарантируется.
    """
    ignore = (holder,) if holder is not None else ()
    leftovers = leftover_publication_problems(root, ignore=ignore)
    if leftovers:
        raise CheckError("; ".join(leftovers) + " — ручное восстановление, автоматическая починка запрещена")
    if not report_dir.exists():
        os.replace(staging_dir, report_dir)
        return
    backup = root / f"{BACKUP_PREFIX}{uuid.uuid4().hex}"
    os.replace(report_dir, backup)
    try:
        os.replace(staging_dir, report_dir)
    except BaseException as exc:
        if report_dir.exists():
            raise CheckError(
                f"второй rename(2) завершился исключением, но {report_dir.name} существует; "
                f"{backup.name} не удалён — {LEFTOVER_PUBLICATION_HINT}") from exc
        try:
            os.replace(backup, report_dir)
        except OSError as rollback_exc:
            raise CheckError(
                f"второй rename(2) завершился исключением, откат из {backup.name} не удался "
                f"({rollback_exc}); backup не удалён — {LEFTOVER_PUBLICATION_HINT}") from exc
        raise
    else:
        shutil.rmtree(backup)


def _stage_and_publish(root: Path, report_dir: Path, expected_commit: str,
                       *, pinned: dict | None = None,
                       generator=None) -> None:
    """Сгенерировать и проверить отчёты во временном staging, затем опубликовать.

    Временный каталог-владелец (STAGE_PREFIX) удаляется при успехе, а также
    при ошибке генерации или проверки staging. Если publish_reports() завершился
    исключением, каталог-владелец со staging сохраняется (как и staging при
    прямом вызове publish_reports()) и обнаруживается
    leftover_publication_problems(): следующие publish/migrate/--write
    отказываются работать до ручного разбора.
    """
    leftovers = leftover_publication_problems(root)
    if leftovers:
        raise CheckError("; ".join(leftovers) + " — ручное восстановление, автоматическая починка запрещена")
    holder = Path(tempfile.mkdtemp(prefix=STAGE_PREFIX, dir=str(root)))
    staging = holder / "report"
    staging.mkdir()
    try:
        if generator is None:
            generate(staging)
        else:
            generator(staging)
        problems = validate_staged_reports(staging, expected_commit, pinned)
        if problems:
            raise CheckError("staging не прошёл проверку, публикация отменена: " +
                             "; ".join(problems[:MAX_DIFFS]))
    except BaseException:
        if holder.exists():
            shutil.rmtree(holder, ignore_errors=True)
        raise
    try:
        publish_reports(root, report_dir, staging, holder=holder)
    except BaseException:
        if not staging.exists() and holder.exists():
            shutil.rmtree(holder, ignore_errors=True)
        raise
    if holder.exists():
        shutil.rmtree(holder, ignore_errors=True)


def migration_commits(root: Path, tip: str = APPROVED_TIP) -> list[str]:
    head = _git(root, "rev-parse", "HEAD").strip()
    commits = [line for line in _git(root, "rev-list", "--first-parent", head).splitlines() if line]
    if tip not in commits:
        raise CheckError(f"коммит {tip[:12]} не находится в первой родительской цепочке HEAD")
    after = []
    for sha in commits:
        if sha == tip:
            break
        after.append(sha)
    return list(reversed(after))


def source_commit_in_rev(root: Path, revision: str) -> str:
    expected = _git(root, "log", "-1", "--format=%H", revision, "--", ".", *SOURCE_EXCLUDES).strip()
    if not expected:
        raise CheckError(f"не найдена исходная ревизия для {revision[:12]}")
    return expected


def s2_commit_problems(root: Path, s2: str, *, tip: str = APPROVED_TIP) -> list[str]:
    """Precondition S2 перед R2: единственный родитель T, без отчётов,
    source_commit(S2) == S2 (source-несущие изменения есть)."""
    problems: list[str] = []
    parents, _date = _commit_meta(root, s2)
    paths = _commit_paths(root, s2, parents)
    if parents != [tip]:
        problems.append(f"S2 {s2[:12]} должен иметь единственного родителя T {tip[:12]}")
    if any(_is_report_path(path) for path in paths):
        problems.append(f"S2 {s2[:12]} не должен менять отчётные артефакты")
    if not any(not _is_report_path(path) for path in paths):
        problems.append(f"S2 {s2[:12]} не содержит source-несущих изменений")
    try:
        source = source_commit_in_rev(root, s2)
    except CheckError as exc:
        problems.append(f"source_commit(S2): {exc}")
    else:
        if source != s2:
            problems.append(
                f"source_commit(S2)={source[:12]} не равен S2={s2[:12]} "
                "(нет source-несущих изменений)")
    return problems


def validate_r2_commit(root: Path, s2: str, r2: str, *, tip: str = APPROVED_TIP) -> list[str]:
    problems: list[str] = []
    parents, _date = _commit_meta(root, r2)
    if parents != [s2]:
        problems.append(f"R2 {r2[:12]} должен иметь единственного родителя S2 {s2[:12]}")
        return problems
    paths = _commit_paths(root, r2, parents)
    if paths != list(REPORT_PATHS):
        problems.append(f"R2 {r2[:12]} меняет не те пути: {', '.join(paths) or 'ничего'}")
    if _classify(paths, parents) != "REPORT_ONLY_COMPLETE":
        problems.append(f"R2 {r2[:12]} не является полным report-only коммитом")
    try:
        expected = _git(root, "log", "-1", "--format=%H", s2, "--", ".", *SOURCE_EXCLUDES).strip()
    except CheckError as exc:
        problems.append(f"source_commit(S2): {exc}")
        expected = ""
    if expected and expected != s2:
        problems.append(f"source_commit(R2)={expected[:12]} не равен S2={s2[:12]}")
    try:
        expected_from_parent = expected_source_commit_in_rev(root, r2, "pqreadiness-out")
    except CheckError as exc:
        problems.append(f"expected_source_commit(R2): {exc}")
    else:
        if expected_from_parent != s2:
            problems.append(f"expected_source_commit(R2)={expected_from_parent[:12]} не равен S2={s2[:12]}")
    pinned = pinned_generator(root, s2)
    if problems:
        return problems
    with tempfile.TemporaryDirectory(prefix="pqr-r2-") as tmp:
        tree = Path(tmp) / "tree"
        tree.mkdir()
        for path in REPORT_PATHS:
            relative = path[len(REPORT_PREFIX):]
            target = tree / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(_git_bytes(root, "show", f"{r2}:{path}"))
        problems.extend(validate_staged_reports(tree, s2, pinned))
    return problems


def expected_source_commit_in_rev(root: Path, revision: str, relative: str, *,
                                  first_parent: bool = False) -> str:
    args = ["log", "-1", "--format=%H"]
    if first_parent:
        args.append("--first-parent")
    report_commit = _git(root, *args, revision, "--", relative).strip()
    if not report_commit:
        raise CheckError(f"в {revision} нет коммитов с отчётами")
    try:
        parent = _git(root, "rev-parse", "--verify", f"{report_commit}^").strip()
    except CheckError as exc:
        raise CheckError(f"у коммита отчётов {report_commit[:12]} нет родителя") from exc
    expected = _git(root, "log", "-1", "--format=%H", parent, "--", ".", *SOURCE_EXCLUDES).strip()
    if not expected:
        raise CheckError("не найдена исходная ревизия для отчётов")
    return expected


def migration_state(root: Path, tip: str = APPROVED_TIP) -> tuple[str, str | None, str | None]:
    after = migration_commits(root, tip)
    if not after:
        return "NO_S2", None, None
    s2_candidate = after[0]
    try:
        s2_problems = s2_commit_problems(root, s2_candidate, tip=tip)
    except CheckError:
        s2_problems = ["S2 не проверяется как коммит"]
    if s2_problems:
        return "AMBIGUOUS", None, None
    s2 = s2_candidate
    if len(after) == 1:
        return "S2_ONLY", s2, None
    r2_candidate = after[1]
    try:
        problems = validate_r2_commit(root, s2, r2_candidate, tip=tip)
    except CheckError:
        return "AMBIGUOUS", s2, None
    if problems:
        return "AMBIGUOUS", s2, None
    if len(after) > 2:
        try:
            later = active_chain_problems(root, "HEAD", boundary=tip)
        except CheckError:
            later = ["не удалось проверить историю после R2"]
        if later:
            return "AMBIGUOUS", s2, None
    return "R2_VALID", s2, r2_candidate


def migrate_reports(root: Path, report_dir: Path, *,
                    tip: str = APPROVED_TIP) -> tuple[int, str]:
    origin = origin_problems(root)
    if origin:
        raise CheckError("; ".join(origin))
    leftovers = leftover_publication_problems(root)
    if leftovers:
        raise CheckError("; ".join(leftovers) + " — ручное восстановление, автоматическая починка запрещена")
    state, s2, r2 = migration_state(root, tip)
    if state == "NO_S2":
        return 1, "S2 отсутствует: миграция не начиналась, записи запрещены"
    if state == "AMBIGUOUS":
        return 1, ("неоднозначное или частичное состояние T -> S2 -> R2: "
                   "автоматическое исправление запрещено")
    if state == "R2_VALID":
        return 0, f"R2 {r2[:12]} уже существует и прошёл проверку; записи не выполнялись"
    assert s2 is not None
    registry = load_registry_from_rev(root, s2)
    problems = registry_problems(root, registry, expected_tip=tip)
    if problems:
        raise CheckError("реестр S2 не прошёл проверку: " + "; ".join(problems[:MAX_DIFFS]))
    head = _git(root, "rev-parse", "HEAD").strip()
    if head != s2:
        return 1, (f"HEAD {head[:12]} не равен S2 {s2[:12]}: "
                   "миграция выполняется только из чистого S2")
    problems = dirty_source_problems(root, report_dir)
    problems.extend(dirty_report_problems(root, report_dir))
    if problems:
        raise CheckError("; ".join(problems[:MAX_DIFFS]))
    pinned = pinned_generator(root, s2)
    _stage_and_publish(root, report_dir, s2, pinned=pinned)
    return 0, (f"R2 подготовлен в {_display(report_dir)} для S2 {s2[:12]}; "
               "закоммитьте report-only коммит R2 вручную")


PULL_REQUEST_EVENT = "pull_request"


def _pull_request_context(root: Path) -> tuple[str, str] | None:
    """(base.sha, head.sha) события Actions pull_request или None вне PR.

    Synthetic merge допускается только при точном GITHUB_EVENT_NAME=pull_request
    и валидном payload: любая неоднозначность — CheckError (fail closed), без
    перехода к распознаванию merge-коммита по числу родителей.
    """
    if os.environ.get("GITHUB_EVENT_NAME") != PULL_REQUEST_EVENT:
        return None
    event_path = os.environ.get("GITHUB_EVENT_PATH")
    if not event_path:
        raise CheckError("GITHUB_EVENT_NAME=pull_request без GITHUB_EVENT_PATH")
    try:
        raw = Path(event_path).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise CheckError(f"GITHUB_EVENT_PATH не читается: {exc}") from exc
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise CheckError(f"GITHUB_EVENT_PATH не читается как JSON: {exc}") from exc
    if not isinstance(payload, dict):
        raise CheckError("GITHUB_EVENT_PATH: JSON не является объектом")
    pull_request = payload.get("pull_request")
    if not isinstance(pull_request, dict):
        raise CheckError("payload события pull_request без объекта pull_request")
    shas: dict[str, str] = {}
    for side in ("base", "head"):
        ref = pull_request.get(side)
        sha = ref.get("sha") if isinstance(ref, dict) else None
        if not isinstance(sha, str) or not SHA_FULL.fullmatch(sha):
            raise CheckError(f"pull_request.{side}.sha не является полным "
                             "40-символьным SHA")
        shas[side] = sha
    for side in ("base", "head"):
        sha = shas[side]
        kind = _git(root, "cat-file", "-t", sha)
        if kind != "commit":
            raise CheckError(f"pull_request.{side}.sha {sha[:12]} указывает на "
                             f"объект типа {kind}, а не commit")
    return shas["base"], shas["head"]


def _synthetic_merge_problems(root: Path, base_sha: str, pr_head: str) -> list[str]:
    """HEAD обязан быть synthetic merge ровно с родителями [base.sha, head.sha]."""
    head = _git(root, "rev-parse", "HEAD").strip()
    parents = _git(root, "rev-list", "--parents", "-n", "1", head).split()[1:]
    if len(parents) != 2:
        return [f"HEAD {head[:12]} не является synthetic merge с двумя родителями "
                f"(родители: {', '.join(p[:12] for p in parents) or 'нет'})"]
    if parents != [base_sha, pr_head]:
        return [f"synthetic merge {head[:12]}: родители [{', '.join(p[:12] for p in parents)}] "
                f"не равны [base={base_sha[:12]}, head={pr_head[:12]}] из события"]
    return []


def _merged_tree_report_problems(root: Path, pr_head: str) -> list[str]:
    """merged tree synthetic merge совпадает с PR head по отчётам побайтно."""
    head = _git(root, "rev-parse", "HEAD").strip()
    problems: list[str] = []
    directory = REPORT_PREFIX.rstrip("/")
    merged_paths = sorted(_git(root, "ls-tree", "-r", "--name-only", head,
                               "--", directory).splitlines())
    branch_paths = sorted(_git(root, "ls-tree", "-r", "--name-only", pr_head,
                               "--", directory).splitlines())
    if merged_paths != branch_paths:
        problems.append(f"synthetic merge {head[:12]}: состав отчётов отличается от "
                        f"PR head {pr_head[:12]} ({merged_paths} != {branch_paths})")
    for path in REPORT_PATHS:
        try:
            merged = _git_bytes(root, "show", f"{head}:{path}")
        except CheckError as exc:
            problems.append(f"synthetic merge {head[:12]}: {path} недоступен: {exc}")
            continue
        try:
            branch = _git_bytes(root, "show", f"{pr_head}:{path}")
        except CheckError as exc:
            problems.append(f"PR head {pr_head[:12]}: {path} недоступен: {exc}")
            continue
        if merged != branch:
            problems.append(f"synthetic merge {head[:12]}: {path} не совпадает "
                            f"побайтно с PR head {pr_head[:12]}")
    return problems


def check_clean_head(root: Path, report_dir: Path, *, tip: str = APPROVED_TIP,
                     generator=None) -> tuple[list[str], str | None, int]:
    problems = origin_problems(root)
    if problems:
        return problems, None, 0
    try:
        pr_context = _pull_request_context(root)
    except CheckError as exc:
        return [f"PR-контекст: {exc}"], None, 0
    pr_head: str | None = None
    if pr_context is not None:
        base_sha, pr_head = pr_context
        try:
            problems = _synthetic_merge_problems(root, base_sha, pr_head)
        except CheckError as exc:
            return [f"synthetic merge: {exc}"], None, 0
        if problems:
            return problems, None, 0
    revision = pr_head if pr_head is not None else "HEAD"
    try:
        registry = load_registry_from_rev(root, revision)
    except CheckError as exc:
        return [str(exc)], None, 0
    problems = registry_problems(root, registry, expected_tip=tip)
    if problems:
        return problems, None, 0
    try:
        problems = active_chain_problems(root, revision, boundary=tip)
    except CheckError as exc:
        return [str(exc)], None, 0
    if problems:
        return problems, None, 0
    if pr_head is not None:
        try:
            problems = _merged_tree_report_problems(root, pr_head)
        except CheckError as exc:
            return [f"synthetic merge: {exc}"], None, 0
        if problems:
            return problems, None, 0
    head = _git(root, "rev-parse", "HEAD").strip()
    relative = report_dir.resolve().relative_to(root.resolve()).as_posix()
    findings = 0
    with tempfile.TemporaryDirectory(prefix="pqr-head-") as tmp:
        worktree = Path(tmp) / "head"
        _git(root, "worktree", "add", "--detach", str(worktree), "HEAD")
        try:
            committed_dir = worktree / relative
            missing = [name for name in REQUIRED if not (committed_dir / name).is_file()]
            if missing:
                return [f"нет закоммиченных отчётов в {relative}@{head[:12]}: "
                        + ", ".join(missing)], None, 0
            fresh_dir = Path(tmp) / "fresh"
            fresh_dir.mkdir()
            if generator is None:
                _generate_in(worktree, fresh_dir)
            else:
                generator(fresh_dir)
            try:
                if pr_head is not None:
                    expected = expected_source_commit_in_rev(
                        root, pr_head, relative, first_parent=True)
                else:
                    expected = expected_source_commit(committed_dir)
            except CheckError as exc:
                return [f"project_commit: не удалось проверить происхождение: {exc}"], head, 0
            problems = check_reports(committed_dir, fresh_dir, expected)
            try:
                findings = len((_read_json(committed_dir / "snapshot.json").get("findings") or {}))
            except CheckError:
                findings = 0
            return problems, head, findings
        finally:
            subprocess.run(["git", "-C", str(root), "worktree", "remove", "--force", str(worktree)],
                           capture_output=True, text=True, timeout=GIT_TIMEOUT, check=False)
            subprocess.run(["git", "-C", str(root), "worktree", "prune"],
                           capture_output=True, text=True, timeout=GIT_TIMEOUT, check=False)


# --------------------------------------------------------------------------
# Генерация и основная проверка
# --------------------------------------------------------------------------

def _generate_in(root: Path, out: Path) -> None:
    command = [sys.executable, "-m", "pqreadiness", "scan", ".",
               "--out", str(out), "--profile", PROFILE, "--json", "--pdf"]
    env = os.environ.copy()
    existing = env.get("PYTHONPATH")
    env["PYTHONPATH"] = str(root) + (os.pathsep + existing if existing else "")
    result = subprocess.run(command, cwd=root, env=env, capture_output=True, text=True)
    if result.returncode != 0:
        sys.stderr.write(result.stdout[-2000:])
        sys.stderr.write(result.stderr[-2000:])
        raise SystemExit(f"сканер завершился с кодом {result.returncode}")


def generate(out: Path) -> None:
    _generate_in(ROOT, out)


def _display(path: Path) -> str:
    try:
        return str(path.relative_to(ROOT))
    except ValueError:
        return str(path)


def _read_json(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CheckError(f"не читается как JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise CheckError("JSON не является объектом")
    return data


def check_reports(committed_dir: Path, fresh_dir: Path,
                  expected_commit: str | None = None) -> list[str]:
    """Все расхождения между закоммиченными отчётами и свежим прогоном."""
    if expected_commit is None:
        expected_commit = expected_source_commit(committed_dir)
    problems: list[str] = []
    metrics: dict[str, dict] = {}

    committed_json: dict[str, dict] = {}
    fresh_json: dict[str, dict] = {}
    for name in JSON_FILES:
        try:
            committed_json[name] = _read_json(committed_dir / name)
        except CheckError as exc:
            problems.append(f"{name}: {exc}")
            continue
        try:
            fresh_json[name] = _read_json(fresh_dir / name)
        except CheckError as exc:
            problems.append(f"{name}: свежий прогон не дал файл ({exc})")
            continue
        normalize = JSON_NORMALIZERS[name]
        if name == "snapshot.json":
            problems.extend(f"{name}: {line}" for line in differences(
                normalize(committed_json[name]), normalize(fresh_json[name])))
        else:
            problems.extend(f"{name}: {line}" for line in structural_differences(
                normalize(committed_json[name]), normalize(fresh_json[name])))

    extractors = {
        "snapshot": _metrics_snapshot,
        "scan": _metrics_scan,
        "sarif": _metrics_sarif,
        "cbom": _metrics_cbom,
        "vex": _metrics_vex,
    }
    for name, extractor in extractors.items():
        data = committed_json.get(f"{name}.json")
        if data is not None:
            metrics[name] = extractor(data)

    for name in TEXT_FILES:
        path = committed_dir / name
        fresh_path = fresh_dir / name
        try:
            if name == "report.pdf":
                committed_text = pdf_text(path)
                fresh_text = pdf_text(fresh_path)
            else:
                committed_text = path.read_text(encoding="utf-8")
                fresh_text = fresh_path.read_text(encoding="utf-8")
                if name == "report.html":
                    committed_text = html_text(normalize_html_markup(committed_text))
                    fresh_text = html_text(normalize_html_markup(fresh_text))
        except (OSError, UnicodeDecodeError) as exc:
            problems.append(f"{name}: не читается: {exc}")
            continue
        except CheckError as exc:
            problems.append(f"{name}: {exc}")
            continue
        committed_lines = normalize_text(committed_text)
        fresh_lines = normalize_text(fresh_text)
        if name == "report.pdf":
            problems.extend(word_differences(
                name, " ".join(committed_lines).split(),
                " ".join(fresh_lines).split()))
        else:
            problems.extend(text_differences(name, committed_lines, fresh_lines))
        extractor = _metrics_pdf if name == "report.pdf" else _metrics_markdown
        raw_metrics = extractor(" ".join(plain_text(committed_text).split())
                                if name == "report.pdf" else committed_text)
        if name == "report.pdf":
            metrics["pdf"] = raw_metrics
        else:
            metrics["md" if name == "report.md" else "html"] = raw_metrics

    problems.extend(cross_format_differences(metrics))
    problems.extend(commit_provenance_differences(metrics, expected_commit))
    problems.extend(identity_differences(committed_json))
    return problems


def _print_problems(title: str, problems: list[str]) -> None:
    print(title)
    for line in problems[:MAX_DIFFS]:
        print(f"  - {line}")
    if len(problems) > MAX_DIFFS:
        print(f"  ... ещё {len(problems) - MAX_DIFFS}")


def _is_production_report_dir(report_dir: Path) -> bool:
    try:
        return (report_dir.resolve() == (ROOT / "pqreadiness-out").resolve()
                and (ROOT / ".git").exists())
    except OSError:
        return False


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true",
                        help="пересобрать pqreadiness-out/ вместо проверки")
    parser.add_argument("--migrate", action="store_true",
                        help="одноразовая миграция T -> S2 -> R2 (только из S2)")
    args = parser.parse_args(argv)

    if args.migrate:
        try:
            status, message = migrate_reports(ROOT, REPORT_DIR)
        except CheckError as exc:
            print(f"миграция отклонена: {exc}")
            return 1
        print(message)
        return status

    if args.write:
        if _is_production_report_dir(REPORT_DIR):
            problems = origin_problems(ROOT)
            try:
                registry = load_registry_from_rev(ROOT, "HEAD")
            except CheckError as exc:
                registry = None
                problems.append(str(exc))
            if registry is not None:
                problems.extend(registry_problems(ROOT, registry))
            problems.extend(dirty_source_problems(ROOT, REPORT_DIR))
            problems.extend(dirty_report_problems(ROOT, REPORT_DIR))
            problems.extend(leftover_publication_problems(ROOT))
            problems.extend(active_chain_problems(ROOT, "HEAD"))
            if problems:
                _print_problems("--write запрещён:", problems)
                print("пересборка невозможна; при активной цепочке нужна "
                      "одноразовая миграция: python scripts/check_reports.py --migrate")
                return 1
            head = _git(ROOT, "rev-parse", "HEAD").strip()
            expected = _git(ROOT, "log", "-1", "--format=%H", "HEAD", "--", ".",
                            *SOURCE_EXCLUDES).strip()
            if not expected:
                expected = head
            try:
                _stage_and_publish(ROOT, REPORT_DIR, expected, generator=generate)
            except CheckError as exc:
                print(f"пересборка отменена: {exc}")
                return 1
            print(f"отчёты пересобраны: {_display(REPORT_DIR)}")
            return 0
        generate(REPORT_DIR)
        print(f"отчёты пересобраны: {_display(REPORT_DIR)}")
        return 0

    if _is_production_report_dir(REPORT_DIR):
        found, head, findings = check_clean_head(ROOT, REPORT_DIR)
        notice = live_worktree_notice(ROOT)
        if notice:
            print(notice)
        if found:
            _print_problems(
                f"проверка закоммиченного HEAD {head[:12] if head else '?'} не прошла "
                f"({len(found)} расхождений):", found)
            print("пересоберите: python scripts/check_reports.py --write")
            return 1
        print(f"отчёты соответствуют генератору: {len(REQUIRED)} файлов, "
              f"{findings} находок")
        return 0

    missing = [name for name in REQUIRED if not (REPORT_DIR / name).is_file()]
    if missing:
        raise SystemExit("нет отчётов в "
                         f"{_display(REPORT_DIR)}: {', '.join(missing)} — "
                         "пересоберите: python scripts/check_reports.py --write")

    with tempfile.TemporaryDirectory() as tmp:
        fresh_dir = Path(tmp) / "report"
        generate(fresh_dir)
        try:
            expected = expected_source_commit(REPORT_DIR)
        except CheckError as exc:
            found = [f"project_commit: не удалось проверить происхождение: {exc}"]
        else:
            found = check_reports(REPORT_DIR, fresh_dir, expected)

    if found:
        print(f"отчёты в {_display(REPORT_DIR)} не соответствуют генератору "
              f"({len(found)} расхождений):")
        for line in found[:MAX_DIFFS]:
            print(f"  - {line}")
        if len(found) > MAX_DIFFS:
            print(f"  ... ещё {len(found) - MAX_DIFFS}")
        print("пересоберите: python scripts/check_reports.py --write")
        return 1
    with (REPORT_DIR / "snapshot.json").open(encoding="utf-8") as handle:
        findings = len((json.load(handle).get("findings") or {}))
    print(f"отчёты соответствуют генератору: {len(REQUIRED)} файлов, "
          f"{findings} находок")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
