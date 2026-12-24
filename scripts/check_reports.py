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
import re
import subprocess
import sys
import tempfile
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
    expected_short = expected[:12]
    for key, name in PROVENANCE_FORMATS:
        data = metrics.get(key)
        if data is None:
            continue
        value = data.get("project_commit")
        if value in (None, ""):
            out.append(f"{name}: project_commit не указан, "
                       f"ожидается исходная ревизия {expected_short}")
            continue
        text = str(value)
        if not SHA_FORMAT.fullmatch(text):
            out.append(f"{name}: project_commit {text!r} не является SHA коммита")
        elif text[:12] != expected_short:
            out.append(f"{name}: project_commit {text[:12]} не соответствует "
                       f"исходной ревизии {expected_short}")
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
# Генерация и основная проверка
# --------------------------------------------------------------------------

def generate(out: Path) -> None:
    command = [sys.executable, "-m", "pqreadiness", "scan", ".",
               "--out", str(out), "--profile", PROFILE, "--json", "--pdf"]
    result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True)
    if result.returncode != 0:
        sys.stderr.write(result.stdout[-2000:])
        sys.stderr.write(result.stderr[-2000:])
        raise SystemExit(f"сканер завершился с кодом {result.returncode}")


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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true",
                        help="пересобрать pqreadiness-out/ вместо проверки")
    args = parser.parse_args(argv)

    if args.write:
        generate(REPORT_DIR)
        print(f"отчёты пересобраны: {_display(REPORT_DIR)}")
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
