"""Тесты сверки отчётов с генератором (scripts/check_reports.py)."""
from __future__ import annotations

import importlib.util
import json
import shutil
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "check_reports.py"

COMMIT = "abc1234def56"
FULL_COMMIT = COMMIT + "0" * 28
DATE = "2026-12-14"
RULE_PACK = "2026.12.1"
RULE_HASH = "96ee5b66a063bd9a3c49c805739c6c45ef74eac05d5a6817be8a1883c11cb215"
CONFIG_HASH = "d2a1ddcee8f09a145d7611b68cfa327c0a422724e824377de970f633f32379ce"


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


# --------------------------------------------------------------------------
# Полный набор из восьми файлов
# --------------------------------------------------------------------------

def _finding(line: int) -> dict:
    return {
        "algorithm": "SHA-1",
        "surface": "source",
        "location": "a.py",
        "line": line,
        "column": 1,
        "severity": "info",
        "id": f"PQ-{line:04d}",
        "asset_id": f"source|a.py|SHA-1|{line}",
        "snippet": "import hashlib",
        "category": "hash",
    }


def _snapshot_data(line: int, date: str) -> dict:
    return {
        "version": 1,
        "created": f"{date} 21:00 UTC",
        "target": ".",
        "grade": "A",
        "score": 100.0,
        "pq_grade": "A",
        "pq_score": 100.0,
        "profile": "enterprise",
        "zk_curve_count": 0,
        "findings": {
            "abc#0": {"algorithm": "SHA-1", "surface": "source",
                      "location": "a.py", "line": line, "severity": "info"},
        },
        "dependencies": {},
    }


def _scan_data(line: int, date: str) -> dict:
    return {
        "schema": "pqreadiness-scan/1",
        "target": ".",
        "manifest": {
            "scanner": "pqreadiness",
            "scanner_version": "0.1.0",
            "rule_pack": RULE_PACK,
            "rule_pack_hash": RULE_HASH,
            "config_hash": CONFIG_HASH,
            "project_commit": COMMIT,
            "fresh_as_of": date,
            "profile": "enterprise",
            "config": {"profile": "enterprise", "fresh_as_of": date},
        },
        "summary": {
            "score": 100.0,
            "grade": "A",
            "grade_cap": "",
            "grade_cap_reason": "",
            "pq_score": 100.0,
            "pq_grade": "A",
            "counts": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 1},
            "dependencies": 0,
            "errors": 0,
            "warnings": 0,
        },
        "findings": [_finding(line)],
        "dependencies": [],
        "scope": {},
        "advisories": [],
        "errors": [],
        "warnings": [],
    }


def _sarif_data(line: int, date: str) -> dict:
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "pqreadiness",
                "version": "0.1.0",
                "rules": [{"id": "PQ-SHA1", "name": "SHA-1"}],
            }},
            "results": [{
                "ruleId": "PQ-SHA1",
                "level": "note",
                "message": {"text": f"SHA-1 в a.py:{line}"},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": "a.py"},
                    "region": {"startLine": line, "startColumn": 1,
                               "endLine": line, "endColumn": 16},
                }}],
                "partialFingerprints": {"pqreadinessFinding": f"PQ-{line:04d}"},
                "properties": {"finding_id": f"PQ-{line:04d}", "severity": "info",
                               "surface": "source", "location": "a.py",
                               "algorithm": "SHA-1"},
            }],
            "properties": {"pqreadiness": {
                "project_commit": COMMIT,
                "fresh_as_of": date,
                "config": {"fresh_as_of": date},
            }},
        }],
    }


def _cbom_data(line: int, date: str) -> dict:
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:00000000-0000-0000-0000-000000000001",
        "version": 1,
        "metadata": {"timestamp": f"{date}T21:00:00Z",
                     "component": {"type": "application", "name": "."}},
        "properties": [
            {"name": "pqreadiness:grade", "value": "A"},
            {"name": "pqreadiness:score", "value": "100.0"},
            {"name": "pqreadiness:pq_grade", "value": "A"},
            {"name": "pqreadiness:pq_score", "value": "100.0"},
            {"name": "pqreadiness:critical", "value": "0"},
            {"name": "pqreadiness:high", "value": "0"},
            {"name": "pqreadiness:profile", "value": "enterprise"},
            {"name": "pqreadiness:project_commit", "value": COMMIT},
            {"name": "pqreadiness:fresh_as_of", "value": date},
            {"name": "pqreadiness:rule_pack", "value": RULE_PACK},
            {"name": "pqreadiness:rule_pack_hash", "value": RULE_HASH},
            {"name": "pqreadiness:config_hash", "value": CONFIG_HASH},
        ],
        "components": [
            {"type": "cryptographic-asset", "bom-ref": f"urn:uuid:asset-{line}",
             "name": "SHA-1",
             "cryptoProperties": {"assetType": "algorithm"},
             "evidence": {"occurrences": [{"location": "a.py", "line": line,
                                            "additionalContext": "import hashlib"}]}},
            {"type": "library", "bom-ref": "urn:uuid:lib-setuptools",
             "name": "setuptools", "version": "84.1.0"},
        ],
    }


def _vex_data(line: int, date: str) -> dict:
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "timestamp": f"{date}T21:00:00Z",
        "statements": [{
            "@id": f"urn:uuid:stmt-{line}",
            "vulnerability": {"@id": f"PQ-{line:04d}", "name": "SHA-1"},
            "products": [{"@id": "."}],
            "status": "under_investigation",
        }],
    }


def _markdown_text(line: int, date: str) -> str:
    return "\n".join([
        "# Отчёт о готовности к постквантовой миграции: текущий каталог",
        "",
        f"Дата: {date} 21:00 UTC. Инструмент: pqreadiness.",
        "",
        "## Сводка",
        "",
        "- Риск сегодня: A (100.0 из 100) — сломанной криптографии не найдено",
        "- Готовность к постквантовой миграции: A (100.0 из 100) — квантово-уязвимые",
        "- Найдено активов: 1 (критично 0, высоких 0, средних 0, низких 0)",
        "- Зависимостей в манифестах: 1",
        f"- Проект: `текущий каталог`; версия: {COMMIT} ({date}).",
        f"- Набор правил: rule pack {RULE_PACK}, хеш правил `{RULE_HASH}`.",
        f"- Конфигурация: хеш `{CONFIG_HASH}` (профиль, исключения).",
        f"- Свежесть данных: {date}.",
        "- Сканер: pqreadiness 0.1.0; профиль: enterprise.",
        "",
        "## Полный список активов",
        "",
        "| Поверхность | Расположение | Строка | Алгоритм | Риск |",
        "|---|---|---|---|---|",
        f"| код | a.py | {line} | SHA-1 | информационно |",
        "",
    ])


def _html_markup(line: int, date: str) -> str:
    return "\n".join([
        "<!doctype html><html><head><title>Отчёт</title>",
        "<style>body{color:#111}</style><script>console.log('x')</script></head><body>",
        "<nav>Сводка · Активы</nav>",
        f"<p>Дата: {date} 21:00 UTC. Инструмент: pqreadiness.</p>",
        "<h2>Сводка</h2>",
        "<p>- Риск сегодня: A (100.0 из 100) — сломанной криптографии не найдено</p>",
        "<p>- Готовность к постквантовой миграции: A (100.0 из 100) — квантово-уязвимые</p>",
        "<p>- Найдено активов: 1 (критично 0, высоких 0, средних 0, низких 0)</p>",
        "<p>- Зависимостей в манифестах: 1</p>",
        f"<p>- Проект: текущий каталог; версия: {COMMIT} ({date}).</p>",
        f"<p>- Набор правил: rule pack {RULE_PACK}, хеш правил {RULE_HASH}.</p>",
        f"<p>- Конфигурация: хеш {CONFIG_HASH} (профиль, исключения).</p>",
        f"<p>- Свежесть данных: {date}.</p>",
        "<p>- Сканер: pqreadiness 0.1.0; профиль: enterprise.</p>",
        '<table id="findings"><thead><tr><th>Поверхность</th><th>Расположение</th>'
        "<th>Строка</th><th>Алгоритм</th><th>Риск</th></tr></thead><tbody><tr>",
        f"<td>код</td><td>a.py</td><td>{line}</td><td>SHA-1</td><td>информационно</td>",
        "</tr></tbody></table>",
        "</body></html>",
    ])


def _pdf_lines(line: int, date: str) -> list[str]:
    return [
        "Готовность к постквантовой миграции",
        "Риск сегодня 100.0 из 100 · PQ-готовность 100.0 из 100",
        "активов 1: критично 0, высоких 0, средних 0",
        "зависимости: 1 в манифестах",
        "Сканер: pqreadiness 0.1.0; профиль: enterprise.",
        f"Проект: текущий каталог; версия: {COMMIT} ({date}).",
        f"Набор правил: rule pack {RULE_PACK}, хеш правил {RULE_HASH}.",
        f"Конфигурация: хеш {CONFIG_HASH} (профиль, исключения).",
        f"Свежесть данных: {date}.",
        "код",
        f"a.py:{line}",
        "SHA-1",
        "инфо",
    ]


def _write_pdf(path: Path, lines: list[str]) -> None:
    import pymupdf

    from pqreadiness.pdf import find_default_font

    font = find_default_font()
    doc = pymupdf.open()
    page = doc.new_page()
    if font is not None:
        page.insert_font(fontname="fixture", fontfile=str(font))
    name = "fixture" if font is not None else "helv"
    y = 72
    for line in lines:
        page.insert_text((72, y), line, fontsize=10, fontname=name)
        y += 16
    doc.save(str(path))
    doc.close()


def write_reports(base: Path, *, line: int = 3, date: str = DATE,
                  commit: str = COMMIT) -> None:
    """Все восемь артефактов одного согласованного прогона."""
    base.mkdir(parents=True, exist_ok=True)
    documents = {
        "snapshot.json": _snapshot_data(line, date),
        "scan.json": _scan_data(line, date),
        "sarif.json": _sarif_data(line, date),
        "cbom.json": _cbom_data(line, date),
        "vex.json": _vex_data(line, date),
    }
    for name, data in documents.items():
        (base / name).write_text(json.dumps(data, ensure_ascii=False, indent=1),
                                 encoding="utf-8")
    if commit != COMMIT:
        for name in documents:
            raw = (base / name).read_text(encoding="utf-8")
            (base / name).write_text(raw.replace(COMMIT, commit), encoding="utf-8")
    markdown = _markdown_text(line, date).replace(COMMIT, commit)
    markup = _html_markup(line, date).replace(COMMIT, commit)
    (base / "report.md").write_text(markdown, encoding="utf-8")
    (base / "report.html").write_text(markup, encoding="utf-8")
    _write_pdf(base / "report.pdf",
               [line_text.replace(COMMIT, commit) for line_text in _pdf_lines(line, date)])


def _read_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _write_json(path: Path, data: dict) -> None:
    path.write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")


def run_main(check_reports, monkeypatch, tmp_path, *, mutate=None,
             fresh_kw=None, committed_kw=None, expected=None):
    """main() на временном наборе файлов; генератор подменён копией fresh."""
    fresh = tmp_path / "fresh"
    committed = tmp_path / "committed"
    write_reports(fresh, **(fresh_kw or {}))
    write_reports(committed, **(committed_kw or {}))
    if mutate is not None:
        mutate(committed)
    monkeypatch.setattr(check_reports, "REPORT_DIR", committed)
    monkeypatch.setattr(check_reports, "expected_source_commit",
                        lambda _report_dir: expected or COMMIT)

    def fake_generate(out: Path) -> None:
        out = Path(out)
        out.mkdir(parents=True, exist_ok=True)
        for name in check_reports.REQUIRED:
            shutil.copy2(fresh / name, out / name)

    monkeypatch.setattr(check_reports, "generate", fake_generate)
    return check_reports.main([]), committed


def test_up_to_date_reports_pass(check_reports, monkeypatch, tmp_path, capsys):
    status, _ = run_main(check_reports, monkeypatch, tmp_path)
    assert status == 0
    assert "8 файлов" in capsys.readouterr().out


@pytest.mark.parametrize("name", ["snapshot.json", "scan.json", "sarif.json",
                                  "cbom.json", "vex.json", "report.md",
                                  "report.html", "report.pdf"])
def test_every_missing_file_is_an_error(check_reports, monkeypatch, tmp_path, name):
    with pytest.raises(SystemExit) as error:
        run_main(check_reports, monkeypatch, tmp_path,
                 mutate=lambda base: (base / name).unlink())
    assert name in str(error.value)


def test_corrupt_scan_json_is_reported(check_reports, monkeypatch, tmp_path, capsys):
    def mutate(base: Path) -> None:
        (base / "scan.json").write_text("{не json", encoding="utf-8")

    status, _ = run_main(check_reports, monkeypatch, tmp_path, mutate=mutate)
    assert status == 1
    assert "scan.json: не читается как JSON" in capsys.readouterr().out


def test_changed_scan_grade_is_reported(check_reports, monkeypatch, tmp_path, capsys):
    def mutate(base: Path) -> None:
        data = _read_json(base / "scan.json")
        data["summary"]["grade"] = "C"
        _write_json(base / "scan.json", data)

    status, _ = run_main(check_reports, monkeypatch, tmp_path, mutate=mutate)
    assert status == 1
    output = capsys.readouterr().out
    assert "scan.json" in output and "grade" in output


def test_removed_sarif_result_is_reported(check_reports, monkeypatch, tmp_path, capsys):
    def mutate(base: Path) -> None:
        data = _read_json(base / "sarif.json")
        data["runs"][0]["results"] = []
        _write_json(base / "sarif.json", data)

    status, _ = run_main(check_reports, monkeypatch, tmp_path, mutate=mutate)
    assert status == 1
    output = capsys.readouterr().out
    assert "sarif.json" in output and "0" in output


def test_sarif_severity_change_is_reported(check_reports, monkeypatch, tmp_path, capsys):
    def mutate(base: Path) -> None:
        data = _read_json(base / "sarif.json")
        result = data["runs"][0]["results"][0]
        result["level"] = "error"
        result["properties"]["severity"] = "high"
        _write_json(base / "sarif.json", data)

    status, _ = run_main(check_reports, monkeypatch, tmp_path, mutate=mutate)
    assert status == 1
    assert "sarif.json" in capsys.readouterr().out


def test_removed_cbom_component_is_reported(check_reports, monkeypatch, tmp_path, capsys):
    def mutate(base: Path) -> None:
        data = _read_json(base / "cbom.json")
        data["components"] = [item for item in data["components"]
                              if item["type"] != "cryptographic-asset"]
        _write_json(base / "cbom.json", data)

    status, _ = run_main(check_reports, monkeypatch, tmp_path, mutate=mutate)
    assert status == 1
    assert "cbom.json" in capsys.readouterr().out


def test_changed_vex_status_is_reported(check_reports, monkeypatch, tmp_path, capsys):
    def mutate(base: Path) -> None:
        data = _read_json(base / "vex.json")
        data["statements"][0]["status"] = "affected"
        _write_json(base / "vex.json", data)

    status, _ = run_main(check_reports, monkeypatch, tmp_path, mutate=mutate)
    assert status == 1
    assert "vex.json" in capsys.readouterr().out


def test_vulnerable_dependency_count_is_cross_checked(check_reports, monkeypatch, tmp_path,
                                                     capsys):
    def mutate(base: Path) -> None:
        path = base / "report.md"
        text = path.read_text(encoding="utf-8") + "\n- Уязвимых версий в манифестах: 2\n"
        path.write_text(text, encoding="utf-8")

    status, _ = run_main(check_reports, monkeypatch, tmp_path, mutate=mutate)
    assert status == 1
    printed = capsys.readouterr().out
    assert "vulnerable_dependencies" in printed


def test_base_age_in_text_is_not_a_difference(check_reports):
    """Возраст базы в паспорте считается от сегодняшнего дня."""
    first = check_reports.normalize_text("охват: база advisories 2026-12-11 (6 дн.)")
    second = check_reports.normalize_text("охват: база advisories 2026-12-11 (7 дн.)")
    assert first == second


def test_changed_markdown_grade_is_reported(check_reports, monkeypatch, tmp_path, capsys):
    def mutate(base: Path) -> None:
        path = base / "report.md"
        path.write_text(path.read_text(encoding="utf-8").replace(
            "Риск сегодня: A (100.0", "Риск сегодня: C (55.0"), encoding="utf-8")

    status, _ = run_main(check_reports, monkeypatch, tmp_path, mutate=mutate)
    assert status == 1
    assert "report.md" in capsys.readouterr().out


def test_removed_html_findings_table_is_reported(check_reports, monkeypatch, tmp_path,
                                                capsys):
    def mutate(base: Path) -> None:
        path = base / "report.html"
        text = path.read_text(encoding="utf-8")
        start = text.index('<table id="findings">')
        end = text.index("</table>", start) + len("</table>")
        path.write_text(text[:start] + text[end:], encoding="utf-8")

    status, _ = run_main(check_reports, monkeypatch, tmp_path, mutate=mutate)
    assert status == 1
    assert "report.html" in capsys.readouterr().out


def test_changed_html_number_outside_line_column_is_reported(
        check_reports, monkeypatch, tmp_path, capsys):
    """Число в столбце, кроме «Строка», — данные отчёта, а не номер строки."""
    def mutate(base: Path) -> None:
        path = base / "report.html"
        text = path.read_text(encoding="utf-8")
        path.write_text(text.replace("<td>код</td>", "<td>7</td>"),
                        encoding="utf-8")

    status, _ = run_main(check_reports, monkeypatch, tmp_path, mutate=mutate)
    assert status == 1
    assert "report.html" in capsys.readouterr().out


def test_changed_html_risk_number_is_reported(check_reports, monkeypatch, tmp_path,
                                              capsys):
    """Изменение числового значения в другом столбце HTML — ошибка проверки."""
    def mutate(base: Path) -> None:
        path = base / "report.html"
        text = path.read_text(encoding="utf-8")
        path.write_text(text.replace("(100.0 из 100)", "(99.0 из 100)"),
                        encoding="utf-8")

    status, _ = run_main(check_reports, monkeypatch, tmp_path, mutate=mutate)
    assert status == 1
    assert "report.html" in capsys.readouterr().out


def test_html_line_column_is_still_normalized(check_reports):
    """Номер строки в столбце «Строка» по-прежнему не считается различием."""
    assert check_reports.normalize_html_markup(
        "<table><tr><th>Строка</th><th>Риск</th></tr>"
        "<tr><td>3</td><td>4</td></tr></table>"
    ) == ("<table><tr><th>Строка</th><th>Риск</th></tr>"
          "<tr><td><строка></td><td>4</td></tr></table>")


def test_corrupt_pdf_is_reported(check_reports, monkeypatch, tmp_path, capsys):
    def mutate(base: Path) -> None:
        (base / "report.pdf").write_bytes(b"%PDF-1.6 broken")

    status, _ = run_main(check_reports, monkeypatch, tmp_path, mutate=mutate)
    assert status == 1
    assert "report.pdf" in capsys.readouterr().out


def test_pdf_with_other_score_is_reported(check_reports, monkeypatch, tmp_path, capsys):
    def mutate(base: Path) -> None:
        lines = [line.replace("100.0 из 100", "80.0 из 100")
                 for line in _pdf_lines(3, DATE)]
        _write_pdf(base / "report.pdf", lines)

    status, _ = run_main(check_reports, monkeypatch, tmp_path, mutate=mutate)
    assert status == 1
    assert "report.pdf" in capsys.readouterr().out


def test_pdf_word_order_is_not_a_difference(check_reports, monkeypatch, tmp_path, capsys):
    def mutate(base: Path) -> None:
        lines = [line.replace("Риск сегодня 100.0 из 100 · PQ-готовность 100.0 из 100",
                              "PQ-готовность 100.0 из 100 · Риск сегодня 100.0 из 100")
                 for line in _pdf_lines(3, DATE)]
        _write_pdf(base / "report.pdf", lines)

    status, _ = run_main(check_reports, monkeypatch, tmp_path, mutate=mutate)
    assert status == 0
    assert "report.pdf" not in capsys.readouterr().out


def test_pdf_missing_words_are_reported(check_reports, monkeypatch, tmp_path, capsys):
    def mutate(base: Path) -> None:
        lines = [line for line in _pdf_lines(3, DATE) if line != "зависимости: 1 в манифестах"]
        _write_pdf(base / "report.pdf", lines)

    status, _ = run_main(check_reports, monkeypatch, tmp_path, mutate=mutate)
    assert status == 1
    printed = capsys.readouterr().out
    assert "report.pdf" in printed and "нет слов" in printed


def test_finding_order_is_not_a_difference(check_reports):
    scan = _scan_data(3, DATE)
    second = dict(scan["findings"][0], location="b.py", snippet="md5(data)")
    scan["findings"] = [scan["findings"][0], second]
    reordered = dict(scan, findings=list(reversed(scan["findings"])))
    assert check_reports.normalize_scan(scan) == check_reports.normalize_scan(reordered)


def test_absolute_dataset_path_is_not_a_difference(check_reports):
    first = _scan_data(3, DATE)
    second = _scan_data(3, DATE)
    first["scope"] = {"base": {"path": "/vercel/sandbox/repo/pqreadiness/data/cve.json.gz"}}
    second["scope"] = {"base": {"path": "/home/runner/work/pq/pqreadiness/data/cve.json.gz"}}
    assert check_reports.normalize_scan(first) == check_reports.normalize_scan(second)


def test_dataset_age_is_not_a_difference(check_reports):
    """Возраст базы считается от дня запуска: вчера 6, сегодня 7 — это не расхождение."""
    first = _scan_data(3, DATE)
    second = _scan_data(3, DATE)
    first["scope"] = {"base": {"date": "2026-12-08", "age_days": 6, "freshness": "fresh"}}
    second["scope"] = {"base": {"date": "2026-12-08", "age_days": 7, "freshness": "fresh"}}
    assert check_reports.normalize_scan(first) == check_reports.normalize_scan(second)


def test_timestamp_change_alone_passes(check_reports, monkeypatch, tmp_path):
    status, _ = run_main(check_reports, monkeypatch, tmp_path,
                         committed_kw={"date": "2026-12-15"},
                         fresh_kw={"date": "2026-12-16"})
    assert status == 0


def test_line_shift_alone_passes(check_reports, monkeypatch, tmp_path):
    status, _ = run_main(check_reports, monkeypatch, tmp_path,
                         committed_kw={"line": 3}, fresh_kw={"line": 42})
    assert status == 0


def test_commit_sha_is_cross_checked_between_formats(check_reports, monkeypatch,
                                                     tmp_path, capsys):
    def mutate(base: Path) -> None:
        path = base / "report.md"
        path.write_text(path.read_text(encoding="utf-8").replace(COMMIT, "fff9876fedcb"),
                        encoding="utf-8")

    status, _ = run_main(check_reports, monkeypatch, tmp_path, mutate=mutate)
    assert status == 1
    output = capsys.readouterr().out
    assert "рассинхронизация project_commit" in output


def test_one_format_with_other_findings_count_is_reported(check_reports, monkeypatch,
                                                          tmp_path, capsys):
    def mutate(base: Path) -> None:
        data = _read_json(base / "vex.json")
        data["statements"] = []
        _write_json(base / "vex.json", data)

    status, _ = run_main(check_reports, monkeypatch, tmp_path, mutate=mutate)
    assert status == 1
    assert "рассинхронизация findings" in capsys.readouterr().out


def test_stale_commit_in_committed_json_is_reported(check_reports, monkeypatch,
                                                    tmp_path, capsys):
    def mutate(base: Path) -> None:
        stale = "0" * 40
        for name in ("scan.json", "sarif.json", "cbom.json"):
            path = base / name
            path.write_text(path.read_text(encoding="utf-8").replace(COMMIT, stale),
                            encoding="utf-8")

    status, _ = run_main(check_reports, monkeypatch, tmp_path, mutate=mutate)
    assert status == 1
    output = capsys.readouterr().out
    assert "scan.json" in output and "project_commit" in output


def test_full_and_short_commit_are_the_same_snapshot(check_reports, monkeypatch,
                                                    tmp_path):
    def mutate(base: Path) -> None:
        for name in ("scan.json", "sarif.json", "cbom.json"):
            path = base / name
            path.write_text(path.read_text(encoding="utf-8").replace(COMMIT, FULL_COMMIT),
                            encoding="utf-8")

    status, _ = run_main(check_reports, monkeypatch, tmp_path, mutate=mutate,
                         expected=FULL_COMMIT)
    assert status == 0


def test_commit_change_between_committed_and_regenerated_is_not_a_difference(
        check_reports, monkeypatch, tmp_path):
    """Пересборка в следующем коммите меняет HEAD, но не то, что описывает отчёт."""
    status, _ = run_main(check_reports, monkeypatch, tmp_path,
                         committed_kw={"commit": COMMIT},
                         fresh_kw={"commit": "564d41af133d"},
                         expected=COMMIT)
    assert status == 0


def test_different_commit_between_formats_is_reported(check_reports, monkeypatch,
                                                      tmp_path, capsys):
    def mutate(base: Path) -> None:
        path = base / "cbom.json"
        path.write_text(path.read_text(encoding="utf-8").replace(COMMIT, "564d41af133d"),
                        encoding="utf-8")

    status, _ = run_main(check_reports, monkeypatch, tmp_path, mutate=mutate)
    assert status == 1
    output = capsys.readouterr().out
    assert "рассинхронизация project_commit" in output
    assert "cbom.json" in output and "project_commit" in output


def test_stale_commit_in_every_format_is_reported(check_reports, monkeypatch,
                                                  tmp_path, capsys):
    stale = "1" * 40
    status, _ = run_main(check_reports, monkeypatch, tmp_path,
                         committed_kw={"commit": stale}, expected=COMMIT)
    assert status == 1
    output = capsys.readouterr().out
    for name in ("scan.json", "sarif.json", "cbom.json",
                 "report.md", "report.html", "report.pdf"):
        assert name in output and "project_commit" in output
    assert "не соответствует исходной ревизии" in output


def test_malformed_project_commit_is_rejected(check_reports):
    metrics = {key: {"project_commit": "not-a-sha"}
               for key, _name in check_reports.PROVENANCE_FORMATS}
    problems = check_reports.commit_provenance_differences(metrics, COMMIT)
    assert len(problems) == len(check_reports.PROVENANCE_FORMATS)
    assert all("не является SHA коммита" in problem for problem in problems)


def test_short_seven_char_commit_is_accepted(check_reports):
    assert len(FULL_COMMIT) == 40
    metrics = {key: {"project_commit": FULL_COMMIT[:7]}
               for key, _name in check_reports.PROVENANCE_FORMATS}
    assert check_reports.commit_provenance_differences(metrics, FULL_COMMIT) == []


def test_full_forty_char_commit_is_accepted(check_reports):
    assert len(FULL_COMMIT) == 40
    metrics = {key: {"project_commit": FULL_COMMIT}
               for key, _name in check_reports.PROVENANCE_FORMATS}
    assert check_reports.commit_provenance_differences(metrics, FULL_COMMIT) == []


def test_wrong_full_commit_with_matching_prefix_is_rejected(check_reports):
    wrong = FULL_COMMIT[:12] + "f" * 28
    assert wrong != FULL_COMMIT and wrong[:12] == FULL_COMMIT[:12]
    metrics = {key: {"project_commit": wrong}
               for key, _name in check_reports.PROVENANCE_FORMATS}
    problems = check_reports.commit_provenance_differences(metrics, FULL_COMMIT)
    assert len(problems) == len(check_reports.PROVENANCE_FORMATS)
    assert all("не соответствует исходной ревизии" in problem for problem in problems)


def _git(repo: Path, *args: str) -> str:
    completed = subprocess.run(
        ["git", "-C", str(repo), "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
         "-c", "commit.gpgsign=false", *args],
        capture_output=True, text=True, check=True,
    )
    return completed.stdout.strip()


def test_expected_source_commit_follows_source_commit_contract(check_reports,
                                                               tmp_path):
    """Ожидаемая ревизия — source_commit родителя коммита с отчётами, не HEAD^."""
    repo = tmp_path / "repo"
    repo.mkdir()
    reports = repo / "pqreadiness-out"
    reports.mkdir()
    _git(repo, "init", "-q")
    (repo / "src.py").write_text("VERSION = 1\n", encoding="utf-8")
    _git(repo, "add", "src.py")
    _git(repo, "commit", "-q", "-m", "source")
    source1 = _git(repo, "rev-parse", "HEAD")

    (reports / "report.md").write_text("отчёт 1\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-q", "-m", "report only")
    assert check_reports.expected_source_commit(reports) == source1

    (repo / "src.py").write_text("VERSION = 2\n", encoding="utf-8")
    (reports / "report.md").write_text("отчёт 2\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-q", "-m", "source and report")
    report_only_parent = _git(repo, "rev-parse", "HEAD^")
    assert report_only_parent != source1
    assert check_reports.expected_source_commit(reports) == source1

    (repo / "src.py").write_text("VERSION = 3\n", encoding="utf-8")
    _git(repo, "add", "src.py")
    _git(repo, "commit", "-q", "-m", "source only")
    assert check_reports.expected_source_commit(reports) == source1

    source4 = _git(repo, "rev-parse", "HEAD")
    (reports / "report.md").write_text("отчёт 3\n", encoding="utf-8")
    _git(repo, "add", "pqreadiness-out")
    _git(repo, "commit", "-q", "-m", "report only after source")
    assert check_reports.expected_source_commit(reports) == source4


def test_generation_does_not_touch_committed_reports(check_reports, monkeypatch,
                                                     tmp_path):
    status, committed = run_main(check_reports, monkeypatch, tmp_path)
    assert status == 0
    before = {path.name: path.read_bytes() for path in committed.iterdir()}
    status = check_reports.main([])
    assert status == 0
    after = {path.name: path.read_bytes() for path in committed.iterdir()}
    assert before == after


def _identity_docs(scan_ids, nested_ids, sarif_ids, vex_ids, vex_vulns=None):
    if vex_vulns is None:
        vex_vulns = [scan_ids[index] if index < len(scan_ids) else scan_ids[-1]
                     for index in range(len(vex_ids))] if scan_ids else []
    statements = [{"@id": sid, "vulnerability": {"@id": vuln}}
                  for sid, vuln in zip(vex_ids, vex_vulns)]
    return {
        "scan.json": {"findings": [{"id": outer, "finding": {"id": inner}}
                                   for outer, inner in zip(scan_ids, nested_ids)]},
        "sarif.json": {"runs": [{"results": [
            {"partialFingerprints": {"pqreadinessFinding": fid},
             "properties": {"finding_id": fid}} for fid in sarif_ids]}]},
        "vex.json": {"statements": statements},
    }


def test_identity_differences_accepts_consistent_ids(check_reports):
    docs = _identity_docs(["PQ-a", "PQ-a-2"], ["PQ-a", "PQ-a-2"],
                          ["PQ-a", "PQ-a-2"], ["urn:1", "urn:2"])
    assert check_reports.identity_differences(docs) == []


def test_identity_differences_reports_the_duplicate_fingerprint_defect(check_reports):
    """The shape the committed reports had before the fix: suffix only outside."""
    docs = _identity_docs(["PQ-a", "PQ-a-2"], ["PQ-a", "PQ-a"],
                          ["PQ-a", "PQ-a"], ["urn:1", "urn:1"])
    problems = check_reports.identity_differences(docs)
    assert any("PQ-a-2 не совпадает с finding.id PQ-a" in p for p in problems)
    assert any("sarif.json: повторяется partialFingerprints PQ-a" in p for p in problems)
    assert any("vex.json: повторяется @id" in p for p in problems)


def test_identity_differences_reports_sarif_finding_missing_from_scan(check_reports):
    docs = _identity_docs(["PQ-a"], ["PQ-a"], ["PQ-a", "PQ-b"], ["urn:1"])
    problems = check_reports.identity_differences(docs)
    assert problems == ["sarif.json: находок нет в scan.json: PQ-b"]


def test_identity_differences_reports_scan_finding_missing_from_sarif(check_reports):
    docs = _identity_docs(["PQ-a", "PQ-b"], ["PQ-a", "PQ-b"], ["PQ-a"], ["urn:1", "urn:2"])
    problems = check_reports.identity_differences(docs)
    assert problems == ["sarif.json: в SARIF нет находок из scan.json: PQ-b"]


def test_identity_differences_reports_vex_unknown_vulnerability(check_reports):
    docs = _identity_docs(["PQ-a"], ["PQ-a"], ["PQ-a"], ["urn:1"], ["PQ-b"])
    problems = check_reports.identity_differences(docs)
    assert any("vex.json: утверждение ссылается на неизвестную находку: PQ-b" in p
               for p in problems)


def test_identity_differences_reports_vex_missing_statement(check_reports):
    docs = _identity_docs(["PQ-a", "PQ-b"], ["PQ-a", "PQ-b"], ["PQ-a", "PQ-b"],
                          ["urn:1"], ["PQ-a"])
    problems = check_reports.identity_differences(docs)
    assert any("vex.json: нет утверждений для находок scan.json: PQ-b" in p
               for p in problems)


def test_identity_differences_allows_waiver_statements_outside_scan(check_reports):
    docs = _identity_docs(["PQ-a"], ["PQ-a"], ["PQ-a"], ["urn:1", "urn:2"],
                          ["PQ-a", "suppressed-fingerprint"])
    docs["scan.json"]["target"] = "."
    waiver = docs["vex.json"]["statements"][1]
    waiver["products"] = [{"@id": "."}]
    waiver["status_notes"] = "waived by policy"
    assert check_reports.identity_differences(docs) == []


def test_identity_differences_rejects_status_notes_without_waiver(check_reports):
    docs = _identity_docs(["PQ-a"], ["PQ-a"], ["PQ-a"], ["urn:1", "urn:2"],
                          ["PQ-a", "suppressed-fingerprint"])
    waiver = docs["vex.json"]["statements"][1]
    waiver["products"] = [{
        "@id": "pkg:golang/example.com/x@v1.0.0",
        "identifiers": {"purl": "pkg:golang/example.com/x@v1.0.0"},
    }]
    waiver["status_notes"] = "version matches the advisory range"
    problems = check_reports.identity_differences(docs)
    assert problems == [
        "vex.json: утверждение ссылается на неизвестную находку: suppressed-fingerprint"
    ]


def test_identity_differences_allows_waiver_with_justification(check_reports):
    docs = _identity_docs(["PQ-a"], ["PQ-a"], ["PQ-a"], ["urn:1", "urn:2"],
                          ["PQ-a", "suppressed-fingerprint"])
    waiver = docs["vex.json"]["statements"][1]
    waiver["justification"] = "vulnerable_code_not_in_execute_path"
    assert check_reports.identity_differences(docs) == []


def test_identity_differences_reports_vex_statement_without_vulnerability(check_reports):
    docs = _identity_docs(["PQ-a"], ["PQ-a"], ["PQ-a"], ["urn:1"])
    del docs["vex.json"]["statements"][0]["vulnerability"]
    problems = check_reports.identity_differences(docs)
    assert any("vex.json: у утверждения urn:1 нет vulnerability.@id" in p for p in problems)


def _with_dependencies(docs, dependencies):
    docs["scan.json"]["dependencies"] = dependencies
    return docs


def test_identity_accepts_vex_statements_for_dependency_advisories(check_reports):
    docs = _with_dependencies(
        _identity_docs(["PQ-a"], ["PQ-a"], ["PQ-a"], ["urn:1", "urn:2"]),
        [{"id": "PQ-dep1", "advisory": "CVE-2026-1", "source": "osv"}],
    )
    docs["vex.json"]["statements"][1]["vulnerability"] = {"@id": "PQ-dep1"}
    assert check_reports.identity_differences(docs) == []


def test_identity_reports_dependency_missing_from_vex(check_reports):
    docs = _with_dependencies(
        _identity_docs(["PQ-a"], ["PQ-a"], ["PQ-a"], ["urn:1"]),
        [{"id": "PQ-dep1", "advisory": "CVE-2026-1", "source": "osv"}],
    )
    problems = check_reports.identity_differences(docs)
    assert any("vex.json: нет утверждений для зависимостей scan.json: PQ-dep1" in p
               for p in problems)


def test_identity_ignores_git_dependency_rows_without_advisory(check_reports):
    docs = _with_dependencies(
        _identity_docs(["PQ-a"], ["PQ-a"], ["PQ-a"], ["urn:1"]),
        [{"id": "PQ-git1", "advisory": "", "source": "git"}],
    )
    assert check_reports.identity_differences(docs) == []


# --------------------------------------------------------------------------
# Stage 1: synthetic merge события pull_request
# --------------------------------------------------------------------------

ORIGIN_URL = "https://github.com/vladimirkiyan1256-design/pqreadiness.git"


@pytest.fixture(autouse=True)
def _isolate_actions_event(monkeypatch):
    monkeypatch.delenv("GITHUB_EVENT_NAME", raising=False)
    monkeypatch.delenv("GITHUB_EVENT_PATH", raising=False)


def _commit_files(repo: Path, files: dict[str, bytes | str], message: str) -> str:
    for rel, content in files.items():
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(content, encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", message)
    return _git(repo, "rev-parse", "HEAD")


def _report_files(report_dir: Path) -> dict[str, bytes]:
    return {f"pqreadiness-out/{path.name}": path.read_bytes()
            for path in sorted(report_dir.iterdir())}


def _registry_for_tip(check_reports, root: Path, tip: str) -> dict:
    records, _complete = check_reports.derive_history(root, tip)
    aliases: dict[tuple[str, ...], str] = {}
    for index, record in enumerate(records, start=1):
        record["row"] = index
        key = tuple(record["changed_paths"])
        if key not in aliases:
            aliases[key] = f"SET{len(aliases) + 1:02d}"
        record["path_set_alias"] = aliases[key]
    return {
        "schema_version": 1,
        "audit_scope": {
            "tip": tip,
            "traversal": check_reports.TRAVERSAL_TEXT,
            "report_paths": list(check_reports.REPORT_PATHS),
            "source_excludes": ["pqreadiness-out", "benchmarks/report.json",
                                "benchmarks/report.md"],
            "grandfathered_through": tip,
        },
        "records": records,
    }


def _set_pr_event(monkeypatch, tmp_path: Path, base: str, head: str) -> Path:
    event = tmp_path / "event.json"
    event.write_text(json.dumps({"pull_request": {"base": {"sha": base},
                                                  "head": {"sha": head}}}),
                     encoding="utf-8")
    monkeypatch.setenv("GITHUB_EVENT_NAME", "pull_request")
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(event))
    return event


def _copy_generator(check_reports, source: Path):
    def generate(out: Path) -> None:
        out.mkdir(parents=True, exist_ok=True)
        for name in check_reports.REQUIRED:
            shutil.copy2(source / name, out / name)
    return generate


def _never_scan(_out: Path) -> None:
    raise AssertionError("scan must not run")


def _pr_scenario(check_reports, tmp_path: Path, *, reports_commit: str | None = None,
                 after_pr_head=None, tamper_merge=None) -> dict:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    _git(repo, "remote", "add", "origin", ORIGIN_URL)
    _commit_files(repo, {"README.md": "base\n"}, "root")
    _commit_files(repo, {"src/a.py": "one\n"}, "source")
    _commit_files(repo, {"pqreadiness-out/scan.json": "{}\n", "src/a.py": "one\n"}, "mixed")
    _commit_files(repo, {"pqreadiness-out/report.md": "{}\n"}, "incomplete")
    _commit_files(repo, {f"pqreadiness-out/{name}": f"old {name}\n"
                         for name in check_reports.REQUIRED}, "complete")
    tip = _commit_files(repo, {"src/b.py": "two\n"}, "tip source")

    _git(repo, "checkout", "-q", "--detach", tip)
    base_tip = _commit_files(repo, {"src/base.py": "base advance\n"}, "base advance")
    _git(repo, "checkout", "-q", "--detach", tip)
    _git(repo, "checkout", "-q", "-b", "pr")
    s_pr = _commit_files(repo, {"src/c.py": "three\n"}, "pr source")

    reports_dir = tmp_path / "reports"
    commit_for_reports = base_tip if reports_commit == "base" else (reports_commit or s_pr)
    write_reports(reports_dir, commit=commit_for_reports)
    _commit_files(repo, _report_files(reports_dir), "pr reports")
    registry = _registry_for_tip(check_reports, repo, tip)
    pr_head = _commit_files(repo, {"pqreadiness/data/report_history_registry.json":
                                   json.dumps(registry, indent=1) + "\n"}, "pr registry")
    if after_pr_head is not None:
        pr_head = after_pr_head(repo, pr_head)

    _git(repo, "checkout", "-q", "--detach", base_tip)
    _git(repo, "merge", "--no-ff", "-q", "-m", "synthetic merge", pr_head)
    merge = _git(repo, "rev-parse", "HEAD")
    if tamper_merge is not None:
        merge = tamper_merge(repo, merge)
    return {
        "repo": repo, "report": repo / "pqreadiness-out", "tip": tip,
        "base_tip": base_tip, "s_pr": s_pr, "pr_head": pr_head,
        "merge": merge, "reports_dir": reports_dir,
    }


def test_check_clean_head_accepts_synthetic_merge_over_advanced_base(
        check_reports, monkeypatch, tmp_path):
    scenario = _pr_scenario(check_reports, tmp_path)
    _set_pr_event(monkeypatch, tmp_path, scenario["base_tip"], scenario["pr_head"])
    problems, head, findings = check_reports.check_clean_head(
        scenario["repo"], scenario["report"], tip=scenario["tip"],
        generator=_copy_generator(check_reports, scenario["reports_dir"]))
    assert problems == []
    assert head == scenario["merge"]
    assert findings == 1


def test_pr_provenance_comes_from_pr_head_not_advanced_base(
        check_reports, monkeypatch, tmp_path):
    scenario = _pr_scenario(check_reports, tmp_path, reports_commit="base")
    assert scenario["base_tip"] != scenario["s_pr"]
    _set_pr_event(monkeypatch, tmp_path, scenario["base_tip"], scenario["pr_head"])
    problems, head, findings = check_reports.check_clean_head(
        scenario["repo"], scenario["report"], tip=scenario["tip"],
        generator=_copy_generator(check_reports, scenario["reports_dir"]))
    assert head == scenario["merge"]
    assert problems
    assert all(f"не соответствует исходной ревизии {scenario['s_pr'][:12]}" in problem
               for problem in problems), problems


def test_check_clean_head_rejects_merged_tree_report_bytes_differing_from_pr_head(
        check_reports, monkeypatch, tmp_path):
    def tamper(repo: Path, merge: str) -> str:
        _git(repo, "checkout", "-q", "--detach", merge)
        report = repo / "pqreadiness-out" / "report.md"
        report.write_text(report.read_text(encoding="utf-8") + "tampered\n", encoding="utf-8")
        _git(repo, "add", "pqreadiness-out/report.md")
        _git(repo, "commit", "-q", "--amend", "--no-edit")
        return _git(repo, "rev-parse", "HEAD")

    scenario = _pr_scenario(check_reports, tmp_path, tamper_merge=tamper)
    _set_pr_event(monkeypatch, tmp_path, scenario["base_tip"], scenario["pr_head"])
    problems, head, findings = check_reports.check_clean_head(
        scenario["repo"], scenario["report"], tip=scenario["tip"], generator=_never_scan)
    assert problems
    assert any("не совпадает" in problem and "report.md" in problem for problem in problems), problems
    assert head is None


def test_check_clean_head_rejects_merged_tree_report_set_differing_from_pr_head(
        check_reports, monkeypatch, tmp_path):
    def tamper(repo: Path, merge: str) -> str:
        _git(repo, "checkout", "-q", "--detach", merge)
        (repo / "pqreadiness-out" / "extra.json").write_text("{}\n", encoding="utf-8")
        _git(repo, "add", "pqreadiness-out/extra.json")
        _git(repo, "commit", "-q", "--amend", "--no-edit")
        return _git(repo, "rev-parse", "HEAD")

    scenario = _pr_scenario(check_reports, tmp_path, tamper_merge=tamper)
    _set_pr_event(monkeypatch, tmp_path, scenario["base_tip"], scenario["pr_head"])
    problems, head, findings = check_reports.check_clean_head(
        scenario["repo"], scenario["report"], tip=scenario["tip"], generator=_never_scan)
    assert any("состав отчётов" in problem for problem in problems), problems
    assert head is None


def test_check_clean_head_rejects_pr_head_with_mixed_commit(
        check_reports, monkeypatch, tmp_path):
    def mixed_after(repo: Path, pr_head: str) -> str:
        return _commit_files(repo, {"src/d.py": "mixed\n",
                                    "pqreadiness-out/scan.json": '{"mixed": 1}\n'},
                             "mixed after pr head")

    scenario = _pr_scenario(check_reports, tmp_path, after_pr_head=mixed_after)
    _set_pr_event(monkeypatch, tmp_path, scenario["base_tip"], scenario["pr_head"])
    problems, head, findings = check_reports.check_clean_head(
        scenario["repo"], scenario["report"], tip=scenario["tip"], generator=_never_scan)
    assert any("активное нарушение" in problem and "MIXED" in problem
               for problem in problems), problems
    assert head is None


def test_check_clean_head_rejects_real_merge_commit_in_pr_history(
        check_reports, monkeypatch, tmp_path):
    def merge_mixed(repo: Path, pr_head: str) -> str:
        base = _git(repo, "rev-parse", pr_head + "^")
        _git(repo, "checkout", "-q", "-b", "side", base)
        _commit_files(repo, {"src/side.py": "side\n",
                             "pqreadiness-out/report.md": "side report\n"}, "side mixed")
        _git(repo, "checkout", "-q", "pr")
        _git(repo, "merge", "--no-ff", "-q", "-m", "merge side", "side")
        return _git(repo, "rev-parse", "HEAD")

    scenario = _pr_scenario(check_reports, tmp_path, after_pr_head=merge_mixed)
    _set_pr_event(monkeypatch, tmp_path, scenario["base_tip"], scenario["pr_head"])
    problems, head, findings = check_reports.check_clean_head(
        scenario["repo"], scenario["report"], tip=scenario["tip"], generator=_never_scan)
    assert any("MERGE_MIXED" in problem for problem in problems), problems
    assert head is None


@pytest.mark.parametrize("event_name", [None, "push", "workflow_dispatch", "Pull_Request"])
def test_non_pull_request_context_keeps_strict_rejection_of_synthetic_merge(
        check_reports, monkeypatch, tmp_path, event_name):
    scenario = _pr_scenario(check_reports, tmp_path)
    if event_name is None:
        monkeypatch.delenv("GITHUB_EVENT_NAME", raising=False)
    else:
        monkeypatch.setenv("GITHUB_EVENT_NAME", event_name)
    problems, head, findings = check_reports.check_clean_head(
        scenario["repo"], scenario["report"], tip=scenario["tip"], generator=_never_scan)
    assert any("MERGE_MIXED" in problem for problem in problems), problems
    assert head is None


def test_pr_context_spoofing_fails_closed_at_check_clean_head(
        check_reports, monkeypatch, tmp_path):
    scenario = _pr_scenario(check_reports, tmp_path)
    repo = scenario["repo"]
    merge = scenario["merge"]
    base_tip = scenario["base_tip"]
    pr_head = scenario["pr_head"]
    blob = _git(repo, "rev-parse", f"{pr_head}:README.md")

    _set_pr_event(monkeypatch, tmp_path, base_tip, pr_head)
    monkeypatch.setenv("GITHUB_EVENT_NAME", "pull_request")
    monkeypatch.delenv("GITHUB_EVENT_PATH", raising=False)
    problems, head, _ = check_reports.check_clean_head(
        repo, scenario["report"], tip=scenario["tip"], generator=_never_scan)
    assert problems and "PR-контекст" in problems[0] and head is None

    monkeypatch.setenv("GITHUB_EVENT_PATH", str(tmp_path / "missing.json"))
    problems, head, _ = check_reports.check_clean_head(
        repo, scenario["report"], tip=scenario["tip"], generator=_never_scan)
    assert problems and "PR-контекст" in problems[0] and head is None

    broken = tmp_path / "broken.json"
    broken.write_text("{oops", encoding="utf-8")
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(broken))
    problems, head, _ = check_reports.check_clean_head(
        repo, scenario["report"], tip=scenario["tip"], generator=_never_scan)
    assert problems and "PR-контекст" in problems[0] and head is None

    cases = [
        ({"pull_request": {"base": {"sha": pr_head}, "head": {"sha": base_tip}}}, "не равны"),
        ({"pull_request": {"base": {"sha": base_tip[:12]}, "head": {"sha": pr_head}}},
         "40-символьным SHA"),
        ({"pull_request": {"base": {"sha": base_tip}, "head": {"sha": pr_head + "0"}}},
         "40-символьным SHA"),
        ({"pull_request": {"base": {"sha": "B" * 40}, "head": {"sha": pr_head}}},
         "40-символьным SHA"),
        ({"pull_request": {"base": {"sha": blob}, "head": {"sha": pr_head}}}, "commit"),
        ({"head": {"sha": pr_head}}, "pull_request"),
        ({"pull_request": {"base": {"sha": base_tip}}}, "40-символьным SHA"),
    ]
    for payload, expected in cases:
        event = tmp_path / "case.json"
        event.write_text(json.dumps(payload), encoding="utf-8")
        monkeypatch.setenv("GITHUB_EVENT_PATH", str(event))
        problems, head, _ = check_reports.check_clean_head(
            repo, scenario["report"], tip=scenario["tip"], generator=_never_scan)
        assert problems, payload
        assert any(expected in problem for problem in problems), (payload, problems)
        assert head is None
    assert _git(repo, "rev-parse", "HEAD") == merge


def test_check_clean_head_rejects_single_and_three_parent_heads_in_pr_context(
        check_reports, monkeypatch, tmp_path):
    scenario = _pr_scenario(check_reports, tmp_path)
    repo = scenario["repo"]
    _set_pr_event(monkeypatch, tmp_path, scenario["base_tip"], scenario["pr_head"])

    _git(repo, "checkout", "-q", "--detach", scenario["pr_head"])
    problems, head, _ = check_reports.check_clean_head(
        repo, scenario["report"], tip=scenario["tip"], generator=_never_scan)
    assert any("не является synthetic merge" in problem for problem in problems), problems
    assert head is None

    _git(repo, "checkout", "-q", "--detach", scenario["tip"])
    extra = _commit_files(repo, {"src/extra.py": "extra\n"}, "extra")
    _git(repo, "checkout", "-q", "--detach", scenario["base_tip"])
    _git(repo, "merge", "-q", "-m", "octopus", scenario["pr_head"], extra)
    problems, head, _ = check_reports.check_clean_head(
        repo, scenario["report"], tip=scenario["tip"], generator=_never_scan)
    assert any("не является synthetic merge" in problem for problem in problems), problems
    assert head is None
