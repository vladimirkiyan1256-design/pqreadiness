from __future__ import annotations

from .. import timestamps
from ..findings import (
    INVENTORY_LIMIT,
    PROBLEM_LIMIT,
    is_code,
    merged_groups,
    plural_ru,
    problem_assets,
    repeat_label,
    replacement_ru,
    snippet,
    target_label,
    where_label,
    where_lines,
    why_ru,
)
from ..bankdata import KIND_RU
from ..canonical import risk_dimension_scores
from ..corpus import citation_for, format_citation
from ..models import ScanResult
from ..registry import BUG_KEYS
from ..report import strengths_rows, _threat_model_md, _validation_rows
from ..report import VALIDATION_RU
from ..planning import migration_steps
from ..report import repo_origin
from ..score import RISK_MEANING, ScoreReport, bug_findings, grade_for, top_findings
from .fonts import TtfFont, build_pdf, encode_text, text_width, wrap_text

PAGE_SIZE = (595.0, 842.0)
MARGIN = 48.0
BODY = 10.0
LINE = 15.0
GRAY = (0.35, 0.38, 0.43)
RED = (0.76, 0.07, 0.12)
ORANGE = (0.85, 0.28, 0.06)
DARK = (0.09, 0.09, 0.11)

SEVERITY_RU = {
    "critical": "критично",
    "high": "высокий",
    "medium": "средний",
    "low": "низкий",
    "info": "инфо",
}
SEVERITY_COLOR = {
    "critical": RED,
    "high": ORANGE,
    "medium": (0.72, 0.53, 0.07),
    "low": GRAY,
    "info": GRAY,
}
SURFACE_RU = {"source": "код", "config": "конфиг", "tls": "TLS", "certificate": "сертификат"}
GRADE_COLORS = {"A": (0.17, 0.54, 0.24), "B": (0.17, 0.54, 0.24),
                "C": (0.72, 0.53, 0.07), "D": ORANGE, "F": RED}

COLUMNS = (66.0, 150.0, 84.0, 60.0)
COLUMN_TITLES = ("Поверхность", "Где", "Алгоритм", "Риск")
INVENTORY_COLUMNS = (66.0, 170.0, 130.0, 60.0)


class Document:
    def __init__(self, font: TtfFont) -> None:
        self.font = font
        self.pages = []
        self.used_chars: set[int] = set()
        self.cs = None
        self.y = 0.0
        self.new_page()

    def new_page(self) -> None:
        from .fonts import ContentStream

        self.cs = ContentStream()
        self.pages.append(self.cs)
        self.y = PAGE_SIZE[1] - MARGIN

    def _room(self, height: float) -> None:
        if self.y - height < MARGIN + 24:
            self.new_page()

    def draw(self, value: str, size: float, x: float, *, color=DARK, hex_glyphs: str | None = None) -> None:
        encoded = hex_glyphs if hex_glyphs is not None else encode_text(value, self.font)
        self.used_chars.update(ord(char) for char in value)
        self.cs.color(color)
        self.cs.text("F1", size, x, self.y, encoded)
        self.cs.color(DARK)

    def text(self, value: str, size: float = BODY, *, x: float = MARGIN, color=DARK,
             width: float | None = None) -> None:
        usable = width if width is not None else PAGE_SIZE[0] - 2 * MARGIN
        for chunk in wrap_text(self.font, value, size, usable):
            self._room(LINE)
            self.draw(chunk, size, x, color=color)
            self.y -= LINE

    def gap(self, value: float = 8.0) -> None:
        self.y -= value

    def rule(self) -> None:
        self._room(LINE)
        self.cs.line(MARGIN, self.y, PAGE_SIZE[0] - MARGIN, self.y, 0.4)
        self.y -= 10

    def table_header(self) -> None:
        self._room(LINE)
        x = MARGIN
        for title, width in zip(COLUMN_TITLES, COLUMNS):
            self.draw(title, 7.5, x, color=GRAY)
            x += width + 6
        self.y -= 13.5

    def table_row(self, surface: str, where: str, algorithm: str, severity: str, replacement: str,
                  *, label: str = "Замена") -> None:
        cells = (
            _clip(self.font, surface, 8.0, COLUMNS[0]),
            _clip_tail(self.font, where, 8.0, COLUMNS[1]),
            _clip(self.font, algorithm, 8.0, COLUMNS[2]),
        )
        # The replacement gets its own full-width line: in a 131 pt column a 300-character
        # replacement wrapped over ten lines and left the other columns blank (page 1 of sp1).
        usable = PAGE_SIZE[0] - 2 * MARGIN
        lines = wrap_text(self.font, f"{label}: " + replacement, 8.0, usable)
        # Keep the row and its replacement atomic, or the row lands on one page and the
        # replacement on the next.
        self._room(13.5 + LINE * len(lines) + 10)
        x = MARGIN
        for value, width in zip(cells, COLUMNS[:3]):
            self.draw(value, 8.0, x)
            x += width + 6
        self.draw(SEVERITY_RU.get(severity, severity), 8.0, x, color=SEVERITY_COLOR.get(severity, GRAY))
        self.y -= 13.5
        for chunk in lines:
            self.draw(chunk, 8.0, MARGIN, color=GRAY)
            self.y -= LINE
        self.y -= 10

    def inventory_header(self) -> None:
        self._room(LINE)
        x = MARGIN
        for title, width in zip(COLUMN_TITLES, INVENTORY_COLUMNS):
            self.draw(title, 7.5, x, color=GRAY)
            x += width + 6
        self.y -= 13.5

    def inventory_row(self, asset) -> None:
        """One compact line per asset: the same cards as "Проблемные места" for every
        info-level asset repeated the whole report (8 spare pages on sp1)."""
        where = f"{asset.location}:{asset.line}" if asset.line else asset.location
        cells = (
            (SURFACE_RU.get(asset.surface, asset.surface), DARK),
            (_clip_tail(self.font, where, 8.0, INVENTORY_COLUMNS[1]), DARK),
            (_clip(self.font, asset.algorithm.label, 8.0, INVENTORY_COLUMNS[2]), DARK),
            (SEVERITY_RU.get(asset.algorithm.severity, asset.algorithm.severity),
             SEVERITY_COLOR.get(asset.algorithm.severity, GRAY)),
        )
        self._room(LINE)
        x = MARGIN
        for (value, color), width in zip(cells, INVENTORY_COLUMNS):
            self.draw(value, 8.0, x, color=color)
            x += width + 6
        self.y -= 13.5


def _clip(font: TtfFont, value: str, size: float, width: float) -> str:
    if text_width(font, value, size) <= width:
        return value
    trimmed = value
    while trimmed and text_width(font, trimmed + "…", size) > width:
        trimmed = trimmed[:-1]
    return trimmed + "…"


def _clip_tail(font: TtfFont, value: str, size: float, width: float) -> str:
    """Shorten a path from the left, keeping the file name and line number visible."""
    if text_width(font, value, size) <= width:
        return value
    parts = value.split("/")
    tail = parts[-1]
    for part in reversed(parts[:-1]):
        candidate = f"{part}/{tail}"
        if text_width(font, "…/" + candidate, size) > width:
            break
        tail = candidate
    return _clip(font, "…/" + tail, size, width)


def _place_blocks(doc: "Document", rows, font: TtfFont, usable: float,
                  *, bounty: bool = False) -> None:
    """One self-contained block per finding: location, risk, code fragment, reason, replacement.

    ``rows`` holds (asset, line numbers); repeats of one algorithm in one file arrive as a
    single row so a generated file does not print the same block two hundred times.
    """
    for asset, occurrences in rows:
        doc.gap(6)
        doc._room(LINE * 6)
        head = " · ".join(part for part in (
            where_lines(asset, occurrences),
            "вендорный код" if asset.vendored else "",
            asset.algorithm.label,
            SEVERITY_RU.get(asset.algorithm.severity, asset.algorithm.severity),
        ) if part)
        doc.text(head, 8.5, color=SEVERITY_COLOR.get(asset.algorithm.severity, GRAY))
        evidence = snippet(asset)
        if evidence:
            doc._room(LINE)
            prefix = "Код: " if is_code(asset) else "Наблюдение: "
            doc.draw(_clip(font, prefix + evidence, 8.0, usable - 12), 8.0, MARGIN + 8,
                     color=DARK)
            doc.y -= 13.0
        reason = why_ru(asset)
        if reason:
            doc.text(reason, 8.0, x=MARGIN + 8, color=GRAY, width=usable - 12)
        if asset.algorithm.key in BUG_KEYS and asset.algorithm.note:
            doc.text(f"Почему это баг: {asset.algorithm.note}", 8.0, x=MARGIN + 8,
                     color=GRAY, width=usable - 12)
        doc.text(f"Замена: {replacement_ru(asset)}", 8.0, x=MARGIN + 8,
                 color=GRAY, width=usable - 12)
        citation = citation_for(asset.algorithm.label)
        if citation and bounty and asset.algorithm.key in BUG_KEYS:
            citation = None
        if citation:
            doc.text(f"Первоисточник: «{citation.quote}» — {format_citation(citation)}",
                     8.0, x=MARGIN + 8, color=GRAY, width=usable - 12)


def _external_pdf(doc: "Document", contexts, font: TtfFont, usable: float,
                  base: str = "") -> None:
    if not contexts:
        return
    topics, versions = _split_context(contexts)
    if topics:
        _topics_pdf(doc, topics, font, usable)
    if versions:
        _versions_pdf(doc, versions, font, usable, base)


def _split_context(context):
    if isinstance(context, dict):
        return list(context.get("topics") or []), list(context.get("versions") or [])
    return list(context or []), []


def _versions_pdf(doc: "Document", versions, font: TtfFont, usable: float,
                  base: str = "") -> None:
    doc.gap(16)
    doc._room(LINE * 5)
    doc.text("Версии зависимостей", 11.0)
    doc.gap(2)
    doc.text("Связь по продукту и версии: версия из манифеста попадает в диапазон CVE или "
             "в запись OSV для своей экосистемы. Записи без явного диапазона не в счёт.", 8.5, color=GRAY)
    if base:
        doc.text(f"Сверено по: {base}. Ноль здесь означает «нет в этой базе», "
                 f"а не «уязвимостей нет вообще».", 8.0, color=GRAY, width=usable - 10)
    doc.gap(6)
    for ctx in versions:
        doc.gap(6)
        doc._room(LINE * 4)
        doc.text(ctx.label, 9.0)
        kev = f", из них {ctx.kev} в каталоге CISA KEV" if ctx.kev else ""
        git_only = bool(ctx.refs) and all(ref.kind == "git" for ref in ctx.refs)
        note = ("Git-зависимость закреплена на коммите: версия форка с базой уязвимостей "
                f"не сверяется. Крейтов из этого форка: {ctx.total}." if git_only
                else f"Совпадений по версии: {ctx.total}{kev}.")
        doc.text(f"Манифест: {ctx.where}. {note}", 8.0,
                 x=MARGIN + 8, color=GRAY, width=usable - 10)
        for ref in ctx.refs:
            doc._room(LINE * 3)
            if ref.kind == "git":
                doc.text(f"· {ref.product}", 8.0, x=MARGIN + 8, width=usable - 10)
                continue
            doc.text(f"· {ref.id}", 8.0, x=MARGIN + 8, width=usable - 10)
            if ref.description:
                doc.text(ref.description, 7.5, x=MARGIN + 16, color=GRAY, width=usable - 20)
            if ref.url:
                doc._room(LINE)
                doc.text(ref.url, 7.0, x=MARGIN + 16, color=GRAY, width=usable - 26)
        if git_only and ctx.total > len(ctx.refs):
            doc._room(LINE)
            doc.text(f"· и ещё {ctx.total - len(ctx.refs)} крейт(ов) этого форка",
                     8.0, x=MARGIN + 8, color=GRAY, width=usable - 10)


def _topics_pdf(doc: "Document", contexts, font: TtfFont, usable: float) -> None:
    doc.gap(16)
    doc.text("Внешний контекст: банковский датасет", 11.0)
    doc.gap(2)
    doc.text("Что известно банковскому сектору об этих слабостях: записи связаны по ключевым "
             "словам алгоритма и классу CWE, а не по версии библиотеки.", 8.5, color=GRAY)
    doc.gap(6)
    for ctx in contexts:
        doc.gap(6)
        doc._room(LINE * 5)
        doc.text(ctx.label, 9.0)
        kev = f", из них {ctx.kev} в каталоге CISA KEV" if ctx.kev else ""
        if len(ctx.places) > 1:
            doc.text(f"Встречено в {len(ctx.places)} местах: " + ", ".join(ctx.places), 8.0,
                     x=MARGIN + 8, color=GRAY, width=usable - 10)
        else:
            doc.text(f"Место: {ctx.where}", 8.0, x=MARGIN + 8, color=GRAY, width=usable - 10)
        doc.text(f"{ctx.total} записей с этой темой{kev}.", 8.0, x=MARGIN + 8,
                 color=GRAY, width=usable - 10)
        for ref in ctx.refs:
            bits = [ref.id]
            if ref.kind != "cve":
                bits.append(KIND_RU.get(ref.kind, ref.kind))
            if ref.score:
                bits.append(f"CVSS {ref.score:g}")
            if ref.date:
                bits.append(ref.date)
            if ref.kev and ref.kind != "kev":
                bits.append("KEV")
            if ref.vendor:
                bits.append(ref.vendor)
            doc._room(LINE * 3)
            doc.text("· " + " · ".join(bits), 8.0, x=MARGIN + 8, width=usable - 10)
            if ref.title:
                doc.text(ref.title, 7.5, x=MARGIN + 16, color=GRAY, width=usable - 20)
            if ref.url:
                doc._room(LINE)
                doc.draw(_clip(font, ref.url, 7.0, usable - 26), 7.0, MARGIN + 16, color=GRAY)
                doc.y -= 13.0


def _validation_section(doc: "Document", result: ScanResult) -> None:
    """§7.5 test results, one paragraph per test, so the PDF carries the same evidence
    as the markdown and HTML reports."""
    rows = _validation_rows(result)
    if not rows:
        return
    usable = PAGE_SIZE[0] - 2 * MARGIN
    doc.gap(16)
    doc._room(120)
    doc.text("Проверяющие тесты", 11.0)
    doc.gap(2)
    doc.text("Тесты §7.5 проверяют гипотезы §7.3: изолированное исполнение, без сети, "
             "с ограничениями времени, памяти и процессора; аргументы синтезируются по "
             f"именам параметров. Записано {len(rows)}.", 8.5, color=GRAY)
    for _, record in rows:
        outcome = VALIDATION_RU.get(record.get("outcome"), str(record.get("outcome", "")))
        doc._room(LINE * 4)
        doc.text(f"{record.get('id', '')} — {record.get('file')}:{record.get('line')}: "
                 f"{record.get('hypothesis', '')} — {outcome}, статус {record.get('status', '')}.",
                 8.5, width=usable, color=GRAY)
        doc.gap(4)
    doc.gap(16)


def _passport_pdf(doc: "Document", result: ScanResult, report, target: str,
                  usable: float) -> None:
    """The same passport the markdown and HTML reports carry, as plain paragraphs."""
    from ..report import _passport_md

    lines = [line for line in _passport_md(result, report, target)[2:] if line.strip()]
    if not lines:
        return
    doc.gap(16)
    doc._room(120)
    doc.text("Паспорт прогона", 11.0)
    doc.gap(2)
    for line in lines:
        text = line.replace("**", "").replace("`", "").lstrip("- ").strip()
        if not text:
            continue
        doc._room(LINE * 2)
        doc.text(text, 8.0, x=MARGIN, width=usable, color=GRAY)


def _compliance_pdf(doc: "Document", result: ScanResult, font: TtfFont, usable: float,
                    scope=None) -> None:
    from ..findings import problem_assets
    from ..requirements import evaluate
    from ..scope import VERDICT_RU

    assets, _ = problem_assets(result)
    hits = evaluate(assets, scope)
    if not hits:
        return
    doc.gap(16)
    doc.text("Соответствие требованиям", 11.0)
    doc.gap(2)
    doc.text("Какие пункты стандартов затрагивают найденные места. Это указание на требование, "
             "а не вердикт о соответствии.", 8.5, color=GRAY)
    doc.gap(6)
    for requirement, found in hits:
        doc.gap(6)
        doc._room(LINE * 6)
        doc.text(f"{requirement.id} — {requirement.title}", 9.0)
        doc.text(f"«{requirement.quote}»", 8.0, x=MARGIN + 8, color=GRAY, width=usable - 12)
        doc.text(requirement.summary, 8.0, x=MARGIN + 8, width=usable - 12)
        places = ", ".join(
            (f"{asset.location}:{asset.line} {asset.algorithm.label}" if asset.line
             else f"{asset.location} {asset.algorithm.label}")
            + (f" — {VERDICT_RU[verdict.state]}" + (f" ({verdict.reason})" if verdict.reason else ""))
            for asset, verdict in found
        )
        doc.text(f"Находки: {places}", 8.0, x=MARGIN + 8, width=usable - 12)
        for url in (requirement.source_url, requirement.text_url):
            doc._room(LINE)
            doc.draw(_clip(font, url, 7.0, usable - 20), 7.0, MARGIN + 8, color=GRAY)
            doc.y -= 13.0


def _grades_page(doc: Document, report: ScoreReport, usable: float) -> None:
    """Отдельный лист с расшифровкой шкалы: без него буквы A–F ничего не говорят."""
    doc.new_page()
    doc.text("Градации оценки", 17.0)
    doc.gap(4)
    doc.text(
        "Обе шкалы — от 0 до 100, буква одна и та же: "
        "A — 85–100, B — 70–84, C — 55–69, D — 40–54, F — 0–39."
        if not report.bug_grade else
        "Шкала — от 0 до 100, буква: A — 85–100, B — 70–84, C — 55–69, D — 40–54, F — 0–39.",
        9.0, color=GRAY, width=usable,
    )
    doc.gap(12)
    if report.bug_grade:
        doc.text(f"В этом отчёте: баги криптографии {report.bug_grade} ({report.bug_score} из 100).",
                 9.0)
    else:
        dims = risk_dimension_scores(report)
        doc.text(f"В этом отчёте: риск сегодня {report.grade} ({report.score} из 100), "
                 f"PQ-готовность {report.pq_grade} ({report.pq_score} из 100).", 9.0)
        doc.text(f"Криптографическая реализация (сегодня) {dims['implementation_security']['grade']} "
                 f"({dims['implementation_security']['score']} из 100) · "
                 f"уязвимости зависимостей {dims['dependency_security']['grade']} "
                 f"({dims['dependency_security']['score']} из 100, на PQ-готовность не влияют).",
                 8.5, color=GRAY, width=usable)
    if report.quantum_vulnerable > 0 and report.grade == "A":
        doc.text("Буква «Риск сегодня» — A: квантово-уязвимые, но исправные сегодня "
                 "алгоритмы (например RSA, ECDSA) на эту букву не влияют; их учёт — "
                 "в шкале PQ-готовности ниже.", 8.5, color=GRAY)
    if report.bug_grade:
        doc.text(
            f"Профиль Bounty: ось — баги криптографии в собственном коде ({report.bug_grade}, "
            f"{report.bug_score} из 100): unchecked point, non-canonical scalar, "
            f"непостоянное по времени сравнение секрета, доверенный вход батч-проверки. "
            f"Уязвимые зависимости в эту ось не входят.", 9.0)
    if getattr(report, "profile", "enterprise") == "web3" and report.zk_curve_count:
        doc.text(
            f"Профиль web3: кривые BN254/BLS12-381 ({report.zk_curve_count}) — математическая "
            f"основа доказательств, из PQ-оценки исключены и оцениваются отдельно: "
            f"{report.zk_pq_grade} ({report.zk_pq_score} из 100).", 9.0)
    if getattr(report, "profile", "") == "enterprise-pqc":
        doc.text(
            f"Профиль Enterprise PQC: вес находки зависит от поверхности (эндпоинты, "
            f"сертификаты, зависимости важнее исходников); ось «риск сегодня» от профиля "
            f"не зависит.", 9.0)
    doc.gap(16)

    if report.bug_grade:
        doc.text("Баги криптографии", 11.0)
        doc.gap(4)
        doc.text("Насколько опасно то, что код сам делает с криптографией: принимает ли точку "
                 "без проверки подгруппы, скаляр без канонизации, сравнивает ли секрет "
                 "непостоянно по времени, доверяет ли входу батч-проверки.", 8.5,
                 color=GRAY, width=usable)
        doc.gap(6)
        risk_rows = (
            ("A", "85–100", "багов реализации не найдено"),
            ("B", "70–84", "единичные слабости на редких путях"),
            ("C", "55–69", "заметные баги: неполная проверка точки или скаляра"),
            ("D", "40–54", "несколько багов, часть достижима из публичного API"),
            ("F", "0–39", "критичный баг в проверке подписи или доказательства"),
        )
        doc.gap(2)
        for letter, points, meaning in risk_rows:
            doc._room(LINE)
            doc.draw(letter, 9.5, MARGIN, color=GRADE_COLORS[letter])
            doc.text(f"{points} — {meaning}", 8.5, x=MARGIN + 24, width=usable - 24)
            doc.gap(1)
        doc.gap(16)

        doc.text("Как считается", 11.0)
        doc.gap(4)
        doc.text("Оценка детерминированная: находка снимает баллы по своей серьёзности "
                 "(критично 22, высоко 12, средне 6, низко 2), повтор одного класса багов "
                 "штрафуется всё слабее (100%, 50%, 25%, дальше 10%), ось целиком снимает "
                 "не больше 75 баллов. Уязвимые зависимости в эту ось не входят, как и "
                 "устаревшие алгоритмы и постквантовая устойчивость: это отдельные шкалы.",
                 8.5, color=GRAY, width=usable)
        return

    doc.text("Риск сегодня", 11.0)
    doc.gap(4)
    doc.text("Насколько криптография в коде сломана уже сейчас: устаревшие и слабые алгоритмы, "
             "их использование в защищённых протоколах и сертификатах, уязвимые зависимости.",
             8.5, color=GRAY, width=usable)
    doc.gap(6)
    risk_rows = [
        (letter, points, RISK_MEANING[letter])
        for letter, points in (
            ("A", "85–100"),
            ("B", "70–84"),
            ("C", "55–69"),
            ("D", "40–54"),
            ("F", "0–39"),
        )
    ]
    doc.gap(2)
    for letter, points, meaning in risk_rows:
        doc._room(LINE)
        doc.draw(letter, 9.5, MARGIN, color=GRADE_COLORS[letter])
        doc.text(f"{points} — {meaning}", 8.5, x=MARGIN + 24, width=usable - 24)
        doc.gap(1)
    doc.gap(16)

    doc.text("PQ-готовность", 11.0)
    doc.gap(4)
    doc.text("Насколько далеко до перехода на постквантовые алгоритмы: доля квантово-уязвимых "
             "мест, наличие гибридных схем и PQC-библиотек.", 8.5, color=GRAY, width=usable)
    doc.gap(6)
    pq_rows = (
        ("A", "85–100", "PQC или гибриды уже в деле"),
        ("B", "70–84", "есть поддержка PQC, но покрыто не всё"),
        ("C", "55–69", "зависимости готовы, код — нет"),
        ("D", "40–54", "переход начат точечно, основная криптография классическая"),
        ("F", "0–39", "только классическая криптография, миграция не начата"),
    )
    doc.gap(2)
    for letter, points, meaning in pq_rows:
        doc._room(LINE)
        doc.draw(letter, 9.5, MARGIN, color=GRADE_COLORS[letter])
        doc.text(f"{points} — {meaning}", 8.5, x=MARGIN + 24, width=usable - 24)
        doc.gap(1)
    doc.gap(16)

    doc.text("Как считается", 11.0)
    doc.gap(4)
    doc.text("Оценка детерминированная: находка снимает баллы по своей серьёзности "
             "(критично 22, высоко 12, средне 6, низко 2), вес зависит от поверхности "
             "(TLS 1,3; сертификат 1,2; конфиг 1,1; код 1,0), повтор одного алгоритма "
             "штрафуется всё слабее (100%, 50%, 25%, дальше 10%), один актив снимает "
             "не больше 30 баллов, шкала целиком — не больше 85 по риску и 75 по PQ. "
             "Уязвимые зависимости снимают до 24 баллов. Критичная находка ограничивает "
             "оценку буквой D, высокая — буквой B, критичный CVE в зависимости — тоже "
             "буквой D. Когда буква ниже балла, первая страница называет причину.",
             8.5, color=GRAY, width=usable)


def _changes_block(doc, changes, usable: float) -> None:
    from ..report import SEVERITY_RU

    doc.text("Изменения с прошлого скана", 11.0)
    doc.gap(4)
    when = changes.created_before or "прошлого скана"
    moved = ""
    if changes.grade_before and changes.grade_after:
        moved = (f": риск {changes.grade_before} ({changes.score_before:g}) → "
                 f"{changes.grade_after} ({changes.score_after:g})")
    doc.text(f"Сравнение со снимком от {when}{moved}.", 9.0, color=GRAY,
             width=usable)
    for title, items in (("новые находки", changes.new),
                         ("новые уязвимые зависимости", changes.new_dependencies)):
        if not items:
            continue
        counts = changes.severity_counts(items)
        parts = ", ".join(f"{SEVERITY_RU.get(name, name)} {count}"
                          for name, count in counts.items())
        doc.text(f"{title}: {len(items)} ({parts})", 9.0, width=usable)
        for item in items[:3]:
            if "package" in item:
                doc.text(f"  {item.get('package')} {item.get('version')} — {item.get('id')}",
                         8.5, color=GRAY, width=usable - 8)
            else:
                where = item.get("location") or ""
                line = f":{item['line']}" if item.get("line") else ""
                doc.text(f"  {item.get('algorithm')} — {where}{line}", 8.5,
                         color=GRAY, width=usable - 8)
    doc.text(f"исправлено находок: {len(changes.fixed)}; "
             f"закрыто уязвимых зависимостей: {len(changes.fixed_dependencies)}",
             9.0, color=GRAY, width=usable)
    doc.gap(14)


def _cards_pdf(doc: "Document", cards, font: TtfFont, usable: float) -> None:
    from ..reporting import STATUS_CLASS_RU

    if not cards:
        return
    doc.gap(16)
    doc.text("Карточки уязвимостей", 11.0)
    doc.gap(2)
    doc.text("Подтверждённый дефект, вероятный дефект, гипотеза AI и криптографическая "
             "рекомендация различаются классом и статусом проверки.", 8.5, color=GRAY,
             width=usable)
    doc.gap(6)
    for card in cards[:40]:
        doc._room(LINE * 3)
        status = str(card.get("status_class") or "")
        title = f"{card.get('id')} — {card.get('title')} "
        title += f"[{STATUS_CLASS_RU.get(status, status)}]"
        doc.text(_clip_tail(font, title, 9.0, usable), 9.0)
        doc.text(_clip_tail(
            font,
            f"{card.get('severity')} · проверка: {card.get('verification_status')} · "
            f"{card.get('location') or card.get('affected_component') or ''}",
            8.0, usable), 8.0, color=GRAY)
        for key in ("description", "remediation"):
            value = str(card.get(key) or "").strip()
            if value:
                doc.text(_clip_tail(font, value, 8.0, usable - 8), 8.0, x=MARGIN + 8,
                         width=usable - 12)
        doc.gap(5)
    if len(cards) > 40:
        doc.text(f"Показаны первые 40 из {len(cards)} карточек; полный перечень — в scan.json.",
                 8.0, color=GRAY)


def _sections_pdf(doc: "Document", sections, font: TtfFont, usable: float) -> None:
    if not sections:
        return
    doc.gap(16)
    for section in sections:
        doc._room(LINE * 3)
        doc.text(str(section.get("title") or ""), 11.0)
        doc.gap(2)
        items = [str(item).strip() for item in section.get("items") or () if str(item).strip()]
        for item in items or ["—"]:
            doc._room(LINE)
            doc.text(f"• {item}", 8.5, x=MARGIN, width=usable - 12)
        doc.gap(10)


def render_pdf(result: ScanResult, report: ScoreReport, *, target: str, font: TtfFont,
               context: list | None = None, compliance: bool = False, scope=None,
               changes=None, timestamp: str | None = None, cards=None,
               sections=None) -> bytes:
    stamp = timestamps.human(timestamp)
    doc = Document(font)
    usable = PAGE_SIZE[0] - 2 * MARGIN

    doc.text("Баги криптографии: bug-bounty" if report.bug_grade
             else "Готовность к постквантовой миграции", 17.0)
    doc.gap(2)
    doc.text(f"{target_label(target)} · {stamp}", 8.0, color=GRAY)
    origin = repo_origin(target)
    if origin:
        doc.text(f"Источник: {origin}", 8.0, color=GRAY)
    doc.gap(14)

    doc._room(44)
    colors = GRADE_COLORS
    doc.cs.fill_rect(MARGIN, doc.y - 12, 40, 34, (0.96, 0.97, 0.99))
    lead = report.bug_grade or report.grade
    doc.draw(lead, 22.0, MARGIN + 12, color=colors.get(lead, GRAY))
    if report.bug_grade:
        second = None
    else:
        doc.cs.fill_rect(MARGIN + 46, doc.y - 12, 40, 34, (0.96, 0.97, 0.99))
        second = report.pq_grade
        doc.draw(second, 22.0, MARGIN + 58, color=colors.get(second, GRAY))
    summary_x = MARGIN + 100
    doc.y -= 2
    if report.bug_grade:
        doc.text(f"баги криптографии {report.bug_grade} ({report.bug_score} из 100): "
                 f"критично {report.bug_critical}, высоких {report.bug_high}, "
                 f"всего {report.bug_findings}",
                 9.0, x=summary_x, color=GRAY, width=usable - 106)
    else:
        doc.text(f"Риск сегодня {report.score} из 100 · PQ-готовность {report.pq_score} из 100",
                 9.0, x=summary_x, color=GRAY, width=usable - 106)
        dims = risk_dimension_scores(report)
        doc.text(f"реализация {dims['implementation_security']['score']} · "
                 f"зависимости {dims['dependency_security']['score']} · "
                 f"PQ-готовность {dims['pq_readiness']['score']}",
                 9.0, x=summary_x, color=GRAY, width=usable - 106)
    if getattr(report, "profile", "enterprise") == "web3" and report.zk_curve_count:
        doc.text(f"PQ для ZK {report.zk_pq_grade} ({report.zk_pq_score} из 100) · "
                 f"кривых BN254/BLS12-381 {report.zk_curve_count}, вне PQ-оценки",
                 9.0, x=summary_x, color=GRAY, width=usable - 106)
    if report.migration_score is not None and \
            report.migration_swap + report.migration_redesign:
        doc.text(f"Миграция: {report.migration_score}% заменяемы (swap {report.migration_swap}), "
                 f"переработка схемы {report.migration_redesign}",
                 9.0, x=summary_x, color=GRAY, width=usable - 106)
    if report.grade_cap and not report.bug_grade:
        doc.text(
            f"Буква {report.grade_cap} ниже балла: {report.grade_cap_reason} "
            f"(балл {report.score:g} — это буква {grade_for(report.score)})",
            9.0, x=summary_x, color=GRAY, width=usable - 106)
    doc.text(
        f"активов {len(result.assets)}: критично {report.counts.get('critical', 0)}, "
        f"высоких {report.counts.get('high', 0)}, средних {report.counts.get('medium', 0)}",
        9.0, x=summary_x, color=GRAY, width=usable - 60,
    )
    if not report.bug_grade:
        doc.text(f"квантово-уязвимых {report.quantum_vulnerable}, устаревших {report.deprecated}",
                 9.0, x=summary_x, color=GRAY, width=usable - 106)
    if result.skipped_tests:
        doc.text(f"пропущено тестовых файлов: {result.skipped_tests} (в оценку не входят)",
                 9.0, x=summary_x, color=GRAY, width=usable - 106)
    if report.vendored:
        word = plural_ru(report.vendored, "актив", "актива", "активов")
        doc.text(f"вендорный код: {report.vendored} {word} (в инвентаре, не в оценке)",
                 9.0, x=summary_x, color=GRAY, width=usable - 106)
    if getattr(report, "dependency_total", 0):
        kev = f", KEV {report.dependency_kev}" if report.dependency_kev else ""
        doc.text(f"зависимости: {report.dependency_total} CVE{kev} "
                 + ("(в ось багов не входят)" if report.bug_score is not None
                    else f"(−{report.dependency_penalties:g} к «Риску сегодня», не к PQ-готовности)"),
                 9.0, x=summary_x, color=GRAY, width=usable - 106)
    elif getattr(report, "dependency_count", 0) and report.dependencies_checked:
        doc.text(f"зависимости: {report.dependency_count} в манифестах, уязвимых версий нет",
                 9.0, x=summary_x, color=GRAY, width=usable - 106)
    elif getattr(report, "manifest_count", 0):
        read = ", ".join(getattr(result, "manifest_files", [])[:4]) or "манифесты"
        doc.text(f"зависимости: 0 (прочитано: {read}), внешних зависимостей нет",
                 9.0, x=summary_x, color=GRAY, width=usable - 106)
    if getattr(report, "dependency_unverified", 0):
        doc.text(f"git-зависимости: {report.dependency_unverified} на коммите, "
                 f"версия форка с базой не сверяется",
                 9.0, x=summary_x, color=GRAY, width=usable - 106)
    base = getattr(report, "dependency_base", "")
    if base and getattr(report, "dependency_count", 0) and report.dependencies_checked:
        doc.text(f"сверено по: {base}", 8.0, x=summary_x, color=GRAY,
                 width=usable - 106)
    from ..freshness import for_report, status_word

    scope = for_report(result, report)
    coverage = (f"охват: {status_word(scope['status'])} · "
                f"файлов {scope['files']['scanned']}, исключено {scope['files']['excluded']}")
    if scope["base"]["date"]:
        coverage += f" · база advisories {scope['base']['date']}"
        if scope["base"]["age_days"] is not None:
            coverage += f" ({scope['base']['age_days']} дн.)"
    if scope["problems"]:
        coverage += " · " + "; ".join(scope["problems"][:2])
    doc.text(coverage, 8.0, x=summary_x, color=GRAY, width=usable - 106)
    doc.gap(16)

    if changes is not None:
        _changes_block(doc, changes, usable)

    doc.text("Что делать в первую очередь", 11.0)
    doc.gap(6)
    bounty = getattr(report, "bug_score", None) is not None
    if bounty:
        bugs = bug_findings(result)
        doc.text("Баги реализации криптографии — то, за что платит bounty.", 8.5, color=GRAY)
        doc.gap(4)
        if bugs:
            doc.table_header()
            for asset in bugs:
                where = f"{asset.location}:{asset.line}" if asset.line else asset.location
                doc.table_row(SURFACE_RU.get(asset.surface, asset.surface), where,
                              asset.algorithm.label, asset.algorithm.severity,
                              asset.algorithm.note or asset.algorithm.replacement,
                              label="Почему это баг")
        else:
            doc.text("Багов реализации криптографии не найдено.", 9.0, color=GRAY)
        doc.gap(16)
    else:
        findings = top_findings(result)
        if findings:
            doc.table_header()
            for asset in findings:
                where = f"{asset.location}:{asset.line}" if asset.line else asset.location
                doc.table_row(SURFACE_RU.get(asset.surface, asset.surface), where,
                              asset.algorithm.label, asset.algorithm.severity,
                              asset.algorithm.replacement)
        else:
            doc.text("Значимых находок нет.", 9.0, color=GRAY)
        doc.gap(16)

    if not bounty:
        threat = _threat_model_md(result, report, _split_context(context)[1])
        if threat:
            doc._room(160)
            doc.text("Модель угроз", 11.0)
            doc.gap(2)
            for item in threat:
                doc._room(LINE * 3)
                doc.text(f"• {item[2:]}", 8.5, x=MARGIN, width=usable, color=GRAY)
            doc.gap(16)

        _validation_section(doc, result)

        doc.text("План миграции", 11.0)
        doc.gap(6)
        steps = migration_steps(result.assets)
        if not steps:
            doc.text("Миграция не требуется по текущим найденным активам.",
                     9.0, color=GRAY)
        for step in steps:
            doc.gap(4)
            doc._room(LINE * 3)
            doc.text(step.title, 9.5)
            doc.text(step.rationale, 8.5, color=GRAY)
            doc.gap(2)
            for action in step.actions:
                doc._room(LINE)
                doc.draw("—", 8.5, MARGIN, color=GRAY)
                doc.text(action, 8.5, x=MARGIN + 12, width=usable - 12)
            doc.gap(8)
        doc.gap(4)
        doc._room(LINE * 4)
        doc.text("Как проверить, что проблема устранена: после исправлений "
                 "перезапустите скан по тому же пути — pqreadiness scan <путь> "
                 "--out <каталог> --pdf; в CI ставьте гейт --fail-on C "
                 "--fail-on-new high, чтобы сборка падала при появлении новых "
                 "находок уровня critical/high. Совпадение находок до и после "
                 "видно по стабильным ID в scan.json.", 8.5, color=GRAY)

    strengths = strengths_rows(result)
    if strengths:
        doc.gap(16)
        doc._room(120)
        doc.text("Сильные стороны", 11.0)
        doc.gap(2)
        doc.text("Современные алгоритмы, в которых нет багов реализации." if bounty
                 else "Современные алгоритмы, которые можно не трогать при миграции.",
                 8.5, color=GRAY)
        for label, citation in strengths:
            doc._room(LINE * 3)
            doc.text(f"• {label} — «{citation.quote}» — {format_citation(citation)}",
                     8.5, x=MARGIN, width=usable, color=GRAY)
        doc.gap(8)

    doc.gap(16)

    doc._room(170)
    doc.text("Проблемные места", 11.0)
    doc.gap(2)
    doc.text("Баги реализации: файл, строка, фрагмент кода и замена." if bounty else
             "Файл, строка, фрагмент кода и замена для находок с риском выше информационного.",
             8.5, color=GRAY)
    doc.gap(6)
    groups, total_problems = merged_groups(result, keys=BUG_KEYS if bounty else None)
    rows = [row for _, file_rows in groups for row in file_rows]
    if rows:
        _place_blocks(doc, rows, font, usable, bounty=bounty)
    else:
        doc.text("Багов реализации криптографии не найдено." if bounty else
                 "Проблемных мест выше информационного уровня не найдено.", 9.0, color=GRAY)
    if total_problems > PROBLEM_LIMIT:
        doc.gap(2)
        doc.text(f"Показаны первые {PROBLEM_LIMIT} из {total_problems} находок; "
                 "полный перечень — в CBOM.", 8.0, color=GRAY)

    doc.gap(16)
    _external_pdf(doc, context, font, usable, getattr(report, "dependency_base", ""))
    if compliance:
        _compliance_pdf(doc, result, font, usable, scope)
    _passport_pdf(doc, result, report, target, usable)
    _cards_pdf(doc, cards, font, usable)
    _sections_pdf(doc, sections, font, usable)

    doc.gap(16)
    doc.text("Полный инвентарь", 11.0)
    doc.gap(2)
    all_assets = sorted(result.assets, key=lambda a: (a.surface, a.location, a.line or 0))
    total_assets = len(all_assets)
    doc.text(f"Все найденные активы: {total_assets}. Новый человек читает эту таблицу, "
             "а разбор с заменой — в «Проблемных местах» выше.", 8.5, color=GRAY)
    doc.gap(6)
    if all_assets:
        doc.inventory_header()
        for asset in all_assets[:INVENTORY_LIMIT]:
            doc.inventory_row(asset)
        if total_assets > INVENTORY_LIMIT:
            doc.gap(2)
            doc.text(f"Показаны первые {INVENTORY_LIMIT} из {total_assets}; "
                     "полный машинный перечень — в CBOM.", 8.0, color=GRAY)
    else:
        doc.text("Активы не найдены.", 9.0, color=GRAY)

    closing = "Оценка детерминированная. Отсутствие находки не доказывает отсутствие проблемы."
    closing_lines = wrap_text(doc.font, closing, 7.5, usable)
    if doc.y - (10 + 2 * LINE) < MARGIN + 24 and len(closing_lines) == 1:
        saved_y = doc.y
        doc.y = MARGIN + 12
        doc.draw(closing_lines[0], 7.5, MARGIN, color=GRAY)
        doc.y = saved_y
    else:
        doc.gap(10)
        doc.rule()
        doc.text(closing, 7.5, color=GRAY)
    _grades_page(doc, report, usable)

    total_pages = len(doc.pages)
    for index, page in enumerate(doc.pages, start=1):
        page.color(GRAY)
        page.text("F1", 7.5, PAGE_SIZE[0] - MARGIN - 24, 24,
                  encode_text(f"{index} / {total_pages}", font))
        page.text("F1", 7.5, MARGIN, 24, encode_text("pqreadiness", font))
        page.color(DARK)
    doc.used_chars.update(ord(char) for char in "0123456789 /pqreadiness")

    return build_pdf(doc.pages, font, PAGE_SIZE, doc.used_chars)
