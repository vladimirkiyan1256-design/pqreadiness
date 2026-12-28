from __future__ import annotations

import html
import subprocess
import re
from datetime import datetime, timezone
from pathlib import Path

from .bankdata import KIND_RU
from . import git, timestamps
from . import __version__
from .corpus import citation_for, citations_for_algorithm, format_citation

from .findings import (
    PROBLEM_LIMIT,
    SURFACE_RU,
    is_code,
    merged_groups,
    plural_ru,
    position_label,
    problem_groups,
    repeat_label,
    replacement_ru,
    snippet,
    target_label,
    why_ru,
)
from .models import CryptoAsset, ScanResult
from .context import CATEGORIES, category, risk_text, usage_context
from .registry import ALGORITHMS, BUG_KEYS
from .planning import migration_steps
from .canonical import risk_dimension_scores
from .score import RISK_MEANING, ScoreReport, bug_findings, grade_for, top_findings

SEVERITY_RU = {
    "critical": "критично",
    "high": "высокий",
    "medium": "средний",
    "low": "низкий",
    "info": "информационно",
}

CONTEXT_RU = {
    "signature": "подпись",
    "key_exchange": "обмен ключами",
    "encryption": "шифрование",
    "keygen": "генерация ключей",
    "hash": "хеширование",
    "mac": "MAC",
    "unknown": "не определён",
}


def _surface(asset) -> str:
    label = SURFACE_RU.get(asset.surface, asset.surface)
    return f"{label} (вендор)" if asset.vendored else label


def _summary_lines(result: ScanResult, score: ScoreReport) -> list[str]:
    counts = score.counts
    inventory = (
        f"Найдено активов: {len(result.assets)} "
        f"(критично {counts.get('critical', 0)}, высоких {counts.get('high', 0)}, "
        f"средних {counts.get('medium', 0)}, низких {counts.get('low', 0)})")
    scanned = f"Просканировано файлов: {result.scanned_files}; эндпоинтов: {result.scanned_endpoints}"
    if score.bug_score is not None:
        # A bounty report carries the exploitable-bug axis only: PQ grades and the
        # quantum-vulnerable tally are a different product and would only add noise.
        lines = [
            f"Баги криптографии (bounty): {score.bug_grade} ({score.bug_score} из 100) — "
            f"критично {score.bug_critical}, высоких {score.bug_high}, "
            f"всего {score.bug_findings}",
            inventory,
            scanned,
        ]
    else:
        dims = risk_dimension_scores(score)
        impl = dims["implementation_security"]
        dep = dims["dependency_security"]
        pq = dims["pq_readiness"]
        lines = [
            f"Риск сегодня: {score.grade} ({score.score} из 100) — "
            f"{RISK_MEANING.get(score.grade, RISK_MEANING['F'])}",
            f"Готовность к постквантовой миграции: {score.pq_grade} ({score.pq_score} из 100) — "
            f"квантово-уязвимые, но рабочие сегодня алгоритмы",
            f"Криптографическая реализация (сегодня): {impl['grade']} ({impl['score']} из 100) — "
            f"слабые и устаревшие алгоритмы в собственном коде, вклад в штраф "
            f"{impl['penalty']:g}; информационные находки с нулевым штрафом не считаются "
            f"подтверждёнными проблемами",
            (f"Уязвимости зависимостей: {dep['grade']} ({dep['score']} из 100) — "
             f"уязвимых версий {score.dependency_total}, штраф {dep['penalty']:g} "
             f"к «Риску сегодня»; на PQ-готовность не влияют")
            if (score.dependency_total or score.dependency_count or score.manifest_count)
            else "Уязвимости зависимостей: не проверялись — манифестов зависимостей не найдено",
            f"Постквантовая готовность: {pq['grade']} ({pq['score']} из 100) — "
            f"квантово-уязвимых алгоритмов {score.quantum_vulnerable}, штраф {pq['penalty']:g}; "
            f"уязвимости зависимостей в эту оценку не входят",
            inventory,
            f"Квантово-уязвимых: {score.quantum_vulnerable}; устаревших: {score.deprecated}",
            scanned,
        ]
    if score.bug_score is None and score.grade_cap:
        lines.append(
            f"Буква {score.grade_cap} ниже балла: {score.grade_cap_reason}. "
            f"Балл {score.score:g} сам по себе соответствует букве {grade_for(score.score)}.")
    if score.quantum_vulnerable > 0 and score.grade == "A":
        lines.append(
            f"Буква «Риск сегодня» — {score.grade}: квантово-уязвимые, но исправные "
            f"сегодня алгоритмы (например RSA, ECDSA) на эту букву не влияют; их учёт — "
            f"в шкале PQ-готовности ниже.")
    if result.assets:
        by_category: dict[str, int] = {}
        by_context: dict[str, int] = {}
        for asset in result.assets:
            by_category[category(asset)] = by_category.get(category(asset), 0) + 1
            use = usage_context(asset)
            by_context[use] = by_context.get(use, 0) + 1
        lines.append("По категориям: " + ", ".join(
            f"{name} {count}" for name, count in sorted(by_category.items())))
        lines.append("По контексту использования: " + ", ".join(
            f"{CONTEXT_RU.get(name, name)} {count}" for name, count in sorted(by_context.items())))
    if getattr(score, "profile", "enterprise") == "web3" and score.zk_curve_count:
        lines.append(
            f"PQ-готовность ZK-примитивов (отдельная метрика): {score.zk_pq_grade} "
            f"({score.zk_pq_score} из 100) — кривых BN254/BLS12-381: {score.zk_curve_count}, "
            f"из PQ-оценки выше исключены: это математическая основа доказательств, "
            f"готовой замены нет")
    if score.migration_score is not None and \
            score.migration_swap + score.migration_redesign:
        labels = ", ".join(score.migration_redesign_labels[:5]) or "нет"
        lines.append(
            f"Готовность к миграции: {score.migration_score}% квантово-уязвимых находок "
            f"закрываются заменой на месте (swap {score.migration_swap}); требуют переработки "
            f"схемы (redesign {score.migration_redesign}): {labels}")
    if getattr(score, "dependency_total", 0):
        kev = f", из них KEV {score.dependency_kev}" if score.dependency_kev else ""
        dev = (f", из них dev-зависимостей {score.dependency_dev}"
               if getattr(score, "dependency_dev", 0) else "")
        lines.append(
            f"Уязвимых версий в манифестах: {score.dependency_total}{kev}{dev} "
            + ("(в ось багов не входят)" if score.bug_score is not None
               else f"(−{score.dependency_penalties:g} к «Риску сегодня», не к PQ-готовности)"))
    base = getattr(score, "dependency_base", "")
    if getattr(score, "dependency_count", 0) and not getattr(score, "dependencies_checked", False):
        lines.append(
            f"Зависимостей в манифестах: {score.dependency_count} — версии не сверены "
            f"с базой CVE (датасет не подключён)")
    elif getattr(score, "dependency_count", 0) and not getattr(score, "dependency_total", 0):
        lines.append(
            f"Зависимостей в манифестах: {score.dependency_count} — уязвимых версий не найдено"
            + (f" (сверено по: {base})" if base else ""))
    elif (not getattr(score, "dependency_count", 0) and not getattr(score, "dependency_total", 0)
          and getattr(score, "manifest_count", 0)):
        read = ", ".join(getattr(result, "manifest_files", [])[:4]) or "манифесты"
        lines.append(
            f"Зависимостей в манифестах: 0 (прочитано: {read}) — внешних зависимостей нет")
    elif base and getattr(score, "dependency_total", 0):
        lines.append(f"Сверено по: {base}")
    if getattr(score, "dependency_unverified", 0):
        lines.append(
            f"Git-зависимости: {score.dependency_unverified} — форк закреплён на коммите, "
            f"его версия с базой уязвимостей не сравнивается (источник не проверен)")
    if result.suppressed:
        lines.append(f"Подавлено по базе исключений: {result.suppressed}")
    if result.hybrid_covered:
        lines.append(
            f"Классическая половина гибридного ML-KEM (не считается отдельным риском): "
            f"{result.hybrid_covered}"
        )
    if score.vendored:
        word = plural_ru(score.vendored, "актив", "актива", "активов")
        lines.append(
            f"Вендорный код: {score.vendored} {word} — в инвентаре, но в оценку не входят "
            f"(vendor/, third_party/)"
        )
    if result.skipped_tests:
        lines.append(
            f"Пропущено тестовых файлов (юнит-тесты, по умолчанию): {result.skipped_tests}"
        )
    if result.excluded:
        user = ", ".join(f"`{item}`" for item in result.exclude_patterns)
        if user:
            lines.append(f"Исключено по --exclude: {result.excluded} файлов ({user})")
        else:
            lines.append(
                f"Исключено по умолчанию: {result.excluded} файлов "
                f"(тестовые корпуса, примеры и бенчмарки по умолчанию)"
            )
    for warning in result.warnings:
        lines.append(f"Внимание: {warning}")
    return lines


def _changes_md(changes) -> list[str]:
    when = changes.created_before or "прошлого скана"
    lines = ["## Изменения с прошлого скана", ""]
    moved = ""
    if changes.grade_before and changes.grade_after and (
            changes.grade_before != changes.grade_after
            or changes.score_before != changes.score_after):
        moved = (f": риск {changes.grade_before} ({changes.score_before:g}) → "
                 f"{changes.grade_after} ({changes.score_after:g})")
    lines.append(f"Сравнение со снимком от {when}{moved}.")
    lines.append("")

    def _list(title: str, items, where) -> None:
        if not items:
            return
        counts = changes.severity_counts(items)
        parts = ", ".join(f"{SEVERITY_RU.get(name, name)} {count}"
                          for name, count in counts.items())
        lines.append(f"**{title}: {len(items)}** ({parts})")
        lines.append("")
        for item in items[:10]:
            lines.append(f"- {where(item)}")
        if len(items) > 10:
            lines.append(f"- ещё {len(items) - 10} — в разделе инвентаря")
        lines.append("")

    _list("Новые находки", changes.new,
          lambda item: f"{item.get('algorithm')} — {item.get('location')}"
                       f"{':' + str(item['line']) if item.get('line') else ''} "
                       f"({SEVERITY_RU.get(item.get('severity'), item.get('severity'))})")
    _list("Новые уязвимые зависимости", changes.new_dependencies,
          lambda item: f"{item.get('package')} {item.get('version')} — {item.get('id')} "
                       f"(CVSS {item.get('cvss')})")
    lines.append(f"Исправлено находок: {len(changes.fixed)}; "
                 f"закрыто уязвимых зависимостей: {len(changes.fixed_dependencies)}")
    if changes.empty:
        lines.append("")
        lines.append("Состав находок не изменился.")
    lines.append("")
    return lines


def _changes_html(changes) -> str:
    lines = _changes_md(changes)
    body: list[str] = []
    for line in lines[1:]:
        if not line:
            continue
        if line.startswith("## "):
            continue
        if line.startswith("**"):
            body.append(f"<p>{_inline(line)}</p>")
        elif line.startswith("- "):
            body.append(f"<li>{_inline(line[2:])}</li>")
        else:
            body.append(f"<p>{_inline(line)}</p>")
    text = []
    in_list = False
    for chunk in body:
        if chunk.startswith("<li>"):
            if not in_list:
                text.append("<ul>")
                in_list = True
            text.append(chunk)
            continue
        if in_list:
            text.append("</ul>")
            in_list = False
        text.append(chunk)
    if in_list:
        text.append("</ul>")
    return "<h2>Изменения с прошлого скана</h2>" + "".join(text)


def _inline(text: str) -> str:
    """Крошечный инлайн-формат: **жирный** и обратные кавычки."""
    escaped = html.escape(text)
    escaped = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", escaped)
    return re.sub(r"`([^`]+)`", r"<code>\1</code>", escaped)


def _split_context(context):
    """Contexts arrive as {"topics": [...], "versions": [...]} or a bare list."""
    if isinstance(context, dict):
        return list(context.get("topics") or []), list(context.get("versions") or [])
    return list(context or []), []


def _ref_bits(ref) -> list[str]:
    bits = [f"`{ref.id}`"]
    if ref.kind != "cve":
        bits.append(KIND_RU.get(ref.kind, ref.kind))
    if ref.score:
        bits.append(f"CVSS {ref.score:g}")
    if ref.date:
        bits.append(ref.date)
    if ref.kev and ref.kind != "kev":
        bits.append("KEV")
    bits.append("применимость: неизвестна (unknown)")
    return bits


SCOPE_RU = {
    "dev": "dev-зависимость, в поставку не входит",
    "build": "build-зависимость, нужна только для сборки",
    "lock": "Cargo.lock не указывает область: уточнить по Cargo.toml",
}


def _scope_note(scope: str) -> str:
    note = SCOPE_RU.get(scope or "runtime")
    return f" ({note})" if note else ""


TARGET_LIMIT = 6


def targets_ru(asset) -> str:
    """Which callback runs at this call, when the analysis can name it."""
    names = [name for name in getattr(asset, "reach_targets", []) if name]
    if not names:
        return ""
    if len(names) == 1:
        return f" Выполняется `{names[0]}`."
    shown = ", ".join(f"`{name}`" for name in names[:TARGET_LIMIT])
    extra = (f" и ещё {len(names) - TARGET_LIMIT}"
             if len(names) > TARGET_LIMIT else "")
    return f" Возможные цели: {shown}{extra}."


def reachability_ru(asset) -> str:
    """What the call-graph and taint pass found for a source finding."""
    verdict = getattr(asset, "reachability", "")
    found = targets_ru(asset)
    if verdict == "reachable":
        entry = getattr(asset, "reach_entry", "")
        where = f" из точки входа `{entry}`" if entry else ""
        if getattr(asset, "tainted", False):
            return f"Достижимо{where}, аргументы приходят из её параметров.{found}"
        return f"Достижимо{where}.{found}"
    if verdict == "unreachable":
        return ("Пути от публичного API к этому месту в пределах проекта "
                f"не найдено.{found}")
    if verdict == "unknown":
        reason = getattr(asset, "reach_unknown_reason", "")
        if reason == "callback":
            return ("Достижимость не определена: вызов идёт через callback, "
                    f"реализация которого вне проекта.{found}")
        if reason == "field":
            return ("Достижимость не определена: вызов идёт через поле с "
                    f"неизвестным типом.{found}")
        if "not exported" in reason:
            function = reason.removeprefix("enclosing function ").removesuffix(
                " is not exported")
            return (f"Достижимость не определена: место внутри приватной "
                    f"функции `{function}` — до неё нет пути от публичного API "
                    f"в пределах файла.{found}")
        if "no enclosing function" in reason:
            return ("Достижимость не определена: место вне распознанных "
                    f"функций.{found}")
        return (f"Достижимость не определена: место вне распознанных функций."
                f"{found}")
    return ""


def _project_commit(target: str) -> str:
    """The commit the report describes, so two runs are comparable."""
    if target in {"-", "demo", "example"}:
        return ""
    try:
        head = git.source_commit(target)
    except Exception:
        return ""
    return f"{head.sha[:12]} ({head.date})" if head else ""


def _scope_md(result: ScanResult, score: ScoreReport, target: str) -> list[str]:
    from . import freshness

    summary = freshness.for_report(result, score)
    lines = ["## Охват и свежесть", ""]
    lines += [f"- {line}" for line in freshness.summary_lines(summary)]
    lines.append(
        f"- Учтено в оценке: {len(result.assets)} активов на поверхности "
        f"{', '.join(sorted({asset.surface for asset in result.assets})) or 'нет'}; "
        f"TLS-эндпоинтов проверено {summary['files']['endpoints']}.")
    if summary["exclusions"]["patterns"]:
        lines.append("- Исключения: " + ", ".join(
            f"`{pattern}`" for pattern in summary["exclusions"]["patterns"]) + ".")
    if summary["suppressed"]["assets"]:
        lines.append(
            f"- Подавлено настройкой: {summary['suppressed']['assets']} активов; "
            "причины и сроки — в политике проекта.")
    lines.append("")
    return lines


def _passport_md(result: ScanResult, score: ScoreReport, target: str) -> list[str]:
    profile = getattr(score, "profile", "") or "default"
    commit = _project_commit(target)
    vendored = sum(1 for asset in result.assets if asset.vendored)
    lines = [
        "## Паспорт прогона",
        "",
        f"- Сканер: pqreadiness {__version__}; профиль: {profile}.",
        f"- Проект: `{target_label(target)}`; версия: "
        f"{commit if commit else 'не git-репозиторий, содержимое файлов на момент скана'}.",
    ]
    manifest = result.manifest or {}
    if manifest:
        lines += [
            f"- Набор правил: rule pack {manifest.get('rule_pack', '?')}, "
            f"хеш правил `{manifest.get('rule_pack_hash', '')}`.",
            "- Конфигурация: хеш "
            f"`{manifest.get('config_hash', '')}` (профиль, исключения, "
            "подавления, база данных).",
            f"- Свежесть данных: {manifest.get('fresh_as_of') or 'не указана'}.",
        ]
    lines += [
        "- Что входит: исходники, конфигурации, манифесты зависимостей, TLS-проба живого "
        "эндпоинта, если она запускалась.",
        "- Тестовые файлы по умолчанию пропускаются (`--include-tests` включает их обратно), "
        "поэтому баги реализации в тестах в баллы не входят.",
        f"- Вендорный код (`vendor/`, `third_party/`) виден в списке активов ({vendored} шт.), "
        "но штраф за него не начисляется.",
        "- Единица учёта — строка файла с одним алгоритмом; одинаковые (поверхность, файл, "
        "строка, алгоритм) считаются один раз.",
        "- Повторы одного алгоритма в разных местах дают отдельные строки, а штраф за них "
        "затухает внутри одного компонента (папки), не по всему репозиторию.",
        "- Количество активов между прогонами меняется вместе с набором файлов и этими "
        "правилами: сравнение по числу активов без учета коммита и профиля не показывает "
        "динамику риска.",
        "- Достижимость: для C строится граф вызовов от внешнего ввода; для Go, Rust, "
        "Java/Kotlin/C#, JS/TS и Python — эвристика «вызов лежит в экспортируемой функции, "
        "и её параметры используются на строке вызова». Статус «неизвестна» значит, что "
        "доказать не удалось: это не доказательство недостижимости, и риск она не снижает.",
    ]
    if result.chunked_files:
        names = ", ".join(f"`{name}`" for name in result.chunked_files[:3])
        more = len(result.chunked_files) - 3
        if more > 0:
            names += f" и ещё {more}"
        lines.append(
            "- Крупные файлы (> 2 МБ) разобраны по фрагментам: "
            f"{len(result.chunked_files)} — {names}. Файл прочитан целиком, номер строки "
            "настоящий; импорты шапки передаются фрагментам как контекст.")
    lines.append("")
    return lines


def _bounty_scope_md(score: ScoreReport) -> list[str]:
    if getattr(score, "profile", "") != "bounty":
        return []
    return [
        "## Область bounty-оценки",
        "",
        "- В bounty score входят только баги реализации криптографии: неверный режим, "
        "фиксированный IV или nonce, отсутствие проверки точки или скаляра, "
        "непостоянное сравнение MAC, слабый RNG для ключа.",
        "- Не входят: постквантовая готовность и миграционный план, устаревшие алгоритмы "
        "без ошибки реализации, уязвимости зависимостей из CVE/OSV (своя ось баллов), "
        "вендорный и сгенерированный код, тесты.",
        "- Не входят языки и форматы, для которых у сканера нет правил: находка там не "
        "доказательство отсутствия проблемы.",
        "- Отсутствие находки в bounty-отчёте не означает, что эксплуатируемых багов нет: "
        "достижимость кода из внешнего ввода не проверяется.",
        "",
    ]


def _versions_md(versions) -> list[str]:
    if not versions:
        return []
    lines = [
        "## Версии зависимостей",
        "",
        "Здесь связь не по словам, а по продукту и версии: версия из манифеста попадает "
        "в диапазон, указанный в CVE или в записи OSV. Записи без явного диапазона не в счёт. "
        "Пакетные экосистемы (crates.io, PyPI, npm, Go и другие) сверяются по офлайн-срезу "
        "базы OSV, который поставляется вместе со сканером. Dev- и build-зависимости "
        "тоже проверяются и остаются в списке, но помечены: решает читатель, попадают они "
        "в поставку или нет.",
        "",
        "Совпадение по версии — это не подтверждённая уязвимость. Применимость CVE к проекту "
        "(достижимость уязвимого кода из внешнего ввода, включённость функции в сборку, "
        "наличие смягчающих настроек) остаётся неизвестной и помечена "
        "`применимость: неизвестна (unknown)`. Каталог CISA KEV говорит, что уязвимость "
        "эксплуатируют в реальных атаках; он повышает вес находки, но не заменяет оценку "
        "применимости. Дата публикации CVE — дата записи в базе, а не дата сканирования проекта.",
        "",
    ]
    for ctx in versions:
        git_only = bool(ctx.refs) and all(ref.kind == "git" for ref in ctx.refs)
        kev = f", из них {ctx.kev} в каталоге CISA KEV" if ctx.kev else ""
        if git_only:
            lines += [f"### {ctx.label}", "",
                      f"Манифест: `{ctx.where}`{_scope_note(getattr(ctx, 'scope', ''))}. "
                      f"Git-зависимость закреплена на коммите: версия форка с базой "
                      f"уязвимостей не сверяется. Крейтов из этого форка: {ctx.total}.", ""]
            lines += [f"- {ref.product}" for ref in ctx.refs]
            if ctx.total > len(ctx.refs):
                lines.append(f"- и ещё {ctx.total - len(ctx.refs)}")
            lines.append("")
            continue
        else:
            lines += [f"### {ctx.label}", "",
                      f"Манифест: `{ctx.where}`{_scope_note(getattr(ctx, 'scope', ''))}. "
                      f"Совпадений по версии: {ctx.total}{kev}.", ""]
        for ref in ctx.refs:
            bits = _ref_bits(ref)
            if ref.vendor:
                bits.append(ref.vendor)
            evidence = f" — {ref.description}" if ref.description else ""
            link = f" ({ref.url})" if ref.url else ""
            lines.append(f"- {' · '.join(bits)}{evidence}{link}")
        lines.append("")
    return lines


def _versions_html(versions) -> str:
    if not versions:
        return ""
    cards = []
    for ctx in versions:
        git_only = bool(ctx.refs) and all(ref.kind == "git" for ref in ctx.refs)
        kev = f", из них {ctx.kev} в каталоге CISA KEV" if ctx.kev else ""
        items = "".join(
            (f"<li><code>{html.escape(ref.product)}</code></li>" if ref.kind == "git" else
             f"<li><code>{html.escape(ref.id)}</code> "
             + ("· CVSS {0:g} ".format(ref.score) if ref.score else "")
             + (f"{html.escape(ref.description)} " if ref.description else "")
             + (f"<a href='{html.escape(ref.url)}'>{html.escape(ref.url)}</a>" if ref.url else "")
             + "</li>")
            for ref in ctx.refs
        )
        note = ("Git-зависимость закреплена на коммите: версия форка с базой уязвимостей "
                f"не сверяется. Крейтов из этого форка: {ctx.total}." if git_only
                else f"Совпадений по версии: {ctx.total}{kev}.")
        cards.append(
            f"<article><h3>{html.escape(ctx.label)}</h3>"
            f"<p class='note'>Манифест: <code>{html.escape(ctx.where)}</code>"
            f"{html.escape(_scope_note(getattr(ctx, 'scope', '')))}. "
            f"{note}</p>"
            f"<ul class='refs'>{items}</ul></article>"
        )
    return ("<h2>Версии зависимостей</h2>"
            "<p class='note'>Связь по продукту и версии: версия из манифеста попадает "
            "в диапазон, указанный в CVE или в записи OSV. Пакетные экосистемы сверяются "
            "по офлайн-срезу базы OSV, который поставляется вместе со сканером. "
            "Dev- и build-зависимости тоже проверяются и остаются в списке, но помечены. "
            "Совпадение по версии не подтверждает уязвимость: применимость CVE к проекту "
            "неизвестна (<code>unknown</code>), KEV повышает вес, но оценку не заменяет.</p>"
            + "".join(cards))


def _external_md(contexts) -> list[str]:
    if not contexts:
        return []
    lines = [
        "## Внешний контекст: банковский датасет",
        "",
        "Что известно банковскому сектору об этих слабостях. Записи связаны по ключевым словам "
        "алгоритма и классу CWE, а не по версии конкретной библиотеки: это фон, а не вердикт "
        "по вашему коду.",
        "",
    ]
    for ctx in contexts:
        kev = f", из них {ctx.kev} в каталоге CISA KEV" if ctx.kev else ""
        lines += [f"### {ctx.label}", "", f"{ctx.total} записей с этой темой{kev}.", ""]
        if len(ctx.places) > 1:
            lines += [f"Встречено в {len(ctx.places)} местах: "
                      + ", ".join(f"`{place}`" for place in ctx.places), ""]
        else:
            lines += [f"Место: `{ctx.where}`", ""]
        for ref in ctx.refs:
            bits = [f"`{ref.id}`"]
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
            tail = f" — {ref.title}" if ref.title else ""
            link = f" ({ref.url})" if ref.url else ""
            lines.append(f"- {' · '.join(bits)}{tail}{link}")
        lines.append("")
    return lines


def _external_html(contexts) -> str:
    topics, versions = _split_context(contexts)
    if not topics:
        return _versions_html(versions)
    cards = []
    for ctx in topics:
        kev = f", из них {ctx.kev} в каталоге CISA KEV" if ctx.kev else ""
        items = "".join(
            f"<li><code>{html.escape(ref.id)}</code> "
            + (f"{html.escape(KIND_RU.get(ref.kind, ref.kind))} " if ref.kind != "cve" else "")
            + (f"· CVSS {ref.score:g}" if ref.score else "")
            + (f" · {html.escape(ref.date)}" if ref.date else "")
            + (" · KEV" if ref.kev and ref.kind != "kev" else "")
            + (f" · {html.escape(ref.vendor)}" if ref.vendor else "")
            + (f" — {html.escape(ref.title)}" if ref.title else "")
            + (f" <a href='{html.escape(ref.url)}'>ссылка</a>" if ref.url else "")
            + "</li>"
            for ref in ctx.refs
        )
        if len(ctx.places) > 1:
            places = ("<p class='note'>Встречено в " + str(len(ctx.places)) + " местах: "
                      + ", ".join(f"<code>{html.escape(place)}</code>" for place in ctx.places) + "</p>")
        else:
            places = f"<p class='note'>Место: <code>{html.escape(ctx.where)}</code></p>"
        cards.append(
            f"<article><h3>{html.escape(ctx.label)}</h3>"
            f"<p class='note'>{ctx.total} записей с этой темой{html.escape(kev)}.</p>"
            + places +
            f"<ul class='refs'>{items}</ul></article>"
        )
    return ("<h2>Внешний контекст: банковский датасет</h2>"
            "<p class='meta'>Что известно банковскому сектору об этих слабостях. "
            "Записи связаны по ключевым словам алгоритма и классу CWE, а не по версии вашей "
            "библиотеки.</p>" + "".join(cards) + _versions_html(versions))


def _compliance_md(result: ScanResult, scope=None) -> list[str]:
    from .findings import problem_assets
    from .requirements import evaluate
    from .scope import VERDICT_RU

    assets, _ = problem_assets(result)
    hits = evaluate(assets, scope)
    if not hits:
        return []
    lines = [
        "## Соответствие требованиям",
        "",
        "Какие пункты стандартов затрагивают найденные места. Это указание на требование, "
        "а не вердикт о соответствии: решение принимает аудитор по вашей области охвата.",
        "",
    ]
    for requirement, found in hits:
        lines += [f"### {requirement.id} — {requirement.title}", "", f"«{requirement.quote}»", ""]
        lines += [requirement.summary, ""]
        for asset, verdict in found:
            where = f"`{asset.location}:{asset.line}`" if asset.line else f"`{asset.location}`"
            mark = f" — {VERDICT_RU[verdict.state]}"
            if verdict.reason:
                mark += f" ({verdict.reason})"
            lines.append(f"- {where} {asset.algorithm.label}{mark}")
        lines.append("")
        lines += [f"Источник: {requirement.source_url}", ""]
        lines += [f"Текст пункта: {requirement.text_url}", ""]
    return lines


def _compliance_html(result: ScanResult, scope=None) -> str:
    from .findings import problem_assets
    from .requirements import evaluate
    from .scope import VERDICT_RU

    assets, _ = problem_assets(result)
    hits = evaluate(assets, scope)
    if not hits:
        return ""
    cards = []
    for requirement, found in hits:
        places = "".join(
            f"<li><code>{html.escape(asset.location)}"
            + (f":{asset.line}" if asset.line else "")
            + f"</code> {html.escape(asset.algorithm.label)} — "
            f"{html.escape(VERDICT_RU[verdict.state])}"
            + (f" ({html.escape(verdict.reason)})" if verdict.reason else "")
            + "</li>"
            for asset, verdict in found
        )
        cards.append(
            f"<article><h3>{html.escape(requirement.id)} — {html.escape(requirement.title)}</h3>"
            f"<blockquote>{html.escape(requirement.quote)}</blockquote>"
            f"<p>{html.escape(requirement.summary)}</p>"
            f"<ul class='refs'>{places}</ul>"
            f"<p class='note'>Источник: <a href='{html.escape(requirement.source_url)}'>"
            f"{html.escape(requirement.source_url)}</a> · "
            f"<a href='{html.escape(requirement.text_url)}'>текст пункта</a></p></article>"
        )
    return ("<h2>Соответствие требованиям</h2>"
            "<p class='meta'>Какие пункты стандартов затрагивают найденные места. Это указание "
            "на требование, а не вердикт о соответствии.</p>" + "".join(cards))


def repo_origin(target: str) -> str | None:
    """Адрес репозитория для отчёта: по отчёту видно, что именно сканировали."""
    path = Path(target)
    if not path.is_dir():
        return None
    try:
        out = subprocess.run(["git", "-C", str(path), "config", "--get", "remote.origin.url"],
                             capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.SubprocessError):
        return None
    url = out.stdout.strip()
    if out.returncode != 0 or not url:
        return None
    if url.startswith("git@"):
        host, _, repo = url[4:].partition(":")
        url = f"https://{host}/{repo}"
    return url.removesuffix(".git")


SAFE_LABELS = {"AES-256", "AES-128", "ChaCha20", "SHA-256", "SHA-384", "SHA-512",
               "SHA-3", "BLAKE2", "ML-KEM", "ML-DSA", "SLH-DSA", "X25519", "Ed25519",
               "AES-GCM"}
# Цитаты-«сильные стороны»: фраза должна утверждать стойкость, а не касаться
# протокола. Слабые цитаты вроде SHA-384 «SHOULD be from the following»
# не проходят фильтр STRENGTH_RE.
STRENGTH_RE = re.compile(
    r"\b(secure|approved|recommended|resistant|infeasible|no practical|"
    r"conservative strategy|alternatives to the SHA-2|regarded as being secure)\b",
    re.IGNORECASE)
# Ложные «стойкости»: упоминание алгоритма в служебном контексте.
STRENGTH_REJECT = re.compile(
    r"\b(SHOULD|SHALL)\b|security considerations concerning", re.IGNORECASE)


def strengths_rows(result: ScanResult) -> list[tuple[str, object]]:
    """Современные алгоритмы из находок с цитатой первоисточника; по одному на алгоритм."""
    seen: dict[str, object] = {}
    order: list[str] = []
    for asset in result.assets:
        label = asset.algorithm.label
        base = label.split()[0]
        # «AES» без размера маппится на AES-256, для которого есть фраза о
        # стойкости; сам AES-цитата — служебная (про security considerations).
        if label == "AES":
            label = "AES-256"
        if base not in SAFE_LABELS and label not in SAFE_LABELS:
            continue
        if label in seen:
            continue
        citation = next(
            (c for c in citations_for_algorithm(label, limit=5)
             if STRENGTH_RE.search(c.quote) and not STRENGTH_REJECT.search(c.quote)),
            None,
        )
        if citation:
            seen[label] = citation
            order.append(label)
    return [(label, seen[label]) for label in order]


def to_markdown(result: ScanResult, score: ScoreReport, *, target: str,
                context: list | None = None, compliance: bool = False, scope=None,
                changes=None, timestamp: str | None = None, cards=None,
                sections=None) -> str:
    stamp = timestamps.human(timestamp)
    origin = repo_origin(target)
    bounty = getattr(score, "profile", "") == "bounty"
    title = ("Баги криптографии: bug-bounty" if bounty
             else "Отчёт о готовности к постквантовой миграции")
    lines = [
        (f"# {title} — {target_label(target)}" if bounty
         else f"# {title}: {target_label(target)}"),
        "",
        f"Дата: {stamp}. Инструмент: pqreadiness.",
        "",
    ]
    if origin:
        lines += [f"Источник: {origin}", ""]
    lines += [
        "## Сводка",
        "",
    ]
    lines += [f"- {line}" for line in _summary_lines(result, score)]
    if changes is not None:
        lines += [""] + _changes_md(changes)
    lines += ["", "## Что делать в первую очередь", ""]

    findings = bug_findings(result) if bounty else top_findings(result)
    if findings and bounty:
        lines += ["Баги реализации криптографии — то, за что платит bounty.", "",
                  "| Актив | Где | Риск | Почему это баг |", "|---|---|---|---|"]
        for asset in findings:
            where = f"{asset.location}:{asset.line}" if asset.line else asset.location
            lines.append(
                f"| {asset.algorithm.label} | {where} | {SEVERITY_RU.get(asset.algorithm.severity, asset.algorithm.severity)} "
                f"| {asset.algorithm.note or asset.algorithm.replacement} |"
            )
    elif findings:
        lines += ["| Актив | Где | Риск | Контекст | Замена |", "|---|---|---|---|---|"]
        for asset in findings:
            where = f"{asset.location}:{asset.line}" if asset.line else asset.location
            use = usage_context(asset)
            lines.append(
                f"| {asset.algorithm.label} | {where} | {SEVERITY_RU.get(asset.algorithm.severity, asset.algorithm.severity)} "
                f"| {CONTEXT_RU.get(use, use)} | {asset.algorithm.replacement} |"
            )
    elif bounty:
        lines.append("Багов реализации криптографии не найдено.")
    else:
        lines.append("Значимых находок нет.")
    if bounty:
        lines.append("")

    topics, versions = _split_context(context)
    threat = [] if bounty else _threat_model_md(result, score, versions)
    if threat:
        lines += ["", "## Модель угроз", ""] + threat

    strengths = strengths_rows(result)
    if strengths:
        lines += ["", "## Сильные стороны", "",
                  ("Современные алгоритмы, в которых нет багов реализации." if bounty
                   else "Современные алгоритмы, которые можно не трогать при миграции."), ""]
        for label, citation in strengths:
            lines.append(f"- **{label}** — «{citation.quote}» — {format_citation(citation)}")
        lines.append("")

    validation = _validation_md(result)
    if validation:
        lines += ["", "## Проверяющие тесты", ""] + validation

    if not bounty:
        lines += ["", "## План миграции", ""]
        waves = migration_steps(result.assets)
        if waves:
            for step in waves:
                lines += [f"### {step.title}", "", step.rationale, ""]
                lines += [f"- {action}" for action in step.actions]
                lines.append("")
        else:
            lines.append("Миграция не требуется по текущим найденным активам.")
        lines += ["", "Как проверить, что проблема устранена: после исправлений "
                  "перезапустите скан по тому же пути — `pqreadiness scan <путь> --out <каталог> "
                  "--pdf`; в CI ставьте гейт `--fail-on C --fail-on-new high`, чтобы сборка "
                  "падала при появлении новых находок уровня critical/high. Совпадение "
                  "находок до и после видно по стабильным ID в `scan.json`.", ""]

    lines += ["## Проблемные места", ""]
    groups, total_problems = merged_groups(result, keys=BUG_KEYS if bounty else None)
    if groups:
        lines.append("Показаны баги реализации: файл, строка, фрагмент кода и замена. "
                     "Дальше по убыванию риска." if bounty else
                     "Показаны находки с риском выше информационного: файл, строка, "
                     "фрагмент кода и замена. Дальше по убыванию риска.")
        lines.append("")
        for location, rows in groups:
            lines += [f"### {location}", ""]
            for asset, occurrences in rows:
                head = " · ".join(part for part in (
                    _surface(asset),
                    repeat_label(occurrences) or position_label(asset),
                    asset.algorithm.label,
                    SEVERITY_RU.get(asset.algorithm.severity, asset.algorithm.severity),
                ) if part)
                lines += [f"**{head}**", ""]
                reason = why_ru(asset)
                if reason:
                    lines += [f"Причина: {reason}", ""]
                if asset.algorithm.key in BUG_KEYS and asset.algorithm.note:
                    lines += [f"Почему это баг: {asset.algorithm.note}", ""]
                lines += [f"Замена: {replacement_ru(asset)}", ""]
                reach = reachability_ru(asset)
                if reach:
                    lines += [f"Достижимость: {reach}", ""]
                citation = citation_for(asset.algorithm.label)
                if citation and bounty and asset.algorithm.key in BUG_KEYS:
                    citation = None  # the corpus quote is about PQ readiness; the note names the audit
                if citation:
                    lines += [f"Первоисточник: «{citation.quote}» — {format_citation(citation)}", ""]
                evidence = snippet(asset)
                if evidence:
                    if is_code(asset):
                        lines += ["```", evidence, "```"]
                    else:
                        lines += [f"Наблюдение: {evidence}"]
                    lines.append("")
        if total_problems > PROBLEM_LIMIT:
            lines += [f"Показаны первые {PROBLEM_LIMIT} из {total_problems} находок; "
                      "полный перечень — в CBOM.", ""]
    else:
        lines += ["Проблемных мест выше информационного уровня не найдено.", ""]

    lines += ["## Полный список активов", ""]
    assets = sorted(result.assets, key=lambda a: (a.surface, a.location, a.line or 0))
    if assets:
        lines += ["| Поверхность | Расположение | Строка | Алгоритм | Риск |", "|---|---|---|---|---|"]
        for asset in assets:
            lines.append(
                f"| {_surface(asset)} | {asset.location} | "
                f"{asset.line or ''} | {asset.algorithm.label} | "
                f"{SEVERITY_RU.get(asset.algorithm.severity, asset.algorithm.severity)} |"
            )
    else:
        lines.append("Активы не найдены.")

    topics, versions = _split_context(context)
    lines += _external_md(topics)
    lines += _versions_md(versions)
    if compliance:
        lines += _compliance_md(result, scope)
    lines += _scope_md(result, score, target)
    lines += _passport_md(result, score, target)
    lines += _bounty_scope_md(score)

    lines += [
        "",
        "## Методика и ограничения",
        "",
        "- Оценка считается детерминированно по правилам реестра алгоритмов, без участия языковой модели.",
        ("- Ось отчёта — баги реализации криптографии: непроверенная подгруппа точки, "
         "неканонический скаляр, сравнение секрета непостоянное по времени, доверенный вход "
         "батч-проверки. Устаревшие алгоритмы и постквантовая устойчивость в эту оценку "
         "не входят: это отдельная шкала другого продукта."
         if bounty else
         "- Риск разделён на три измерения и не смешивается. «Криптографическая реализация (сегодня)» — "
         "слабые и устаревшие алгоритмы в собственном коде: MD5, SHA-1, DES, RC4, TLS 1.0; "
         "информационные находки с нулевым штрафом не считаются подтверждёнными проблемами. "
         "«Уязвимости зависимостей» — совпадения версий в манифестах с базой уязвимостей; штраф снижает "
         "«Риск сегодня», но не PQ-готовность. «PQ-готовность» — квантово-уязвимое, что пока работает "
         "штатно: RSA, ECDH, ECDSA, DH. «Риск сегодня» = реализация + зависимости."),
        "- Штраф за повторные находки одного алгоритма затухает (100%, 50%, 25%, дальше 10%), "
        "поэтому десять адресов с ECDH не стоят столько же, сколько десять разных дефектов.",
        *([] if bounty else [
            "- Буква может быть ниже балла: критичная находка ограничивает оценку буквой D, "
            "высокая — буквой B, критичный CVE в зависимости — тоже буквой D. Причина ограничения "
            "печатается под оценкой, чтобы D при 76 баллах не читалась как ошибка."]),
        "- Источники: статический анализ кода, конфигураций и живая TLS-проба эндпоинтов.",
        "- Не проверяются: ключевой материал, HSM, прошивки устройств, трафик внутри шифрованных каналов.",
        "- Отсутствие находки не доказывает отсутствие проблемы: правила покрывают известные API и шаблоны.",
        "- Код в каталогах vendor/ и third_party/ помечен как вендорный: он есть в инвентаре, "
        "но не снижает оценку — его чинят обновлением зависимости, а не правкой у себя.",
    ]
    if cards:
        from .reporting import cards_markdown

        lines += ["", cards_markdown(cards)]
    if sections:
        from .reporting import sections_markdown

        lines += ["", sections_markdown(sections)]
    if result.errors:
        lines += ["", "## Ошибки и пропуски", ""]
        lines += [f"- {error}" for error in result.errors]

    return "\n".join(lines) + "\n"


LANGUAGES = {
    ".c": "C", ".h": "C", ".cc": "C++", ".cpp": "C++", ".hpp": "C++",
    ".go": "Go", ".rs": "Rust", ".java": "Java", ".kt": "Kotlin", ".scala": "Scala",
    ".cs": "C#", ".py": "Python", ".js": "JavaScript", ".mjs": "JavaScript",
    ".ts": "TypeScript", ".tsx": "TypeScript", ".sol": "Solidity", ".rb": "Ruby",
    ".php": "PHP", ".swift": "Swift",
}


def _language_of(location: str) -> str:
    suffix = Path(location).suffix.lower()
    return LANGUAGES.get(suffix, "")


def _filter_bar(result: ScanResult) -> str:
    if not result.assets:
        return ""
    surfaces = sorted({_surface(asset) for asset in result.assets})
    languages = sorted({_language_of(asset.location) for asset in result.assets} - {""})
    severity = ["critical", "high", "medium", "low", "info"]
    surface_options = "".join(
        f"<option value='{html.escape(item)}'>{html.escape(item)}</option>"
        for item in surfaces)
    language_options = "".join(
        f"<option value='{html.escape(item)}'>{html.escape(item)}</option>"
        for item in languages)
    severity_options = "".join(
        f"<option value='{item}'>{html.escape(SEVERITY_RU.get(item, item))}</option>"
        for item in severity)
    return f"""<div class="filters" role="search" aria-label="Фильтр находок">
  <label for="f-q">Поиск<input id="f-q" type="search" placeholder="файл, алгоритм, PQ-…" autocomplete="off"></label>
  <label for="f-sev">Риск<select id="f-sev"><option value="">любой</option>{severity_options}</select></label>
  <label for="f-lang">Язык<select id="f-lang"><option value="">любой</option>{language_options}</select></label>
  <label for="f-surface">Поверхность<select id="f-surface"><option value="">любая</option>{surface_options}</select></label>
  <button type="button" id="f-reset">Сбросить</button>
  <span id="f-count" class="filters-count" aria-live="polite"></span>
</div>"""


FILTER_SCRIPT = """
document.documentElement.classList.add('js');
(function () {
  var table = document.getElementById('findings-table');
  if (!table) return;
  var rows = Array.prototype.slice.call(table.querySelectorAll('tbody tr[data-row]'));
  var q = document.getElementById('f-q'), sev = document.getElementById('f-sev'),
      lang = document.getElementById('f-lang'), surface = document.getElementById('f-surface'),
      count = document.getElementById('f-count'), reset = document.getElementById('f-reset');
  var empty = table.querySelector('tbody tr.no-match');
  function apply() {
    var text = (q.value || '').trim().toLowerCase(), shown = 0;
    rows.forEach(function (row) {
      var ok = (!text || row.getAttribute('data-search').indexOf(text) !== -1)
        && (!sev.value || row.getAttribute('data-sev') === sev.value)
        && (!lang.value || row.getAttribute('data-lang') === lang.value)
        && (!surface.value || row.getAttribute('data-surface') === surface.value);
      row.hidden = !ok;
      if (ok) shown += 1;
    });
    if (empty) empty.hidden = shown !== 0 || rows.length === 0;
    count.textContent = rows.length ? 'Показано ' + shown + ' из ' + rows.length : '';
  }
  [q, sev, lang, surface].forEach(function (el) { el.addEventListener('input', apply); });
  reset.addEventListener('click', function () {
    q.value = ''; sev.value = ''; lang.value = ''; surface.value = ''; apply(); q.focus();
  });
  document.addEventListener('keydown', function (event) {
    if (event.key === '/' && document.activeElement !== q) { event.preventDefault(); q.focus(); }
    if (event.key === 'Escape' && document.activeElement === q) { q.value = ''; apply(); }
  });
  apply();
})();
"""


def _asset_row(asset: CryptoAsset) -> str:
    where = f"{asset.location}:{asset.line}" if asset.line else asset.location
    return (
        "<tr data-row"
        f" data-surface='{html.escape(asset.surface)}'"
        f" data-lang='{html.escape(_language_of(asset.location))}'"
        f" data-sev='{html.escape(asset.algorithm.severity)}'"
        f" data-search='{html.escape((where + ' ' + asset.algorithm.label + ' ' + asset.algorithm.replacement).lower())}'>"
        f"<td data-label='Поверхность'>{html.escape(_surface(asset))}</td>"
        f"<td data-label='Где'><code>{html.escape(where)}</code></td>"
        f"<td data-label='Алгоритм'>{html.escape(asset.algorithm.label)}</td>"
        f"<td data-label='Риск' class='sev-{html.escape(asset.algorithm.severity)}'>"
        f"{html.escape(SEVERITY_RU.get(asset.algorithm.severity, asset.algorithm.severity))}</td>"
        f"<td data-label='Замена'>{html.escape(asset.algorithm.replacement)}</td>"
        "</tr>"
    )


def _place_card(asset: CryptoAsset, occurrences: list[int] | None = None,
                *, bounty: bool = False) -> str:
    head = " · ".join(part for part in (
        _surface(asset),
        repeat_label(occurrences or []) or position_label(asset),
        asset.algorithm.label,
        SEVERITY_RU.get(asset.algorithm.severity, asset.algorithm.severity),
    ) if part)
    parts = [f"<h4 class='sev-{html.escape(asset.algorithm.severity)}'>{html.escape(head)}</h4>"]
    reason = why_ru(asset)
    if reason:
        parts.append(f"<p>{html.escape(reason)}</p>")
    if asset.algorithm.key in BUG_KEYS and asset.algorithm.note:
        parts.append(f"<p class='note'>Почему это баг: {html.escape(asset.algorithm.note)}</p>")
    evidence = snippet(asset)
    if evidence:
        if is_code(asset):
            parts.append(f"<pre><code>{html.escape(evidence)}</code></pre>")
        else:
            parts.append(f"<p class='observation'>Наблюдение: {html.escape(evidence)}</p>")
    parts.append(f"<p class='replacement'>Замена: {html.escape(replacement_ru(asset))}</p>")
    reach = reachability_ru(asset)
    if reach:
        parts.append(f"<p class='note'>Достижимость: {html.escape(reach)}</p>")
    citation = citation_for(asset.algorithm.label)
    if citation and bounty and asset.algorithm.key in BUG_KEYS:
        citation = None
    if citation:
        label = html.escape(citation.label())
        if citation.url:
            label = f"<a href='{html.escape(citation.url)}'>{label}</a>"
        parts.append(f"<p class='source'>Первоисточник: «{html.escape(citation.quote)}» — {label}</p>")
    return "<div class='place'>" + "".join(parts) + "</div>"


def _places_html(result: ScanResult, keys: frozenset[str] | None = None) -> str:
    groups, total_problems = merged_groups(result, keys=keys)
    if not groups:
        return ("<p>Багов реализации криптографии не найдено.</p>" if keys is not None
                else "<p>Проблемных мест выше информационного уровня не найдено.</p>")
    cards = "".join(
        f"<article><h3><code>{html.escape(location)}</code></h3>"
        + "".join(_place_card(asset, occurrences, bounty=keys is not None)
                  for asset, occurrences in rows)
        + "</article>"
        for location, rows in groups
    )
    note = ""
    if total_problems > PROBLEM_LIMIT:
        note = (f"<p class='note'>Показаны первые {PROBLEM_LIMIT} из {total_problems} находок; "
                "полный перечень — в CBOM.</p>")
    return note + cards


def _md_block_html(title: str, lines: list[str]) -> str:
    items = "".join(
        f"<li>{html.escape(line[2:])}</li>" for line in lines if line.startswith("- "))
    return f'<h2>{html.escape(title)}</h2><ul class="refs">{items}</ul>' if items else ""


VALIDATION_RU = {
    "reproduced": "дефект воспроизведён",
    "not-reproduced": "дефект не воспроизведён",
    "reached": "криптографический вызов достигнут",
    "not-reached": "вызов не достигнут",
    "inconclusive": "неубедительно",
    "error": "ошибка исполнения",
    "timeout": "превышен лимит времени",
    "unsupported": "не исполняется для этого языка",
    "not-run": "только спланирован",
}

ADVISORY_RU = {
    "reproduced": "наблюдение без подтверждения (untrusted-worker): сработало; "
                  "не подтверждает дефект",
    "not-reproduced": "наблюдение без подтверждения (untrusted-worker): не сработало; "
                      "не доказывает безопасность",
    "reached": "наблюдение без подтверждения (untrusted-worker): криптографический "
               "вызов достигнут; не подтверждает достигаемость",
    "not-reached": "наблюдение без подтверждения (untrusted-worker): криптографический "
                   "вызов не достигнут; не доказывает недостижимость",
    "inconclusive": "наблюдение без подтверждения (untrusted-worker): недостаточно "
                    "данных; не подтверждает и не опровергает дефект",
    "insufficient": "наблюдение без подтверждения (untrusted-worker): недостаточно "
                    "данных; не подтверждает и не опровергает дефект",
}


def _record_untrusted(record: dict) -> bool:
    return (record.get("advisory") is True
            or record.get("observations_integrity") == "untrusted-worker"
            or record.get("observations_trusted") is False)


ADVISORY_UNKNOWN_RU = ("наблюдение без подтверждения (untrusted-worker): "
                       "результат не распознан; не подтверждает и не опровергает дефект")


def _validation_verdict(record: dict) -> str:
    outcome = record.get("outcome")
    if _record_untrusted(record):
        observed = record.get("observations_verdict")
        if observed is not None:
            if isinstance(observed, str) and observed in ADVISORY_RU:
                return ADVISORY_RU[observed]
            return ADVISORY_UNKNOWN_RU
        if isinstance(outcome, str) and outcome in ADVISORY_RU:
            return ADVISORY_RU[outcome]
        return ADVISORY_UNKNOWN_RU
    if not isinstance(outcome, str):
        return ""
    return VALIDATION_RU.get(outcome, outcome)


def _validation_trust_columns(record: dict) -> tuple[str, str, str]:
    return (
        str(record.get("observations_integrity", "—")),
        str(record.get("observations_trusted", "—")).lower()
        if isinstance(record.get("observations_trusted"), bool)
        else str(record.get("observations_trusted", "—")),
        str(record.get("advisory", "—")).lower()
        if isinstance(record.get("advisory"), bool)
        else str(record.get("advisory", "—")),
    )


def _validation_rows(result: ScanResult) -> list[tuple[CryptoAsset, dict]]:
    rows = []
    for asset in result.assets:
        for record in getattr(asset, "validation", ()) or ():
            if isinstance(record, dict):
                rows.append((asset, record))
    return rows


def _validation_md(result: ScanResult) -> list[str]:
    rows = _validation_rows(result)
    if not rows:
        return []
    summary = result.integration or {}
    advisory = sum(1 for _, record in rows if _record_untrusted(record))
    executed = sum(1 for _, record in rows
                   if not _record_untrusted(record)
                   and record.get("outcome") not in ("unsupported", "not-run", "inconclusive"))
    inconclusive = sum(1 for _, record in rows if record.get("outcome") == "inconclusive")
    lines = [
        ("Тесты §7.5 проверяют гипотезы §7.3 о взаимодействии компонентов: "
         "каждый запускается изолированно, без сети, с ограничениями по времени, "
         "памяти и процессору; аргументы функции синтезируются по именам параметров. "
         f"Спланировано {len(rows)}, выполнено {executed}"
         + (f", без исполнения {summary.get('unsupported', 0)}" if summary.get("unsupported") else "")
         + (f", неубедительно {inconclusive}" if inconclusive else "")
         + (f", наблюдений без подтверждения (untrusted-worker) {advisory}" if advisory else "")
         + "."),
        "",
        "| Тест | Где | Гипотеза | Итог | Статус | observations_integrity | "
        "observations_trusted | advisory |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for asset, record in rows:
        where = f"{record.get('file')}:{record.get('line')} ({record.get('function')})"
        integrity, trusted, adv = _validation_trust_columns(record)
        lines.append("| {} | `{}` | {} | {} | {} | {} | {} | {} |".format(
            record.get("id", ""), where, record.get("hypothesis", ""),
            _validation_verdict(record), record.get("status", ""),
            integrity, trusted, adv))
    lines += ["",
              "Ограничения: наблюдения выполненных динамических тестов сообщает процесс worker, "
              "разделённый с проверяемым кодом (observations_integrity=untrusted-worker, "
              "observations_trusted=false, advisory=true); исполнение без корректного "
              "payload описывается статусом исполнения и не считается наблюдением, поэтому "
              "наблюдения носят "
              "вспомогательный характер и не подтверждают дефект и не доказывают "
              "безопасность; ни «сработало», ни «не сработало» не меняет риск. "
              "Сравниваются два вызова с одинаковыми аргументами, поэтому повтор nonce "
              "наблюдаем, а свежесть — только для этой пары входов. "
              "Функция, которой нужен неподбираемый аргумент, даёт «ошибка исполнения», "
              "а не вывод о безопасности; такой тест переводит находку в ручную проверку. "
              "Статус назначает движок верификации §6, а не межмодульный анализ."]
    return lines


def _validation_html(result: ScanResult) -> str:
    rows = _validation_rows(result)
    if not rows:
        return ""
    items = "".join(
        "<tr><td data-label='Тест'><code>{}</code></td>"
        "<td data-label='Где'><code>{}:{}</code></td>"
        "<td data-label='Гипотеза'>{}</td>"
        "<td data-label='Итог'>{}</td><td data-label='Статус'>{}</td>"
        "<td data-label='observations_integrity'>{}</td>"
        "<td data-label='observations_trusted'>{}</td>"
        "<td data-label='advisory'>{}</td></tr>".format(
            html.escape(str(record.get("id", ""))), html.escape(str(record.get("file", ""))),
            html.escape(str(record.get("line", ""))), html.escape(record.get("hypothesis", "")),
            html.escape(_validation_verdict(record)),
            html.escape(str(record.get("status", ""))),
            html.escape(_validation_trust_columns(record)[0]),
            html.escape(_validation_trust_columns(record)[1]),
            html.escape(_validation_trust_columns(record)[2]))
        for _, record in rows)
    return ("<h2>Проверяющие тесты</h2>"
            "<p>Тесты §7.5 проверяют гипотезы §7.3: изолированное исполнение, без сети, "
            "с ограничениями времени, памяти и процессора; аргументы синтезируются по "
            f"именам параметров. Записано {len(rows)}. Наблюдения выполненных проб "
            "поступают из процесса worker, разделённого с проверяемым кодом "
            "(observations_integrity=untrusted-worker, observations_trusted=false, "
            "advisory=true); исполнение без корректного payload в их число не входит. "
            "Наблюдения вспомогательные и не подтверждают дефект и не доказывают безопасность.</p>"
            "<table class='validation'><thead><tr><th>Тест</th><th>Где</th><th>Гипотеза</th>"
            "<th>Итог</th><th>Статус</th><th>observations_integrity</th>"
            "<th>observations_trusted</th><th>advisory</th></tr></thead>"
            f"<tbody>{items}</tbody></table>")


def _threat_model_md(result: ScanResult, score: ScoreReport, versions) -> list[str]:
    assets = result.assets
    surfaces = sorted({_surface(asset) for asset in assets})
    qv = sum(1 for asset in assets if asset.algorithm.quantum_vulnerable)
    bugs = sum(1 for asset in assets
               if asset.algorithm.key in BUG_KEYS and asset.algorithm.severity != "info")
    dep_hits = sum(ctx.total for ctx in versions)
    lines = [
        "- Защищаемые активы: криптографические материалы, видимые статическому анализу, — "
        f"{len(assets)} актив(ов) на поверхностях: "
        f"{', '.join(surfaces) if surfaces else 'не найдено'} (код, конфигурации, TLS-пробы эндпоинтов).",
        "- Нарушитель не персонифицирован; рассматриваются три класса возможностей: пассивный "
        "перехват записанного трафика, подделка подписи или MAC через баг реализации, "
        "внедрение уязвимой зависимости в цепочке поставки.",
    ]
    if qv:
        lines.append(
            f"- «Собери сейчас, расшифруй потом» (HNDL): {qv} квантово-уязвимых актив(ов) — "
            "трафик, записанный сегодня, может быть расшифрован после появления квантового компьютера.")
    else:
        lines.append("- HNDL: квантово-уязвимых активов в найденном инвентаре нет.")
    if bugs:
        lines.append(
            f"- Подделка данных: {bugs} баг(ов) реализации криптографии — на уязвимом пути возможны "
            "обход проверки подписи или MAC и утечка секрета.")
    if dep_hits:
        lines.append(
            f"- Цепочка поставки: {dep_hits} запис(ей) об уязвимых версиях зависимостей — "
            "эксплуатируется обновлением пакета, без правки своего кода.")
    lines += [
        "- Ограничения: вне области анализа остаются ключевой материал, HSM, прошивки и содержимое шифрованных "
        "каналов; отсутствие находки не доказывает отсутствие проблемы.",
        "- Это структурное описание угроз по данным сканирования, а не полноценный аудит "
        "безопасности системы.",
    ]
    return lines


def _threat_model_html(result: ScanResult, score: ScoreReport, versions) -> str:
    return _md_block_html("Модель угроз", _threat_model_md(result, score, versions))


def _scope_html(result: ScanResult, score: ScoreReport, target: str) -> str:
    return _md_block_html("Охват и свежесть", _scope_md(result, score, target))


def _passport_html(result: ScanResult, score: ScoreReport, target: str) -> str:
    return _md_block_html("Паспорт прогона", _passport_md(result, score, target))


def _bounty_scope_html(score: ScoreReport) -> str:
    return _md_block_html("Область bounty-оценки", _bounty_scope_md(score))


def _cards_html(cards) -> str:
    if not cards:
        return ""
    from .reporting import cards_html

    return cards_html(cards)


def _sections_html(sections) -> str:
    if not sections:
        return ""
    from .reporting import sections_html

    return sections_html(sections)


def to_html(result: ScanResult, score: ScoreReport, *, target: str,
            context: list | None = None, compliance: bool = False, scope=None,
            changes=None, timestamp: str | None = None, cards=None,
            sections=None) -> str:
    stamp = timestamps.human(timestamp)
    bounty = getattr(score, "profile", "") == "bounty"
    origin = repo_origin(target)
    origin_html = (f' · <a href="{html.escape(origin)}">{html.escape(origin)}</a>'
                   if origin else "")
    summary = "".join(f"<li>{html.escape(line)}</li>" for line in _summary_lines(result, score))
    page_title = ("Баги криптографии: bug-bounty" if score.bug_grade
                  else "Готовность к постквантовой миграции")
    zk_html = ""
    if getattr(score, "profile", "enterprise") == "web3" and score.zk_curve_count:
        zk_html = ('<div class="grade pq"><span class="grade-label">PQ для ZK</span>'
                   f'{html.escape(score.zk_pq_grade)}</div>')
    elif score.migration_score is not None and \
            score.migration_swap + score.migration_redesign:
        zk_html = ('<div class="grade pq"><span class="grade-label">Миграция</span>'
                   f'{int(round(score.migration_score))}%</div>')
    changes_html = _changes_html(changes) if changes is not None else ""
    if bounty:
        tiles_html = ('<div class="grade"><span class="grade-label">Баги криптографии</span>'
                      f'{html.escape(score.bug_grade)}</div>')
    else:
        tiles_html = ('<div class="grade"><span class="grade-label">Риск сегодня</span>'
                      f'{html.escape(score.grade)}</div>'
                      '<div class="grade pq"><span class="grade-label">PQ-готовность</span>'
                      f'{html.escape(score.pq_grade)}</div>'
                      f'{zk_html}')
    rows = "".join(_asset_row(asset) for asset in sorted(result.assets, key=lambda a: (a.surface, a.location, a.line or 0)))
    if getattr(score, "profile", "") == "bounty":
        bug_rows = []
        for asset in bug_findings(result):
            where = f"{asset.location}:{asset.line}" if asset.line else asset.location
            severity = html.escape(asset.algorithm.severity)
            bug_rows.append(
                "<tr data-row"
                f" data-surface='{html.escape(asset.surface)}'"
                f" data-lang='{html.escape(_language_of(asset.location))}'"
                f" data-sev='{severity}'"
                f" data-search='{html.escape((where + ' ' + asset.algorithm.label).lower())}'>"
                f"<td data-label='Алгоритм'>{html.escape(asset.algorithm.label)}</td>"
                f"<td data-label='Где'><code>{html.escape(where)}</code></td>"
                f"<td data-label='Риск' class='sev-{severity}'>"
                f"{html.escape(SEVERITY_RU.get(asset.algorithm.severity, asset.algorithm.severity))}</td>"
                f"<td data-label='Почему это баг'>"
                f"{html.escape(asset.algorithm.note or asset.algorithm.replacement)}</td>"
                "</tr>"
            )
        body = "".join(bug_rows) or "<tr><td colspan='4'>Багов реализации криптографии не найдено.</td></tr>"
        first_note = "<p class='meta'>Баги реализации криптографии — то, за что платит bounty.</p>"
        first_html = ("<table id='findings-table'><thead><tr><th>Алгоритм</th><th>Где</th><th>Риск</th>"
                      f"<th>Почему это баг</th></tr></thead><tbody>{body}"
                      "<tr class='no-match' hidden><td colspan='4'>Ничего не найдено: ослабьте фильтр "
                      "или сбросьте его кнопкой.</td></tr></tbody></table>")
    else:
        empty = '<tr><td colspan="5">Активы не найдены.</td></tr>'
        first_note = ""
        first_html = ("<table id='findings-table'><thead><tr><th>Поверхность</th><th>Где</th>"
                      "<th>Алгоритм</th><th>Риск</th><th>Замена</th></tr></thead>"
                      f"<tbody>{rows or empty}"
                      "<tr class='no-match' hidden><td colspan='5'>Ничего не найдено: ослабьте "
                      "фильтр или сбросьте его кнопкой.</td></tr></tbody></table>")
    strengths_html = ""
    if strengths_rows(result):
        def _item(pair):
            label, citation = pair
            cite_label = html.escape(citation.label())
            if citation.url:
                cite_label = f"<a href='{html.escape(citation.url)}'>{cite_label}</a>"
            return (f"<li><strong>{html.escape(label)}</strong> — "
                    f"«{html.escape(citation.quote)}» — {cite_label}</li>")
        items = "".join(_item(pair) for pair in strengths_rows(result))
        strengths_note = ("Современные алгоритмы, в которых нет багов реализации."
                          if bounty else
                          "Современные алгоритмы, которые можно не трогать при миграции.")
        strengths_html = (
            "<h2>Сильные стороны</h2>"
            f"<p class='meta'>{strengths_note}</p>"
            f"<ul class='refs'>{items}</ul>"
        )
    threat_html = "" if getattr(score, "profile", "") == "bounty" else _threat_model_html(result, score, _split_context(context)[1])
    waves_html = "".join(
        f"<section><h3>{html.escape(step.title)}</h3><p>{html.escape(step.rationale)}</p><ul>"
        + "".join(f"<li>{html.escape(action)}</li>" for action in step.actions)
        + "</ul></section>"
        for step in migration_steps(result.assets)
    )
    migration_html = "" if bounty else (
        "<h2>План миграции</h2>"
        + (waves_html or "<p>Миграция не требуется по текущим найденным активам.</p>")
        + "<p class='meta'>Как проверить, что проблема устранена: после исправлений "
        "перезапустите скан по тому же пути — <code>pqreadiness scan &lt;путь&gt; "
        "--out &lt;каталог&gt; --pdf</code>; в CI ставьте гейт "
        "<code>--fail-on C --fail-on-new high</code>, чтобы сборка падала при появлении "
        "новых находок уровня critical/high. Совпадение находок до и после видно по "
        "стабильным ID в <code>scan.json</code>.</p>"
    )
    return f"""<!doctype html>
<html lang="ru"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(page_title)}: {html.escape(target_label(target))}</title>
<style>
:root {{ color-scheme: light dark; --fg:#16181d; --muted:#5b6472; --line:#d8dde5; --bg:#fff; --accent:#0b5cff;
  --sev-critical:#c1121f; --sev-high:#a83a00; --sev-medium:#8a6508; }}
@media (prefers-color-scheme: dark) {{ :root {{ --fg:#e8ecf3; --muted:#9aa4b2; --line:#2a303a; --bg:#12151a; --accent:#7aa2ff;
  --sev-critical:#ff8f96; --sev-high:#ffa94d; --sev-medium:#e8c05a; }} }}
body {{ margin:0 auto; max-width:960px; padding:40px 20px 64px; background:var(--bg); color:var(--fg);
  font:16px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; }}
h1 {{ font-size:26px; line-height:1.22; margin:0 0 4px; }} h2 {{ font-size:19px; margin:36px 0 12px; }}
h3 {{ font-size:16px; margin:20px 0 6px; }}
.meta {{ color:var(--muted); font-size:14px; margin-bottom:24px; }}
.grade {{ display:inline-block; font-weight:700; font-size:44px; line-height:1; padding:10px 18px;
  border:2px solid var(--accent); border-radius:12px; margin:8px 16px 8px 0; }}
.grade.pq {{ border-style:dashed; }}
.grade-label {{ display:block; font-size:12px; font-weight:600; letter-spacing:.02em; color:var(--muted);
  margin-bottom:8px; }}
.panel {{ display:flex; align-items:center; gap:8px; flex-wrap:wrap; }}
.scores {{ display:flex; gap:12px; flex-wrap:wrap; }}
ul {{ padding-left:20px; }} li {{ margin:4px 0; }}
table {{ width:100%; border-collapse:collapse; font-size:14px; margin-top:8px; display:block; overflow-x:auto; }}
th,td {{ text-align:left; vertical-align:top; padding:8px 10px; border-bottom:1px solid var(--line); white-space:nowrap; }}
th:last-child,td:last-child {{ white-space:normal; overflow-wrap:anywhere; }}
table.validation th:nth-child(3),table.validation td:nth-child(3) {{ white-space:normal; overflow-wrap:anywhere; }}
table.validation th:last-child,table.validation td:last-child {{ white-space:nowrap; }}
th {{ color:var(--muted); font-weight:600; }}
code {{ font:13px/1.4 ui-monospace,SFMono-Regular,Menlo,monospace; overflow-wrap:anywhere; }}
li {{ overflow-wrap:anywhere; }}
.sev-critical {{ color:var(--sev-critical); font-weight:600; }} .sev-high {{ color:var(--sev-high); font-weight:600; }}
.sev-medium {{ color:var(--sev-medium); }} .sev-low {{ color:var(--muted); }}
article {{ border-left:3px solid var(--line); padding:2px 0 2px 16px; margin:18px 0; }}
article h3 {{ margin:0 0 8px; overflow-wrap:anywhere; }}
article h3 code {{ font-size:15px; word-break:break-all; }}
.vulnerability-cards {{ overflow-wrap:anywhere; }}
.vulnerability-cards article {{ min-width:0; max-width:100%; }}
.vuln-card dl {{ margin:0; }}
.vuln-card dt {{ font-size:13px; color:var(--muted); font-weight:600; margin-top:8px; }}
.vuln-card dd {{ margin:2px 0 0; min-width:0; max-width:100%; overflow-wrap:anywhere; word-break:break-word; }}
.place {{ margin:12px 0 16px; }} .place h4 {{ margin:0 0 4px; font-size:14px; }}
.place p {{ margin:4px 0; font-size:14px; }}
pre {{ margin:6px 0; padding:10px 12px; background:rgba(127,127,127,.10); border-radius:6px;
  overflow-x:auto; }}
pre code {{ font-size:12.5px; white-space:pre; }}
.observation {{ color:var(--muted); }} .replacement {{ color:var(--muted); }}
.source {{ color:var(--muted); font-size:13px; overflow-wrap:anywhere; }}
.source a {{ overflow-wrap:anywhere; }}
ul.refs {{ margin:6px 0; padding-left:20px; font-size:14px; overflow-wrap:anywhere; }}
ul.refs li {{ margin:4px 0; }}
ul.refs a {{ overflow-wrap:anywhere; }}
blockquote {{ margin:8px 0; padding-left:14px; border-left:3px solid var(--line);
  color:var(--muted); font-size:14px; }}
.note {{ color:var(--muted); font-size:14px; }}
.filters {{ display:none; gap:12px; flex-wrap:wrap; align-items:end; margin:12px 0 4px;
  padding:12px 14px; border:1px solid var(--line); border-radius:10px; }}
.js .filters {{ display:flex; }}
.filters label {{ display:flex; flex-direction:column; gap:4px; font-size:13px; color:var(--muted);
  font-weight:600; }}
.filters input, .filters select, .filters button {{ font:inherit; font-size:14px; font-weight:400;
  color:var(--fg); background:var(--bg); border:1px solid var(--line); border-radius:8px;
  padding:10px 12px; min-height:44px; }}
.filters input[type=search] {{ min-width:220px; }}
.filters button {{ cursor:pointer; }}
.filters button:hover {{ border-color:var(--accent); }}
.filters input:focus-visible, .filters select:focus-visible, .filters button:focus-visible {{
  outline:2px solid var(--accent); outline-offset:2px; }}
.filters-count {{ color:var(--muted); font-size:13px; margin-left:auto; align-self:center; }}
tr.no-match td {{ color:var(--muted); }}
@media (max-width: 700px) {{
  .filters label, .filters input, .filters select {{ width:100%; }}
  .filters input[type=search] {{ min-width:0; }}
}}
footer {{ margin-top:40px; color:var(--muted); font-size:13px; }}
@media (max-width: 700px) {{
  body {{ padding:24px 16px 48px; }}
  table {{ display:block; overflow:visible; }}
  table thead {{ display:none; }}
  table, tbody, tr, td {{ display:block; width:auto; }}
  tr {{ border-bottom:1px solid var(--line); padding:10px 0; }}
  td {{ border:0; padding:2px 0; white-space:normal; display:flex; gap:10px; }}
  td::before {{ content:attr(data-label); color:var(--muted); min-width:96px; font-size:13px; flex:0 0 auto; }}
  td code {{ word-break:break-all; }}
  .grade {{ font-size:36px; padding:10px 16px; }}
}}
</style></head><body>
<h1>{html.escape(page_title)}</h1>
<div class="meta">{html.escape(target_label(target))}{origin_html} · {stamp}</div>
<div class="panel"><div class="scores">
{tiles_html}</div><ul>{summary}</ul></div>
{changes_html}
<h2>Что делать в первую очередь</h2>
{first_note}
{_filter_bar(result)}
{first_html}
{_cards_html(cards)}
{_sections_html(sections)}
<h2>Проблемные места</h2>
<p class="meta">{"Баги реализации: файл, строка, фрагмент кода и замена." if bounty else "Файл, строка, фрагмент кода и замена — по убыванию риска."}</p>
{_places_html(result, BUG_KEYS if bounty else None)}
{_external_html(context)}
{_compliance_html(result, scope) if compliance else ''}
{strengths_html}
{_validation_html(result)}
{threat_html}
{migration_html}
{_scope_html(result, score, target)}
{_passport_html(result, score, target)}
{_bounty_scope_html(score)}
<footer>Отчёт сформирован pqreadiness. Оценка детерминированная; отсутствие находки не доказывает отсутствие проблемы.</footer>
<script>{FILTER_SCRIPT}</script>
</body></html>
"""
