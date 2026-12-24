"""Reporting V2: vulnerability cards and the client report structure (§11).

Every finding is presented as a card with the §11.3 fields, and the client
report carries the §11.2 sections.  The four §11.3 presentation classes are
kept strictly apart: only verification-engine evidence can make a card
``confirmed``; an unverified defect is ``probable``; an LLM hypothesis stays
``ai_hypothesis``; an inventory item is an ordinary ``recommendation``.
"""
from __future__ import annotations

from typing import Any, Iterable, Mapping

from . import finding as finding_model
from . import redact, verify

SCHEMA = "pqreadiness-reporting/2"

CARD_FIELDS = (
    "id",
    "title",
    "severity",
    "verification_status",
    "status_class",
    "confidence",
    "affected_component",
    "location",
    "description",
    "technical_explanation",
    "why_security_issue",
    "attack_preconditions",
    "potential_impact",
    "evidence",
    "related_locations",
    "remediation",
    "validation_steps",
    "references",
)

STATUS_CLASSES = ("confirmed", "probable", "ai_hypothesis", "recommendation")

STATUS_CLASS_RU = {
    "confirmed": "Подтверждённый дефект",
    "probable": "Вероятный дефект",
    "ai_hypothesis": "Гипотеза AI",
    "recommendation": "Криптографическая рекомендация",
}

STATUS_CLASS_COLOR = {
    "confirmed": "#b3261e",
    "probable": "#b26a00",
    "ai_hypothesis": "#5b4bb7",
    "recommendation": "#2f6f4f",
}

SECTION_TITLES = (
    ("executive_summary", "Краткое резюме"),
    ("scope", "Область анализа"),
    ("methodology", "Методика"),
    ("limitations", "Ограничения анализа"),
    ("confirmed_vulnerabilities", "Подтверждённые дефекты"),
    ("probable_vulnerabilities", "Вероятные дефекты"),
    ("ai_hypotheses", "Выявленные гипотезы AI"),
    ("manual_review", "Требует ручной проверки"),
    ("attack_paths", "Пути атаки"),
    ("exploitability", "Анализ эксплуатируемости"),
    ("remediation_plan", "План устранения"),
    ("validation_recommendations", "Рекомендации по проверке"),
    ("technical_references", "Технические источники"),
    ("appendix", "Приложение: криптографический профиль"),
)

_LLM_MARKERS = ("hypothesis", "llm", "ai-discovery")

_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _card_order(card: Mapping[str, Any]) -> tuple[int, str]:
    rank = _SEVERITY_ORDER.get(str(card.get("severity") or "").strip().lower(), 5)
    return (rank, str(card.get("id") or ""))


def _text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (list, tuple)):
        return "; ".join(_text(item) for item in value if _text(item))
    return redact.mask_secrets(str(value).strip())


def _status_class(record: Mapping[str, Any], *, hypothesis: bool = False) -> str:
    if hypothesis:
        return "ai_hypothesis"
    status = str(record.get("verification_status") or "").strip().lower()
    untrusted = (record.get("advisory") is True
                 or record.get("observations_integrity") == "untrusted-worker"
                 or record.get("observations_trusted") is False)
    if status == verify.CONFIRMED and untrusted:
        return "probable"
    if status == verify.CONFIRMED:
        return "confirmed"
    if status in (verify.PROBABLE, verify.UNDER_ANALYSIS, verify.MANUAL):
        return "probable"
    category = str(record.get("category") or "").strip().lower()
    detection = str(record.get("detection_method") or "").strip().lower()
    if any(marker in detection for marker in _LLM_MARKERS):
        return "ai_hypothesis"
    if category in ("implementation_bug", "vulnerability", "defect"):
        return "probable"
    return "recommendation"


def _location_text(record: Mapping[str, Any]) -> str:
    path = str(record.get("file") or "").strip()
    start = record.get("line_start")
    end = record.get("line_end")
    if not path:
        locations = record.get("affected_locations") or ()
        if locations and isinstance(locations[0], Mapping):
            path = str(locations[0].get("file") or "")
            start = locations[0].get("line") or locations[0].get("line_start")
    if path and start:
        if end and end != start:
            return f"{path}:{start}-{end}"
        return f"{path}:{start}"
    return path


def _related(record: Mapping[str, Any]) -> list[str]:
    items = []
    for item in record.get("related_locations") or record.get("affected_locations") or ():
        if isinstance(item, Mapping):
            path = str(item.get("file") or "")
            line = item.get("line_start") or item.get("line")
            items.append(f"{path}:{line}" if path and line else path)
        elif item:
            items.append(_text(item))
    data_flow = record.get("data_flow")
    if isinstance(data_flow, Mapping):
        for path in data_flow.get("paths") or ():
            if isinstance(path, Mapping):
                sink = path.get("sink") or {}
                if isinstance(sink, Mapping) and sink.get("file"):
                    sink_text = f"{sink.get('file')}:{sink.get('line')}"
                    if sink_text not in items:
                        items.append(sink_text)
    return [redact.mask_secrets(item) for item in items if item]


def _evidence(record: Mapping[str, Any], verification: Mapping[str, Any] | None) -> list[str]:
    lines: list[str] = []
    raw_evidence = record.get("evidence")
    if isinstance(raw_evidence, (list, tuple)):
        for item in raw_evidence:
            if isinstance(item, Mapping) and (item.get("snippet") or item.get("detail")):
                where = f"{item.get('file')}:{item.get('line')}"
                lines.append(f"{where}: {_text(item.get('snippet') or item.get('detail'))}")
            elif item:
                lines.append(_text(item))
    else:
        snippet = _text(raw_evidence)
        if snippet:
            lines.append(snippet)
    for location in record.get("related_locations") or ():
        if isinstance(location, Mapping) and location.get("snippet"):
            lines.append(f"{location.get('file')}:{location.get('line')}: "
                         f"{_text(location['snippet'])}")
    for item in record.get("tests") or ():
        if isinstance(item, Mapping):
            detail = _text(item.get("detail"))
            outcome = _text(item.get("outcome"))
            method = _text(item.get("method"))
            if method or outcome:
                line = f"{method}: {outcome}" + (f" — {detail}" if detail else "")
                if item.get("advisory") is True or item.get("observations_trusted") is False \
                        or item.get("observations_integrity") == "untrusted-worker":
                    line += " (advisory, untrusted-worker)"
                lines.append(line)
    if verification:
        for item in verification.get("records") or ():
            if isinstance(item, Mapping):
                detail = _text(item.get("detail"))
                outcome = _text(item.get("outcome"))
                method = _text(item.get("method"))
                text = f"{method}: {outcome}" + (f" — {detail}" if detail else "")
                if item.get("advisory") is True or item.get("observations_trusted") is False \
                        or item.get("observations_integrity") == "untrusted-worker":
                    text += " (advisory, untrusted-worker)"
                if text not in lines:
                    lines.append(text)
    return lines


def _card(record: Mapping[str, Any], *, hypothesis: bool = False,
          verification: Mapping[str, Any] | None = None,
          risk: Mapping[str, Any] | None = None) -> dict[str, Any]:
    data = dict(record)
    if verification and verification.get("status"):
        data["verification_status"] = verification["status"]
    if verification and verification.get("finding"):
        for key, value in dict(verification["finding"]).items():
            data.setdefault(key, value)
        data["verification_status"] = verification.get("status") or data.get("verification_status")
    status_class = _status_class(data, hypothesis=hypothesis)
    preconditions = data.get("attack_preconditions") or []
    if not preconditions and risk:
        preconditions = [item.get("name") for item in risk.get("factors") or ()
                         if isinstance(item, Mapping) and item.get("name") == "preconditions"]
    remediation = _text(data.get("remediation"))
    validation = _text(data.get("validation"))
    if not validation:
        validation = ("Повторить проверку в изолированном harness и приложить результат "
                      "подтверждающего теста.")
    references = []
    for item in data.get("references") or ():
        if isinstance(item, Mapping):
            label = _text(item.get("title") or item.get("id") or item.get("url"))
            url = _text(item.get("url"))
            references.append(f"{label} — {url}" if label and url else (url or label))
        elif item:
            references.append(_text(item))
    card = {
        "id": _text(data.get("id")),
        "title": _text(data.get("title")),
        "severity": _text(data.get("severity") or "info"),
        "verification_status": _text(data.get("verification_status") or "not-verified"),
        "status_class": status_class,
        "confidence": _text(data.get("confidence") or "unknown"),
        "affected_component": _text(
            data.get("affected_component") or data.get("algorithm")
            or data.get("surface") or data.get("dependency")),
        "location": _location_text(data),
        "description": _text(data.get("description") or data.get("title")),
        "technical_explanation": _text(
            data.get("technical_explanation") or data.get("impact")
            or data.get("rationale") or data.get("description")),
        "why_security_issue": _text(
            data.get("why_security_issue") or data.get("impact")
            or data.get("technical_explanation")),
        "attack_preconditions": [_text(item) for item in preconditions if _text(item)],
        "potential_impact": _text(
            data.get("potential_impact") or data.get("impact")
            or data.get("description")),
        "evidence": _evidence(data, verification),
        "related_locations": _related(data),
        "remediation": remediation,
        "validation_steps": validation,
        "references": references,
    }
    for field in CARD_FIELDS:  # every §11.3 field is always present
        card.setdefault(field, "" if field not in ("attack_preconditions", "evidence",
                                                  "related_locations", "references") else [])
    return card


def _asset_records(result) -> list[dict[str, Any]]:
    records = []
    seen = set()
    source = getattr(result, "findings", None)
    if source is not None:
        for item in source:
            try:
                record = item.to_dict() if hasattr(item, "to_dict") else dict(item)
            except Exception:
                continue
            if record.get("id") and record["id"] not in seen:
                seen.add(record["id"])
                records.append(record)
        return records
    for asset in getattr(result, "assets", ()) or ():
        try:
            record = finding_model.from_crypto_asset(asset).to_dict()
        except Exception:
            continue
        if record["id"] in seen:
            continue
        seen.add(record["id"])
        records.append(record)
    return records


def _dependency_record(item: Any) -> dict[str, Any]:
    from .canonical import finding_id_for_dependency

    if isinstance(item, Mapping):
        data = dict(item)
        if not data.get("id"):
            advisory = data.get("advisory") or data.get("ref_id") or ""
            data["id"] = (f"{data.get('dependency', '')}@{data.get('version', '')}:{advisory}"
                          if advisory else data.get("dependency", ""))
    else:
        data = {
            # One card per advisory: the package name alone collapsed every advisory of
            # a package into its first card.  The id is the same one scan.json uses.
            "id": finding_id_for_dependency(item),
            "dependency": getattr(item, "dependency", ""),
            "version": getattr(item, "version", ""),
            "ecosystem": getattr(item, "ecosystem", ""),
            "advisory": getattr(item, "ref_id", "") or getattr(item, "advisory", ""),
            "severity": getattr(item, "severity", "info"),
            "fixed": getattr(item, "fixed", ""),
            "description": getattr(item, "description", "") or getattr(item, "title", ""),
            "location": getattr(item, "location", ""),
            "line": getattr(item, "line", None),
            "url": getattr(item, "url", ""),
        }
    name = data.get("dependency") or data.get("package") or ""
    version = data.get("version") or ""
    advisory = data.get("advisory") or data.get("ref_id") or ""
    data.setdefault("title", f"{name} {version}".strip() + (f" ({advisory})" if advisory else ""))
    data.setdefault("algorithm", "dependency")
    data.setdefault("surface", "dependency")
    data.setdefault("description", data.get("title", ""))
    data.setdefault("impact", "Уязвимая зависимость с известной рекомендацией к обновлению.")
    data.setdefault("remediation", f"Обновить {name} до исправленной версии"
                    + (f" {data.get('fixed')}" if data.get("fixed") else "") + ".")
    data.setdefault("references", [data["url"]] if data.get("url") else [])
    data["file"] = data.get("location") or data.get("file") or ""
    data.setdefault("line_start", data.get("line"))
    return data


def _finding_dict(item: Any) -> dict[str, Any]:
    if hasattr(item, "to_dict"):
        return item.to_dict()
    return dict(item)


def build_cards(result, *, dependency_findings: Iterable[Any] = (),
                findings: Iterable[Any] = (),
                hypotheses: Iterable[Mapping[str, Any]] = (),
                verification: Mapping[str, Any] | None = None,
                risk: Mapping[str, Any] | None = None) -> list[dict[str, Any]]:
    """Build the §11.3 vulnerability cards from the scan and optional analyses.

    ``verification`` is the output of the Verification Engine (``hypotheses``
    list keyed by ``hypothesis_id``); ``risk`` is ``risk.assess_all`` output.
    Nothing here trusts a claim of confirmation that the engine did not issue.
    """
    engine = {str(item.get("hypothesis_id") or ""): item
              for item in (verification or {}).get("hypotheses") or ()
              if isinstance(item, Mapping)}
    risk_by_id: dict[str, dict[str, Any]] = {}

    def _index_risk(payload: Mapping[str, Any] | None) -> None:
        for item in (payload or {}).get("assessments") or ():
            if isinstance(item, Mapping):
                fid = str(item.get("finding_id") or item.get("id") or "")
                if fid:
                    risk_by_id[fid] = dict(item)

    _index_risk(risk)
    cards: list[dict[str, Any]] = []
    seen: set[str] = set()

    def _add(card: dict[str, Any]) -> None:
        key = card.get("id") or f"card-{len(cards) + 1}"
        if key in seen:
            return
        seen.add(key)
        cards.append(card)

    for record in _asset_records(result):
        _add(_card(record, risk=risk_by_id.get(str(record.get("id") or ""))))
    for item in dependency_findings or ():
        record = _dependency_record(item)
        cards_dep = _card(record, risk=risk_by_id.get(str(record.get("id") or "")))
        cards_dep["status_class"] = "recommendation"
        _add(cards_dep)
    for item in findings or ():
        record = _finding_dict(item)
        _add(_card(record, risk=risk_by_id.get(str(record.get("id") or ""))))
    for item in hypotheses or ():
        raw = dict(item)
        raw.pop("verification_status", None)  # only the engine may set it
        hyp_id = str(raw.get("hypothesis_id") or raw.get("id") or "")
        raw.setdefault("id", hyp_id)
        raw.setdefault("affected_component",
                       raw.get("vulnerability_class") or raw.get("algorithm") or "")
        verified = engine.get(hyp_id)
        status = (verified or {}).get("status")
        if verified and verified.get("finding") is not None:
            continue  # promoted findings arrive through ``findings`` with evidence
        hypothesis = status != verify.CONFIRMED
        card = _card(raw, hypothesis=hypothesis,
                     verification=verified if status else None)
        if not raw.get("description"):
            card["description"] = _text(raw.get("rationale") or raw.get("claim") or raw.get("title"))
        _add(card)
    return sorted(cards, key=_card_order)


def build_sections(cards: list[Mapping[str, Any]], *, result=None,
                   verification: Mapping[str, Any] | None = None,
                   attack_paths: Mapping[str, Any] | None = None,
                   correlation: Mapping[str, Any] | None = None,
                   risk: Mapping[str, Any] | None = None,
                   research: Mapping[str, Any] | None = None,
                   profile: str = "enterprise",
                   target: str = "") -> list[dict[str, Any]]:
    """The §11.2 report sections in order, derived from the same cards."""
    by_class: dict[str, list[Mapping[str, Any]]] = {}
    for card in cards:
        by_class.setdefault(str(card.get("status_class")), []).append(card)

    def _titles(key: str) -> list[str]:
        return [f"{card.get('id')}: {card.get('title')}" for card in by_class.get(key, [])]

    manual = [card for card in cards if card.get("verification_status")
              in (verify.MANUAL, verify.NOT_VERIFIED)]
    attack_chains = (attack_paths or {}).get("chains") or []
    hypothesis_corr = (correlation or {}).get("hypotheses") or []
    assessments = (risk or {}).get("assessments") or []
    scan_summary = getattr(result, "summary", None) or {}
    limitations = [
        "Результат показывает области риска, а не гарантирует отсутствие уязвимостей.",
        "Динамическое подтверждение возможно только в изолированном harness; "
        "без него дефект остаётся вероятным.",
        "Гипотезы AI не считаются подтверждёнными без подтверждения Verification Engine.",
    ]
    if result is not None:
        for error in getattr(result, "errors", ()) or ():
            limitations.append(f"Ошибка анализа: {_text(error)}")
    sections_data: dict[str, list[str]] = {
        "executive_summary": [
            f"Карточек уязвимостей: {len(cards)} "
            f"(подтверждено {len(by_class.get('confirmed', []))}, "
            f"вероятных {len(by_class.get('probable', []))}, "
            f"гипотез AI {len(by_class.get('ai_hypothesis', []))}, "
            f"рекомендаций {len(by_class.get('recommendation', []))}).",
        ] + ([f"Цель: {_text(target)}"] if target else []),
        "scope": [f"Цель сканирования: {_text(target or 'не указана')}."],
        "methodology": [
            "Статический анализ криптографических примитивов и реализации; "
            "необязательные модули: deep-анализ путей атаки и корреляции, "
            "проверка гипотез движком Verification Engine, локальная research-база.",
        ],
        "limitations": limitations,
        "confirmed_vulnerabilities": _titles("confirmed") or ["Нет подтверждённых дефектов."],
        "probable_vulnerabilities": _titles("probable") or ["Нет вероятных дефектов."],
        "ai_hypotheses": _titles("ai_hypothesis") or ["Гипотез AI нет."],
        "manual_review": [f"{card.get('id')}: {card.get('title')}" for card in manual]
                         or ["Ручная проверка не требуется."],
        "attack_paths": [f"{chain.get('id')}: {chain.get('summary') or chain.get('title') or ''}".strip(": ")
                         for chain in attack_chains if isinstance(chain, Mapping)]
                        or ["Пути атаки не строились или не найдены."],
        "exploitability": [
            f"{item.get('finding_id') or item.get('id')}: класс {item.get('defect_class')}, "
            f"полоса {item.get('band')}, подтверждён: {'да' if item.get('confirmed') else 'нет'}"
            for item in assessments if isinstance(item, Mapping)
        ] or ["Оценка эксплуатируемости не запрашивалась."],
        "remediation_plan": [f"{card.get('id')}: {card.get('remediation') or '—'}"
                             for card in cards if card.get("remediation")]
                            or ["Рекомендации по исправлению не требуются."],
        "validation_recommendations": [
            f"{card.get('id')}: {card.get('validation_steps')}"
            for card in cards if card.get("validation_steps")
        ],
        "technical_references": sorted({ref for card in cards
                                        for ref in card.get("references") or ()})
                               or ["Технические источники не указаны."],
        "appendix": ([f"Профиль: {profile}."]
                     + ([f"Гипотез корреляции: {len(hypothesis_corr)}."] if hypothesis_corr else [])
                     + ([f"Research: одобрено правил {research.get('approved', 0)}, "
                         f"удержано {research.get('withheld', 0)}, сеть не использовалась."]
                        if research else [])
                     + ([f"Сводка скана: {_text(scan_summary)}."] if scan_summary else [])),
    }
    return [
        {"id": key, "title": title, "items": sections_data.get(key) or []}
        for key, title in SECTION_TITLES
    ]


def cards_markdown(cards: Iterable[Mapping[str, Any]]) -> str:
    cards = list(cards)
    if not cards:
        return ""
    lines = ["## Карточки уязвимостей", "",
             "Классы: подтверждённый дефект, вероятный дефект, гипотеза AI, "
             "криптографическая рекомендация.", ""]
    for card in cards:
        lines.append(f"### {card.get('id')} — {card.get('title')}")
        lines.append("")
        status = str(card.get("status_class"))
        lines.append(f"**Класс:** {STATUS_CLASS_RU.get(status, status)} "
                     f"(`{status}`, статус проверки `{card.get('verification_status')}`)")
        lines.append("")
        for label, key in (("Критичность", "severity"), ("Уверенность", "confidence"),
                           ("Компонент", "affected_component"),
                           ("Расположение", "location"), ("Описание", "description"),
                           ("Техническое объяснение", "technical_explanation"),
                           ("Почему это проблема безопасности", "why_security_issue"),
                           ("Потенциальное влияние", "potential_impact"),
                           ("Рекомендации по исправлению", "remediation"),
                           ("Что проверить", "validation_steps")):
            value = _text(card.get(key))
            if value:
                lines.append(f"- **{label}:** {value}")
        for label, key in (("Условия эксплуатации", "attack_preconditions"),
                           ("Доказательства", "evidence"),
                           ("Связанные участки кода", "related_locations"),
                           ("Источники", "references")):
            values = [_text(item) for item in card.get(key) or () if _text(item)]
            if values:
                lines.append(f"- **{label}:** " + "; ".join(values))
        lines.append("")
    return "\n".join(lines)


def _esc(value: Any) -> str:
    text = _text(value)
    return (text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            .replace('"', "&quot;"))


def cards_html(cards: Iterable[Mapping[str, Any]]) -> str:
    cards = list(cards)
    if not cards:
        return ""
    parts = ['<section class="vulnerability-cards" id="vulnerability-cards">',
             "<h2>Карточки уязвимостей</h2>",
             "<p>Классы визуально различаются: подтверждённый дефект, вероятный дефект, "
             "гипотеза AI, криптографическая рекомендация.</p>"]
    for card in cards:
        status = str(card.get("status_class"))
        color = STATUS_CLASS_COLOR.get(status, "#555555")
        parts.append(
            f'<article class="vuln-card status-{_esc(status)}" '
            f'style="border-left:4px solid {color};padding:8px 12px;margin:10px 0">'
            f'<h3>{_esc(card.get("id"))} — {_esc(card.get("title"))} '
            f'<span class="status-badge" style="color:{color}">'
            f'{_esc(STATUS_CLASS_RU.get(status, status))}</span></h3>'
            f'<dl>')
        for label, key in (("Критичность", "severity"),
                           ("Статус проверки", "verification_status"),
                           ("Уверенность", "confidence"),
                           ("Компонент", "affected_component"),
                           ("Расположение", "location"),
                           ("Описание", "description"),
                           ("Техническое объяснение", "technical_explanation"),
                           ("Почему это проблема безопасности", "why_security_issue"),
                           ("Потенциальное влияние", "potential_impact"),
                           ("Рекомендации по исправлению", "remediation"),
                           ("Что проверить", "validation_steps")):
            value = _text(card.get(key))
            if value:
                parts.append(f"<dt>{label}</dt><dd>{_esc(value)}</dd>")
        for label, key in (("Условия эксплуатации", "attack_preconditions"),
                           ("Доказательства", "evidence"),
                           ("Связанные участки кода", "related_locations"),
                           ("Источники", "references")):
            values = [_text(item) for item in card.get(key) or () if _text(item)]
            if values:
                parts.append(f"<dt>{label}</dt><dd>{_esc('; '.join(values))}</dd>")
        parts.append("</dl></article>")
    parts.append("</section>")
    return "\n".join(parts)


def sections_markdown(sections: Iterable[Mapping[str, Any]]) -> str:
    sections = list(sections)
    if not sections:
        return ""
    lines: list[str] = []
    for section in sections:
        lines += [f"## {_text(section.get('title'))}", ""]
        items = [_text(item) for item in section.get("items") or () if _text(item)]
        lines += [f"- {item}" for item in items] or ["- —"]
        lines.append("")
    return "\n".join(lines).rstrip("\n")


def sections_html(sections: Iterable[Mapping[str, Any]]) -> str:
    sections = list(sections)
    if not sections:
        return ""
    parts = ['<section class="report-sections" id="report-sections">']
    for section in sections:
        parts.append(
            f'<section class="report-section" id="section-{_esc(section.get("id"))}">'
            f'<h2>{_esc(section.get("title"))}</h2><ul>')
        items = [_text(item) for item in section.get("items") or () if _text(item)]
        parts += [f"<li>{_esc(item)}</li>" for item in items] or ["<li>—</li>"]
        parts.append("</ul></section>")
    parts.append("</section>")
    return "\n".join(parts)


def export_cards(cards: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """The machine-readable card list for scan.json; every field is present."""
    return [{field: card.get(field, [] if field in (
        "attack_preconditions", "evidence", "related_locations", "references") else "")
             for field in CARD_FIELDS} for card in cards]
