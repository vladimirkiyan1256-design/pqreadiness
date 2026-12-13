from __future__ import annotations

from .models import CryptoAsset, ScanResult
from .registry import BUG_KEYS, severity_rank

SURFACE_RU = {"source": "код", "config": "конфигурация", "binary": "бинарник",
              "tls": "TLS-эндпоинт", "certificate": "сертификат"}

PROBLEM_LIMIT = 200
INVENTORY_LIMIT = 500
SNIPPET_LIMIT = 200

CODE_SURFACES = {"source", "config", "binary"}


def where_label(asset: CryptoAsset) -> str:
    return f"{asset.location}:{asset.line}" if asset.line else asset.location


def target_label(target: str) -> str:
    """Name the scan target so a bare "." does not read as a stray bullet."""
    return target if target not in ("", ".", "./") else "текущий каталог"


def position_label(asset: CryptoAsset) -> str:
    if asset.line is None:
        return ""
    if asset.surface == "binary":
        return f"байт {asset.line}"
    if asset.surface == "certificate":
        return "сертификат в файле"
    return f"строка {asset.line}"


def snippet(asset: CryptoAsset, limit: int = SNIPPET_LIMIT) -> str:
    """One-line fragment of the code or the observation behind the finding."""
    text = " ".join(asset.evidence.split())
    if len(text) > limit:
        text = text[: limit - 1].rstrip() + "…"
    return text


WEAK_CURVES = {"P-192": "secp192r1", "P-224": "secp224r1"}


def _weak_parameter(info) -> str:
    label = info.label
    if label.startswith("RSA-"):
        digits = "".join(char for char in label[4:] if char.isdigit())
        if digits and int(digits) < 2048:
            return f"ключ RSA на {digits} бит факторизуем современными средствами"
    for curve in WEAK_CURVES:
        if label.endswith(curve):
            return f"кривая {curve} слабее текущего минимума"
    return ""


_QUANTUM_EFFECT = {
    "signature": ("подделать подпись станет практично: Шор восстанавливает закрытый ключ, "
                  "а уже выданные подписи и доверенные установки придётся перевыпускать."),
    "key-agreement": ("ключи обмена восстанавливаются алгоритмом Шора — перехваченный сейчас "
                      "трафик расшифруют позже, когда это станет возможным."),
    # A pairing curve is not a signature scheme: Shor breaks the discrete log the proofs and
    # commitments rest on, so the damage is forged proofs and broken openings, not forged
    # signatures (page 2 of the sp1 report said "подделать подпись" for BN254).
    "pairing": ("предположения, на которых держатся доказательства и обязательства, перестают "
                "выполняться: Шор решает задачу дискретного логарифма, поэтому поддельные "
                "доказательства и вскрытые обязательства становятся практичными, а доверенную "
                "установку и проверяющие контракты придётся перевыпускать."),
    "hash": ("стойкость к перебору падает вдвое (алгоритм Гровера), а хеш под капотом подписей "
             "и доказательств придётся удлинять."),
    "mac": ("подбор ключа ускоряется вдвое (алгоритм Гровера), поэтому нужен запас по длине ключа."),
    "symmetric": ("перебор ключа ускоряется вдвое (алгоритм Гровера), поэтому нужен запас "
                  "по длине ключа."),
}


def _quantum_effect(info) -> str:
    return _QUANTUM_EFFECT.get(info.family,
                               "алгоритм ломается квантовым компьютером.")


def why_ru(asset: CryptoAsset) -> str:
    info = asset.algorithm
    weak = _weak_parameter(info)
    if info.deprecated and info.quantum_vulnerable:
        return ("Устаревший и квантово-уязвимый: практические атаки возможны уже сегодня, "
                "а после появления квантового компьютера " + _quantum_effect(info))
    if info.deprecated:
        return ("Устаревший: практические атаки известны, современные стандарты его запрещают "
                "или он снят с поддержки.")
    if info.quantum_vulnerable:
        if weak:
            return (f"Квантово-уязвимый и ослабленный уже сегодня: {weak}. "
                    "После появления квантового компьютера " + _quantum_effect(info))
        return ("Квантово-уязвимый: сегодня работает штатно, но после появления квантового "
                "компьютера " + _quantum_effect(info))
    if info.key in BUG_KEYS:
        return "Ошибка реализации: алгоритм может быть верным, но код ослабляет его."
    if info.severity in {"critical", "high", "medium"}:
        return "Алгоритм ослаблен: параметры или режим не соответствуют текущим требованиям."
    if info.severity == "info":
        return ("Информационная находка: по реестру алгоритм не устарел и не квантово-уязвим; "
                "менять его не обязательно.")
    return ""


def replacement_ru(asset: CryptoAsset) -> str:
    value = asset.algorithm.replacement
    if value.startswith("no change"):
        return "менять не нужно" + value[len("no change"):]
    return value


def is_code(asset: CryptoAsset) -> bool:
    return asset.surface in CODE_SURFACES


def _order(asset: CryptoAsset) -> tuple:
    return (-severity_rank(asset.algorithm.severity),
            not asset.algorithm.quantum_vulnerable,
            asset.location,
            asset.line or 0)


def problem_assets(result: ScanResult, limit: int = PROBLEM_LIMIT,
                   *, include_info: bool = False) -> tuple[list[CryptoAsset], int]:
    """Findings worst first (all of them with include_info) plus the untruncated total."""
    problems = [asset for asset in result.assets
                if not asset.vendored
                and (include_info or asset.algorithm.severity != "info")]
    problems.sort(key=_order)
    return problems[:limit], len(problems)


def problem_groups(result: ScanResult, limit: int = PROBLEM_LIMIT,
                   *, include_info: bool = False) -> tuple[list[tuple[str, list[CryptoAsset]]], int]:
    assets, total = problem_assets(result, limit, include_info=include_info)
    groups: dict[str, list[CryptoAsset]] = {}
    for asset in assets:
        groups.setdefault(asset.location, []).append(asset)
    return list(groups.items()), total


def merged_groups(result: ScanResult, limit: int = PROBLEM_LIMIT,
                  *, include_info: bool = False, keys: frozenset[str] | None = None) -> tuple[list[tuple[str, list[tuple[CryptoAsset, list[int]]]]], int]:
    """Like problem_groups, but repeats of one algorithm in one file collapse into one row.

    A generated source file calling RSA on twenty consecutive lines is one problem with
    twenty places, not twenty problems; the per-occurrence rows made a 108-page PDF.
    `keys` narrows the report to one axis (a bounty report shows implementation bugs only).
    """
    problems = [asset for asset in result.assets
                if include_info or asset.algorithm.severity != "info"]
    if keys is not None:
        problems = [asset for asset in problems if asset.algorithm.key in keys]
    problems.sort(key=_order)
    groups: dict[str, list[tuple[CryptoAsset, list[int]]]] = {}
    total = 0
    for asset in problems:
        rows = groups.setdefault(asset.location, [])
        # Rows collapse by label, but only when reachability agrees: a finding
        # in an exported function and the same bug in a private helper read as
        # two different problems ("reachable" vs "unknown, not exported").
        for row in rows:
            if (row[0].algorithm.label == asset.algorithm.label
                    and row[0].reachability == asset.reachability
                    and row[0].reach_entry == asset.reach_entry):
                if asset.line is not None:
                    row[1].append(asset.line)
                break
        else:
            total += 1
            rows.append((asset, [asset.line] if asset.line is not None else []))
    kept = []
    shown = 0
    for location, rows in groups.items():
        room = limit - shown
        if room <= 0:
            break
        take = rows[:room]
        shown += len(take)
        kept.append((location, take))
    return kept, total


def plural_ru(count: int, one: str, few: str, many: str) -> str:
    """Russian numeral agreement: 1 вхождение, 2 вхождения, 11 вхождений, 21 вхождение."""
    text = str(count)
    if text.endswith(("11", "12", "13", "14")):
        return many
    if text.endswith("1"):
        return one
    if text.endswith(("2", "3", "4")):
        return few
    return many


def repeat_label(lines: list[int]) -> str:
    """Line list for a merged row: one line as-is, several as a range with a count."""
    if not lines:
        return ""
    if len(lines) == 1:
        return f"строка {lines[0]}"
    word = plural_ru(len(lines), "вхождение", "вхождения", "вхождений")
    return f"строки {min(lines)}–{max(lines)} ({len(lines)} {word})"


def where_lines(asset: CryptoAsset, lines: list[int]) -> str:
    label = repeat_label(lines)
    return f"{asset.location}: {label}" if label else where_label(asset)
