from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable

from .models import CryptoAsset


@dataclass(frozen=True)
class MigrationStep:
    wave: int
    title: str
    rationale: str
    actions: tuple[str, ...]


def _labels(items: Iterable[CryptoAsset]) -> str:
    seen: list[str] = []
    for asset in sorted(items, key=lambda a: a.algorithm.label):
        label = asset.algorithm.label
        if label not in seen:
            seen.append(label)
    if not seen:
        return ""
    if len(seen) == 1:
        return seen[0]
    return ", ".join(sorted(seen)[:-1]) + " и " + sorted(seen)[-1]


def _perimeter_actions(items: list[CryptoAsset]) -> list[str]:
    """Actions name what was actually found: a zkVM repository has no TLS at all, and
    "turn off TLS 1.0" there is noise that hides the real work."""
    actions: list[str] = []
    legacy = [a for a in items if a.surface == "tls" and a.algorithm.deprecated
              and a.algorithm.family == "protocol"]
    if legacy:
        actions.append(f"Отключить {_labels(legacy)}, оставить TLS 1.2 и 1.3")
    weak_ciphers = [a for a in items if a.surface == "tls" and a.algorithm.deprecated
                    and a.algorithm.family == "symmetric"]
    if weak_ciphers:
        actions.append(f"Убрать {_labels(weak_ciphers)} из наборов шифров на периметре")
    kex = [a for a in items if a.algorithm.family == "key-agreement"
           and a.algorithm.quantum_vulnerable]
    if kex:
        actions.append(f"Добавить гибридный обмен ключами X25519MLKEM768 рядом с "
                       f"{_labels(kex)} (OpenSSL 3.5 и новее, либо oqs-provider)")
    certificates = [a for a in items if a.surface == "certificate"]
    if certificates:
        actions.append(f"Перевыпустить сертификаты ({_labels(certificates)}) "
                       "с подписью на P-256, RSA-3072 или ML-DSA")
    if not actions:
        actions.append(f"Разобрать найденное на периметре: {_labels(items)}")
    return actions


def _code_actions(items: list[CryptoAsset]) -> list[str]:
    actions: list[str] = []
    hashes = [a for a in items if a.algorithm.family == "hash" and a.algorithm.deprecated]
    if hashes:
        actions.append(f"{_labels(hashes)} в коде заменить на SHA-256 или SHA-3")
    ciphers = [a for a in items if a.algorithm.family in {"symmetric", "mac"}
               and a.algorithm.deprecated and not a.algorithm.redesign]
    if ciphers:
        actions.append(f"{_labels(ciphers)} заменить на AES-GCM или ChaCha20-Poly1305")
    legacy_sign = [a for a in items if a.algorithm.family == "signature"
                   and a.algorithm.deprecated]
    if legacy_sign:
        actions.append(f"{_labels(legacy_sign)} заменить на ECDSA P-256 или Ed25519")
    legacy_kex = [a for a in items if a.algorithm.family == "key-agreement"
                  and a.algorithm.deprecated]
    if legacy_kex:
        actions.append(f"{_labels(legacy_kex)} заменить на ECDH X25519")
    qv_sign = [a for a in items if a.algorithm.family == "signature"
               and a.algorithm.quantum_vulnerable and not a.algorithm.deprecated]
    if qv_sign:
        actions.append(f"Подписи на {_labels(qv_sign)} перевести на гибрид "
                       "ECDSA/ML-DSA, не дожидаясь квантового компьютера")
    qv_kex = [a for a in items if a.algorithm.family == "key-agreement"
              and a.algorithm.quantum_vulnerable and not a.algorithm.deprecated]
    if qv_kex:
        actions.append(f"Обмен ключами на {_labels(qv_kex)} дополнить гибридной схемой "
                       "X25519MLKEM768")
    if not actions:
        actions.append(f"Разобрать найденное в коде и конфигурациях: {_labels(items)}")
    return actions


def migration_steps(assets: Iterable[CryptoAsset]) -> list[MigrationStep]:
    assets = [a for a in assets if a.algorithm.severity != "info"]
    steps: list[MigrationStep] = []

    perimeter = [a for a in assets if a.surface in {"tls", "certificate"}]
    if perimeter:
        steps.append(MigrationStep(
            wave=1,
            title="Волна 1 — внешний периметр, 0–3 месяца",
            rationale="Сначала закрывается то, что видно снаружи и накапливает "
                      "перехваченный трафик: "
                      + _labels(perimeter) + ".",
            actions=tuple(_perimeter_actions(perimeter)),
        ))

    local = [a for a in assets if a.surface in {"source", "config", "binary"}
             and not a.algorithm.redesign]
    if local:
        steps.append(MigrationStep(
            wave=2,
            title="Волна 2 — код и конфигурация, 1–6 месяцев",
            rationale="Замены локальные и проверяются обычными тестами: "
                      + _labels(local) + ".",
            actions=tuple(_code_actions(local)),
        ))

    redesign = [a for a in assets if a.algorithm.redesign]
    long_sign = [a for a in assets if a.algorithm.family == "signature"
                 and a.algorithm.quantum_vulnerable and not a.algorithm.redesign]
    if redesign or long_sign:
        if redesign:
            first = (f"Спланировать переработку схемы для {_labels(redesign)}: "
                     "PQ-замена требует другого протокола доказательств или подписи, "
                     "а не смены вызова")
        else:
            first = (f"Перевести подписи на {_labels(long_sign)} и сертификаты на ML-DSA "
                     "после того, как гибридный обмен ключами заработал")
        steps.append(MigrationStep(
            wave=3,
            title="Волна 3 — переработка схемы и корни доверия, 6–18 месяцев",
            rationale="Самая долгая часть: требует поддержки на стороне всех верификаторов.",
            actions=(
                first,
                "Инвентаризировать прошивки и корни доверия — их нельзя обновить после поставки",
                "Зафиксировать криптоагильность: смена алгоритма не должна требовать "
                "перевыпуска железа",
            ),
        ))
    return steps
