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


def migration_steps(assets: Iterable[CryptoAsset]) -> list[MigrationStep]:
    assets = list(assets)
    steps: list[MigrationStep] = []

    tls_items = [a for a in assets if a.surface in {"tls", "certificate"} and a.algorithm.severity != "info"]
    if tls_items:
        steps.append(MigrationStep(
            wave=1,
            title="Волна 1 — внешний периметр, 0–3 месяца",
            rationale="Сначала закрывается то, что видно снаружи и накапливает перехваченный трафик.",
            actions=(
                "Отключить TLS 1.0 и 1.1, оставить TLS 1.2 и 1.3",
                "Включить гибридный обмен ключами X25519MLKEM768 (OpenSSL 3.5 и новее, либо oqs-provider)",
                "Перевыпустить сертификаты с SHA-1 или MD5 в подписи",
            ),
        ))

    code_items = [a for a in assets if a.surface in {"source", "config"} and a.algorithm.severity != "info"]
    if code_items:
        steps.append(MigrationStep(
            wave=2,
            title="Волна 2 — код и конфигурация, 1–6 месяцев",
            rationale="Замены локальные и проверяются обычными тестами.",
            actions=(
                "MD5 и SHA-1 в коде заменить на SHA-256 или SHA-3",
                "3DES, DES и RC4 заменить на AES-GCM или ChaCha20-Poly1305",
                "Слабые наборы шифров убрать из конфигураций балансировщиков и sshd",
            ),
        ))

    if any(a.algorithm.quantum_vulnerable for a in assets):
        steps.append(MigrationStep(
            wave=3,
            title="Волна 3 — подписи и корни доверия, 6–18 месяцев",
            rationale="Самая долгая часть: требует поддержки на стороне всех верификаторов.",
            actions=(
                "Перевести подписи артефактов и сертификаты на ML-DSA после того, как гибридный обмен ключами заработал",
                "Инвентаризировать прошивки и корни доверия — их нельзя обновить после поставки",
                "Зафиксировать криптоагильность: смена алгоритма не должна требовать перевыпуска железа",
            ),
        ))
    return steps
