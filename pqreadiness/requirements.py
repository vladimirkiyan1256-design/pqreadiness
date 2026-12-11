from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from .models import CryptoAsset
from .scope import Verdict


@dataclass(frozen=True)
class Requirement:
    id: str
    framework: str
    title: str
    quote: str
    summary: str
    source_url: str
    text_url: str
    applies: Callable[[CryptoAsset], bool]
    transmission: bool = False  # PAN in transit over open, public networks
    key: str = ""  # scope flag that gates it: pci / dora / cra / fips / hipaa


def _relevant(asset: CryptoAsset) -> bool:
    return asset.algorithm.severity != "info"


def _transmission(asset: CryptoAsset) -> bool:
    """Data in transit: TLS/certificate findings, not hashing inside application code."""
    if not _relevant(asset):
        return False
    key = asset.algorithm.key
    return asset.surface in {"tls", "certificate"} or key.startswith("tls") or key.startswith("ssl")


def _outdated(asset: CryptoAsset) -> bool:
    return asset.algorithm.deprecated or asset.algorithm.quantum_vulnerable


def _broken(asset: CryptoAsset) -> bool:
    """Deprecated algorithm: no longer state of the art, no longer an approved function."""
    if not _relevant(asset):
        return False
    return asset.algorithm.deprecated


REQUIREMENTS = [
    Requirement(
        id="PCI DSS 12.3.3",
        framework="PCI DSS v4.0.1",
        title="Инвентарь шифров и протоколов",
        quote=("Cryptographic cipher suites and protocols in use are documented and reviewed at "
               "least once every 12 months, including at least the following: an up-to-date "
               "inventory of all cryptographic cipher suites and protocols in use, including "
               "purpose and where used; active monitoring of industry trends regarding continued "
               "viability; documentation of a plan to respond to anticipated changes in "
               "cryptographic vulnerabilities."),
        summary=("Требуется актуальный перечень всех шифров и протоколов с указанием "
                 "назначения и места применения, его ежегодный пересмотр и план реакции на "
                 "будущие криптографические изменения."),
        source_url="https://www.pcisecuritystandards.org/document_library/",
        text_url="https://www.pcicompliancehub.com/docs/pci-dss/requirements/12-security-policy/12-3-3",
        applies=_relevant,
        key="pci",
    ),
    Requirement(
        id="PCI DSS 4.2.1",
        framework="PCI DSS v4.0.1",
        title="Стойкая криптография при передаче данных карт",
        quote=("Strong cryptography and security protocols are implemented as follows to "
               "safeguard PAN during transmission over open, public networks: only trusted keys "
               "and certificates are accepted; certificates are confirmed as valid and are not "
               "expired or revoked; the protocol in use supports only secure versions or "
               "configurations and does not support fallback to, or use of insecure versions, "
               "algorithms, key sizes, or implementations; the encryption strength is "
               "appropriate for the encryption methodology in use."),
        summary=("Для номеров карт в открытых сетях запрещены устаревшие версии протоколов, "
                 "слабые алгоритмы и размеры ключей, недоверенные и просроченные сертификаты."),
        source_url="https://www.pcisecuritystandards.org/document_library/",
        text_url="https://www.pcicompliancehub.com/docs/pci-dss/requirements/4-encryption/4-2-1",
        applies=_transmission,
        transmission=True,
        key="pci",
    ),
    Requirement(
        id="DORA Art. 9(4)(d)",
        framework="Regulation (EU) 2022/2554",
        title="Стойкая аутентификация и защита криптографических ключей",
        quote=("implement policies and protocols for strong authentication mechanisms, based on "
               "relevant standards and dedicated control systems, and protection measures of "
               "cryptographic keys whereby data is encrypted based on results of approved data "
               "classification and ICT risk assessment processes"),
        summary=("Шифрование и защита ключей должны опираться на классификацию данных и оценку "
                 "ИКТ-рисков, а не быть разовым техническим решением."),
        source_url="https://eur-lex.europa.eu/legal-content/EN/TXT/HTML/?uri=CELEX:32022R2554",
        text_url="https://www.cryptagion.io/resources/dora-article-9-cryptographic-inventory",
        applies=_relevant,
        key="dora",
    ),
    Requirement(
        id="DORA RTS Art. 6(4)",
        framework="Delegated Regulation (EU) 2024/1774",
        title="Обновление криптотехнологий вслед за криптоанализом",
        quote=("updating or changing, where necessary, the cryptographic technology on the basis "
               "of developments in cryptanalysis"),
        summary=("Политика шифрования обязана предусматривать замену криптотехнологий, когда "
                 "криптоанализ делает их небезопасными — это прямо относится к устаревшим и "
                 "квантово-уязвимым алгоритмам."),
        source_url="https://eur-lex.europa.eu/eli/reg_del/2024/1774/",
        text_url="https://www.cryptagion.io/resources/dora-article-9-cryptographic-inventory",
        applies=_outdated,
        key="dora",
    ),
    Requirement(
        id="CRA Annex I 2(e)",
        framework="Regulation (EU) 2024/2847",
        title="Конфиденциальность данных стойкими механизмами",
        quote=("protect the confidentiality of stored, transmitted or otherwise processed data, "
               "personal or other, such as by encrypting relevant data at rest or in transit by "
               "state of the art mechanisms, and by using other technical means"),
        summary=("Продукт с цифровыми элементами обязан защищать конфиденциальность данных "
                 "шифрованием по состоянию техники: устаревший алгоритм (MD5, SHA-1, RC4, DES, "
                 "TLS 1.0/1.1) этому пункту не отвечает."),
        source_url="https://eur-lex.europa.eu/eli/reg/2024/2847/oj",
        text_url="https://eur-lex.europa.eu/legal-content/EN/TXT/HTML/?uri=OJ:L_202402847",
        applies=_broken,
        key="cra",
    ),
    Requirement(
        id="FIPS 140-3 §10",
        framework="FIPS 140-3",
        title="Только одобренные криптографические функции",
        quote=("Cryptographic modules that conform to this standard shall employ Approved security "
               "functions such as cryptographic algorithms, cryptographic key management "
               "techniques, and authentication techniques that have been approved for protecting "
               "Federal government sensitive information."),
        summary=("Модуль, заявляемый по FIPS 140-3 (валидация CMVP), обязан использовать только "
                 "одобренные функции: устаревшие алгоритмы в перечень одобренных не входят."),
        source_url="https://doi.org/10.6028/NIST.FIPS.140-3",
        text_url="https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.140-3.pdf",
        applies=_broken,
        key="fips",
    ),
    Requirement(
        id="HIPAA 45 CFR 164.312(e)(2)(ii)",
        framework="HIPAA Security Rule",
        title="Шифрование при передаче ePHI",
        quote=("Encryption (Addressable). Implement a mechanism to encrypt electronic protected "
               "health information whenever deemed appropriate."),
        summary=("Пункт о безопасности передачи: медицинские данные в канале должны шифроваться; "
                 "TLS 1.0/1.1, слабый ключ или просроченный сертификат — это место, где мера "
                 "не выполнена."),
        source_url=("https://www.ecfr.gov/current/title-45/subtitle-A/subchapter-C/part-164/"
                    "subpart-C/section-164-312"),
        text_url=("https://www.ecfr.gov/current/title-45/subtitle-A/subchapter-C/part-164/"
                  "subpart-C/section-164-312"),
        applies=_transmission,
        key="hipaa",
    ),
]


def matches(assets: list[CryptoAsset]) -> list[tuple[Requirement, list[CryptoAsset]]]:
    """Requirements triggered by the findings, each with the findings that trigger it."""
    result = []
    for requirement in REQUIREMENTS:
        hit = [asset for asset in assets if requirement.applies(asset)]
        if hit:
            result.append((requirement, hit))
    return result


def evaluate(assets: list[CryptoAsset], scope=None) -> list[tuple[Requirement, list[tuple[CryptoAsset, Verdict]]]]:
    """matches() with a per-finding scope verdict; None scope means "needs your decision".

    Requirements whose every finding is out of scope are dropped from the section.
    """
    from .scope import APPLIES, NEEDS_DECISION, OUT_OF_SCOPE

    result = []
    for requirement in REQUIREMENTS:
        marked = [(asset, scope.evaluate(requirement, asset) if scope
                   else Verdict(NEEDS_DECISION, "область охвата не объявлена"))
                  for asset in assets if requirement.applies(asset)]
        if not marked:
            continue
        if scope and all(verdict.state == OUT_OF_SCOPE for _, verdict in marked):
            continue
        result.append((requirement, marked))
    return result
