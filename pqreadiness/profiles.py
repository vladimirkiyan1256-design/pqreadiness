from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Profile:
    key: str
    title: str
    # Multipliers by exposure surface. Empty means the legacy weights in score.py.
    surface_weights: dict[str, float] = field(default_factory=dict)
    # BN254/BLS12-381 are the proof system's own arithmetic, not a replaceable primitive.
    exclude_zk_curves: bool = False
    # Report the share of findings that a drop-in swap closes versus a redesign.
    migration: bool = False


PROFILES: dict[str, Profile] = {
    "enterprise": Profile(
        "enterprise", "Enterprise (базовый)",
    ),
    "enterprise-pqc": Profile(
        "enterprise-pqc",
        "Enterprise PQC: готовность и миграция",
        surface_weights={
            "tls": 1.6,
            "certificate": 1.5,
            "config": 1.3,
            "keystore": 1.3,
            "dependency": 1.2,
            "source": 0.7,
        },
        migration=True,
    ),
    "web3": Profile(
        "web3", "Web3 / ZK",
        # Deployed contracts and signing keys cannot be rotated: a weak primitive in on-chain
        # source, a deploy config or a keystore stays live as long as the contract does, while
        # the operator's TLS front end can be replaced in an afternoon.
        surface_weights={
            "keystore": 1.5,
            "config": 1.4,
            "source": 1.3,
            "dependency": 1.1,
            "tls": 0.8,
            "certificate": 0.8,
        },
        exclude_zk_curves=True,
        migration=True,
    ),
}

ALIASES = {"standard": "enterprise", "pqc": "enterprise-pqc"}


def resolve(name: str) -> Profile:
    key = ALIASES.get(name, name)
    profile = PROFILES.get(key)
    if profile is None:
        raise ValueError(f"unknown profile {name!r}; expected one of {sorted(PROFILES)}")
    return profile


def keys() -> list[str]:
    return sorted(PROFILES)
