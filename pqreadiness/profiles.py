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
    # Score the crypto implementation bugs (unchecked point, non-canonical scalar,
    # non-constant-time compare) as their own axis: that is what a bounty pays for.
    bugs: bool = False
    # A vulnerable crate is not the target's own bug: scale the dependency penalty.
    dependency_scale: float = 1.0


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
    "bounty": Profile(
        "bounty", "Bounty: баги криптографии (web3)",
        # A bounty is paid for the target's own code: a weak spot in on-chain source, a deploy
        # config or a keystore is the report, while the front end and third-party crates are
        # usually out of scope.
        surface_weights={
            "source": 1.7,
            "config": 1.5,
            "keystore": 1.5,
            "dependency": 0.4,
            "tls": 0.4,
            "certificate": 0.4,
        },
        exclude_zk_curves=True,
        bugs=True,
        dependency_scale=0.4,
    ),
}

ALIASES = {"standard": "enterprise", "pqc": "enterprise-pqc",
           "web3-bounty": "bounty", "bug-bounty": "bounty"}


def resolve(name: str) -> Profile:
    key = ALIASES.get(name, name)
    profile = PROFILES.get(key)
    if profile is None:
        raise ValueError(f"unknown profile {name!r}; expected one of {sorted(PROFILES)}")
    return profile


def keys() -> list[str]:
    return sorted(PROFILES)
