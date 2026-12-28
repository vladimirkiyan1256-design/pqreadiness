"""Allowed verification methods (master specification §6.3).

A result record names the method that produced it; anything outside this
catalogue is refused, so a caller cannot promote a hypothesis by choosing an
unknown method name.  Static methods analyse code without running it; only a
method with ``confirms`` may support ``confirmed`` from a deterministic check
(§6.3: some invariant violations are provable statically, a runtime exploit
is not required for every class).
"""
from __future__ import annotations

from dataclasses import dataclass

STATIC = "static"
DYNAMIC = "dynamic"


@dataclass(frozen=True)
class Method:
    name: str
    kind: str
    confirms: bool


METHODS = {
    item.name: item for item in (
        Method("static-evidence", STATIC, False),
        Method("ast-validation", STATIC, False),
        Method("data-flow-validation", STATIC, False),
        Method("call-graph-validation", STATIC, False),
        Method("cryptographic-invariant", STATIC, True),
        Method("unit-test", DYNAMIC, True),
        Method("property-based-test", DYNAMIC, True),
        Method("differential-test", DYNAMIC, True),
        Method("fuzzing", DYNAMIC, True),
        Method("reproduction-harness", DYNAMIC, True),
        Method("controlled-runtime-test", DYNAMIC, True),
    )
}

# Outcomes a record may carry; anything else is refused rather than guessed.
OUTCOMES = frozenset({
    "reproduced", "not-reproduced", "reached", "not-reached",
    "timeout", "error", "inconclusive", "unsupported", "not-run",
})

CLAIMS = frozenset({"defect", "reachability"})


def is_allowed(name: str) -> bool:
    return name in METHODS


def get(name: str) -> Method | None:
    return METHODS.get(name)
