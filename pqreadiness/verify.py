"""The verification status a piece of evidence justifies (§6.2).

Statuses belong to the verification engine, not to the analysis that produced
the finding: §7.9 forbids cross-module analysis from moving a finding's status
by itself.  This module is the one place that maps evidence to a status, and
it only accepts evidence that was produced by an allowed method (§6.3): a
generated test executed in the §6.4 harness.  Confidence scores and LLM
opinions never map to ``confirmed``, as §6.2 requires.

Lifecycle used here (the §6.2 names, lower-case for the machine document):
``candidate`` — the finding exists and nothing more; ``under-analysis`` — a
method was run and produced partial evidence; ``confirmed`` — a defect
reproduced; ``rejected`` — a hypothesis refuted; ``needs-manual-review`` —
execution failed or stayed inconclusive, so only a specialist can decide.
"""
from __future__ import annotations

from typing import Any, Iterable

CANDIDATE = "candidate"
UNDER_ANALYSIS = "under-analysis"
PROBABLE = "probable"
CONFIRMED = "confirmed"
REJECTED = "rejected"
MANUAL = "needs-manual-review"
NOT_VERIFIED = "not-verified"

# What an executed test's outcome means for the claim it checked.
_DEFECT = {"reproduced": CONFIRMED, "not-reproduced": REJECTED}
_REACHABILITY = {"reached": UNDER_ANALYSIS, "not-reached": MANUAL}


def status_for(claim: str, outcome: str) -> str:
    """The status one test supports; every failure mode is manual review."""
    table = _DEFECT if claim == "defect" else _REACHABILITY
    return table.get(outcome, MANUAL)


def status(validation: Iterable[Any]) -> str:
    """The strongest status the recorded evidence supports.

    A reproduced defect wins over everything; a refutation is reported only
    when nothing was confirmed; failed or inconclusive tests ask for a human.
    """
    records = [item for item in validation or () if isinstance(item, dict)]
    outcomes = [record.get("outcome") for record in records]
    if "reproduced" in outcomes:
        return CONFIRMED
    if "not-reproduced" in outcomes:
        return REJECTED
    if any(outcome in ("reached", "timeout", "error", "inconclusive",
                       "not-reached", "unsupported") for outcome in outcomes):
        return MANUAL
    if "not-run" in outcomes:
        return NOT_VERIFIED
    return NOT_VERIFIED
