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


_RANK = {
    CONFIRMED: 5,
    REJECTED: 4,
    MANUAL: 3,
    UNDER_ANALYSIS: 2,
    NOT_VERIFIED: 1,
}


def _record_status(record: dict[str, Any]) -> str:
    claim = record.get("claim", "defect")
    if claim not in ("defect", "reachability"):
        return MANUAL
    outcome = record.get("outcome")
    if outcome not in ("reproduced", "not-reproduced", "reached", "not-reached",
                       "timeout", "error", "inconclusive", "unsupported", "not-run"):
        return MANUAL
    method = record.get("method")
    if outcome in ("reproduced", "not-reproduced") and method:
        from .verification import methods
        allowed = methods.get(str(method))
        if allowed is None:
            return MANUAL
        if outcome == "reproduced" and not allowed.confirms:
            return UNDER_ANALYSIS
    if outcome == "not-run":
        return NOT_VERIFIED
    if (record.get("observations_integrity") == "untrusted-worker"
            or record.get("advisory") is True
            or record.get("observations_trusted") is False) and outcome in (
                "reproduced", "not-reproduced", "reached", "not-reached"):
        return MANUAL
    if claim == "reachability":
        return MANUAL
    return status_for(claim, outcome)


def status(validation: Iterable[Any]) -> str:
    """The strongest status the recorded evidence supports.

    Every record is interpreted through its own claim and method: a
    ``reproduced`` outcome confirms only a defect checked by a confirming
    method, a reachability result is never a confirmed defect, and an unknown
    claim, outcome or method asks for a human.
    """
    records = [item for item in validation or () if isinstance(item, dict)]
    if not records:
        return NOT_VERIFIED
    statuses = [_record_status(record) for record in records]
    return max(statuses, key=lambda item: _RANK.get(item, 0))
