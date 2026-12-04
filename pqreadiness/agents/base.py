from __future__ import annotations

from typing import Any, Protocol, runtime_checkable

from .contracts import Finding, TraceEvent


class AgentError(RuntimeError):
    pass


@runtime_checkable
class Agent(Protocol):
    """An agent consumes one contract object and returns the next one."""

    name: str

    def run(self, payload: Any) -> Any:
        ...


def asset_to_finding(asset) -> Finding:
    info = asset.algorithm
    return Finding(
        algorithm=info.label,
        severity=info.severity,
        surface=asset.surface,
        location=asset.location,
        line=asset.line,
        replacement=info.replacement,
        quantum_vulnerable=info.quantum_vulnerable,
        deprecated=info.deprecated,
        evidence=asset.evidence,
    )


def event(agent: Agent, action: str, status: str = "ok", detail: str = "") -> TraceEvent:
    return TraceEvent(agent=agent.name, action=action, status=status, detail=detail)
