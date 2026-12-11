from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from pathlib import Path

from .base import Agent, AgentError, event
from .contracts import PipelineResult, TraceEvent
from .stages import (
    CriticAgent,
    DiscoveryAgent,
    ExplainerAgent,
    IntakeAgent,
    MemoryAgent,
    PlannerAgent,
    RecallAgent,
    ReporterAgent,
    RiskAgent,
    VerifierAgent,
)


class Orchestrator:
    """Runs the agent chain and records a trace of every step.

    Each agent receives the previous one's output; the run is deterministic and
    replayable, and the trace makes every decision auditable.
    """

    def __init__(self, out_dir: str | Path, target: str, llm_client=None,
                 memory=None, recall_search=None, profile: str = "enterprise") -> None:
        self.out_dir = Path(out_dir)
        self.target = target
        self.llm_client = llm_client
        self.memory = memory
        self.recall_search = recall_search
        self.profile = profile
        self.trace: list[TraceEvent] = []

    def _step(self, agent: Agent, payload, action: str):
        started = time.perf_counter()
        try:
            output = agent.run(payload)
        except AgentError as exc:
            self.trace.append(event(agent, action, "error", str(exc)))
            raise
        except Exception as exc:  # noqa: BLE001 - recorded, then surfaced
            self.trace.append(event(agent, action, "error", f"{type(exc).__name__}: {exc}"))
            raise
        elapsed = (time.perf_counter() - started) * 1000
        self.trace.append(event(agent, action, "ok", f"{elapsed:.1f} ms"))
        return output

    def run(self, paths: list[str], endpoints: list[tuple[str, int]]) -> PipelineResult:
        intake = IntakeAgent()
        plan = self._step(intake, (paths, endpoints, self.profile), "build scan plan")

        discovery = DiscoveryAgent()
        scan = self._step(discovery, plan, "scan sources and endpoints")
        findings = DiscoveryAgent.as_findings(scan)
        self.trace.append(event(discovery, "normalise findings", "ok",
                                f"{len(findings.findings)} findings, {len(findings.errors)} errors"))

        recall = None
        if self.memory is not None:
            scan_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
            memory_agent = MemoryAgent(self.memory, self.target, scan_id)
            recall = self._step(memory_agent, findings, "recall previous scans")
            self.trace.append(event(
                memory_agent, "compare with memory", "ok",
                f"{len(recall.new)} new, {len(recall.reopened)} reopened, "
                f"{len(recall.returning)} returning, {len(recall.changed)} changed, "
                f"{len(recall.closed)} closed"))

        history: dict[str, tuple[str, ...]] = {}
        if self.recall_search is not None:
            recall_agent = RecallAgent(self.recall_search)
            history = self._step(recall_agent, findings, "recall earlier reports")
            found = sum(1 for snippets in history.values() if snippets)
            if recall_agent.errors:
                self.trace.append(event(recall_agent, "recall earlier reports", "warning",
                                        recall_agent.errors[0]))
            self.trace.append(event(recall_agent, "recall earlier reports", "ok",
                                    f"{found} of {len(history)} algorithm(s) have history"))

        risk_agent = RiskAgent(self.profile)
        risk = self._step(risk_agent, scan, "score risk")

        planner = PlannerAgent()
        migration = self._step(planner, scan, "plan migration waves")

        critic = CriticAgent()
        review = self._step(critic, findings, "review findings")
        if not review.ok:
            self.trace.append(event(critic, "review findings", "warn", f"{len(review.issues)} issues"))

        reporter = ReporterAgent(self.out_dir, self.target, self.profile)
        artifacts = self._step(reporter, scan, "write artifacts")

        explainer = ExplainerAgent(self.out_dir, self.llm_client, history=history)
        explained, explanation_errors = self._step(explainer, findings, "explain findings")
        artifacts.update(explained)
        for message in explanation_errors:
            self.trace.append(event(explainer, "explain findings", "warn", message))

        verifier = VerifierAgent(findings)
        verification = self._step(verifier, artifacts, "verify artifacts")
        if not verification.passed:
            failed = [name for name, ok, _ in verification.checks if not ok]
            self.trace.append(event(verifier, "verify artifacts", "error", f"failed: {', '.join(failed)}"))

        self.out_dir.mkdir(parents=True, exist_ok=True)
        trace_path = self.out_dir / "trace.json"
        trace_path.write_text(
            json.dumps([item.as_dict() for item in self.trace], indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        artifacts["trace.json"] = str(trace_path)

        return PipelineResult(
            plan=plan,
            findings=findings,
            risk=risk,
            migration=migration,
            review=review,
            verification=verification,
            artifacts=artifacts,
            trace=self.trace,
            explanation_errors=explanation_errors,
            recall=recall,
            history=history,
        )
