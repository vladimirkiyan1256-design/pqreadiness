from __future__ import annotations

from pathlib import Path

from .. import registry
from ..detect import source as source_detect
from ..detect import tls
from ..models import ScanResult
from ..planning import migration_steps
from ..score import score, top_findings
from .base import Agent, AgentError, asset_to_finding
from .contracts import (
    FindingSet,
    MigrationPlan,
    MigrationStepRecord,
    Review,
    RiskAssessment,
    ScanPlan,
    Verification,
)


class IntakeAgent(Agent):
    name = "intake"

    def run(self, payload: tuple) -> ScanPlan:
        paths, endpoints, *rest = payload
        profile = rest[0] if rest else "enterprise"
        if not paths:
            raise AgentError("no scan targets given")
        missing = [path for path in paths if not Path(path).exists()]
        if missing:
            raise AgentError(f"path does not exist: {missing[0]}")
        for host, port in endpoints:
            if not host:
                raise AgentError("empty endpoint host")
            if not 0 < int(port) < 65536:
                raise AgentError(f"bad port for {host}: {port}")
        return ScanPlan(paths=tuple(paths), endpoints=tuple(endpoints), profile=profile)


class DiscoveryAgent(Agent):
    name = "discovery"

    def run(self, plan: ScanPlan) -> ScanResult:
        result = ScanResult()
        for path in plan.paths:
            source_detect.scan_path(path, result)
        if plan.endpoints:
            tls.probe_endpoints(list(plan.endpoints), result)
        result.dedupe()
        return result

    @staticmethod
    def as_findings(result: ScanResult) -> FindingSet:
        return FindingSet(
            findings=tuple(asset_to_finding(asset) for asset in result.assets),
            scanned_files=result.scanned_files,
            scanned_endpoints=result.scanned_endpoints,
            errors=tuple(result.errors),
        )


class RiskAgent(Agent):
    name = "risk"

    def __init__(self, profile: str = "enterprise") -> None:
        self.profile = profile

    def run(self, result: ScanResult) -> RiskAssessment:
        report = score(result, profile=self.profile)
        top = tuple(asset_to_finding(asset) for asset in top_findings(result))
        return RiskAssessment(
            score=report.score,
            grade=report.grade,
            counts=dict(report.counts),
            quantum_vulnerable=report.quantum_vulnerable,
            deprecated=report.deprecated,
            top=top,
            pq_score=report.pq_score,
            pq_grade=report.pq_grade,
        )


class PlannerAgent(Agent):
    name = "planner"

    def run(self, result: ScanResult) -> MigrationPlan:
        steps = tuple(
            MigrationStepRecord(
                wave=step.wave,
                title=step.title,
                rationale=step.rationale,
                actions=tuple(step.actions),
            )
            for step in migration_steps(result.assets)
        )
        return MigrationPlan(steps=steps)


class CriticAgent(Agent):
    name = "critic"

    def run(self, findings: FindingSet) -> Review:
        issues: list[str] = []
        seen: set[str] = set()
        for finding in findings.findings:
            if not finding.location:
                issues.append(f"{finding.algorithm}: missing location")
            if finding.severity not in {"critical", "high", "medium", "low", "info"}:
                issues.append(f"{finding.algorithm}: unknown severity {finding.severity}")
            if finding.severity != "info" and not finding.evidence:
                issues.append(f"{finding.algorithm} at {finding.location}: no evidence recorded")
            if finding.key in seen:
                issues.append(f"{finding.algorithm} at {finding.location}:{finding.line}: duplicate finding")
            seen.add(finding.key)
        return Review(issues=tuple(issues))


class MemoryAgent(Agent):
    """Запоминает находки скана и сравнивает их с прошлыми сканами цели."""

    name = "memory"

    def __init__(self, memory, target: str, scan_id: str) -> None:
        self.memory = memory
        self.target = target
        self.scan_id = scan_id

    def run(self, findings: FindingSet):
        return self.memory.remember_scan(self.scan_id, self.target, findings.findings)


class RecallAgent(Agent):
    """Ищет похожие прошлые отчёты и заметки под каждую находку.

    Объяснения тогда опираются на историю, а не на один скан: в ``history``
    для каждого алгоритма лежат найденные куски с похожестью не ниже порога.
    """

    name = "recall"

    def __init__(self, search, *, limit: int = 2, min_similarity: float = 0.2) -> None:
        self.search = search
        self.limit = limit
        self.min_similarity = min_similarity
        self.errors: list[str] = []

    def run(self, findings: FindingSet) -> dict[str, tuple[str, ...]]:
        history: dict[str, tuple[str, ...]] = {}
        for finding in findings.findings:
            if finding.algorithm in history:
                continue
            query = f"{finding.algorithm} {finding.surface} weak cryptography finding"
            snippets: list[str] = []
            try:
                results = self.search(query, limit=self.limit) or []
            except Exception as exc:  # noqa: BLE001 - recall is best-effort, never fails the scan
                self.errors.append(str(exc))
                results = []
            for item in results:
                text = str(item.get("content") or item.get("text") or item.get("summary") or "").strip()
                try:
                    score = float(item.get("similarity", item.get("score", 0.0)) or 0.0)
                except (TypeError, ValueError):
                    score = 0.0
                if text and score >= self.min_similarity:
                    snippets.append(f"({score:.2f}) {' '.join(text.split())[:240]}")
            history[finding.algorithm] = tuple(snippets)
        return history


class ExplainerAgent(Agent):
    name = "explainer"

    def __init__(self, out_dir: Path, client=None, history=None) -> None:
        self.out_dir = out_dir
        self.client = client
        self.history = history or {}

    def run(self, findings: FindingSet) -> tuple[dict[str, str], tuple[str, ...]]:
        from ..llm import explain, to_json, to_markdown

        explanations, errors = explain(findings.findings, self.client, history=self.history)
        self.out_dir.mkdir(parents=True, exist_ok=True)
        written = {}
        for name, content in (("explanations.md", to_markdown(explanations, errors)),
                              ("explanations.json", to_json(explanations, errors))):
            path = self.out_dir / name
            path.write_text(content, encoding="utf-8")
            written[name] = str(path)
        return written, tuple(errors)


class ReporterAgent(Agent):
    name = "reporter"

    def __init__(self, out_dir: Path, target: str, profile: str = "enterprise") -> None:
        self.out_dir = out_dir
        self.target = target
        self.profile = profile

    def run(self, result: ScanResult) -> dict[str, str]:
        from ..cbom import build_cbom
        from ..report import to_html, to_markdown
        from ..sarif import build_sarif

        report = score(result, profile=self.profile)
        self.out_dir.mkdir(parents=True, exist_ok=True)
        payloads = {
            "cbom.json": _dump(build_cbom(result, report, target=self.target)),
            "sarif.json": _dump(build_sarif(result, target=self.target)),
            "report.md": to_markdown(result, report, target=self.target),
            "report.html": to_html(result, report, target=self.target),
        }
        written = {}
        for name, content in payloads.items():
            path = self.out_dir / name
            path.write_text(content, encoding="utf-8")
            written[name] = str(path)
        return written


class VerifierAgent(Agent):
    name = "verifier"

    def __init__(self, findings: FindingSet) -> None:
        self.expected = len(findings.findings)

    def run(self, artifacts: dict[str, str]) -> Verification:
        import json

        checks: list[tuple[str, bool, str]] = []
        try:
            cbom = json.loads(Path(artifacts["cbom.json"]).read_text())
            checks.append(("cbom_spec", cbom.get("specVersion") == "1.6", str(cbom.get("specVersion"))))
            checks.append(("cbom_count", len(cbom.get("components", [])) == self.expected,
                           f"{len(cbom.get('components', []))}/{self.expected}"))
        except (OSError, KeyError, ValueError) as exc:
            checks.append(("cbom_readable", False, str(exc)))
            cbom = {}

        try:
            sarif = json.loads(Path(artifacts["sarif.json"]).read_text())
            results = sarif["runs"][0]["results"]
            checks.append(("sarif_version", sarif.get("version") == "2.1.0", str(sarif.get("version"))))
            checks.append(("sarif_count", len(results) == self.expected, f"{len(results)}/{self.expected}"))
        except (OSError, KeyError, ValueError) as exc:
            checks.append(("sarif_readable", False, str(exc)))

        markdown = Path(artifacts["report.md"]).read_text(encoding="utf-8")
        checks.append(("report_has_grade",
                       "Риск сегодня:" in markdown and "Готовность к постквантовой миграции:" in markdown,
                       ""))
        html = Path(artifacts["report.html"]).read_text(encoding="utf-8")
        checks.append(("report_html", "<html" in html and "Риск сегодня" in html
                       and "PQ-готовность" in html, ""))

        passed = all(ok for _, ok, _ in checks)
        return Verification(passed=passed, checks=tuple(checks))


def _dump(payload: dict) -> str:
    import json
    return json.dumps(payload, indent=2, ensure_ascii=False)


__all__ = [
    "IntakeAgent",
    "DiscoveryAgent",
    "MemoryAgent",
    "RiskAgent",
    "PlannerAgent",
    "CriticAgent",
    "ReporterAgent",
    "VerifierAgent",
]
