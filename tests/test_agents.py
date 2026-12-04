import json
from pathlib import Path

import pytest

from pqreadiness import registry
from pqreadiness.agents import (
    AgentError,
    CriticAgent,
    DiscoveryAgent,
    Finding,
    FindingSet,
    IntakeAgent,
    Orchestrator,
    PlannerAgent,
    VerifierAgent,
)
from pqreadiness.cli import main
from pqreadiness.models import CryptoAsset, ScanResult

LEGACY = """
import hashlib
import ssl

def digest(data):
    return hashlib.md5(data).hexdigest()

def ctx():
    return ssl.SSLContext(ssl.PROTOCOL_TLSv1)

def key():
    from cryptography.hazmat.primitives.asymmetric import rsa
    return rsa.generate_private_key(public_exponent=65537, key_size=1024)
"""


def project(tmp_path: Path, body: str = LEGACY) -> Path:
    root = tmp_path / "project"
    root.mkdir()
    (root / "app.py").write_text(body, encoding="utf-8")
    return root


def finding(**overrides) -> Finding:
    defaults = dict(
        algorithm="MD5", severity="critical", surface="source", location="a.py",
        line=1, replacement="SHA-256", quantum_vulnerable=False, deprecated=True,
        evidence="hashlib.md5(",
    )
    defaults.update(overrides)
    return Finding(**defaults)


def test_intake_rejects_missing_path(tmp_path):
    with pytest.raises(AgentError):
        IntakeAgent().run(([str(tmp_path / "absent")], []))


def test_intake_rejects_bad_port(tmp_path):
    with pytest.raises(AgentError):
        IntakeAgent().run(([str(tmp_path)], [("host", 0)]))


def test_intake_builds_plan(tmp_path):
    plan = IntakeAgent().run(([str(tmp_path)], [("example.com", 443)]))
    assert plan.paths == (str(tmp_path),)
    assert plan.endpoints == (("example.com", 443),)


def test_discovery_finds_legacy_algorithm(tmp_path):
    plan = IntakeAgent().run(([str(project(tmp_path))], []))
    scan = DiscoveryAgent().run(plan)
    labels = {asset.algorithm.label for asset in scan.assets}
    assert "MD5" in labels
    findings = DiscoveryAgent.as_findings(scan)
    assert findings.findings and findings.scanned_files == 1


def test_critic_flags_finding_without_evidence():
    review = CriticAgent().run(FindingSet(findings=(finding(evidence=""),), scanned_files=1, scanned_endpoints=0))
    assert not review.ok
    assert any("no evidence" in issue for issue in review.issues)


def test_critic_flags_duplicates():
    duplicate = finding()
    review = CriticAgent().run(FindingSet(findings=(duplicate, duplicate), scanned_files=1, scanned_endpoints=0))
    assert any("duplicate" in issue for issue in review.issues)


def test_critic_accepts_clean_findings():
    review = CriticAgent().run(FindingSet(findings=(finding(),), scanned_files=1, scanned_endpoints=0))
    assert review.ok


def test_planner_orders_waves_by_surface():
    scan = ScanResult()
    scan.add(CryptoAsset(registry.lookup("md5"), "source", "a.py", 1, "x"))
    scan.add(CryptoAsset(registry.lookup("rsa"), "tls", "host:443"))
    scan.add(CryptoAsset(registry.lookup("tlsv1.0"), "tls", "host:443"))
    plan = PlannerAgent().run(scan)
    assert [step.wave for step in plan.steps] == [1, 2, 3]
    assert plan.steps[0].actions


def test_orchestrator_runs_full_pipeline(tmp_path):
    root = project(tmp_path)
    out = tmp_path / "out"
    result = Orchestrator(out, str(root)).run([str(root)], [])
    assert result.verification.passed, result.verification.checks
    assert result.risk.grade in {"A", "B", "C", "D", "F"}
    assert (out / "trace.json").exists()
    agents = [item.agent for item in result.trace]
    for name in ("intake", "discovery", "risk", "planner", "critic", "reporter", "verifier"):
        assert name in agents
    trace = json.loads((out / "trace.json").read_text())
    assert all(item["status"] in {"ok", "warn", "error"} for item in trace)


def test_verifier_detects_tampered_cbom(tmp_path):
    root = project(tmp_path)
    out = tmp_path / "out"
    result = Orchestrator(out, str(root)).run([str(root)], [])
    document = json.loads(Path(result.artifacts["cbom.json"]).read_text())
    document["components"] = document["components"][:-1]
    Path(result.artifacts["cbom.json"]).write_text(json.dumps(document))

    verifier = VerifierAgent(result.findings)
    check = verifier.run(result.artifacts)
    assert not check.passed
    assert any(name == "cbom_count" and not ok for name, ok, _ in check.checks)


def test_cli_agent_writes_trace(tmp_path):
    root = project(tmp_path)
    out = tmp_path / "out"
    assert main(["agent", str(root), "--out", str(out)]) == 0
    assert (out / "report.md").exists()
    assert (out / "trace.json").exists()


def test_cli_agent_missing_path_returns_two(tmp_path):
    assert main(["agent", str(tmp_path / "absent"), "--out", str(tmp_path / "o")]) == 2


def test_cli_agent_json_summary(tmp_path, capsys):
    root = project(tmp_path)
    code = main(["agent", str(root), "--out", str(tmp_path / "o"), "--json"])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["verified"] is True
    assert payload["findings"] >= 3
