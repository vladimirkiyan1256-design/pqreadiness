from pqreadiness import profiles, registry
from pqreadiness.cli import main
from pqreadiness.models import CryptoAsset, ScanResult
from pqreadiness.score import score


def asset(key: str, surface: str = "source", location: str = "a.rs", line: int = 1):
    return CryptoAsset(registry.lookup(key), surface, location, line=line, evidence="x")


def test_exposure_surfaces_weigh_more_than_source():
    exposed = ScanResult()
    exposed.add(asset("rsa", "tls", "https://bank.example:443"))
    shipped = ScanResult()
    shipped.add(asset("rsa", "source", "src/lib.rs"))

    exposed_report = score(exposed, profile="enterprise-pqc")
    shipped_report = score(shipped, profile="enterprise-pqc")

    assert exposed_report.pq_score < shipped_report.pq_score
    assert exposed_report.profile == "enterprise-pqc"


def test_base_enterprise_profile_keeps_the_old_weights():
    exposed = ScanResult()
    exposed.add(asset("rsa", "tls", "https://bank.example:443"))
    source = ScanResult()
    source.add(asset("rsa", "source", "src/lib.rs"))

    assert score(exposed).pq_score < score(source).pq_score


def test_migration_metric_separates_swap_from_redesign():
    result = ScanResult()
    result.add(asset("rsa", "tls", "https://bank.example:443"))
    result.add(asset("bn254", "source", "src/proof.rs"))

    report = score(result, profile="enterprise-pqc")

    assert report.migration_swap == 1
    assert report.migration_redesign == 1
    assert report.migration_redesign_labels == ["BN254"]
    assert report.migration_score == 50.0


def test_migration_is_not_reported_for_other_profiles():
    result = ScanResult()
    result.add(asset("bn254", "source"))

    report = score(result)
    assert report.migration_score is None
    assert report.migration_redesign == 0
    assert report.zk_pq_score is None
    web3 = score(result, profile="web3")
    assert web3.profile == "web3"
    assert web3.migration_score is not None


def test_today_risk_axis_does_not_depend_on_the_profile():
    result = ScanResult()
    result.add(asset("sha1", "source"))
    result.add(asset("rsa", "tls"))

    legacy = score(result)
    pqc = score(result, profile="enterprise-pqc")
    assert pqc.score == legacy.score
    assert pqc.grade == legacy.grade
    assert pqc.pq_score < legacy.pq_score


def test_web3_profile_weighs_exposure_even_without_pairing_curves():
    result = ScanResult()
    result.add(asset("rsa", "keystore"))
    result.add(asset("rsa", "source"))

    legacy = score(result)
    web3 = score(result, profile="web3")
    assert web3.profile == "web3"
    assert web3.pq_score < legacy.pq_score
    assert web3.score == legacy.score


def test_agent_pipeline_carries_the_profile(tmp_path):
    from pqreadiness.agents import Orchestrator
    from pqreadiness.cli import build_parser

    args = build_parser().parse_args(["agent", str(tmp_path), "--profile", "web3"])
    assert args.profile == "web3"

    project = tmp_path / "chain"
    project.mkdir()
    (project / "main.rs").write_text("use sha1::Sha1;\n", encoding="utf-8")
    pipeline = Orchestrator(tmp_path / "out", str(project), profile="web3").run(
        [str(project)], [])
    assert pipeline.plan.profile == "web3"


def test_profile_alias_resolves_to_enterprise_pqc():
    assert profiles.resolve("pqc").key == "enterprise-pqc"
    assert profiles.resolve("standard").key == "enterprise"
    assert set(profiles.keys()) == {"enterprise", "enterprise-pqc", "web3", "bounty"}


def test_cli_enterprise_pqc_writes_migration_metric(tmp_path, capsys):
    import json
    project = tmp_path / "bank"
    project.mkdir()
    (project / "tls.json").write_text('{"key_exchange": "ECDHE-RSA-AES128-GCM-SHA256"}\n',
                                      encoding="utf-8")
    (project / "proof.rs").write_text("let g = bn254::G1Projective::generator();\n",
                                      encoding="utf-8")
    out = tmp_path / "out"
    assert main(["scan", str(project), "--out", str(out),
                 "--profile", "enterprise-pqc"]) == 0

    markdown = (out / "report.md").read_text(encoding="utf-8")
    assert "Готовность к миграции" in markdown
    assert "BN254" in markdown

    html = (out / "report.html").read_text(encoding="utf-8")
    assert "Миграция" in html

    capsys.readouterr()
    assert main(["scan", str(project), "--out", str(out), "--profile", "enterprise-pqc",
                 "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["profile"] == "enterprise-pqc"
    assert payload["migration_score"] == 0.0
    assert payload["migration_redesign"] == 1
