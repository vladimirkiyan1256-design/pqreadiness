import json

from pqreadiness import profiles, registry
from pqreadiness.cli import main
from pqreadiness.models import CryptoAsset, ScanResult
from pqreadiness.report import to_html, to_markdown
from pqreadiness.score import score


def asset(key: str, surface: str = "source", location: str = "a.rs", line: int = 1):
    return CryptoAsset(registry.lookup(key), surface, location, line=line, evidence="x")


def test_bounty_profile_resolves_with_aliases():
    prof = profiles.resolve("bounty")
    assert prof.key == "bounty"
    assert prof.bugs is True
    assert prof.exclude_zk_curves is True
    assert profiles.resolve("web3-bounty").key == "bounty"
    assert profiles.resolve("bug-bounty").key == "bounty"


def test_bug_axis_counts_only_implementation_bugs():
    result = ScanResult()
    result.add(asset("bls-unchecked-point", location="src/verify.rs", line=10))
    result.add(asset("constant-time-compare", location="src/tag.rs", line=4))
    result.add(asset("rsa", "tls", "https://bank.example:443"))

    report = score(result, profile="bounty")

    assert report.bug_findings == 2
    assert report.bug_high == 1
    assert report.bug_critical == 0
    assert report.bug_score is not None and report.bug_score < 100
    assert report.bug_grade in "ABCDEF"


def test_clean_crypto_has_full_bug_score():
    result = ScanResult()
    result.add(asset("sha256", location="src/hash.rs"))

    report = score(result, profile="bounty")

    assert report.bug_findings == 0
    assert report.bug_score == 100.0
    assert report.bug_grade == "A"


def test_bug_axis_is_absent_for_other_profiles():
    result = ScanResult()
    result.add(asset("bls-unchecked-point"))

    report = score(result)

    assert report.bug_findings == 0
    assert report.bug_score is None
    assert report.bug_grade is None


def test_bounty_reports_name_the_bug_axis():
    result = ScanResult()
    result.add(asset("bls-unchecked-point", location="src/verify.rs", line=10))

    md = to_markdown(result, score(result, profile="bounty"), target="chain")
    page = to_html(result, score(result, profile="bounty"), target="chain")

    assert "Баги криптографии (bounty)" in md
    assert "Почему это баг:" in md
    assert "Баги криптографии" in page


def test_cli_bounty_profile_scan(tmp_path, capsys):
    project = tmp_path / "chain"
    project.mkdir()
    (project / "verify.rs").write_text(
        "fn check(p: &[u8]) { let r = blst_p1_uncompress(p); }\n", encoding="utf-8")
    out = tmp_path / "out"

    code = main(["scan", str(project), "--out", str(out), "--profile", "bounty", "--json"])
    printed = capsys.readouterr().out

    assert code == 0
    payload = json.loads(printed)
    assert payload["profile"] == "bounty"
    assert "bug_score" in payload
    assert (out / "report.md").exists()
