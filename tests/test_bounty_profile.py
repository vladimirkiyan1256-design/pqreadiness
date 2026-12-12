import json

from pqreadiness import profiles, registry
from pqreadiness.cli import main
from pqreadiness.models import CryptoAsset, ScanResult
from pqreadiness.report import to_html, to_markdown
from pqreadiness.score import score


def asset(key: str, surface: str = "source", location: str = "a.rs", line: int = 1):
    return CryptoAsset(registry.lookup(key), surface, location, line=line, evidence="x")


def _glyphs(text: str) -> bytes:
    from pqreadiness.pdf import find_default_font, load_font
    from pqreadiness.pdf.fonts import encode_text

    return encode_text(text, load_font(find_default_font())).encode()


def _pdf_streams(result: ScanResult, profile: str | None) -> bytes:
    import re
    import zlib

    from pqreadiness.pdf import render

    report = score(result, profile=profile) if profile else score(result)
    pdf = render(result, report, target="chain", font_path=None)
    content = b""
    for chunk in re.findall(rb"stream\r?\n(.*?)endstream", pdf, re.S):
        try:
            content += zlib.decompress(chunk)
        except zlib.error:
            continue
    return content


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


def test_bounty_reports_drop_the_pq_migration_plan():
    import re
    import zlib

    from pqreadiness.pdf import find_default_font, load_font, render
    from pqreadiness.pdf.fonts import encode_text

    result = ScanResult()
    result.add(asset("sha1", location="src/hash.rs"))

    md = to_markdown(result, score(result, profile="bounty"), target="chain")
    page = to_html(result, score(result, profile="bounty"), target="chain")
    assert "План миграции" not in md
    assert "План миграции" not in page
    assert "при миграции" not in md and "при миграции" not in page

    enterprise_md = to_markdown(result, score(result), target="chain")
    enterprise_page = to_html(result, score(result), target="chain")
    assert "## План миграции" in enterprise_md
    assert "<h2>План миграции</h2>" in enterprise_page

    face = load_font(find_default_font())
    needle = encode_text("План миграции", face).encode()

    def pdf_text(profile):
        pdf = render(result, score(result, profile=profile), target="chain", font_path=None)
        content = b""
        for chunk in re.findall(rb"stream\r?\n(.*?)endstream", pdf, re.S):
            try:
                content += zlib.decompress(chunk)
            except zlib.error:
                continue
        return content

    assert needle not in pdf_text("bounty")
    assert needle in pdf_text("enterprise")


def test_tls_verification_bug_sits_on_the_bounty_axis():
    result = ScanResult()
    result.add(asset("tls-verify-disabled", location="client.py"))

    report = score(result, profile="bounty")
    assert report.bug_findings == 1
    assert report.bug_high == 1
    assert report.bug_grade == "A"  # one high finding costs 12 of 100
    md = to_markdown(result, report, target="svc")
    assert "TLS certificate verification disabled" in md
    assert "Почему это баг" in md


def test_bounty_reports_hide_the_pq_framing():
    result = ScanResult()
    result.add(asset("sha1", location="src/hash.rs"))

    md = to_markdown(result, score(result, profile="bounty"), target="chain")
    page = to_html(result, score(result, profile="bounty"), target="chain")
    assert md.startswith("# Баги криптографии: bug-bounty")
    for needle in ("Риск сегодня", "PQ-готовность", "Квантово-уязвимых", "Первоисточник"):
        assert needle not in md, needle
        assert needle not in page, needle

    enterprise_md = to_markdown(result, score(result), target="chain")
    enterprise_page = to_html(result, score(result), target="chain")
    for needle in ("Риск сегодня", "PQ-готовность", "Квантово-уязвимых"):
        assert needle in enterprise_md, needle
        assert needle in enterprise_page, needle

    bounty_pdf = _pdf_streams(result, "bounty")
    enterprise_pdf = _pdf_streams(result, None)
    for needle in ("Риск сегодня", "PQ-готовность", "квантово-уязвимых", "План миграции"):
        glyphs = _glyphs(needle)
        assert glyphs not in bounty_pdf, needle
        if needle != "План миграции":
            assert glyphs in enterprise_pdf, needle
    bug_result = ScanResult()
    bug_result.add(asset("bls-unchecked-point", location="src/verify.c", line=3))
    assert _glyphs("Почему это баг") in _pdf_streams(bug_result, "bounty")


def test_bounty_reports_carry_the_why_column_in_html_and_pdf():
    import re
    import zlib

    from pqreadiness.pdf import render

    result = ScanResult()
    result.add(asset("bls-unchecked-point", location="src/verify.rs", line=10))

    page = to_html(result, score(result, profile="bounty"), target="chain")
    assert "<th>Почему это баг</th>" in page
    assert "data-label='Почему это баг'" in page
    assert "<th>Почему это баг</th>" not in to_html(result, score(result), target="chain")

    pdf = render(result, score(result, profile="bounty"), target="chain", font_path=None)
    content = b""
    for chunk in re.findall(rb"stream\r?\n(.*?)endstream", pdf, re.S):
        try:
            content += zlib.decompress(chunk)
        except zlib.error:
            continue
    from pqreadiness.pdf import find_default_font, load_font
    from pqreadiness.pdf.fonts import encode_text

    face = load_font(find_default_font())
    assert encode_text("Почему это баг:", face).encode() in content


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
