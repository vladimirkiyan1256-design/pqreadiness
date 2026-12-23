"""Stage 6 — dependency reporting completeness, VEX statements, risk dimensions."""
from __future__ import annotations

import json
from pathlib import Path

import yaml

from pqreadiness import canonical, cli, registry, report, reporting, vex
from pqreadiness.deps import VersionFinding
from pqreadiness.models import CryptoAsset, ScanResult
from pqreadiness.score import score

ROOT = Path(__file__).resolve().parents[1]


def _vf(ref, dependency="golang.org/x/crypto", version="v0.45.0", ecosystem="golang",
        location="go.mod", line=26, severity="high", **over):
    values = dict(
        ref_id=ref, dependency=dependency, version=version, ecosystem=ecosystem,
        location=location, line=line, severity=severity, cvss=7.5, kev=False,
        title=f"{dependency} advisory {ref}", url=f"https://example.invalid/{ref}",
        fixed="v0.52.0", source="osv",
    )
    values.update(over)
    return VersionFinding(**values)


def _many(refs, **over):
    return [_vf(ref, **over) for ref in refs]


def _contexts(findings):
    return cli._finding_contexts(findings)


# --- dependency completeness -------------------------------------------------

def test_every_advisory_of_one_package_is_rendered_no_cap():
    refs = [f"CVE-2026-{1000 + n}" for n in range(17)]
    contexts = _contexts(_many(refs))
    assert len(contexts) == 1
    assert contexts[0].total == 17
    assert [ref.id for ref in contexts[0].refs] == refs

    text = "\n".join(report._versions_md(contexts))
    page = report._versions_html(contexts)
    for ref in refs:
        assert ref in text
        assert ref in page
    assert "и ещё" not in text


def test_explicit_limit_still_works_for_callers():
    refs = [f"CVE-2026-{2000 + n}" for n in range(5)]
    contexts = cli._finding_contexts(_many(refs), limit=3)
    assert len(contexts[0].refs) == 3
    assert contexts[0].total == 5


def test_one_card_per_advisory_and_ids_match_scan_json():
    refs = [f"CVE-2026-{3000 + n}" for n in range(6)]
    deps = _many(refs)
    result = ScanResult(scanned_files=1)
    result.dependencies.extend(deps)
    report_score = score(result, deps)
    cards = reporting.build_cards(result, dependency_findings=deps)
    dependency_cards = [card for card in cards if card.get("affected_component") == "dependency"]
    assert len(dependency_cards) == 6
    card_ids = [card["id"] for card in dependency_cards]
    assert len(set(card_ids)) == 6
    titles = {card["title"] for card in dependency_cards}
    assert len(titles) == 6 and all(title in refs[0] or "CVE-2026-" in title for title in titles)
    scan = canonical.canonical_scan(result, report_score, target="t",
                                    dependency_findings=deps, cards=cards)
    scan_ids = {dep["id"] for dep in scan["dependencies"]}
    assert set(card_ids) <= scan_ids


def test_cards_stay_separate_across_packages_and_git_forks():
    deps = _many(["CVE-A", "CVE-B"], dependency="pkg-a", version="1.0")
    deps += _many(["CVE-C"], dependency="pkg-b", version="2.0")
    forks = [
        _vf("git@abc123", dependency="crate-a", version="0.1", ecosystem="cargo",
            location="Cargo.lock", source="git", url="https://example.invalid/fork"),
        _vf("git@abc123", dependency="crate-b", version="0.2", ecosystem="cargo",
            location="Cargo.lock", source="git", url="https://example.invalid/fork"),
    ]
    result = ScanResult(scanned_files=1)
    result.dependencies.extend(deps + forks)
    report_score = score(result, deps + forks)
    contexts = cli._finding_contexts(deps + forks)
    git_contexts = [ctx for ctx in contexts if ctx.label.endswith("@ git@abc123")]
    assert len(git_contexts) == 1 and len(git_contexts[0].refs) == 2
    cards = reporting.build_cards(result, dependency_findings=deps + forks)
    dependency_cards = [card for card in cards if card.get("affected_component") == "dependency"]
    assert len(dependency_cards) == 5
    assert report_score.dependency_count == 5


# --- VEX dependency statements ----------------------------------------------

def _vex_scan():
    return {
        "target": "repo",
        "findings": [{
            "id": "PQ-code1", "algorithm": "Ed25519", "severity": "high",
            "quantum_vulnerable": True, "deprecated": False,
        }],
        "dependencies": [
            {"id": "PQ-dep1", "dependency": "golang.org/x/crypto", "version": "v0.45.0",
             "ecosystem": "golang", "advisory": "CVE-2026-46595", "severity": "critical",
             "fixed": "v0.52.0", "source": "osv"},
            {"id": "PQ-dep2", "dependency": "quinn-proto", "version": "0.11.14",
             "ecosystem": "cargo", "advisory": "CVE-2026-145176", "severity": "high",
             "fixed": "", "source": "osv"},
            {"id": "PQ-git1", "dependency": "substrate-bn", "version": "0.6.0",
             "ecosystem": "cargo", "advisory": "", "severity": "info", "source": "git"},
        ],
    }


def test_vex_emits_under_investigation_statements_for_advisories():
    doc = vex.build_vex(_vex_scan())
    by_vuln = {s["vulnerability"]["name"]: s for s in doc["statements"]}
    assert set(by_vuln) == {"Ed25519", "CVE-2026-46595", "CVE-2026-145176"}

    dep = by_vuln["CVE-2026-46595"]
    assert dep["vulnerability"]["@id"] == "PQ-dep1"
    assert dep["status"] == vex.UNDER_INVESTIGATION
    assert dep["products"][0]["@id"] == "pkg:golang/golang.org/x/crypto@v0.45.0"
    assert dep["products"][0]["identifiers"]["purl"] == dep["products"][0]["@id"]
    assert "v0.45.0" in dep["status_notes"]
    assert "not established" in dep["status_notes"]
    assert "v0.52.0" in dep["status_notes"]
    assert "affected" not in json.dumps(dep).lower()
    assert "justification" not in dep and "not_affected" not in json.dumps(dep)

    cargo = by_vuln["CVE-2026-145176"]
    assert cargo["products"][0]["@id"] == "pkg:cargo/quinn-proto@0.11.14"
    assert cargo["status"] == vex.UNDER_INVESTIGATION

    # The code finding keeps its existing semantics.
    assert by_vuln["Ed25519"]["status"] == vex.AFFECTED
    assert by_vuln["Ed25519"]["products"][0]["@id"] == "repo"
    assert len(doc["statements"]) == 3


def test_vex_statement_ids_are_unique_and_dependency_id_is_independent():
    doc = vex.build_vex(_vex_scan())
    ids = [statement["@id"] for statement in doc["statements"]]
    assert len(ids) == len(set(ids)) == 3
    dep_statement = next(s for s in doc["statements"]
                         if s["vulnerability"]["@id"] == "PQ-dep1")
    assert dep_statement["@id"] == vex._statement_id("repo", "PQ-dep1")


def test_vex_dependency_without_advisory_or_ecosystem_is_skipped_or_falls_back():
    scan = _vex_scan()
    scan["dependencies"] = [
        {"id": "PQ-noadv", "dependency": "x", "version": "1", "ecosystem": "cargo",
         "advisory": "", "source": "osv"},
        {"id": "PQ-noeco", "dependency": "y", "version": "2", "ecosystem": "",
         "advisory": "CVE-1", "source": "osv"},
        {"id": "PQ-noname", "dependency": "", "version": "", "ecosystem": "cargo",
         "advisory": "CVE-2", "source": "osv"},
    ]
    doc = vex.build_vex(scan)
    names = [s["vulnerability"]["name"] for s in doc["statements"]]
    assert "CVE-1" in names and "CVE-2" in names and len(names) == 3
    for name in ("CVE-1", "CVE-2"):
        dep = next(s for s in doc["statements"] if s["vulnerability"]["name"] == name)
        product = dep["products"][0]
        assert product["@id"] == "pkg:generic/repo"
        assert product["identifiers"]["purl"] == "pkg:generic/repo"


# --- risk dimensions and separation -----------------------------------------

def _scenario(with_dependencies: bool):
    result = ScanResult(scanned_files=3)
    result.add(CryptoAsset(registry.lookup("md5"), "source", "a.py", 3, "hashlib.md5(x)"))
    result.add(CryptoAsset(registry.lookup("rsa"), "source", "b.py", 5, "rsa.generate_private_key()"))
    deps = _many(["CVE-X"], severity="critical") if with_dependencies else []
    result.dependencies.extend(deps)
    report_score = score(result, deps)
    scan = canonical.canonical_scan(result, report_score, target="t",
                                    dependency_findings=deps)
    return report_score, scan, deps


def test_dimensions_are_computed_from_existing_penalties():
    report_score, scan, _ = _scenario(with_dependencies=True)
    dims = scan["summary"]["dimensions"]
    assert set(dims) == {"implementation_security", "dependency_security", "pq_readiness"}
    assert dims["implementation_security"]["penalty"] == report_score.risk_penalties
    assert dims["implementation_security"]["score"] == round(
        100.0 - report_score.risk_penalties, 1)
    assert dims["dependency_security"]["penalty"] == report_score.dependency_penalties
    assert dims["dependency_security"]["score"] == round(
        100.0 - report_score.dependency_penalties, 1)
    assert dims["dependency_security"]["findings"] == report_score.dependency_total
    assert dims["dependency_security"]["rows"] == len(scan["dependencies"])
    assert dims["pq_readiness"]["score"] == report_score.pq_score
    assert dims["pq_readiness"]["grade"] == report_score.pq_grade
    for value in dims.values():
        assert value["limitations"]
    json.dumps(scan)  # serializable


def test_dependency_penalty_does_not_move_pq_readiness():
    without_score, without_scan, _ = _scenario(with_dependencies=False)
    with_score, with_scan, _ = _scenario(with_dependencies=True)
    assert with_scan["summary"]["dimensions"]["pq_readiness"]["score"] == \
        without_scan["summary"]["dimensions"]["pq_readiness"]["score"]
    assert with_score.pq_score == without_score.pq_score
    assert with_scan["summary"]["score"] < without_scan["summary"]["score"]
    # Composite score stays implementation + dependencies, exactly as before.
    assert with_scan["summary"]["score"] == round(
        100.0 - with_score.risk_penalties - with_score.dependency_penalties, 1)


def test_report_separates_the_three_risk_dimensions():
    report_score, _, _ = _scenario(with_dependencies=True)
    result = ScanResult(scanned_files=3)
    result.add(CryptoAsset(registry.lookup("md5"), "source", "a.py", 3, "hashlib.md5(x)"))
    lines = report._summary_lines(result, report_score)
    text = "\n".join(lines)
    assert "Криптографическая реализация (сегодня):" in text
    assert "Уязвимости зависимостей:" in text
    assert "Постквантовая готовность:" in text
    assert "на PQ-готовность не влияют" in text
    assert "не к PQ-готовности" in text
    # Existing headline lines are kept for consumers.
    assert any(line.startswith("Риск сегодня:") for line in lines)
    assert any(line.startswith("Готовность к постквантовой миграции:") for line in lines)


# --- PDF flags in benchmark configs -----------------------------------------

def test_benchmark_configs_enable_pdf():
    configs = sorted((ROOT / "benchmark" / "bounty-2026-12" / "configs").glob("*.yaml"))
    assert len(configs) == 4
    for path in configs:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        assert "--pdf" in data["flags"], path.name
        assert " --pdf" in data["command"], path.name
