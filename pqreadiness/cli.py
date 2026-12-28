from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import __version__, timestamps
from . import deps
from . import excludes
from . import manifests
from . import profiles
from .cbom import build_cbom
from .canonical import canonical_scan
from .detect import source as source_detect
from .detect import tls
from .git import source_commit
from .models import ScanResult
from .report import to_html, to_markdown
from .rulepack import build_manifest
from .sarif import build_sarif
from .vex import to_json as to_vex_json
from .score import score
from .waivers import apply_baseline, load_baseline, write_baseline


def parse_endpoint(value: str) -> tuple[str, int]:
    if ":" in value:
        host, port = value.rsplit(":", 1)
        if not port.isdigit():
            raise argparse.ArgumentTypeError(f"bad port in {value!r}")
        return host, int(port)
    return value, 443


def run_scan(paths: list[str], endpoints: list[tuple[str, int]], timeout: float,
             baseline=None, exclude_tests: bool = True, exclude=(),
             include_test_data: bool = False, policy=None,
             integration: bool = False, semantic: bool = True) -> ScanResult:
    result = ScanResult()
    if include_test_data:
        exclude_tests = False
    patterns = list(exclude or ())
    if policy is not None:
        patterns.extend(item for item in policy.exclude if item not in patterns)
        result.project_rules = list(policy.rules)
        result.policy = policy
    defaults = [] if include_test_data else list(excludes.DEFAULT_PATTERNS)
    scan_patterns = [p for p in defaults if p not in patterns] + patterns
    result.exclude_patterns = patterns
    result.default_exclude = defaults
    for path in paths:
        base = Path(path).parent if Path(path).is_file() else Path(path)
        n0 = len(result.assets)
        source_detect.scan_path(path, result, exclude_tests=exclude_tests, exclude=scan_patterns)
        for asset in result.assets[n0:]:
            asset.scan_base = str(base)
        result.dependencies.extend(manifests.scan_path(path, exclude=scan_patterns))
        for manifest in manifests.manifest_files(path, exclude=scan_patterns):
            result.manifest_files.append(str(manifest.relative_to(base)))
    if endpoints:
        tls.probe_endpoints(endpoints, result, timeout)
    result.dedupe()
    if result.scanned_files:
        from .xmodule import flow as data_flow, sequence

        try:
            source_assets = [asset for asset in result.assets
                             if asset.line and asset.location]
            for root, graph in data_flow.graphs(paths, exclude=scan_patterns,
                                                exclude_tests=exclude_tests):
                if source_assets:
                    data_flow.attach_graph(graph, source_assets)
                sequence.add(graph, root, result)
                if integration:
                    from .xmodule import integration as generated

                    summary = generated.run(graph, root, result.assets)
                    result.integration["mode"] = summary["mode"]
                    for key in ("planned", "executed", "unsupported", "inconclusive"):
                        result.integration[key] = \
                            result.integration.get(key, 0) + summary[key]
        except OSError as exc:
            print(f"warning: cross-module analysis: {exc}", file=sys.stderr)
    if result.scanned_files or not semantic:
        from .detect import semantic as semantic_pass

        summary = semantic_pass.attach(paths, result,
                                       exclude_tests=exclude_tests,
                                       exclude=scan_patterns,
                                       enabled=semantic)
        for warning in summary.get("warnings", ()):
            print(f"warning: semantic analysis: {warning}", file=sys.stderr)
        result.dedupe()
    if baseline is not None:
        apply_baseline(result, baseline)
    if policy is not None:
        policy.suppress(result)
    return result


def _resolve_layers(names: str | None, available) -> set[str]:
    """Map layer names to record kinds; plural and singular both work."""
    if not names:
        return set()
    known = set(available)
    wanted: set[str] = set()
    unknown: list[str] = []
    for item in (part.strip().lower() for part in names.split(",")):
        if not item:
            continue
        if item in known:
            wanted.add(item)
        elif item.rstrip("s") in known:
            wanted.add(item.rstrip("s"))
        else:
            unknown.append(item)
    if unknown:
        raise ValueError(f"unknown layer {', '.join(unknown)}; available: {', '.join(sorted(known))}")
    return wanted


def cve_base_path(args) -> Path | None:
    """The full NVD extract is the default; --cve-base curated picks the older
    hand-checked crypto snapshot."""
    from . import snapshot

    if getattr(args, "cve_base", "full") == "curated":
        return snapshot.CURATED
    return snapshot.SNAPSHOT


def _manifest_target(result: ScanResult, target: str, *, profile: str,
                     dataset_base: str = "", scope_name: str = "",
                     fresh_as_of: str = "") -> dict:
    """The scan manifest: rule pack, configuration and source commit."""
    commit = ""
    try:
        head = source_commit(target)
    except Exception:  # noqa: BLE001 - not a repository, or git is missing
        head = None
    if head is not None:
        commit = head.sha
    manifest = build_manifest(
        profile=profile,
        project_commit=commit,
        exclusions=getattr(result, "exclude_patterns", ()) or (),
        default_exclusions=getattr(result, "default_exclude", ()) or (),
        suppressions=getattr(result, "suppressed_fingerprints", ()) or (),
        dataset_base=dataset_base,
        fresh_as_of=fresh_as_of,
        scope_name=scope_name,
        policy=result.policy.to_json() if getattr(result, "policy", None) else None,
    )
    return manifest.to_json()


def build_vex_scan(result: ScanResult, report, *, target: str, dependency_findings=None,
                   timestamp: str | None = None) -> dict:
    from .vex import build_vex, statements_for_suppressed

    scan = canonical_scan(result, report, target=target,
                          dependency_findings=dependency_findings)
    vex = build_vex(scan, timestamp=timestamp)
    vex["statements"] += statements_for_suppressed(
        scan, sorted(result.suppressed_fingerprints),
        records=getattr(result, "suppression_records", []))
    return vex


def write_outputs(result: ScanResult, out_dir: Path, target: str, *, pdf: bool = False,
                  pdf_font: str | None = None, dataset: str | None = None,
                  compliance: bool = False, scope=None, dep_findings=None,
                  dependencies_checked: bool | None = None,
                  dependency_base: str | None = None,
                  snapshot_path: Path | None = None,
                  changes=None, profile: str = "enterprise",
                  verify_git: bool = False,
                  timestamp: str | None = None,
                  analysis: dict | None = None,
                  cards=None) -> dict[str, Path]:
    from . import changes as _changes
    from . import deps as _deps
    from . import reporting

    check = _deps.collect(result, dataset, snapshot_path=snapshot_path,
                          verify_git=verify_git) \
        if dep_findings is None else None
    if check is not None:
        dep_findings = check.findings
    if dependencies_checked is None:
        dependencies_checked = check.checked if check is not None else bool(dataset)
    if dependency_base is None:
        dependency_base = _deps.describe_base(check) if check is not None else ""
    report = score(result, dep_findings, dependencies_checked=dependencies_checked,
                   dependency_base=dependency_base, profile=profile)
    moment = timestamps.resolve(timestamp)
    stamp = timestamps.human(moment)
    result.manifest = _manifest_target(result, target, profile=profile,
                                       dataset_base=dependency_base,
                                       scope_name=getattr(scope, "name", "") or "",
                                       fresh_as_of=timestamps.date(moment))
    context = build_context(result, dataset, dep_findings)
    analysis = analysis or {}
    if cards is None:
        cards = reporting.build_cards(
            result, dependency_findings=dep_findings or [],
            findings=analysis.get("findings") or (),
            hypotheses=analysis.get("hypotheses") or (),
            verification=analysis.get("verification"),
            risk=analysis.get("risk"),
        )
    sections = reporting.build_sections(
        cards, result=result, verification=analysis.get("verification"),
        attack_paths=analysis.get("attack_paths"),
        correlation=analysis.get("correlation"), risk=analysis.get("risk"),
        research=analysis.get("research"),
        profile=profile, target=target)
    out_dir.mkdir(parents=True, exist_ok=True)
    written: dict[str, Path] = {}
    current = _changes.build(result, report, dep_findings, created=stamp, target=target)
    current.write(out_dir / _changes.SNAPSHOT_NAME)
    written[_changes.SNAPSHOT_NAME] = out_dir / _changes.SNAPSHOT_NAME
    diff = changes
    payloads = {
        "cbom.json": json.dumps(build_cbom(result, report, target=target, timestamp=moment),
                                indent=2, ensure_ascii=False),
        "sarif.json": json.dumps(build_sarif(result, target=target,
                                             dependency_findings=dep_findings),
                                 indent=2, ensure_ascii=False),
        "scan.json": json.dumps(canonical_scan(result, report, target=target,
                                               dependency_findings=dep_findings,
                                               cards=cards, sections=sections),
                                indent=2, ensure_ascii=False),
        "vex.json": to_vex_json(build_vex_scan(result, report, target=target,
                                               dependency_findings=dep_findings,
                                               timestamp=moment)),
        "report.md": to_markdown(result, report, target=target, context=context,
                                 compliance=compliance, scope=scope, changes=diff,
                                 timestamp=moment, cards=cards, sections=sections),
        "report.html": to_html(result, report, target=target, context=context,
                               compliance=compliance, scope=scope, changes=diff,
                               timestamp=moment, cards=cards, sections=sections),
    }
    for name in ("attack_paths", "correlation", "risk", "verification", "hypotheses",
                 "research"):
        if analysis.get(name) is not None:
            payloads[f"analysis-{name.replace('_', '-')}.json"] = json.dumps(
                analysis[name], indent=2, ensure_ascii=False, default=str)
    for name, content in payloads.items():
        path = out_dir / name
        path.write_text(content, encoding="utf-8")
        written[name] = path
    if pdf:
        from .pdf import FontError, render

        pdf_bytes = render(result, report, target=target, font_path=pdf_font, context=context,
                           compliance=compliance, scope=scope, changes=diff,
                           timestamp=moment, cards=cards, sections=sections)
        path = out_dir / "report.pdf"
        path.write_bytes(pdf_bytes)
        written["report.pdf"] = path
    return written


def build_context(result: ScanResult, dataset: str | None, dependency_findings=None) -> dict | None:
    from .bankdata import BankDataset, PageLookup
    from .collect import PageCache
    from .findings import problem_assets

    versions = []
    topics = []
    if dataset:
        assets, _ = problem_assets(result)
        pages = PageLookup(PageCache())
        bank = BankDataset.open(dataset, pages=pages)
        topics = bank.contexts(assets)
        versions = bank.version_contexts(result.dependencies)
    versions = _merge_versions(versions, _finding_contexts(dependency_findings or []))
    if not dataset and not versions:
        return None
    return {"topics": topics, "versions": versions}


def _finding_contexts(findings, *, limit: int | None = None) -> list:
    """Version findings as report contexts, so every base renders the same way.

    Every distinct advisory is kept: the readable report must list the same set as
    ``scan.json`` and SARIF.  ``limit`` stays available for callers that ask for a
    deliberately short list.
    """
    from .bankdata import FindingContext, Ref

    grouped: dict[tuple[str, str, str], FindingContext] = {}
    for finding in findings:
        if getattr(finding, "source", "") == "git":
            # One card per repository and commit, with its crates inside: a Cargo.lock
            # with 39 crates from 12 forks printed 39 identical cards (6 pages).
            key = ("git", finding.url or finding.dependency, finding.ref_id)
        else:
            key = (finding.dependency, finding.version, finding.location)
        ctx = grouped.get(key)
        if ctx is None:
            git = key[0] == "git"
            ctx = FindingContext(
                where=finding.location,
                places=[f"{finding.location}:{finding.line}" if finding.line else finding.location],
                label=(f"{finding.url} @ {finding.ref_id}" if git else finding.label),
                topic="version",
                total=0,
                kev=0,
                refs=[],
                scope=getattr(finding, "scope", "runtime"),
            )
            grouped[key] = ctx
        ctx.total += 1
        ctx.kev += int(finding.kev)
        git = getattr(finding, "source", "") == "git"
        product = f"{finding.dependency} {finding.version}" if git and finding.version \
            else finding.dependency
        # Crates from one fork share the `git@<sha>` id: for git refs the crate name is
        # part of the identity, otherwise the second crate was dropped from the card.
        ident = (finding.ref_id, product if git else "")
        if (limit is not None and len(ctx.refs) >= limit) or any(
                (ref.id, ref.product if ref.kind == "git" else "") == ident
                for ref in ctx.refs):
            continue
        description = finding.title
        if git:
            # The card is the fork: the note already stands in its header, so each line
            # is just the crate and the version the fork pinned.
            description = ""
        if finding.fixed:
            description = f"{description}. Исправлено в {finding.fixed}" if description \
                else f"Исправлено в {finding.fixed}"
        ctx.refs.append(Ref(
            id=finding.ref_id,
            kind="git" if git else ("osv" if finding.source == "osv" else "cve"),
            title=finding.title,
            vendor="",
            product=product,
            severity=finding.severity,
            score=finding.cvss,
            date="",
            url=finding.url,
            kev=finding.kev,
            description=description,
        ))
    return list(grouped.values())


def _merge_versions(*groups) -> list:
    """One context per manifest line, whichever base found the record."""
    merged: dict[tuple[str, str], object] = {}
    for group in groups:
        for ctx in group:
            key = (ctx.where, ctx.label)
            known = merged.get(key)
            if known is None:
                merged[key] = ctx
                continue
            known.total += ctx.total
            known.kev += ctx.kev
            # Two crates from one fork share the `git@<sha>` id, so the crate name is part
            # of the key for git refs; for CVEs the id alone is the identity.
            def key_of(ref):
                return (ref.id, ref.product if ref.kind == "git" else "")
            ids = {key_of(ref) for ref in known.refs}
            known.refs += [ref for ref in ctx.refs if key_of(ref) not in ids]
    return list(merged.values())


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pqreadiness",
        description="Inventory cryptography and grade post-quantum readiness.",
    )
    parser.add_argument("--version", action="version", version=f"pqreadiness {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="scan source paths and TLS endpoints")
    scan.add_argument("paths", nargs="+", help="files or directories to scan")
    scan.add_argument("--tls", action="append", default=[], metavar="HOST[:PORT]",
                      help="TLS endpoint to probe, repeatable")
    scan.add_argument("--out", default="pqreadiness-out", help="output directory")
    scan.add_argument("--timeout", type=float, default=5.0, help="TLS probe timeout in seconds")
    scan.add_argument("--fail-on", choices=list("ABCDEF"),
                      help="exit with status 1 when the grade is worse than this letter")
    scan.add_argument("--fail-on-pq", choices=list("ABCDEF"),
                      help="exit with status 1 when the PQ readiness grade is worse than this letter")
    scan.add_argument("--compare", metavar="DIR|FILE",
                      help="compare with the snapshot.json of a previous scan and report the diff")
    scan.add_argument("--fail-on-new", choices=["none"] + list(("critical", "high", "medium", "low")),
                      help="exit with status 1 when a finding of this severity or worse is new "
                           "since --compare")
    scan.add_argument("--baseline", metavar="FILE",
                      help="suppress findings recorded in a baseline file")
    scan.add_argument("--policy", metavar="FILE",
                      help="policy file with profile, fail thresholds, exclusions, suppressions "
                           "and project rules; defaults to .pqreadiness.yaml in the target")
    scan.add_argument("--profile", choices=profiles.keys(), default=None,
                      help="scoring profile; enterprise-pqc weighs exposure and reports swap vs "
                           "redesign, web3 keeps ZK pairing curves out of the PQ axis")
    scan.add_argument("--verify-git-deps", action="store_true",
                      help="shallow-fetch the commit of each Cargo.lock git dependency and read "
                           "its Cargo.toml; needs network, never matched against the advisory base")
    scan.add_argument("--integration-tests", action="store_true",
                      help="generate and run §7.5 integration tests for the §7.3 paths; "
                           "each test runs isolated, offline and under time and memory limits")
    scan.add_argument("--timestamp", metavar="ISO8601",
                      help="fixed scan time for reports (default: SOURCE_DATE_EPOCH or now)")
    scan.add_argument("--pdf", action="store_true", help="also write report.pdf")
    scan.add_argument("--pdf-font", metavar="TTF", help="TrueType font used for the PDF")
    scan.add_argument("--dataset", metavar="DIR",
                      help="bankfin dataset directory: add CVEs, KEV entries and advisories "
                           "for the algorithms found to the report")
    scan.add_argument("--requirements", action="store_true",
                      help="add the compliance section: PCI DSS and DORA clauses the findings "
                           "fall under")
    scan.add_argument("--import-cbom", action="append", default=[], metavar="FILE",
                      help="merge cryptographic assets from an external CycloneDX CBOM "
                           "(SonarQube sonar-cryptography, CBOMkit)")
    scan.set_defaults(exclude_tests=True)
    scan.add_argument("--cve-base", choices=("full", "curated"), default="full",
                      help="offline CVE base: the full NVD extract (default) or "
                           "the older curated crypto snapshot")
    scan.add_argument("--include-tests", dest="exclude_tests", action="store_false",
                      help="scan unit tests too: their legacy algorithms are usually "
                           "deliberate and are skipped by default")
    scan.add_argument("--exclude-tests", dest="exclude_tests", action="store_true",
                      help="skip test files and test directories (the default)")
    scan.add_argument("--include-test-data", action="store_true",
                      help="scan test corpora, examples and benchmarks too (testdata, "
                           "tests/fixtures, examples/, benches/): they hold deliberately "
                           "expired certificates, weak keys and demo code")
    scan.add_argument("--exclude", action="append", default=[], metavar="GLOB",
                      help="skip paths matching this glob, relative to each scan root and "
                           "repeatable: 'examples/**', 'vendor', 'third_party/*.py'. Directories "
                           "cover everything below them; ** crosses directories, * does not")
    scan.add_argument("--git-history", action="store_true",
                      help="write git-history.json: the commit that first introduced each finding")
    scan.add_argument("--import-cloud", action="append", default=[], metavar="FILE",
                      help="merge keys from an exported AWS KMS, GCP KMS or Azure Key Vault inventory")
    scan.add_argument("--cloud-api", action="append", default=[], choices=["aws", "gcp", "azure"],
                      help="fetch keys straight from a live provider; credentials come from the "
                           "environment (AWS_ACCESS_KEY_ID, PQREADINESS_GCP_TOKEN, "
                           "PQREADINESS_AZURE_TOKEN and friends)")
    scan.add_argument("--json", action="store_true", help="print the summary as JSON")
    scan.add_argument("--scope", metavar="FILE",
                      help="declared compliance scope (JSON or flat YAML): which frameworks "
                           "apply, the CDE boundary, public endpoints; without it every "
                           "requirement is reported as 'needs your decision'")
    scan.add_argument("--llm", action="store_true",
                      help="run §5 LLM discovery over function contexts and write unverified "
                           "hypotheses to hypotheses.json (separate from findings; needs "
                           "PQREADINESS_LLM_API_KEY and PQREADINESS_LLM_BASE_URL/MODEL)")
    scan.add_argument("--llm-allow-external", action="store_true",
                      help="consent to sending masked context to an external LLM endpoint; "
                           "a local endpoint is always allowed")
    scan.add_argument("--llm-max-calls", type=int, default=None, metavar="N",
                      help="maximum model calls across all sites (default: one per site, "
                           "at most 8)")
    scan.add_argument("--llm-max-tokens", type=int, default=8000, metavar="N",
                      help="maximum estimated tokens per model call (default: 8000)")
    scan.add_argument("--llm-max-cost-usd", type=float, default=0.0, metavar="USD",
                      help="maximum estimated cost in USD per scan; 0 disables the limit")
    scan.add_argument("--llm-cost-per-1k-tokens", type=float, default=0.0, metavar="USD",
                      help="flat price per 1000 tokens for the cost limit and usage report")
    scan.add_argument("--llm-prompt-cost-per-1k-tokens", type=float, default=0.0, metavar="USD",
                      help="prompt-token price per 1000 tokens (overrides the flat price)")
    scan.add_argument("--llm-completion-cost-per-1k-tokens", type=float, default=0.0,
                      metavar="USD",
                      help="completion-token price per 1000 tokens (overrides the flat price)")
    scan.add_argument("--llm-max-attempts", type=int, default=0, metavar="N",
                      help="maximum HTTP attempts including retries; 0 = unlimited")
    scan.add_argument("--llm-retries", type=int, default=1, metavar="N",
                      help="retry attempts for transient model errors (default: 1)")
    scan.add_argument("--deep", action="store_true",
                      help="§12 extended analysis: attack paths, correlation hypotheses and "
                           "per-class risk over the scan findings")
    scan.add_argument("--verify", action="store_true",
                      help="§6 verify hypotheses with the Verification Engine (static-only) and "
                           "promote only evidence-backed hypotheses into report cards")
    scan.add_argument("--hypotheses", metavar="FILE",
                      help="hypotheses.json for --verify (default: <out>/hypotheses.json)")
    scan.add_argument("--research", action="store_true",
                      help="§8 load the local research database and attach only its approved "
                           "rule pack; no network access and no code execution")
    scan.add_argument("--research-db", metavar="FILE",
                      help="local research database JSON for --research")

    llm_eval = sub.add_parser(
        "llm-eval",
        help="§5.11 evaluate LLM discovery on a fixed set: accuracy, latency, cost")
    llm_eval.add_argument("cases", help="eval set JSON (see tests/fixtures/llm_eval/cases.json)")
    llm_eval.add_argument("--root", help="project root (default: `project` next to the set)")
    llm_eval.add_argument("--out", default="llm-eval.json", help="JSON report to write")
    llm_eval.add_argument("--markdown", help="also write a markdown report to this path")
    llm_eval.add_argument("--client", choices=["auto", "replay", "env"], default="auto",
                          help="auto: recorded replies when every case has one, otherwise "
                               "PQREADINESS_LLM_* endpoint")
    llm_eval.add_argument("--allow-external", action="store_true",
                          help="consent to an external LLM endpoint")
    llm_eval.add_argument("--repeat", type=int, default=1,
                          help="run the set N times and report repeatability (default: 1)")
    llm_eval.add_argument("--cost-per-1k-tokens", type=float, default=None, metavar="USD",
                          help="flat price per 1000 tokens for the cost metric")
    llm_eval.add_argument("--prompt-cost-per-1k-tokens", type=float, default=None, metavar="USD",
                          help="prompt-token price per 1000 tokens")
    llm_eval.add_argument("--completion-cost-per-1k-tokens", type=float, default=None,
                          metavar="USD", help="completion-token price per 1000 tokens")
    llm_eval.add_argument("--retries", type=int, default=1, metavar="N",
                          help="retry attempts for transient model errors (default: 1)")

    baseline = sub.add_parser("baseline", help="record current findings as a baseline file")
    baseline.add_argument("paths", nargs="+", help="files or directories to scan")
    baseline.add_argument("--tls", action="append", default=[], metavar="HOST[:PORT]",
                          help="TLS endpoint to probe, repeatable")
    baseline.add_argument("--out", default="pqreadiness-baseline.json", help="baseline file to write")
    baseline.add_argument("--timeout", type=float, default=5.0, help="TLS probe timeout in seconds")

    serve = sub.add_parser("serve", help="run the local web panel")
    serve.add_argument("--host", default="127.0.0.1", help="bind address")
    serve.add_argument("--port", type=int, default=8000, help="bind port")
    serve.add_argument("--workdir", default="pqreadiness-panel", help="directory for scan artifacts")

    history = sub.add_parser("history", help="list persisted panel scans")
    history.add_argument("--workdir", default="pqreadiness-panel", help="panel work directory")
    history.add_argument("--json", action="store_true", help="print records as JSON")
    history.add_argument("--limit", type=int, default=50, help="maximum records to print")

    graph = sub.add_parser(
        "graph", help="build the cross-module dependency, call and interaction graph")
    graph.add_argument("path", help="directory to analyse")
    graph.add_argument("--out", default="graph.json", help="where to write the graph document")
    graph.add_argument("--previous", metavar="FILE",
                       help="graph.json of an earlier build; unchanged files are not re-parsed")

    xmodule_parser = sub.add_parser(
        "xmodule", help="§7 cross-module fuzzing, property tests and attack paths")
    xmodule_parser.add_argument("path", help="project directory to analyse")
    xmodule_parser.add_argument("--out", default="xmodule.json",
                                help="where to write the stage 5 document")
    xmodule_parser.add_argument("--mode", default="static-only",
                                choices=("static-only", "test-assisted",
                                         "generated-tests", "deep-testing"))
    xmodule_parser.add_argument("--corpus", help="directory for fuzz-corpus.jsonl")
    xmodule_parser.add_argument("--findings", help="scan.json for attack path discovery")

    research_parser = sub.add_parser(
        "research", help="§8 crypto research intelligence: sources, extraction, "
                         "rule candidates and human review gate")
    research_parser.add_argument("action",
                                 choices=("ingest", "ingest-files", "extract",
                                          "candidate", "review", "export",
                                          "conflicts", "status"))
    research_parser.add_argument("--db", required=True, help="research database JSON")
    research_parser.add_argument("--input", help="input JSON for ingest/extract, "
                                                 "or a file/directory for ingest-files")
    research_parser.add_argument("--source-type", help="source type for ingest-files")
    research_parser.add_argument("--publisher", help="publisher for ingest-files")
    research_parser.add_argument("--output", help="output file for export")
    research_parser.add_argument("--kind", help="candidate kind")
    research_parser.add_argument("--id", help="candidate id for review")
    research_parser.add_argument("--stage", help="next review stage")
    research_parser.add_argument("--reviewer", help="human reviewer name")
    research_parser.add_argument("--note", help="review note")
    research_parser.add_argument("--evidence", help="JSON evidence for benchmark/regression")

    benchmark_parser = sub.add_parser(
        "benchmark", help="§14.3 benchmark report: detection and LLM metrics with "
                          "dataset and methodology context")
    benchmark_parser.add_argument("--cases", required=True, metavar="FILE",
                                  help="benchmark cases JSON ({dataset, methodology, cases})")
    benchmark_parser.add_argument("--out", metavar="FILE", help="write the report JSON here")
    benchmark_parser.add_argument("--json", action="store_true",
                                  help="print the JSON report instead of Markdown")

    verify_parser = sub.add_parser(
        "verify",
        help="§6 verification engine: verify hypotheses.json and promote only "
             "evidence-backed hypotheses to findings")
    verify_parser.add_argument("hypotheses", help="hypotheses.json from scan --llm")
    verify_parser.add_argument("--root", required=True,
                               help="project root the hypothesis citations point into")
    verify_parser.add_argument("--out", default="verification.json",
                               help="where to write the verification document")
    verify_parser.add_argument("--probes", metavar="FILE",
                               help="JSON object mapping hypothesis_id to a Python probe "
                                    "script or a language program descriptor run through "
                                    "the isolated harness")
    verify_parser.add_argument("--test-assisted", action="store_true",
                               help="allow executing probes; default is static-only")

    agent = sub.add_parser("agent", help="run the agent pipeline over paths and endpoints")
    agent.add_argument("paths", nargs="+", help="files or directories to scan")
    agent.add_argument("--tls", action="append", default=[], metavar="HOST[:PORT]",
                       help="TLS endpoint to probe, repeatable")
    agent.add_argument("--out", default="pqreadiness-out", help="output directory")
    agent.add_argument("--profile", choices=profiles.keys(), default="enterprise",
                       help="scoring profile; the same one the scan command takes")
    agent.add_argument("--timeout", type=float, default=5.0, help="TLS probe timeout in seconds")
    agent.add_argument("--json", action="store_true", help="print the pipeline summary as JSON")
    agent.add_argument("--explain", action="store_true",
                       help="write explanations.md/json; uses the LLM when "
                            "PQREADINESS_LLM_API_KEY is set, rules otherwise")
    agent.add_argument("--memory", nargs="?", const="", metavar="PATH", default=None,
                       help="remember this scan and compare with past scans "
                            "(default file: pqreadiness-panel/memory.sqlite3)")
    agent.add_argument("--recall", nargs="?", const="", metavar="PALACE", default=None,
                       help="pull similar earlier reports and notes into the explanations "
                            "(needs pqreadiness[mempalace]; default palace: ~/.mempalace)")

    memory = sub.add_parser("memory", help="inspect what the agent remembers about a target")
    memory.add_argument("--workdir", default="pqreadiness-panel",
                        help="directory holding memory.sqlite3")
    memory.add_argument("--target", help="limit to one scan target")
    memory.add_argument("--as-of", metavar="DATE",
                        help="what was true at this moment, e.g. 2026-11-20T00:00:00Z")
    memory.add_argument("--history", metavar="FINGERPRINT",
                        help="print every validity window of one finding")
    memory.add_argument("--json", action="store_true", help="print as JSON")
    memory.add_argument("--dataset", metavar="DIR",
                        help="link dataset records (CVE/vendor/product/topic) into memory")
    memory.add_argument("--vendors", action="store_true",
                        help="show vendors whose crypto defects repeat in the dataset")
    memory.add_argument("--topic", action="append", metavar="NAME",
                        help="limit --vendors to one dataset topic (md5, tls1, ...), repeatable")
    memory.add_argument("--min-records", type=int, default=2,
                        help="how many crypto records make a defect repeat (default 2)")
    memory.add_argument("--limit", type=int, default=20,
                        help="max vendors to show (default 20)")

    recall = sub.add_parser(
        "recall", help="semantic search over reports and notes via MemPalace (optional)")
    recall_sub = recall.add_subparsers(dest="recall_command", required=True)
    recall_index = recall_sub.add_parser("index", help="add files to the MemPalace store")
    recall_index.add_argument("paths", nargs="+", help="files or directories to index")
    recall_index.add_argument("--palace", metavar="PATH", help="MemPalace palace directory")
    recall_index.add_argument("--wing", default=None,
                              help="wing to file the texts under (default: pqreadiness)")
    recall_search = recall_sub.add_parser("search", help="find relevant text")
    recall_search.add_argument("query", help="what to look for")
    recall_search.add_argument("--palace", metavar="PATH", help="MemPalace palace directory")
    recall_search.add_argument("--wing", default=None,
                               help="wing to search (default: pqreadiness)")
    recall_search.add_argument("--limit", type=int, default=5, help="number of results")
    recall_search.add_argument("--since", metavar="DATE", help="only text filed since this date")
    recall_search.add_argument("--json", action="store_true", help="print as JSON")

    dataset = sub.add_parser("dataset", help="inspect a bankfin dataset and fetch linked pages")
    dataset.add_argument("path", help="dataset directory or its data/ subdirectory")
    dataset.add_argument("--fetch", action="store_true",
                         help="download the pages behind record links and cache their text")
    dataset.add_argument("--layers", default=None,
                         help="comma-separated layers to show or fetch "
                              "(default: all for the summary, regulator for --fetch)")
    dataset.add_argument("--limit", type=int, default=200, help="maximum pages to fetch")
    dataset.add_argument("--delay", type=float, default=0.5,
                         help="pause between requests in seconds")
    dataset.add_argument("--refresh", action="store_true", help="ignore cached pages")
    dataset.add_argument("--import-pages", metavar="JSON",
                         help="store page texts as [{url,title,text}] in the cache "
                              "(for pages fetched outside the scanner)")
    dataset.add_argument("--json", action="store_true", help="print stats as JSON")
    dataset.add_argument("--snapshot", nargs="?", const="", metavar="PATH", default=None,
                         help="write the offline CVE-range snapshot from this dataset "
                              "(default path: pqreadiness/data/cve-ranges.json.gz)")
    return parser


def run_graph_command(args) -> int:
    from .xmodule import graph as graphmod

    previous = None
    if args.previous:
        try:
            previous = graphmod.load(args.previous)
        except (OSError, ValueError) as exc:
            print(f"error: previous graph {args.previous}: {exc}", file=sys.stderr)
            return 2
    built = graphmod.build(args.path, previous=previous)
    built.dump(args.out)
    kinds: dict[str, int] = {}
    for edge in built.edges:
        kinds[edge.kind] = kinds.get(edge.kind, 0) + 1
    unresolved = sum(1 for edge in built.edges if not edge.resolved)
    print(f"{args.out}: {len(built.files)} files ({built.reused} reused), "
          f"{len(built.nodes)} nodes, {len(built.edges)} edges "
          f"({unresolved} unresolved: " +
          ", ".join(f"{kind} {count}" for kind, count in sorted(kinds.items())) + ")")
    return 0


def run_xmodule_command(args) -> int:
    from .xmodule import attack_paths, fuzzing, graph as graphmod, modes, properties
    from . import correlation as correl, risk as riskmod

    try:
        config_mode = modes.mode_config(args.mode)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    root = Path(args.path).resolve()
    graph = graphmod.build(root)
    findings = []
    if args.findings:
        try:
            scan = json.loads(Path(args.findings).read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            print(f"error: findings {args.findings}: {exc}", file=sys.stderr)
            return 2
        findings = list(scan.get("findings") or [])
    payload = {
        "schema": "pqreadiness-xmodule-stage5/1",
        "root": str(root),
        "mode": args.mode,
        "mode_config": config_mode,
        "levels": modes.detected_levels(graph, str(root)),
        "fuzzing": fuzzing.run(graph, str(root), mode=args.mode,
                               corpus_dir=args.corpus),
        "properties": properties.run(graph, str(root), mode=args.mode),
        "attack_paths": attack_paths.discover(findings, root=str(root)),
    }
    payload["correlation"] = correl.discover(findings, payload["attack_paths"])
    payload["risk"] = riskmod.assess_all(findings)
    Path(args.out).write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
                              encoding="utf-8")
    print(f"{args.out}: mode {args.mode}, fuzz planned {payload['fuzzing']['planned']}, "
          f"properties {payload['properties']['planned']}, "
          f"attack paths {len(payload['attack_paths']['chains'])}, "
          f"correlations {len(payload['correlation']['hypotheses'])}, "
          f"risk assessed {len(payload['risk']['assessments'])}")
    return 0


def run_research_command(args) -> int:
    from .research import (candidates as rcand, conflicts as rconf,
                           connectors as rconn, extract as rextract, gate,
                           sources as rsrc)

    action = args.action
    try:
        db = gate.load(args.db) if Path(args.db).exists() else gate.empty_db()
    except (OSError, ValueError) as exc:
        print(f"error: research db {args.db}: {exc}", file=sys.stderr)
        return 2
    for key in ("sources", "knowledge", "candidates", "gate"):
        db.setdefault(key, [] if key != "gate" else {})
    for key in ("duplicates", "revisions", "conflicts", "knowledge_conflicts"):
        db.setdefault(key, [])
    try:
        if action == "ingest":
            if not args.input:
                print("error: research ingest needs --input JSON", file=sys.stderr)
                return 2
            records = json.loads(Path(args.input).read_text(encoding="utf-8"))
            if isinstance(records, dict):
                records = records.get("sources") or records.get("records") or []
            ingested = rsrc.ingest(records)
            known = {item["source_id"] for item in db["sources"]}
            known_checksums = {item.get("checksum"): item["source_id"]
                               for item in db["sources"]}
            for item in ingested["sources"]:
                if item["source_id"] in known:
                    continue
                duplicate_of = known_checksums.get(item.get("checksum"))
                if duplicate_of:
                    db["duplicates"].append({
                        "source_id": item["source_id"],
                        "duplicate_of": duplicate_of,
                        "checksum": item.get("checksum"),
                    })
                    continue
                db["sources"].append(item)
                known.add(item["source_id"])
                known_checksums[item.get("checksum")] = item["source_id"]
            db["duplicates"].extend(ingested.get("duplicates") or [])
            db["revisions"].extend(ingested.get("revisions") or [])
            db["conflicts"].extend(ingested.get("conflicts") or [])
        elif action == "ingest-files":
            if not args.input:
                print("error: research ingest-files needs --input FILE or DIR",
                      file=sys.stderr)
                return 2
            path = Path(args.input)
            options = {"source_type": args.source_type or "",
                       "publisher": args.publisher or ""}
            if path.is_dir():
                records = rconn.from_directory(path, **options)
            elif path.is_file():
                records = [rconn.from_file(path, **options)]
            else:
                print(f"error: research ingest-files: not found: {args.input}",
                      file=sys.stderr)
                return 2
            ingested = rsrc.ingest(records)
            known = {item["source_id"] for item in db["sources"]}
            known_checksums = {item.get("checksum"): item["source_id"]
                               for item in db["sources"]}
            for item in ingested["sources"]:
                if item["source_id"] in known:
                    continue
                duplicate_of = known_checksums.get(item.get("checksum"))
                if duplicate_of:
                    db["duplicates"].append({
                        "source_id": item["source_id"],
                        "duplicate_of": duplicate_of,
                        "checksum": item.get("checksum"),
                    })
                    continue
                db["sources"].append(item)
                known.add(item["source_id"])
                known_checksums[item.get("checksum")] = item["source_id"]
            db["duplicates"].extend(ingested.get("duplicates") or [])
            db["revisions"].extend(ingested.get("revisions") or [])
            db["conflicts"].extend(ingested.get("conflicts") or [])
            print(f"ingested sources: {len(ingested['sources'])}, "
                  f"duplicates: {len(ingested.get('duplicates') or [])}, "
                  f"conflicts: {len(ingested.get('conflicts') or [])}")
        elif action == "conflicts":
            report = rconf.detect(db["knowledge"], db["sources"])
            db["knowledge_conflicts"] = report["conflicts"]
            if args.output:
                Path(args.output).write_text(
                    json.dumps(report, indent=2, ensure_ascii=False) + "\n",
                    encoding="utf-8")
            print(f"conflicts: {report['count']} (human-review required)")
        elif action == "extract":
            if not args.input:
                print("error: research extract needs --input proposals JSON", file=sys.stderr)
                return 2
            proposals = json.loads(Path(args.input).read_text(encoding="utf-8"))
            if isinstance(proposals, dict):
                proposals = proposals.get("proposals") or proposals.get("knowledge") or []
            result = rextract.extract_all(db["sources"], proposals)
            known = {item["knowledge_id"] for item in db["knowledge"]}
            for item in result["knowledge"]:
                if item["knowledge_id"] not in known:
                    db["knowledge"].append(item)
            if result["refused"]:
                print(f"refused ungrounded extractions: {len(result['refused'])}")
        elif action == "candidate":
            kind = args.kind or "pattern-based"
            built = rcand.generate(db["knowledge"], kind=kind)
            for candidate in built["candidates"]:
                gate.add_candidate(db, candidate)
            if built["skipped"]:
                print(f"skipped incomplete candidates: {len(built['skipped'])}")
        elif action == "review":
            if not (args.id and args.stage and args.reviewer and args.note):
                print("error: research review needs --id --stage --reviewer --note",
                      file=sys.stderr)
                return 2
            evidence = json.loads(args.evidence) if args.evidence else {}
            gate.advance(db, args.id, args.stage, reviewer=args.reviewer,
                         note=args.note, evidence=evidence)
        elif action == "export":
            payload = gate.export_rule_pack(db)
            if args.output:
                Path(args.output).write_text(
                    json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
                    encoding="utf-8")
                print(f"{args.output}: approved {len(payload['approved'])}, "
                      f"withheld {payload['withheld']}")
            else:
                print(json.dumps(payload, indent=2, ensure_ascii=False))
        elif action == "status":
            print(f"sources {len(db['sources'])}, knowledge {len(db['knowledge'])}, "
                  f"candidates {len(db['candidates'])}, "
                  f"conflicts {len(db['conflicts']) + len(db['knowledge_conflicts'])}")
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"error: research {action}: {exc}", file=sys.stderr)
        return 2
    if action != "export" or not args.output:
        gate.save(args.db, db)
    print(f"research {action}: ok")
    return 0


def run_verify_command(args) -> int:
    from .verification import load_hypotheses, run_verification
    from .verification.engine import probe_problem

    if args.test_assisted and not args.probes:
        print("error: --test-assisted needs --probes FILE with probe scripts",
              file=sys.stderr)
        return 2
    if args.test_assisted:
        from . import harness

        if not harness.available():
            print("error: --test-assisted refused: isolated harness "
                  "(bubblewrap OS sandbox) is unavailable on this host",
                  file=sys.stderr)
            return 2
    try:
        hypotheses = load_hypotheses(args.hypotheses)
    except (OSError, ValueError) as exc:
        print(f"error: hypotheses {args.hypotheses}: {exc}", file=sys.stderr)
        return 2
    probes: dict[str, object] = {}
    if args.probes:
        try:
            loaded = json.loads(Path(args.probes).read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            print(f"error: probes {args.probes}: {exc}", file=sys.stderr)
            return 2
        if not isinstance(loaded, dict):
            print("error: probes must be a JSON object mapping hypothesis_id to a "
                  "script or program descriptor", file=sys.stderr)
            return 2
        for key, value in loaded.items():
            reason = probe_problem(value) if isinstance(key, str) else "ключ должен быть строкой"
            if reason:
                print(f"error: probe {key}: {reason}", file=sys.stderr)
                return 2
        probes = loaded
    payload = run_verification(hypotheses, args.root, probes=probes,
                               execute=bool(args.test_assisted))
    Path(args.out).write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
                              encoding="utf-8")
    counts = ", ".join(f"{name} {count}"
                       for name, count in sorted(payload["counts"].items()))
    print(f"{args.out}: {len(payload['hypotheses'])} hypothesis(es), "
          f"{len(payload['findings'])} promoted finding(s), mode {payload['mode']}"
          + (f" ({counts})" if counts else ""))
    return 0


def run_llm_eval_command(args) -> int:
    from .llm.client import client_from_env
    from .llm.evals import load_eval_set, replay_client_for, report_to_markdown, run_eval

    try:
        evalset = load_eval_set(args.cases)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    client = None
    if args.client == "replay":
        client = replay_client_for(evalset)
        if client is None:
            print("error: --client replay needs a recorded `reply` for every case",
                  file=sys.stderr)
            return 2
    elif args.client == "env":
        client = client_from_env()
        if client is None:
            print("error: PQREADINESS_LLM_API_KEY is not set", file=sys.stderr)
            return 2
    try:
        report = run_eval(
            args.cases, args.root, client=client, allow_external=args.allow_external,
            retries=args.retries, repeat=args.repeat,
            cost_per_1k_tokens=args.cost_per_1k_tokens,
            prompt_cost_per_1k=args.prompt_cost_per_1k_tokens,
            completion_cost_per_1k=args.completion_cost_per_1k_tokens)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    Path(args.out).write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n",
                              encoding="utf-8")
    if args.markdown:
        Path(args.markdown).write_text(report_to_markdown(report), encoding="utf-8")
    metrics = report["metrics"]
    print(f"{args.out}: {metrics['cases_correct']}/{metrics['cases_total']} cases correct, "
          f"precision {metrics['precision']}, recall {metrics['recall']}, "
          f"latency {metrics['latency_ms_avg_per_case']} ms/case, "
          f"cost ${metrics['cost_usd']:.6f}, status {report['status']}")
    return 1 if report["status"] == "error" else 0


def run_agent_command(args) -> int:
    from .agents import AgentError, Orchestrator
    from .llm import client_from_env
    from .memory import Memory

    endpoints = [parse_endpoint(value) for value in args.tls]
    target = ", ".join(dict.fromkeys(args.paths))
    client = client_from_env() if getattr(args, "explain", False) else None
    memory = None
    if getattr(args, "memory", None) is not None:
        memory_path = args.memory or str(Path("pqreadiness-panel") / "memory.sqlite3")
        memory = Memory(memory_path)
    recall_search = None
    if getattr(args, "recall", None) is not None:
        from . import semantic

        if not semantic.available():
            print("warning: recall needs pqreadiness[mempalace]; explanations use this scan only",
                  file=sys.stderr)
        else:
            palace = args.recall or None
            path = Path(palace) if palace else semantic.default_palace()
            if not path.exists():
                print(f"warning: recall: no palace at {path}; "
                      f"explanations use this scan only", file=sys.stderr)
            else:
                def recall_search(query, limit=2):
                    return semantic.search(query, palace=palace, limit=limit)

    try:
        pipeline = Orchestrator(args.out, target, client, memory=memory,
                                recall_search=recall_search,
                                profile=args.profile).run(args.paths, endpoints)
    except AgentError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    finally:
        if memory is not None:
            memory.close()

    if args.json:
        print(json.dumps({
            "target": target,
            "grade": pipeline.risk.grade,
            "score": pipeline.risk.score,
            "findings": len(pipeline.findings.findings),
            "waves": len(pipeline.migration.steps),
            "review_issues": list(pipeline.review.issues),
            "verified": pipeline.verification.passed,
            "checks": [{"name": name, "ok": ok, "detail": detail}
                       for name, ok, detail in pipeline.verification.checks],
            "trace": [item.as_dict() for item in pipeline.trace],
            "recall": None if pipeline.recall is None else {
                "new": list(pipeline.recall.new),
                "reopened": list(pipeline.recall.reopened),
                "returning": list(pipeline.recall.returning),
                "changed": list(pipeline.recall.changed),
                "closed": list(pipeline.recall.closed),
                "still_open": pipeline.recall.still_open,
                "recorded_at": pipeline.recall.recorded_at,
            },
            "history": {algorithm: list(snippets)
                        for algorithm, snippets in pipeline.history.items()},
            "artifacts": pipeline.artifacts,
        }, indent=2, ensure_ascii=False))
    else:
        print(f"grade {pipeline.risk.grade} ({pipeline.risk.score}/100), "
              f"{len(pipeline.findings.findings)} findings, {len(pipeline.migration.steps)} waves")
        for item in pipeline.trace:
            print(f"  [{item.status}] {item.agent}: {item.action} {item.detail}".rstrip())
        if pipeline.recall is not None and not pipeline.recall.empty:
            recall = pipeline.recall
            print(f"memory: {len(recall.new)} new, {len(recall.reopened)} reopened, "
                  f"{len(recall.returning)} returning, {len(recall.changed)} changed, "
                  f"{len(recall.closed)} closed since the last scan")
        if not pipeline.verification.passed:
            print("verification failed", file=sys.stderr)

    return 0 if pipeline.verification.passed else 1


def run_baseline_command(args) -> int:
    endpoints = [parse_endpoint(value) for value in args.tls]
    try:
        result = run_scan(args.paths, endpoints, args.timeout)
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    created = timestamps.iso()
    try:
        baseline = write_baseline(result, args.out, created)
    except OSError as exc:
        print(f"error: cannot write baseline {args.out}: {exc}", file=sys.stderr)
        return 2
    print(f"baseline: {len(baseline.fingerprints)} fingerprints written to {args.out}")
    return 0


def run_history_command(args) -> int:
    from .backfill import backfill_pq
    from .store import Store

    db = Path(args.workdir) / "history.sqlite3"
    if not db.exists():
        print(f"no scans recorded in {args.workdir}", file=sys.stderr)
        return 0
    store = Store(db)
    try:
        backfill_pq(store)
        rows = store.all(limit=args.limit)
    finally:
        store.close()
    if args.json:
        print(json.dumps([
            {"id": row.id, "target": row.target, "grade": row.grade, "score": row.score,
             "pq_grade": row.pq_grade, "pq_score": row.pq_score,
             "findings": row.findings, "created": row.created}
            for row in rows
        ], indent=2, ensure_ascii=False))
        return 0
    if not rows:
        print(f"no scans recorded in {args.workdir}", file=sys.stderr)
        return 0
    for row in rows:
        print(f"{row.created}  {row.grade}<{row.pq_grade or '-'}  {row.score:5.1f}/{row.pq_score:5.1f}  "
              f"{row.findings:4d} findings  {row.id}  {row.target}")
    return 0


def run_dataset_command(args) -> int:
    import csv
    from collections import Counter
    from urllib.parse import urlparse

    from .bankdata import BankDataset
    from .collect import PageCache, harvest

    root = Path(args.path).expanduser()
    if getattr(args, "snapshot", None) is not None:
        from . import snapshot

        target = Path(args.snapshot) if args.snapshot else snapshot.SNAPSHOT
        try:
            document = snapshot.write(root, target)
        except (OSError, ValueError) as exc:
            print(f"error: snapshot: {exc}", file=sys.stderr)
            return 2
        print(f"snapshot: {document['count']} crypto CVE ranges from {root} -> {target}"
              f" ({target.stat().st_size} bytes)")
        return 0

    try:
        dataset = BankDataset.open(root)
    except FileNotFoundError as exc:
        print(f"error: dataset: {exc}", file=sys.stderr)
        return 2

    counts = Counter(ref.kind for ref in dataset.refs)
    try:
        wanted = _resolve_layers(args.layers, dataset.kinds or counts)
    except ValueError as exc:
        print(f"error: dataset: {exc}", file=sys.stderr)
        return 2
    if wanted:
        empty = sorted(kind for kind in wanted if kind not in counts)
        if empty:
            print("слои без крипто-записей: " + ", ".join(empty)
                  + " (записи есть, но ни одна не упоминает алгоритм)", file=sys.stderr)
    kinds = {kind: count for kind, count in counts.items() if not wanted or kind in wanted}
    refs = [ref for ref in dataset.refs if not wanted or ref.kind in wanted]
    unique = {ref.url for ref in refs if ref.url}
    stats = {
        "layers": len(dataset.files),
        "records": len(refs),
        "kinds": dict(counts.most_common()) if not wanted else kinds,
        "unique_urls": len(unique),
    }
    if not args.fetch:
        if args.import_pages:
            from .collect import PageCache, import_pages

            stored = import_pages(Path(args.import_pages), PageCache())
            print(f"сохранено страниц: {stored}")
            return 0
        if args.json:
            print(json.dumps(stats, ensure_ascii=False, indent=2))
            return 0
        print(f"слоёв: {stats['layers']}, записей в индексе: {stats['records']}")
        print("по типам: " + ", ".join(f"{kind} {count}" for kind, count in Counter(kinds).most_common()))
        print(f"ссылок: {len(unique)}")
        print("добавьте --fetch, чтобы скачать страницы по ссылкам и сохранить их текст")
        return 0

    wanted = wanted or {"regulator"}
    urls = [ref.url for ref in dataset.refs if ref.url and ref.kind in wanted]
    unique_urls = list(dict.fromkeys(urls))
    domains = Counter(urlparse(url).netloc for url in unique_urls)

    cache = PageCache()
    print(f"ссылок в слоях {args.layers or ', '.join(sorted(wanted))}: {len(urls)}, "
          f"уникальных: {len(unique_urls)}, доменов: {len(domains)}")
    for domain, count in domains.most_common(8):
        print(f"  {count:5}  {domain}")

    def report(position: int, total: int, url: str, status: str) -> None:
        print(f"[{position}/{total}] {status:11} {url}", flush=True)

    fetched = harvest(unique_urls, cache, delay=args.delay, refresh=args.refresh,
                      limit=args.limit, report=report)
    if args.json:
        print(json.dumps({**stats, "fetch": fetched, "cache": str(cache.root)},
                         ensure_ascii=False, indent=2))
        return 0
    print(f"итог: ok {fetched['ok']}, из кэша {fetched['cached']}, "
          f"заблокировано {fetched['blocked']}, ошибок {fetched['error']}, "
          f"не текст {fetched['unsupported']}")
    print(f"кэш страниц: {cache.root}")
    return 0 if fetched["ok"] or fetched["cached"] else 1


def run_memory_command(args) -> int:
    from .memory import Memory, topic_label

    db = Path(args.workdir) / "memory.sqlite3"
    if not db.exists() and not args.dataset:
        print(f"no memory recorded in {db}", file=sys.stderr)
        return 1
    memory = Memory(db)
    try:
        linked = None
        if args.dataset:
            from .bankdata import BankDataset

            try:
                dataset = BankDataset.open(args.dataset)
            except (FileNotFoundError, OSError) as exc:
                print(f"error: dataset: {exc}", file=sys.stderr)
                return 1
            linked = memory.remember_records([ref for ref in dataset.refs if ref.topics])

        if args.vendors:
            if args.topic:
                topics = [topic_label(topic) for topic in args.topic]
            elif getattr(args, "target", None):
                topics = memory.open_topics(args.target)
            else:
                topics = []
            vendors = memory.vendors(min_records=args.min_records, topics=topics or None,
                                     limit=args.limit)
            memory.close()
            if args.json:
                print(json.dumps({"linked": linked, "vendors": [item.as_dict() for item in vendors]},
                                 indent=2, ensure_ascii=False))
            else:
                if linked:
                    print(f"linked {linked['records']} dataset records: {linked['vendors']} vendors, "
                          f"{linked['products']} products, {linked['topics']} topics, {linked['kev']} kev")
                if not vendors:
                    print(f"no vendor with {args.min_records}+ crypto records")
                for item in vendors:
                    topics_text = ", ".join(f"{name} {count}" for name, count in item.topics)
                    print(f"  {item.vendor:<24} {item.records:>4} defects  kev {item.kev}"
                          f"  {topics_text}")
            return 0

        if args.history:
            history = [fact for fact in memory.history(args.history) if fact.rel == "contains"]
            if args.json:
                print(json.dumps([
                    {"from": fact.valid_at, "to": fact.invalid_at,
                     "scan": fact.scan_id, **fact.props}
                    for fact in history
                ], indent=2, ensure_ascii=False))
            elif not history:
                print(f"nothing remembered for {args.history}")
            else:
                for fact in history:
                    window = fact.invalid_at or "still true"
                    print(f"{fact.valid_at} -> {window}  {fact.props.get('algorithm', fact.dst)}")
            return 0

        if args.as_of:
            open_findings = memory.open_findings(args.target, as_of=args.as_of)
        else:
            open_findings = memory.open_findings(args.target)
        summary = memory.summary(args.target)
    finally:
        memory.close()

    if args.json:
        print(json.dumps({
            "summary": summary,
            "as_of": args.as_of,
            "findings": [
                {"fingerprint": item.fingerprint, "name": item.name,
                 "algorithm": item.algorithm, "severity": item.severity,
                 "line": item.line, "valid_at": item.valid_at}
                for item in open_findings
            ],
        }, indent=2, ensure_ascii=False))
    else:
        scope = args.target or "all targets"
        when = f" as of {args.as_of}" if args.as_of else ""
        print(f"memory {summary['path']}: {scope}{when}, "
              f"open {len(open_findings)}, edges {summary['edges']}")
        for item in open_findings:
            line = f":{item.line}" if item.line else ""
            print(f"  {item.severity:<8} {item.algorithm} {line} since {item.valid_at} "
                  f"({item.fingerprint[:12]})")
    return 0


def run_recall_command(args) -> int:
    from . import semantic

    try:
        if args.recall_command == "index":
            results = semantic.index(args.paths, palace=args.palace, wing=args.wing)
            print(f"indexed {len(results)} source(s) into the palace")
            return 0
        hits = semantic.search(args.query, palace=args.palace, wing=args.wing,
                               limit=args.limit, since=args.since)
    except semantic.SemanticUnavailable as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except semantic.SemanticError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(hits, indent=2, ensure_ascii=False))
        return 0
    if not hits:
        print("nothing found")
        return 0
    for number, hit in enumerate(hits, start=1):
        text = " ".join(str(hit.get("text") or "").split())
        if len(text) > 300:
            text = text[:300] + "..."
        print(f"{number}. {hit.get('source_file') or hit.get('source_path') or '?'} "
              f"(similarity {hit.get('similarity')})")
        print(f"   {text}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "agent":
        return run_agent_command(args)

    if args.command == "baseline":
        return run_baseline_command(args)

    if args.command == "serve":
        from .web import serve

        serve(args.host, args.port, args.workdir)
        return 0

    if args.command == "history":
        return run_history_command(args)

    if args.command == "memory":
        return run_memory_command(args)

    if args.command == "recall":
        return run_recall_command(args)

    if args.command == "dataset":
        return run_dataset_command(args)

    if args.command == "graph":
        return run_graph_command(args)

    if args.command == "verify":
        return run_verify_command(args)

    if args.command == "research":
        return run_research_command(args)

    if args.command == "xmodule":
        return run_xmodule_command(args)

    if args.command == "llm-eval":
        return run_llm_eval_command(args)

    if args.command == "benchmark":
        from . import benchmark

        try:
            report = benchmark.run(args.cases)
            text = json.dumps(report, indent=2, ensure_ascii=False) if args.json \
                else benchmark.render_markdown(report)
        except ValueError as exc:
            print(f"error: benchmark: {exc}", file=sys.stderr)
            return 2
        if args.out:
            Path(args.out).write_text(
                json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(text)
        return 0

    if args.command != "scan":
        parser.print_help()
        return 2

    from .policy import PolicyError, discover as discover_policy, load_policy

    policy = None
    policy_path = getattr(args, "policy", None)
    if policy_path is None:
        policy_path = discover_policy(args.paths[0])
    if policy_path is not None:
        try:
            policy = load_policy(policy_path)
        except PolicyError as exc:
            print(f"error: policy: {exc}", file=sys.stderr)
            return 2
        for message in policy.warnings:
            print(f"warning: policy: {message}", file=sys.stderr)
        if args.profile and policy.profile and args.profile != policy.profile:
            print(f"warning: policy: --profile {args.profile} overrides "
                  f"the policy profile {policy.profile}", file=sys.stderr)
        args.profile = args.profile or policy.profile or "enterprise"
        args.fail_on = args.fail_on or policy.fail_on
        args.fail_on_pq = args.fail_on_pq or policy.fail_on_pq
        if args.fail_on_new is None and policy.fail_on_new:
            args.fail_on_new = policy.fail_on_new
    args.profile = args.profile or "enterprise"
    settings = (policy.settings if policy is not None else {}) or {}
    analyzers = set(settings.get("analyzers") or ())
    if "deep" in analyzers:
        args.deep = True
    out_dir = Path(args.out)
    if "verification" in analyzers:
        if args.hypotheses or (out_dir / "hypotheses.json").exists():
            args.verify = True
        else:
            print("warning: policy analyzer verification needs hypotheses "
                  "(run --llm or pass --hypotheses); skipped", file=sys.stderr)
    research_cfg = settings.get("research") or {}
    if "research" in analyzers and not args.research and research_cfg.get("db"):
        args.research = True
        args.research_db = args.research_db or str(research_cfg["db"])
    if args.research and not args.research_db and research_cfg.get("db"):
        args.research_db = str(research_cfg["db"])

    endpoints = [parse_endpoint(value) for value in args.tls]
    baseline = None
    if args.baseline:
        try:
            baseline = load_baseline(args.baseline)
        except (OSError, ValueError) as exc:
            print(f"error: baseline {args.baseline}: {exc}", file=sys.stderr)
            return 2
    try:
        result = run_scan(args.paths, endpoints, args.timeout, baseline,
                          exclude_tests=getattr(args, "exclude_tests", True),
                          exclude=getattr(args, "exclude", []),
                          include_test_data=getattr(args, "include_test_data", False),
                          policy=policy,
                          integration=getattr(args, "integration_tests", False))
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.import_cbom:
        from .external import import_cbom

        for path in args.import_cbom:
            try:
                imported, skipped = import_cbom(path, result)
            except (OSError, ValueError) as exc:
                print(f"error: CBOM {path}: {exc}", file=sys.stderr)
                return 2
            print(f"imported {imported} asset(s) from {path}", file=sys.stderr)
            for message in skipped:
                print(f"warning: {message}", file=sys.stderr)
        result.dedupe()

    if args.import_cloud:
        from .cloud import CloudError, import_cloud

        for path in args.import_cloud:
            try:
                imported, skipped = import_cloud(path, result)
            except (OSError, CloudError) as exc:
                print(f"error: cloud inventory {path}: {exc}", file=sys.stderr)
                return 2
            print(f"imported {imported} key(s) from {path}", file=sys.stderr)
            for message in skipped:
                print(f"warning: {message}", file=sys.stderr)
        result.dedupe()

    if args.cloud_api:
        from .cloud import CloudError
        from .cloud_live import import_live_cloud

        for provider in args.cloud_api:
            try:
                imported, skipped = import_live_cloud(provider, result)
            except (OSError, CloudError) as exc:
                print(f"error: live {provider} inventory: {exc}", file=sys.stderr)
                return 2
            print(f"imported {imported} key(s) from live {provider}", file=sys.stderr)
            for message in skipped:
                print(f"warning: {message}", file=sys.stderr)
        result.dedupe()

    dataset = args.dataset or os.environ.get("PQREADINESS_DATASET")
    target = ", ".join(dict.fromkeys(args.paths))
    out_dir = Path(args.out)
    from .pdf import FontError
    from .scope import load as load_scope

    scope = None
    if args.requirements and getattr(args, "scope", None):
        try:
            scope = load_scope(args.scope)
        except (OSError, ValueError) as exc:
            print(f"error: scope: {exc}", file=sys.stderr)
            return 2

    dep_check = deps.collect(result, dataset, snapshot_path=cve_base_path(args),
                             verify_git=getattr(args, "verify_git_deps", False))
    dep_findings = dep_check.findings
    report = score(result, dep_findings, dependencies_checked=dep_check.checked,
                   dependency_base=deps.describe_base(dep_check), profile=args.profile)
    from . import changes as _changes

    diff = None
    if args.compare:
        try:
            previous = _changes.load(args.compare)
        except (OSError, ValueError) as exc:
            print(f"error: snapshot {args.compare}: {exc}", file=sys.stderr)
            return 2
        current = _changes.build(result, report, dep_findings, target=target)
        diff = _changes.compare(previous, current)
    elif args.fail_on_new:
        print("error: --fail-on-new needs --compare", file=sys.stderr)
        return 2

    analysis: dict = {}
    llm_summary = None
    if args.llm:
        from .llm import Budget, client_from_env
        from .llm.pipeline import run_llm_discovery

        budget = None
        if (args.llm_max_calls is not None or args.llm_max_tokens != 8000
                or args.llm_max_cost_usd or args.llm_cost_per_1k_tokens
                or args.llm_prompt_cost_per_1k_tokens
                or args.llm_completion_cost_per_1k_tokens or args.llm_max_attempts):
            budget = Budget(
                max_calls=args.llm_max_calls if args.llm_max_calls is not None else 8,
                max_tokens=args.llm_max_tokens,
                max_cost_usd=args.llm_max_cost_usd,
                cost_per_1k_tokens=args.llm_cost_per_1k_tokens,
                prompt_cost_per_1k=args.llm_prompt_cost_per_1k_tokens,
                completion_cost_per_1k=args.llm_completion_cost_per_1k_tokens,
                max_attempts=args.llm_max_attempts,
            )
        out_dir.mkdir(parents=True, exist_ok=True)
        discovery = run_llm_discovery(
            result, args.paths, out_dir, target, client=client_from_env(),
            allow_external=args.llm_allow_external, budget=budget,
            retries=args.llm_retries)
        llm_summary = discovery

    if args.verify:
        from .verification import load_hypotheses, run_verification

        hyp_path = Path(args.hypotheses) if args.hypotheses else out_dir / "hypotheses.json"
        if not hyp_path.exists():
            print(f"error: --verify: hypotheses file not found: {hyp_path} "
                  "(pass --hypotheses FILE or run with --llm)", file=sys.stderr)
            return 2
        try:
            hypotheses = load_hypotheses(hyp_path)
        except (OSError, ValueError) as exc:
            print(f"error: hypotheses {hyp_path}: {exc}", file=sys.stderr)
            return 2
        analysis["hypotheses"] = hypotheses
        analysis["verification"] = run_verification(hypotheses, args.paths[0], execute=False)
        analysis["findings"] = list(analysis["verification"].get("findings") or [])

    if args.deep:
        from . import correlation as _correlation
        from . import risk as _risk
        from .xmodule import attack_paths as _attack_paths

        doc = canonical_scan(result, report, target=target,
                             dependency_findings=dep_findings)
        records = (list(doc.get("findings") or []) + list(doc.get("dependencies") or [])
                   + list(analysis.get("findings") or []))
        try:
            paths = _attack_paths.discover(records, root=args.paths[0])
            analysis["attack_paths"] = paths
            analysis["correlation"] = _correlation.discover(records, paths)
            analysis["risk"] = _risk.assess_all(records)
        except (ValueError, KeyError, TypeError) as exc:
            print(f"warning: deep analysis: {exc}", file=sys.stderr)

    if args.research or args.research_db:
        from .research import gate as _research_gate

        if not args.research_db:
            print("error: --research needs --research-db FILE (local research database)",
                  file=sys.stderr)
            return 2
        try:
            db = _research_gate.load(args.research_db)
            pack = _research_gate.export_rule_pack(db)
        except (OSError, ValueError) as exc:
            print(f"error: research {args.research_db}: {exc}", file=sys.stderr)
            return 2
        analysis["research"] = {
            "db": str(args.research_db),
            "approved": len(pack.get("approved") or []),
            "withheld": pack.get("withheld", 0),
            "network": False,
            "rulepack": pack,
        }

    try:
        written = write_outputs(result, out_dir, target, pdf=args.pdf, pdf_font=args.pdf_font,
                                dataset=dataset, compliance=args.requirements, scope=scope,
                                dep_findings=dep_findings,
                                dependencies_checked=dep_check.checked,
                                dependency_base=deps.describe_base(dep_check),
                                snapshot_path=cve_base_path(args),
                                changes=diff, profile=args.profile,
                                verify_git=getattr(args, "verify_git_deps", False),
                                timestamp=getattr(args, "timestamp", None),
                                analysis=analysis)
    except FileNotFoundError as exc:
        print(f"error: dataset: {exc}", file=sys.stderr)
        return 2
    except FontError as exc:
        print(f"warning: pdf not generated: {exc}", file=sys.stderr)
        written = write_outputs(result, out_dir, target, dataset=dataset,
                                compliance=args.requirements, scope=scope, changes=diff,
                                profile=args.profile,
                                verify_git=getattr(args, "verify_git_deps", False),
                                timestamp=getattr(args, "timestamp", None),
                                analysis=analysis)

    if llm_summary is not None:
        written["hypotheses.json"] = out_dir / "hypotheses.json"
        print(f"LLM discovery: {llm_summary['status']} — "
              f"{len(llm_summary['hypotheses'])} unverified hypothesis(es) in hypotheses.json",
              file=sys.stderr)
        for message in llm_summary["errors"]:
            print(f"  warning: {message}", file=sys.stderr)
    if args.verify:
        counts = ", ".join(f"{name} {count}"
                           for name, count in sorted(analysis["verification"]["counts"].items()))
        print(f"verification: {len(analysis['verification']['hypotheses'])} hypothesis(es), "
              f"{len(analysis['findings'])} promoted finding(s), mode "
              f"{analysis['verification']['mode']}" + (f" ({counts})" if counts else ""),
              file=sys.stderr)
    if args.deep and analysis.get("attack_paths") is not None:
        print(f"deep analysis: {len(analysis['attack_paths'].get('chains') or [])} attack "
              f"chain(s), {len((analysis.get('correlation') or {}).get('hypotheses') or [])} "
              f"correlation hypothesis(es)", file=sys.stderr)
    if args.research or args.research_db:
        research = analysis.get("research") or {}
        print(f"research: approved {research.get('approved', 0)}, "
              f"withheld {research.get('withheld', 0)}", file=sys.stderr)

    if args.git_history:
        from .git import GitError, history_report, is_repo

        if is_repo(args.paths[0]):
            # asset.location is relative to each scan target's base; group the
            # assets by that base so every group resolves against its own
            # directory (a single base would misattribute other targets).
            groups: dict[str, list[dict]] = {}
            for asset in result.assets:
                if asset.surface != "source":
                    continue
                groups.setdefault(asset.scan_base, []).append(
                    {"algorithm": asset.algorithm.label, "severity": asset.algorithm.severity,
                     "location": asset.location, "line": asset.line, "evidence": asset.evidence})
            try:
                rows: list[dict] = []
                for scan_base, items in groups.items():
                    rows.extend(history_report(
                        args.paths[0], items,
                        base=Path(scan_base) if scan_base else None))
            except GitError as exc:
                print(f"warning: git history: {exc}", file=sys.stderr)
            else:
                (out_dir / "git-history.json").write_text(
                    json.dumps(rows, indent=2, ensure_ascii=False), encoding="utf-8")
                traced = sum(1 for row in rows if row["commit"])
                print(f"git history: {traced}/{len(rows)} asset(s) traced to a commit",
                      file=sys.stderr)
                written["git-history.json"] = out_dir / "git-history.json"
        else:
            print("warning: git history requested, but the target is not a git repository",
                  file=sys.stderr)

    if args.json:
        payload = {
            "target": target,
            "grade": report.grade,
            "score": report.score,
            "pq_grade": report.pq_grade,
            "pq_score": report.pq_score,
            "pq_penalty": report.pq_penalties,
            "profile": report.profile,
            "zk_curve_count": report.zk_curve_count,
            "zk_curve_penalty": report.zk_curve_penalties,
            "dependencies_unverified": report.dependency_unverified,
            "assets": len(result.assets),
            "counts": report.counts,
            "quantum_vulnerable": report.quantum_vulnerable,
            "deprecated": report.deprecated,
            "suppressed": result.suppressed,
            "hybrid_covered": result.hybrid_covered,
            "skipped_tests": result.skipped_tests,
            "excluded": result.excluded,
            "exclude": list(result.exclude_patterns),
            "exclude_default": list(result.default_exclude),
            "warnings": result.warnings,
            "errors": result.errors,
            "changes": diff.to_json() if diff is not None else None,
            "outputs": {name: str(path) for name, path in written.items()},
        }
        if report.profile in ("web3", "bounty"):
            payload["zk_pq_grade"] = report.zk_pq_grade
            payload["zk_pq_score"] = report.zk_pq_score
        if report.migration_score is not None:
            payload["migration_score"] = report.migration_score
            payload["migration_swap"] = report.migration_swap
            payload["migration_redesign"] = report.migration_redesign
        if report.bug_score is not None:
            payload["bug_grade"] = report.bug_grade
            payload["bug_score"] = report.bug_score
            payload["bug_findings"] = report.bug_findings
            payload["bug_critical"] = report.bug_critical
            payload["bug_high"] = report.bug_high
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        if report.bug_score is not None:
            print(f"crypto bugs (bounty) {report.bug_grade} ({report.bug_score}/100), "
                  f"findings {report.bug_findings} "
                  f"(critical {report.bug_critical}, high {report.bug_high}), "
                  f"{len(result.assets)} assets")
        else:
            print(f"risk today {report.grade} ({report.score}/100), "
                  f"PQ readiness {report.pq_grade} ({report.pq_score}/100), "
                  f"{len(result.assets)} assets")
        print(f"  critical {report.counts.get('critical', 0)}, high {report.counts.get('high', 0)}, "
              f"medium {report.counts.get('medium', 0)}, low {report.counts.get('low', 0)}")
        if report.bug_score is None:
            print(f"  quantum-vulnerable {report.quantum_vulnerable}, "
                  f"deprecated {report.deprecated}")
        if report.profile == "web3" and report.zk_curve_count:
            print(f"  ZK primitives (out of PQ axis): PQ for ZK {report.zk_pq_grade} "
                  f"({report.zk_pq_score}/100), pairing curves {report.zk_curve_count}")
        if report.profile == "enterprise-pqc":
            print(f"  migration: swap {report.migration_swap}, redesign "
                  f"{report.migration_redesign} ({report.migration_score}% replaceable)")
        if result.suppressed:
            print(f"  suppressed by baseline: {result.suppressed}")
        if result.hybrid_covered:
            print(f"  covered by hybrid ML-KEM exchange: {result.hybrid_covered}")
        if result.skipped_tests:
            print(f"  skipped test files: {result.skipped_tests}")
        if result.excluded:
            skipped = ", ".join(result.exclude_patterns) or \
                "тестовые корпуса, примеры и бенчмарки по умолчанию"
            print(f"  excluded: {result.excluded} files ({skipped})")
        for warning in result.warnings:
            print(f"  warning: {warning}")
        print(f"  report: {written['report.md']}")
        if report.dependency_total:
            print(f"  dependency CVEs: {report.dependency_total}"
                  + (f", KEV {report.dependency_kev}" if report.dependency_kev else "")
                  + f" (penalty {report.dependency_penalties:g})")
        elif report.dependency_count and not report.dependencies_checked:
            print(f"  dependency CVEs: not checked (no --dataset, "
                  f"{report.dependency_count} dependencies in manifests)")
        elif report.dependency_count and dep_check is not None and dep_check.checked:
            bases = []
            if dep_check.source.startswith("snapshot"):
                from . import snapshot as _snapshot

                bases.append(f"offline snapshot: {_snapshot.describe().get('count', 0)} crypto CVE ranges")
            if dep_check.base:
                from . import ecosystems as _osv

                counted = ", ".join(f"{name} {meta['count']}"
                                    for name, meta in dep_check.base.items())
                bases.append(f"OSV: {counted} (slice {_osv.slice_date()})")
            print(f"  dependency CVEs: 0 of {report.dependency_count} dependencies in manifests"
                  f" ({'; '.join(bases)})")
        if result.errors:
            print(f"  warnings: {len(result.errors)} (see report)")

    if diff is not None:
        when = diff.created_before or "прошлого скана"
        if diff.empty and not diff.grade_moved:
            print(f"  since {when}: no change")
        else:
            print(f"  since {when}: new {len(diff.new)} finding(s), "
                  f"{len(diff.new_dependencies)} new vulnerable dependency(ies); "
                  f"fixed {len(diff.fixed)}, closed {len(diff.fixed_dependencies)}")
            if diff.grade_moved:
                print(f"  grade {diff.grade_before} ({diff.score_before:g}) -> "
                      f"{diff.grade_after} ({diff.score_after:g})")
    if args.fail_on:
        threshold = "FDCBA".index(args.fail_on)
        if "FDCBA".index(report.grade) < threshold:
            print(f"grade {report.grade} is worse than required {args.fail_on}", file=sys.stderr)
            for finding in dep_findings:
                print(f"  {finding.label}: {finding.ref_id} (CVSS {finding.cvss})",
                      file=sys.stderr)
            return 1
    if args.fail_on_pq:
        threshold = "FDCBA".index(args.fail_on_pq)
        if "FDCBA".index(report.pq_grade) < threshold:
            print(f"PQ readiness {report.pq_grade} is worse than required {args.fail_on_pq}",
                  file=sys.stderr)
            return 1
    if args.fail_on_new and diff is not None:
        if args.fail_on_new != "none":
            worst = diff.worst_new
            rank = _changes.SEVERITY_ORDER.index(args.fail_on_new)
            if worst is not None and _changes._rank(worst) <= rank:
                print(f"new {worst} finding since {diff.created_before or 'the previous scan'}",
                      file=sys.stderr)
                for item in diff.new + diff.new_dependencies:
                    if _changes._rank(item.get("severity") or "") <= rank:
                        label = item.get("algorithm") or item.get("id")
                        print(f"  {label} — {item.get('location')}", file=sys.stderr)
                return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
