"""Stage 2: semantic analyzers connected to the main scan pipeline."""
from __future__ import annotations

import socket

from pqreadiness import finding
from pqreadiness.cli import run_scan
from pqreadiness.detect import semantic


def write(root, name, text):
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def test_analyze_reports_taint_and_state_findings_as_findings(tmp_path):
    write(tmp_path, "svc.py", (
        "import hashlib\n"
        "import random\n"
        "\n"
        "def handle(payload):\n"
        "    return hashlib.md5(payload).hexdigest()\n"
        "\n"
        "def make_key():\n"
        "    random.seed(42)\n"
        "    return random.randbytes(32)\n"
    ))
    records, summary = semantic.analyze([str(tmp_path)])
    taint = [r for r in records if r.rule_id == "taint-flow"]
    state = [r for r in records if r.rule_id == "rng-reseeded-deterministic"]
    assert taint and state
    record = taint[0]
    assert record.file == "svc.py"
    assert record.data_flow.tainted is True
    assert record.data_flow_status in {"confirmed_path", "hypothetical_path"}
    assert record.analysis_completeness == "partial"
    assert record.reachability == "unknown"
    assert record.confidence in {"low", "medium"}
    assert record.legacy_asset is not None
    assert record.data_flow.paths[0]["steps"]
    assert record.data_flow.paths[0]["sink"]["function"] == "handle"
    assert state[0].file == "svc.py"
    assert state[0].confidence in {"low", "medium"}
    assert state[0].analysis_completeness == "partial"
    assert summary["status"] == "ok"
    assert summary["offline"] is True
    assert summary["unknown"]
    assert summary["components"]["taint"]["reported"] >= 1
    assert summary["components"]["state"]["findings"] == 1
    assert summary["components"]["call-graph"]["status"] == "ok"
    assert summary["components"]["ast-frontends"]["frontends"]


def test_sanitized_taint_is_not_a_finding(tmp_path):
    write(tmp_path, "safe.py", (
        "import hashlib\n"
        "\n"
        "def handle(password):\n"
        "    digest = hashlib.sha256(password).hexdigest()\n"
        "    return digest\n"
    ))
    records, summary = semantic.analyze([str(tmp_path)])
    assert not [r for r in records if r.rule_id == "taint-flow"]
    assert summary["components"]["taint"]["sanitized"] >= 1


def test_finding_without_analyzer_specific_confidence_is_neutral():
    record = finding.from_semantic(
        "state-rule", title="State rule", category="implementation_bug",
        location="x.py", line=3, evidence="e", legacy=False)
    assert record.confidence == "unknown"
    assert record.analysis_completeness == "unknown"
    assert record.reachability == "unknown"
    assert record.data_flow.complete is False
    assert record.data_flow.tainted is False
    assert record.legacy_asset is None
    assert record.exploitability == "unknown"


def test_unavailable_component_is_reported_not_treated_as_clean(tmp_path, monkeypatch):
    write(tmp_path, "svc.py", (
        "import hashlib\n"
        "\n"
        "def handle(payload):\n"
        "    return hashlib.md5(payload).hexdigest()\n"
    ))

    def broken(*args, **kwargs):
        raise ImportError("no analyzer backend")

    monkeypatch.setattr(semantic, "_taint", broken)
    records, summary = semantic.analyze([str(tmp_path)])
    assert summary["components"]["taint"]["status"] == "unavailable"
    assert "ImportError" in summary["components"]["taint"]["reason"]
    assert summary["status"] == "partial"
    assert any("taint" in w for w in summary["warnings"])
    assert summary["components"]["state"]["status"] == "ok"
    assert not [r for r in records if r.rule_id == "taint-flow"]


def test_internal_errors_in_all_components_mark_overall_partial(tmp_path, monkeypatch):
    write(tmp_path, "svc.py", "def f(x):\n    return x\n")
    for name in ("_callgraph", "_taint", "_state"):
        monkeypatch.setattr(semantic, name, lambda *a, **k: (_ for _ in ()).throw(
            RuntimeError("boom")))
    _, summary = semantic.analyze([str(tmp_path)])
    py_statuses = [summary["components"][n]["status"]
                   for n in ("call-graph", "taint", "state")]
    assert py_statuses == ["error", "error", "error"]
    assert summary["status"] == "partial"
    assert "ok" not in py_statuses


def test_missing_backends_in_all_components_mark_overall_unavailable(tmp_path, monkeypatch):
    write(tmp_path, "svc.py", "def f(x):\n    return x\n")
    for name in ("_callgraph", "_taint", "_state"):
        monkeypatch.setattr(semantic, name, lambda *a, **k: (_ for _ in ()).throw(
            ImportError("no analyzer backend")))
    _, summary = semantic.analyze([str(tmp_path)])
    py_statuses = [summary["components"][n]["status"]
                   for n in ("call-graph", "taint", "state")]
    assert py_statuses == ["unavailable", "unavailable", "unavailable"]
    assert summary["status"] == "unavailable"


def test_non_python_target_is_not_applicable(tmp_path):
    write(tmp_path, "main.go", "package main\n")
    records, summary = semantic.analyze([str(tmp_path)])
    assert records == []
    assert summary["components"]["taint"]["status"] == "not_applicable"
    assert summary["components"]["call-graph"]["status"] == "not_applicable"
    assert summary["components"]["state"]["status"] == "not_applicable"


def test_analyze_needs_no_network(tmp_path, monkeypatch):
    write(tmp_path, "svc.py", (
        "import hashlib\n"
        "\n"
        "def handle(payload):\n"
        "    return hashlib.md5(payload).hexdigest()\n"
    ))

    def offline(*args, **kwargs):
        raise OSError("network disabled")

    monkeypatch.setattr(socket, "socket", offline)
    records, summary = semantic.analyze([str(tmp_path)])
    assert summary["offline"] is True
    assert [r for r in records if r.rule_id == "taint-flow"]


def test_run_scan_attaches_semantic_summary_and_findings(tmp_path):
    write(tmp_path, "svc.py", (
        "import hashlib\n"
        "\n"
        "def handle(payload):\n"
        "    return hashlib.md5(payload).hexdigest()\n"
    ))
    result = run_scan([str(tmp_path)], [], 1.0)
    assert result.semantic["status"] == "ok"
    assert result.semantic["offline"] is True
    assert any(f.rule_id == "taint-flow" for f in result.findings)
    assert any(a.algorithm.key == "taint-flow" for a in result.assets)


def test_run_scan_can_disable_semantic_pass(tmp_path):
    write(tmp_path, "svc.py", "def f(x):\n    return x\n")
    result = run_scan([str(tmp_path)], [], 1.0, semantic=False)
    assert result.semantic["status"] == "disabled"
    assert not [f for f in result.findings if f.rule_id == "taint-flow"]


def test_internal_error_is_reported_as_error_not_unavailable(tmp_path, monkeypatch):
    write(tmp_path, "svc.py", (
        "import hashlib\n"
        "\n"
        "def handle(payload):\n"
        "    return hashlib.md5(payload).hexdigest()\n"
    ))

    def boom(*args, **kwargs):
        raise RuntimeError("boom")

    monkeypatch.setattr(semantic, "_taint", boom)
    _, summary = semantic.analyze([str(tmp_path)])
    taint = summary["components"]["taint"]
    assert taint["status"] == "error"
    assert "RuntimeError" in taint["reason"]
    assert summary["status"] == "partial"
    # other components still ran and are not masked
    assert summary["components"]["call-graph"]["status"] == "ok"
    assert summary["components"]["ast-frontends"]["status"] == "ok"


def test_partial_root_failure_keeps_results_and_marks_partial(tmp_path, monkeypatch):
    root_a = tmp_path / "a"
    root_b = tmp_path / "b"
    write(root_a, "good.py", (
        "import hashlib\n"
        "\n"
        "def handle(payload):\n"
        "    return hashlib.md5(payload).hexdigest()\n"
    ))
    write(root_b, "bad.py", (
        "import hashlib\n"
        "\n"
        "def handle(payload):\n"
        "    return hashlib.md5(payload).hexdigest()\n"
    ))
    real = semantic._taint

    def flaky(root, files, exclude_tests, exclude=()):
        if str(root) == str(root_b):
            raise OSError("root unreadable")
        return real(root, files, exclude_tests, exclude)

    monkeypatch.setattr(semantic, "_taint", flaky)
    records, summary = semantic.analyze([str(root_a), str(root_b)])
    taint = summary["components"]["taint"]
    assert taint["status"] == "partial"
    assert "root unreadable" in taint["reason"]
    assert any(r.file == "good.py" for r in records if r.rule_id == "taint-flow")
    assert summary["status"] == "partial"


WEAK_TLS = (
    "import ssl\n"
    "\n"
    "def context():\n"
    "    return ssl.SSLContext(ssl.PROTOCOL_TLSv1)\n"
)


def test_semantic_scope_skips_examples_excludes_and_tests(tmp_path):
    from pqreadiness import excludes

    for name in ("examples/demo/app.py", "generated/out.py",
                 "tests/test_tls.py", "src/tls.py"):
        write(tmp_path, name, WEAK_TLS)
    records, summary = semantic.analyze(
        [str(tmp_path)], exclude_tests=True,
        exclude=list(excludes.DEFAULT_PATTERNS) + ["generated"])
    assert {r.file for r in records
            if r.rule_id == "tls-weak-protocol-configured"} == {"src/tls.py"}
    assert summary["components"]["state"]["findings"] == 1


def test_run_scan_applies_scope_to_semantic_analysis(tmp_path):
    write(tmp_path, "examples/demo/app.py", WEAK_TLS)
    write(tmp_path, "generated/out.py", WEAK_TLS)
    write(tmp_path, "tests/test_tls.py", WEAK_TLS)
    write(tmp_path, "src/tls.py", WEAK_TLS)
    result = run_scan([str(tmp_path)], [], 0.5, exclude_tests=True,
                      exclude=["generated"])
    files = {a.location for a in result.assets
             if a.algorithm.key == "tls-weak-protocol-configured"}
    assert files == {"src/tls.py"}
