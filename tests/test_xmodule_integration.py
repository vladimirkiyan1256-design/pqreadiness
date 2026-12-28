"""Generated integration tests and the isolated harness (§7.5, §6.4)."""
from __future__ import annotations

import time

import pytest

from pqreadiness import harness, verify
from pqreadiness.models import AlgorithmInfo, CryptoAsset
from pqreadiness.xmodule import build, integration


def _asset(location: str, line: int, path: dict | None = None) -> CryptoAsset:
    asset = CryptoAsset(
        algorithm=AlgorithmInfo(key="aes", label="AES-128", family="symmetric",
                                primitive="cipher", severity="low"),
        surface="source", location=location, line=line)
    if path is not None:
        asset.data_flow_paths = [path]
    return asset


def _path(file: str, function: str, line: int, name: str, material: str) -> dict:
    return {
        "material": material,
        "status": "hypothetical",
        "steps": [
            {"file": file, "line": 1, "function": function, "name": name,
             "channel": "global", "status": "hypothetical"},
            {"file": file, "line": line, "function": function, "name": name,
             "channel": "sink", "status": "hypothetical"},
        ],
        "sink": {"file": file, "line": line, "function": function, "name": name},
    }


FIXED_IV = (
    "IV = b'\\x00' * 16\n"
    "\n"
    "def seal(key, data):\n"
    "    iv = IV\n"
    "    return key + iv + data\n"
)

FRESH_IV = (
    "import os\n"
    "\n"
    "def seal(key, data):\n"
    "    iv = os.urandom(16)\n"
    "    return key + iv + data\n"
)


def _run(tmp_path, source: str, material: str = "nonce", limits=None, *,
         with_asset: bool = False):
    (tmp_path / "cipher.py").write_text(source, encoding="utf-8")
    graph = build(tmp_path)
    sink_line = 5
    asset = _asset("cipher.py", sink_line,
                   _path("cipher.py", "seal", sink_line, "iv", material))
    integration.run(graph, str(tmp_path), [asset], limits=limits)
    return (asset.validation, asset) if with_asset else asset.validation


requires_sandbox = pytest.mark.skipif(
    not harness.available(),
    reason="bubblewrap OS sandbox is unavailable; dynamic probes are refused as unsupported",
)


@requires_sandbox
def test_a_static_iv_produces_an_advisory_reproduced_observation(tmp_path):
    from pqreadiness.finding import finding

    records, asset = _run(tmp_path, FIXED_IV, with_asset=True)
    assert len(records) == 1
    record = records[0]
    assert record["kind"] == "nonce-constant"
    assert record["outcome"] == "inconclusive"
    assert record["status"] == "needs-manual-review"
    assert record["observations_verdict"] == "reproduced"
    assert record["advisory"] is True
    assert record["observations_trusted"] is False
    assert record["observations_integrity"] == "untrusted-worker"
    assert record["limits"]["timeout"] == harness.DEFAULT_TIMEOUT
    assert finding(asset)["verification_status"] == verify.MANUAL
    assert finding(asset)["verification_status"] != verify.CONFIRMED


@requires_sandbox
def test_a_fresh_iv_is_advisory_not_reproduced_and_never_leaks_into_the_record(tmp_path):
    from pqreadiness.finding import finding

    records, asset = _run(tmp_path, FRESH_IV, with_asset=True)
    record = records[0]
    assert record["outcome"] == "inconclusive"
    assert record["status"] == "needs-manual-review"
    assert record["observations_verdict"] == "not-reproduced"
    assert record["advisory"] is True
    assert record["observations_trusted"] is False
    assert record["observations_integrity"] == "untrusted-worker"
    assert finding(asset)["verification_status"] == verify.MANUAL
    assert finding(asset)["verification_status"] != verify.CONFIRMED
    payload = str(record)
    assert "\\x00" not in payload and "IV = " not in payload


def test_a_language_without_a_runner_is_unsupported_and_runs_nothing(tmp_path):
    (tmp_path / "cipher.scala").write_text("def seal() = {}\n", encoding="utf-8")
    graph = build(tmp_path)
    asset = _asset("cipher.scala", 1,
                   _path("cipher.scala", "seal", 1, "iv", "nonce"))
    integration.run(graph, str(tmp_path), [asset])
    record = asset.validation[0]
    assert record["outcome"] == "unsupported"
    assert "unsupported: для языка scala" in record["detail"]
    assert record["status"] == "needs-manual-review"


@requires_sandbox
def test_a_function_that_rejects_the_synthesised_arguments_is_an_error(tmp_path):
    source = ("def seal(key, data):\n"
              "    iv = key.no_such_method()\n"
              "    return iv + data\n")
    records = _run(tmp_path, source, limits=harness.Limits(timeout=5))
    assert records[0]["outcome"] == "error"
    assert "AttributeError" in records[0]["detail"]


def test_static_only_mode_plans_but_does_not_execute(tmp_path):
    (tmp_path / "cipher.py").write_text(FIXED_IV, encoding="utf-8")
    graph = build(tmp_path)
    asset = _asset("cipher.py", 5, _path("cipher.py", "seal", 5, "iv", "nonce"))
    summary = integration.run(graph, str(tmp_path), [asset], execute=False)
    assert summary["mode"] == "static-only"
    assert summary["executed"] == 0
    assert asset.validation[0]["outcome"] == "not-run"
    assert asset.validation[0]["status"] == "not-verified"


# --- the harness itself (§6.4) -------------------------------------------


@requires_sandbox
def test_the_probe_runs_offline(tmp_path):
    script = (
        "import socket\n"
        "try:\n"
        "    socket.create_connection(('example.com', 80), timeout=1)\n"
        "except OSError as exc:\n"
        "    finish('not-reproduced', type(exc).__name__)\n"
        "else:\n"
        "    finish('reproduced', 'connected')\n"
    )
    result = harness.run(script, root=tmp_path, limits=harness.Limits(timeout=5))
    assert result.outcome == "not-reproduced"
    assert "NetworkBlocked" in result.detail


@requires_sandbox
def test_a_relative_write_lands_in_a_temporary_directory_and_is_removed(tmp_path):
    script = (
        "open('leak.txt', 'w').write('x')\n"
        "import os\n"
        "finish('reproduced', os.getcwd())\n"
    )
    result = harness.run(script, root=tmp_path, limits=harness.Limits(timeout=5))
    assert result.outcome == "reproduced"
    assert result.detail != str(tmp_path)
    assert not (tmp_path / "leak.txt").exists()
    assert not result.detail or not __import__("os").path.exists(result.detail)


@requires_sandbox
def test_the_shell_environment_does_not_reach_the_probe(tmp_path, monkeypatch):
    monkeypatch.setenv("PQR_SECRET_TOKEN", "do-not-leak")
    script = (
        "import os\n"
        "finish('reproduced' if 'PQR_SECRET_TOKEN' in os.environ else 'not-reproduced')\n"
    )
    result = harness.run(script, root=tmp_path, limits=harness.Limits(timeout=5))
    assert result.outcome == "not-reproduced"


@requires_sandbox
def test_an_endless_probe_is_killed_at_the_wall_clock_limit(tmp_path):
    started = time.monotonic()
    result = harness.run("while True:\n    pass\n", root=tmp_path,
                         limits=harness.Limits(timeout=0.5, cpu_seconds=1))
    assert result.timed_out
    assert not result.ok
    assert time.monotonic() - started < 5


@requires_sandbox
def test_a_probe_without_a_result_is_not_a_pass(tmp_path):
    result = harness.run("print('hello')\n", root=tmp_path,
                         limits=harness.Limits(timeout=5))
    assert not result.ok
    assert result.outcome == "error"
    assert "no result" in result.error


# --- the §6.2 status assignment ------------------------------------------


@pytest.mark.parametrize("claim,outcome,status", [
    ("defect", "reproduced", verify.CONFIRMED),
    ("defect", "not-reproduced", verify.REJECTED),
    ("defect", "error", verify.MANUAL),
    ("defect", "timeout", verify.MANUAL),
    ("reachability", "reached", verify.UNDER_ANALYSIS),
    ("reachability", "not-reached", verify.MANUAL),
])
def test_one_test_maps_to_one_status(claim, outcome, status):
    assert verify.status_for(claim, outcome) == status


def test_a_reproduced_defect_outranks_a_refutation_and_failures():
    assert verify.status([{"outcome": "not-reproduced"}, {"outcome": "reproduced"}]) \
        == verify.CONFIRMED
    assert verify.status([{"outcome": "not-reproduced"}]) == verify.REJECTED
    assert verify.status([{"outcome": "error"}]) == verify.MANUAL
    assert verify.status([]) == verify.NOT_VERIFIED


def test_a_nonce_that_arrives_as_a_parameter_is_not_called_a_reused_nonce(tmp_path):
    (tmp_path / "cipher.py").write_text(FIXED_IV, encoding="utf-8")
    graph = build(tmp_path)
    path = _path("cipher.py", "seal", 5, "iv", "nonce")
    path["steps"][0]["channel"] = "param"
    asset = _asset("cipher.py", 5, path)
    tests = integration.plan(graph, [asset], str(tmp_path))
    assert tests[0].kind == "reaches-sink"
    assert tests[0].claim == "reachability"


@requires_sandbox
def test_a_scan_with_generated_tests_reports_the_evidence(tmp_path):
    from pqreadiness.cli import run_scan, write_outputs

    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "__init__.py").write_text("", encoding="utf-8")
    (tmp_path / "pkg" / "keys.py").write_text(
        "import hashlib\n\n\ndef digest(key: bytes) -> bytes:\n"
        "    return hashlib.md5(key).digest()\n", encoding="utf-8")
    (tmp_path / "app.py").write_text(
        "from pkg.keys import digest\n\n\ndef run(secret_key: bytes) -> bytes:\n"
        "    return digest(secret_key)\n", encoding="utf-8")

    result = run_scan([str(tmp_path)], [], 0.5, integration=True)
    assert result.integration["planned"] >= 1
    assert result.integration["executed"] >= 1
    assert any(asset.validation for asset in result.assets)

    write_outputs(result, tmp_path / "out", str(tmp_path))
    report = (tmp_path / "out" / "report.md").read_text(encoding="utf-8")
    assert "## Проверяющие тесты" in report
    assert "криптографический вызов достигнут" in report


@requires_sandbox
def test_a_static_nonce_stays_advisory_needs_manual_review_end_to_end(tmp_path):
    from pqreadiness.cli import run_scan
    from pqreadiness.finding import finding

    (tmp_path / "seal.py").write_text(
        "import hashlib\n\nNONCE = b'\\x07' * 16\n\n\n"
        "def seal(key, data):\n"
        "    nonce = NONCE\n"
        "    return hashlib.sha256(key + nonce + data).digest()\n", encoding="utf-8")
    result = run_scan([str(tmp_path)], [], 0.5, integration=True)
    records = [record for asset in result.assets
               for record in asset.validation if record["kind"] == "nonce-constant"]
    assert records and records[0]["outcome"] == "inconclusive"
    assert records[0]["status"] == "needs-manual-review"
    assert records[0]["observations_verdict"] == "reproduced"
    assert records[0]["advisory"] is True
    assert records[0]["observations_trusted"] is False
    assert records[0]["observations_integrity"] == "untrusted-worker"
    asset = next(asset for asset in result.assets
                 if any(r is records[0] for r in asset.validation))
    assert finding(asset)["verification_status"] == "needs-manual-review"
    assert finding(asset)["verification_status"] == verify.MANUAL
    assert finding(asset)["verification_status"] != verify.CONFIRMED


def test_the_finding_carries_the_evidence_and_the_status(tmp_path):
    from pqreadiness.finding import finding

    asset = _asset("cipher.py", 5)
    assert finding(asset)["verification_status"] == verify.NOT_VERIFIED
    asset.validation = [{"outcome": "reproduced", "status": "confirmed"}]
    record = finding(asset)
    assert record["verification_status"] == verify.CONFIRMED
    assert record["tests"]
    assert record["validation"] == ""


def test_the_long_hypothesis_wraps_instead_of_widening_the_table():
    import re

    from pqreadiness.models import ScanResult
    from pqreadiness.report import to_html
    from pqreadiness.score import score

    asset = _asset("cipher.py", 5)
    asset.validation = [{"id": "t-1", "file": "cipher.py", "line": 5,
                         "hypothesis": "значение nonce/IV, попадающее в криптографический "
                                       "вызов, одинаково при двух одинаковых вызовах компонента",
                         "outcome": "reproduced", "status": "confirmed"}]
    scan = ScanResult(scanned_files=1)
    scan.add(asset)
    page = to_html(scan, score(scan), target="demo")
    assert "<table class='validation'>" in page
    assert re.search(r"table\.validation td:nth-child\(3\)[^}]*white-space:normal", page)
    assert re.search(r"table\.validation td:last-child[^}]*white-space:nowrap", page)


@requires_sandbox
def test_the_probe_runs_with_the_fixed_hash_seed(tmp_path):
    run = harness.run("import sys\nfinish('reproduced', str(sys.flags.hash_randomization))",
                      root=tmp_path)
    assert run.ok
    assert run.result["detail"] == "0"


def test_return_value_through_a_call_is_tracked_and_hypothetical(tmp_path):
    """The plan requires return-value propagation, downgraded from confirmed."""
    from pqreadiness.cli import run_scan

    (tmp_path / "crypto.py").write_text(
        "import hashlib\n"
        "\n"
        "def kdf(secret):\n"
        "    return hashlib.sha256(secret).digest()\n"
        "\n"
        "def enc(secret):\n"
        "    key = kdf(secret)\n"
        "    return hashlib.sha256(key).digest()\n",
        encoding="utf-8")
    result = run_scan([str(tmp_path)], [], 0.5, integration=False)
    paths = [path for asset in result.assets for path in asset.data_flow_paths
             if any(step["channel"] == "return" for step in path["steps"])]
    assert paths, "return-value hop is expected on the kdf->enc path"
    assert all(path["status"] != "confirmed" for path in paths)


def test_reassignment_to_an_unrelated_value_downgrades_the_path(tmp_path):
    """Path-sensitive: a later overwrite of the tracked name is not the same value."""
    from pqreadiness.cli import run_scan

    (tmp_path / "crypto.py").write_text(
        "import hashlib\n"
        "\n"
        "def enc(key):\n"
        "    material = key\n"
        "    material = b'static-static-st'\n"
        "    return hashlib.sha256(material).digest()\n",
        encoding="utf-8")
    result = run_scan([str(tmp_path)], [], 0.5, integration=False)
    paths = [path for asset in result.assets for path in asset.data_flow_paths]
    assert paths
    assert all(path["status"] == "hypothetical" for path in paths)


def test_reassignment_inside_the_flow_keeps_the_path_confirmed(tmp_path):
    """The assignment that carries the material itself is not an overwrite."""
    from pqreadiness.cli import run_scan

    (tmp_path / "crypto.py").write_text(
        "import hashlib\n"
        "\n"
        "NONCE = b'\\x07' * 16\n"
        "\n"
        "def enc(key):\n"
        "    material = key\n"
        "    return hashlib.sha256(material + NONCE).digest()\n",
        encoding="utf-8")
    result = run_scan([str(tmp_path)], [], 0.5, integration=False)
    paths = [path for asset in result.assets for path in asset.data_flow_paths]
    assert paths
    assert any(path["status"] == "confirmed" for path in paths)


def test_runners_are_registered_per_language(tmp_path):
    from pqreadiness.xmodule import languages, runners

    assert runners.supports("python")
    assert runners.runner_for("python").sandboxed is False
    for language in ("go", "java", "javascript", "typescript", "kotlin", "rust",
                     "c", "c++", "csharp"):
        assert runners.runner_for(language).program is not None
        assert runners.supports(language) == languages.toolchain_available(language)
    assert not runners.supports("scala")
    assert runners.runner_for("cobol") is None


def test_supports_requires_an_installed_toolchain(monkeypatch):
    from pqreadiness.xmodule import runners

    monkeypatch.setattr("pqreadiness.xmodule.languages._compiler_works",
                        lambda binary, path: True)
    monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/" + name)
    for language in ("go", "java", "javascript", "typescript", "kotlin", "rust",
                     "c", "c++", "csharp"):
        assert runners.supports(language)
    monkeypatch.setattr("shutil.which", lambda name: None)
    for language in ("go", "java", "javascript", "typescript", "kotlin", "rust",
                     "c", "c++", "csharp"):
        assert not runners.supports(language)
    assert runners.supports("python")


def test_every_data_flow_path_gets_a_test_record(tmp_path):
    (tmp_path / "cipher.py").write_text(FIXED_IV, encoding="utf-8")
    graph = build(tmp_path)
    asset = _asset("cipher.py", 5)
    asset.data_flow_paths = [
        _path("cipher.py", "seal", 5, "iv", "nonce"),
        _path("cipher.py", "seal", 4, "key", "key"),
        _path("cipher.py", "seal", 5, "iv", "nonce"),
    ]
    tests = integration.plan(graph, [asset], str(tmp_path))
    assert len(tests) == 2
    assert {test.line for test in tests} == {4, 5}


def test_paths_differing_only_by_sink_channel_are_deduplicated(tmp_path):
    (tmp_path / "cipher.py").write_text(FIXED_IV, encoding="utf-8")
    graph = build(tmp_path)
    asset = _asset("cipher.py", 5)
    first = _path("cipher.py", "seal", 5, "iv", "nonce")
    second = _path("cipher.py", "seal", 5, "iv", "nonce")
    first["sink"]["channel"] = "global"
    second["sink"]["channel"] = "sink"
    asset.data_flow_paths = [first, second]
    tests = integration.plan(graph, [asset], str(tmp_path))
    assert len(tests) == 1


def test_path_without_sink_location_is_recorded_not_dropped(tmp_path):
    (tmp_path / "cipher.py").write_text(FIXED_IV, encoding="utf-8")
    graph = build(tmp_path)
    asset = _asset("cipher.py", 5)
    path = _path("cipher.py", "seal", 5, "iv", "nonce")
    path["sink"] = {"file": "cipher.py", "line": 0, "function": "", "name": ""}
    asset.data_flow_paths = [path]
    tests = integration.plan(graph, [asset], str(tmp_path))
    assert len(tests) == 1
    assert tests[0].reason.startswith("missing-sink:")
    integration.run(graph, str(tmp_path), [asset])
    record = asset.validation[0]
    assert record["outcome"] == "not-run"
    assert record["status"] == "not-verified"


def test_unreachable_path_is_recorded_with_explicit_status(tmp_path):
    (tmp_path / "cipher.py").write_text(FIXED_IV, encoding="utf-8")
    graph = build(tmp_path)
    asset = _asset("cipher.py", 5)
    path = _path("cipher.py", "seal", 5, "iv", "nonce")
    path["status"] = "unreachable"
    asset.data_flow_paths = [path]
    tests = integration.plan(graph, [asset], str(tmp_path))
    assert len(tests) == 1
    assert tests[0].reason.startswith("unreachable:")
    integration.run(graph, str(tmp_path), [asset])
    record = asset.validation[0]
    assert record["outcome"] == "not-run"
    assert record["status"] == "not-verified"


def test_paths_beyond_the_limit_are_deferred_not_dropped(tmp_path):
    (tmp_path / "cipher.py").write_text(FIXED_IV, encoding="utf-8")
    graph = build(tmp_path)
    asset = _asset("cipher.py", 5)
    asset.data_flow_paths = [
        _path("cipher.py", "seal", line, "iv", "nonce")
        for line in range(1, integration.MAX_TESTS + 6)
    ]
    tests = integration.plan(graph, [asset], str(tmp_path))
    assert len(tests) == integration.MAX_TESTS + 5
    active = [test for test in tests if not test.reason]
    deferred = [test for test in tests if test.reason and test.reason.startswith("deferred:")]
    assert len(active) == integration.MAX_TESTS
    assert len(deferred) == 5
    integration.run(graph, str(tmp_path), [asset], execute=False)
    assert len(asset.validation) == integration.MAX_TESTS + 5
    assert len({record["id"] for record in asset.validation}) == integration.MAX_TESTS + 5
    assert all(record["outcome"] in {"not-run", "unsupported"}
               for record in asset.validation)


def test_two_different_sources_to_one_sink_are_not_merged(tmp_path):
    (tmp_path / "cipher.py").write_text(
        "def seal(seal_key, data):\n    return seal_key + data\n", encoding="utf-8")
    graph = build(tmp_path)
    asset = _asset("cipher.py", 1)
    left = _path("cipher.py", "seal", 1, "seal_key", "key")
    right = _path("cipher.py", "seal", 1, "seal_key", "key")
    left["steps"][0].update({"line": 10, "name": "first_key", "function": "first"})
    right["steps"][0].update({"line": 20, "name": "second_key", "function": "second"})
    left["source"] = {"file": "cipher.py", "line": 10, "function": "first",
                      "name": "first_key", "channel": "global"}
    right["source"] = {"file": "cipher.py", "line": 20, "function": "second",
                       "name": "second_key", "channel": "global"}
    asset.data_flow_paths = [left, right]
    tests = integration.plan(graph, [asset], str(tmp_path))
    assert len(tests) == 2
    assert len({test.id for test in tests}) == 2


def test_two_different_materials_to_one_sink_are_not_merged(tmp_path):
    (tmp_path / "cipher.py").write_text(FIXED_IV, encoding="utf-8")
    graph = build(tmp_path)
    asset = _asset("cipher.py", 5)
    asset.data_flow_paths = [
        _path("cipher.py", "seal", 5, "iv", "nonce"),
        _path("cipher.py", "seal", 5, "iv", "key"),
    ]
    tests = integration.plan(graph, [asset], str(tmp_path))
    assert len(tests) == 2
    assert len({test.id for test in tests}) == 2


def test_two_different_paths_without_sink_location_are_not_dropped(tmp_path):
    (tmp_path / "cipher.py").write_text(FIXED_IV, encoding="utf-8")
    graph = build(tmp_path)
    asset = _asset("cipher.py", 5)
    left = _path("cipher.py", "seal", 5, "iv", "nonce")
    right = _path("cipher.py", "seal", 5, "iv", "nonce")
    left["sink"] = {"file": "", "line": 0, "function": "", "name": ""}
    right["sink"] = {"file": "", "line": 0, "function": "", "name": ""}
    left["steps"][0]["function"] = "left"
    right["steps"][0]["function"] = "right"
    asset.data_flow_paths = [left, right]
    tests = integration.plan(graph, [asset], str(tmp_path))
    assert len(tests) == 2
    assert len({test.id for test in tests}) == 2
    assert all(test.reason.startswith("missing-sink:") for test in tests)
    integration.run(graph, str(tmp_path), [asset], execute=False)
    assert len(asset.validation) == 2
    assert all(record["outcome"] == "not-run" for record in asset.validation)
    assert all(record["status"] == "not-verified" for record in asset.validation)


def test_identical_paths_follow_the_deduplication_policy(tmp_path):
    (tmp_path / "cipher.py").write_text(FIXED_IV, encoding="utf-8")
    graph = build(tmp_path)
    asset = _asset("cipher.py", 5)
    path = _path("cipher.py", "seal", 5, "iv", "nonce")
    asset.data_flow_paths = [path, dict(path)]
    tests = integration.plan(graph, [asset], str(tmp_path))
    assert len(tests) == 1
    integration.run(graph, str(tmp_path), [asset], execute=False)
    assert len(asset.validation) == 1


def test_unique_paths_get_stable_ids_and_explicit_statuses(tmp_path):
    (tmp_path / "cipher.py").write_text(FIXED_IV, encoding="utf-8")
    graph = build(tmp_path)
    confirmed = _path("cipher.py", "seal", 5, "iv", "nonce")
    confirmed["status"] = "confirmed"
    missing = _path("cipher.py", "seal", 6, "iv", "nonce")
    missing["sink"] = {"file": "", "line": 0, "function": "", "name": ""}
    unreachable = _path("cipher.py", "seal", 7, "iv", "nonce")
    unreachable["status"] = "unreachable"
    unsupported = _path("main.scala", "Seal", 5, "iv", "nonce")
    paths = [confirmed, missing, unreachable, unsupported]
    assets = []
    for _ in range(2):
        asset = _asset("cipher.py", 5)
        asset.data_flow_paths = [dict(path) for path in paths]
        assets.append(asset)
    first = integration.plan(graph, [assets[0]], str(tmp_path))
    second = integration.plan(graph, [assets[1]], str(tmp_path))
    assert [test.id for test in first] == [test.id for test in second]
    assert len({test.id for test in first}) == len(paths)
    integration.run(graph, str(tmp_path), [assets[0]], execute=False)
    records = assets[0].validation
    assert len(records) == len(paths)
    assert len({record["id"] for record in records}) == len(paths)
    for record in records:
        assert record["outcome"] in {"reached", "not-run", "unsupported"}
        assert record["status"]
    by_file = {record["file"]: record for record in records}
    assert by_file["main.scala"]["status"] == "needs-manual-review"
    assert all(record["status"] in {"not-verified", "needs-manual-review",
                                    "verified", "refuted"} for record in records)


def test_unsupported_path_beyond_the_limit_keeps_its_status(tmp_path):
    (tmp_path / "cipher.py").write_text(FIXED_IV, encoding="utf-8")
    graph = build(tmp_path)
    asset = _asset("cipher.py", 5)
    paths = [
        _path("cipher.py", "seal", line, "iv", "nonce")
        for line in range(1, integration.MAX_TESTS + 1)
    ]
    paths.append(_path("main.scala", "Seal", 5, "iv", "nonce"))
    asset.data_flow_paths = paths
    tests = integration.plan(graph, [asset], str(tmp_path))
    assert len(tests) == integration.MAX_TESTS + 1
    unsupported = [test for test in tests if test.file == "main.scala"]
    assert len(unsupported) == 1
    assert unsupported[0].reason.startswith("unsupported:")
    integration.run(graph, str(tmp_path), [asset], execute=False)
    records = [record for record in asset.validation
               if record["file"] == "main.scala"]
    assert len(records) == 1
    assert records[0]["outcome"] == "unsupported"
    assert records[0]["status"] == "needs-manual-review"


@requires_sandbox
def test_target_stdout_print_does_not_lose_probe_observations(tmp_path):
    probe = (
        "import sys\n"
        "print('noise on stdout')\n"
        "sys.stdout.write('PQR_PROBE_PAYLOAD_V1:not-a-frame\\n')\n"
        "finish('reproduced', 'fixed iv')\n"
    )
    result = harness.run(probe, root=tmp_path,
                         limits=harness.Limits(timeout=10))
    assert result.error == "", result.error
    assert result.outcome == "reproduced"
    assert result.result["detail"] == "fixed iv"


@requires_sandbox
def test_payload_frame_on_stdout_alone_is_not_accepted(tmp_path):
    probe = (
        "import sys\n"
        "print('PQR_PROBE_PAYLOAD_V1:{\"outcome\": \"reproduced\"}')\n"
        "sys.exit(0)\n"
    )
    result = harness.run(probe, root=tmp_path,
                         limits=harness.Limits(timeout=10))
    assert result.outcome == "error"
    assert result.result is None
    assert "no result" in result.error


def test_collect_process_none_chunk_does_not_drop_output(monkeypatch):
    import os

    out_r, out_w = os.pipe()
    os.write(out_w, b"payload-data")
    os.close(out_w)
    err_r, err_w = os.pipe()
    os.close(err_w)
    out_stream = os.fdopen(out_r, "rb", buffering=0)
    err_stream = os.fdopen(err_r, "rb", buffering=0)

    class _NoneThenData:
        def __init__(self, inner):
            self.inner = inner
            self.none_once = True

        def read(self, size):
            if self.none_once:
                self.none_once = False
                return None
            return self.inner.read(size)

        def fileno(self):
            return self.inner.fileno()

        def close(self):
            self.inner.close()

    class _FakeProcess:
        pid = os.getpid()
        returncode = 0
        stdout = _NoneThenData(out_stream)
        stderr = err_stream

        def wait(self, timeout=None):
            return 0

    monkeypatch.setattr(harness.subprocess, "Popen",
                        lambda *args, **kwargs: _FakeProcess())
    code, out, _err, timed_out, oversized = harness._collect_process(
        ["true"], cwd=".", timeout=5, max_stdout=1024)
    assert code == 0
    assert out == b"payload-data"
    assert not timed_out and not oversized


def _evaluate_run(test, run):
    from pqreadiness.xmodule import integration

    return integration.evaluate(test, run)


def test_execution_failures_are_not_marked_as_untrusted_observations():
    from pqreadiness.xmodule import integration

    test = integration.Test(
        id="t1", kind="nonce-constant", claim="defect", hypothesis="nonce-constant",
        file="demo.py", line=1, function="encrypt", language="python",
        names=["iv"], args={"plain": "x"})
    cases = [
        (harness.Run(isolated=True, sandbox=harness.SANDBOX, timed_out=True,
                     exit_code=None), "timeout"),
        (harness.Run(isolated=True, sandbox=harness.SANDBOX, exit_code=1,
                     error="error: compilation failed"), "error"),
        (harness.Run(isolated=True, sandbox=harness.SANDBOX, exit_code=0,
                     error="no result: probe wrote no payload frame"), "error"),
        (harness.Run(isolated=True, sandbox=harness.SANDBOX, exit_code=None,
                     unsupported="unsupported: no toolchain"), "unsupported"),
        (harness.Run(isolated=True, sandbox=harness.SANDBOX, exit_code=0,
                     result={"outcome": "not-run", "detail": "skipped"}), "not-run"),
        (harness.Run(isolated=False, exit_code=0,
                     result={"outcome": "reproduced"}), "unsupported"),
        (harness.Run(isolated=True, sandbox=harness.SANDBOX, exit_code=0,
                     error="", result=None), "error"),
    ]
    for run, expected in cases:
        record = _evaluate_run(test, run)
        assert record["outcome"] == expected, (run, record)
        assert "observations_integrity" not in record
        assert "observations_trusted" not in record
        assert "advisory" not in record
        assert "probe_result" not in record


@requires_sandbox
def test_probe_observations_are_untrusted_advisory_and_keep_verdict(tmp_path):
    test = integration.Test(
        id="t1", kind="nonce-constant", claim="defect", hypothesis="nonce-constant",
        file="demo.py", line=1, function="encrypt", language="python",
        names=["iv"], args={"plain": "x"})
    result = harness.run("finish('reproduced', 'fixed iv')\n", root=tmp_path,
                         limits=harness.Limits(timeout=10))
    record = _evaluate_run(test, result)
    assert record["observations_integrity"] == "untrusted-worker"
    assert record["observations_trusted"] is False
    assert record["advisory"] is True
    assert record["observations_verdict"]
    assert record["probe_result"]["outcome"] == "reproduced"
