"""Stage 5 — §7.6-7.10: fuzzing, properties, attack paths, modes."""
from __future__ import annotations

import copy
import json
import os
import subprocess
import sys

import pytest

from pqreadiness import cli, harness, verify
from pqreadiness.verification import evidence
from pqreadiness.xmodule import attack_paths, fuzzing, graph as graphmod, modes, properties


def _project(tmp_path, files: dict[str, str]) -> object:
    for name, text in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return tmp_path


FILE_API = '''\
def seal(key, data):
    return key + data


def use():
    return seal(b"k", b"d")
'''

FILE_CALLER = '''\
from api import seal


def handler():
    return seal(b"k", b"d")
'''

FILE_CRYPTO = '''\
def encrypt(key, data):
    return data + key


def decrypt(key, data):
    return data[:-len(key)]


def wrap(key, data):
    return data + b"x"


def unwrap(key, data):
    return data + b"x"


def seal(key, data):
    return key + data
'''


def test_modes_gate_execution_and_unknown_mode_is_refused():
    assert modes.mode_config("static-only")["execute"] is False
    assert modes.mode_config("test-assisted")["execute"] is True
    assert modes.mode_config("deep-testing")["iterations"] > 1
    with pytest.raises(ValueError):
        modes.mode_config("magic")


def test_levels_claim_only_what_is_present(tmp_path):
    root = _project(tmp_path, {"api.py": "class Vault:\n    pass\n"})
    graph = graphmod.build(root)
    levels = modes.detected_levels(graph, str(root))
    assert "module" in levels
    assert "protocol" not in levels


def test_fuzz_plan_is_deterministic_and_static_only_does_not_execute(tmp_path):
    root = _project(tmp_path, {"api.py": FILE_API, "caller.py": FILE_CALLER})
    graph = graphmod.build(root)
    first = fuzzing.plan(graph, str(root))
    second = fuzzing.plan(graph, str(root))
    assert [case.case_id for case in first] == [case.case_id for case in second]
    assert first and any(case.weak_param == "key" for case in first)
    corpus = tmp_path / "corpus"
    payload = fuzzing.run(graph, str(root), mode="static-only", corpus_dir=corpus)
    assert payload["executed"] == 0
    assert payload["planned"] == len(first)
    assert all(record["outcome"] == "not-run"
               for item in payload["results"] for record in item["records"]
               if record["method"] == "fuzzing")
    lines = (corpus / "fuzz-corpus.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(lines) == len(first)
    assert json.loads(lines[0])["case_id"] == first[0].case_id


requires_sandbox = pytest.mark.skipif(
    not harness.available(),
    reason="bubblewrap OS sandbox is unavailable; dynamic probes are refused as unsupported",
)


@requires_sandbox
def test_fuzz_executes_in_harness_and_weak_key_observation_stays_advisory(tmp_path):
    root = _project(tmp_path, {"api.py": FILE_API, "caller.py": FILE_CALLER})
    graph = graphmod.build(root)
    payload = fuzzing.run(graph, str(root), mode="generated-tests")
    assert payload["executed"] == payload["planned"]
    assert payload["results"]
    statuses = {item["status"] for item in payload["results"]}
    assert statuses == {verify.MANUAL}
    assert all(item["finding"] is None for item in payload["results"])
    observed = [item for item in payload["results"]
                if item["records"][-1].get("evidence", {}).get("observations_verdict")]
    assert observed
    record = observed[0]["records"][-1]
    assert record["method"] == "fuzzing"
    assert record["observations_trusted"] is False
    assert record["observations_integrity"] == "untrusted-worker"
    assert record["advisory"] is True
    assert record["outcome"] == "inconclusive"
    assert record["evidence"]["observations_verdict"] in ("reproduced", "not-reproduced")


def test_deep_testing_repeats_corpus(tmp_path):
    root = _project(tmp_path, {"api.py": FILE_API, "caller.py": FILE_CALLER})
    graph = graphmod.build(root)
    base = fuzzing.plan(graph, str(root), mode="test-assisted")
    deep = fuzzing.plan(graph, str(root), mode="deep-testing")
    assert len(deep) >= 3 * len(base)


@requires_sandbox
def test_round_trip_property_and_nonce_uniqueness(tmp_path):
    root = _project(tmp_path, {"crypto.py": FILE_CRYPTO, "caller.py": "import crypto\n"})
    graph = graphmod.build(root)
    payload = properties.run(graph, str(root), mode="generated-tests")
    kinds = {item["kind"] for item in payload["results"]}
    assert {"round-trip", "nonce-uniqueness"} <= kinds
    by_kind = {}
    verdicts = {}
    for item in payload["results"]:
        by_kind.setdefault(item["kind"], set()).add(item["status"])
        record = item["records"][-1]
        assert record["method"] == "property-based-test"
        assert record["observations_trusted"] is False
        assert record["observations_integrity"] == "untrusted-worker"
        assert record["advisory"] is True
        assert record["outcome"] == "inconclusive"
        assert item["finding"] is None
        verdicts.setdefault(item["kind"], set()).add(
            record["evidence"]["observations_verdict"])
    assert all(statuses == {verify.MANUAL} for statuses in by_kind.values())
    assert verdicts["round-trip"] == {"reproduced", "not-reproduced"}
    assert "reproduced" in verdicts["nonce-uniqueness"]
    assert all(item["records"][-1]["method"] == "property-based-test"
               for item in payload["results"])
    assessment = payload["assessment"]
    assert assessment["proof"] is False
    assert assessment["input_completeness"] == "partial"
    assert assessment["scenario_quality"] == "name-heuristic"
    assert any("доказательство" in line for line in assessment["limitations"])
    for item in payload["results"]:
        case = item["assessment"]
        assert case["proof"] is False
        assert case["input_completeness"]["complete"] is False
        assert case["result_limitations"]
        assert item["status"] == verify.MANUAL
        assert "не доказано" in case["interpretation"]


def _run_property_probe_direct(tmp_path, files, case):
    root = _project(tmp_path / "proj", files)
    script = harness.PREAMBLE + "\n" + properties.probe(case, str(root))
    env = dict(os.environ)
    env["PQR_TEST_ROOT"] = str(root)
    done = subprocess.run([sys.executable, "-c", script], cwd=root, env=env,
                          capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stderr
    payload, parse_error = harness._parse_payload(done.stdout.encode("utf-8"))
    assert payload is not None, parse_error
    return payload


def test_round_trip_accepts_randomized_encryption(tmp_path):
    files = {"crypto.py": '''\
import os


def encrypt(key, data):
    return os.urandom(8) + data


def decrypt(key, data):
    return data[8:]
'''}
    root = _project(tmp_path / "plan", files)
    case = next(case for case in properties.plan(graphmod.build(root), str(root))
                if case.kind == "round-trip" and case.function == "encrypt")
    probe = _run_property_probe_direct(tmp_path, files, case)
    assert probe["protocol"] == "pqreadiness-probe/2"
    assessed = evidence.assess(probe)
    assert assessed["verdict"] == "holds"
    assert assessed["observations_integrity"] == "untrusted-worker"
    assert evidence.outcome(assessed) == "inconclusive"


def test_nonce_uniqueness_is_not_planned_for_caller_supplied_nonce(tmp_path):
    files = {"crypto.py": '''\
def seal(key, data, nonce):
    return nonce + key + data


def open(key, data, nonce):
    return data[len(nonce) + len(key):]
'''}
    root = _project(tmp_path / "plan", files)
    cases = properties.plan(graphmod.build(root), str(root))
    assert any(case.kind == "round-trip" and case.function == "seal" for case in cases)
    assert not any(case.kind == "nonce-uniqueness" for case in cases)


@pytest.mark.parametrize("nonce_param", ["iv_bytes", "salt_bytes", "ivBytes"])
def test_nonce_uniqueness_is_not_planned_for_suffixed_nonce_params(tmp_path, nonce_param):
    files = {"crypto.py": f'''\
def seal(key, data, {nonce_param}):
    return {nonce_param} + key + data


def open(key, data, {nonce_param}):
    return data[len({nonce_param}) + len(key):]
'''}
    root = _project(tmp_path / "plan", files)
    cases = properties.plan(graphmod.build(root), str(root))
    assert any(case.kind == "round-trip" and case.function == "seal" for case in cases)
    assert not any(case.kind == "nonce-uniqueness" for case in cases)


@pytest.mark.parametrize(("body", "expected"), [
    ('''\
    expected = hmac.new(key, message, hashlib.sha256).digest()
    if not hmac.compare_digest(expected, signature):
        raise ValueError("bad signature")
    return None
''', "not-reproduced"),
    ('''\
    return None
''', "reproduced"),
])
def test_signature_verification_understands_none_and_exceptions(tmp_path, body, expected):
    files = {"crypto.py": '''\
import hashlib
import hmac


def sign(key, message):
    return hmac.new(key, message, hashlib.sha256).digest()


def verify(key, message, signature):
''' + body}
    root = _project(tmp_path / "plan", files)
    case = next(case for case in properties.plan(graphmod.build(root), str(root))
                if case.kind == "signature-verification")
    probe = _run_property_probe_direct(tmp_path, files, case)
    assert probe["protocol"] == "pqreadiness-probe/2"
    assessed = evidence.assess(probe)
    assert assessed["verdict"] == {"reproduced": "violation",
                                   "not-reproduced": "holds"}[expected]
    assert evidence.outcome(assessed) == "inconclusive"


def test_properties_static_only_never_executes(tmp_path):
    root = _project(tmp_path, {"crypto.py": FILE_CRYPTO, "caller.py": "import crypto\n"})
    graph = graphmod.build(root)
    payload = properties.run(graph, str(root), mode="static-only")
    assert payload["executed"] == 0
    assert all(item["status"] != verify.CONFIRMED for item in payload["results"])
    assert payload["assessment"]["proof"] is False
    assert all(item["assessment"]["interpretation"] ==
               "проверка не подтверждена; отсутствие дефекта не доказано"
               for item in payload["results"])


@pytest.mark.parametrize(("status", "needle"), [
    (verify.CONFIRMED, "нарушение"),
    (verify.REJECTED, "не доказательство"),
    (verify.MANUAL, "отсутствие дефекта не доказано"),
    (verify.NOT_VERIFIED, "проверка не выполнена"),
    ("not-run", "проверка не запускалась"),
    ("reproduced", "нарушение"),
    ("not-reproduced", "не доказательство"),
])
def test_property_assessment_interprets_every_status(status, needle):
    case = properties.PropertyCase(
        case_id="case-1", kind="round-trip", file="crypto.py",
        function="encrypt", line=1)
    assessment = properties._assessment(case, status)
    assert needle in assessment["interpretation"]
    assert assessment["proof"] is False
    assert assessment["input_completeness"]["complete"] is False
    assert assessment["result_limitations"]


def test_property_assessment_distinguishes_verification_statuses():
    case = properties.PropertyCase(
        case_id="case-1", kind="round-trip", file="crypto.py",
        function="encrypt", line=1)
    texts = {
        status: properties._assessment(case, status)["interpretation"]
        for status in (verify.CONFIRMED, verify.REJECTED, verify.MANUAL,
                       verify.NOT_VERIFIED, "not-run")
    }
    assert len(set(texts.values())) == len(texts)
    assert texts[verify.CONFIRMED] != "результат ограничен выбранным сценарием"
    assert texts[verify.REJECTED] != "результат ограничен выбранным сценарием"
    assert "не доказывает нарушение для всех входов" in texts[verify.CONFIRMED]
    assert "не доказательство безопасности" in texts[verify.REJECTED]


def _finding(fid, title, file, line=1, severity="low"):
    return {
        "id": fid, "title": title, "severity": severity,
        "location": {"file": file, "line": line},
        "finding": {"rule_id": fid, "title": title},
    }


def test_attack_path_chains_raise_severity_and_leave_findings_alone(tmp_path):
    root = _project(tmp_path, {"api.py": FILE_API})
    findings = [
        _finding("F-1", "fixed IV nonce reuse", "api.py", 1),
        _finding("F-2", "key reuse across sessions", "api.py", 2),
        _finding("F-3", "swallowed error", "api.py", 3),
    ]
    original = copy.deepcopy(findings)
    payload = attack_paths.discover(findings, root=str(root))
    assert findings == original
    assert payload["section"] == "attack-paths"
    chains = payload["chains"]
    assert chains == []
    assert all(finding_id not in [step["finding_id"] for chain in chains
                                  for step in chain["finding_sequence"]]
               for finding_id in ("F-1", "F-2", "F-3"))
    section = attack_paths.report_section(payload)
    assert "Пути атаки" in section


def test_cli_xmodule_static_only_writes_document(tmp_path):
    root = _project(tmp_path, {"api.py": FILE_API, "caller.py": FILE_CALLER})
    out = tmp_path / "xmodule.json"
    corpus = tmp_path / "corpus"
    code = cli.main(["xmodule", str(root), "--out", str(out),
                     "--corpus", str(corpus)])
    assert code == 0
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert payload["mode"] == "static-only"
    assert payload["fuzzing"]["executed"] == 0
    assert (corpus / "fuzz-corpus.jsonl").is_file()
    assert payload["levels"]
