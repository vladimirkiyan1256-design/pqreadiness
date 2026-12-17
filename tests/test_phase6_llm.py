import io
import json
import urllib.error
from pathlib import Path

import pytest

from pqreadiness import cli
from pqreadiness.llm import (
    EVAL_REPORT_SCHEMA,
    PROMPT_VERSIONS,
    AuditLog,
    Budget,
    LLMError,
    OpenAICompatibleClient,
    UsageTracker,
    build_context,
    client_from_env,
    load_eval_set,
    report_to_markdown,
    run_eval,
    run_mode,
)
from pqreadiness.llm.evals import ReplayClient

EVAL_SET = Path(__file__).parent / "fixtures" / "llm_eval" / "cases.json"
EVAL_PROJECT = Path(__file__).parent / "fixtures" / "llm_eval" / "project"

SOURCE = """\
import hashlib


def derive(key):
    return hashlib.md5(key).digest()


def seal(key, data, iv):
    return hashlib.md5(key + data).digest()
"""


def _project(tmp_path: Path) -> Path:
    root = tmp_path / "proj"
    root.mkdir()
    (root / "crypto.py").write_text(SOURCE, encoding="utf-8")
    return root


def _hypothesis(**overrides):
    base = {
        "hypothesis_id": "H-1",
        "title": "MD5 key derivation",
        "vulnerability_class": "cwe-328",
        "description": "derive() uses `hashlib.md5` on the key.",
        "affected_locations": [{"file": "crypto.py", "line": 5}],
        "related_functions": ["derive"],
        "evidence": [{"file": "crypto.py", "line": 5,
                      "snippet": "return hashlib.md5(key).digest()"}],
        "missing_security_invariant": "key derivation must use a slow KDF",
        "attack_preconditions": ["the key is derived from a password"],
        "potential_impact": "offline password recovery",
        "verification_plan": ["check callers of derive()"],
        "recommended_references": [
            {"title": "NIST SP 800-132", "source": "https://csrc.nist.gov/pubs/sp/800/132/final"}
        ],
        "confidence_rationale": "direct call in the target line",
    }
    base.update(overrides)
    return base


def _reply(hypotheses=None):
    return json.dumps({"hypotheses": hypotheses if hypotheses is not None else [_hypothesis()]})


class FakeClient:
    model = "fake-1"

    def __init__(self, reply="", *, fail_times=0, error=None, is_local=True):
        self.reply = reply
        self.is_local = is_local
        self.fail_times = fail_times
        self.error = error
        self.calls = []
        self.last_usage = None

    def complete(self, system: str, prompt: str) -> str:
        self.calls.append((system, prompt))
        if self.error is not None:
            raise self.error
        if self.fail_times:
            self.fail_times -= 1
            raise LLMError("temporary")
        return self.reply


class StructuredClient(FakeClient):
    structured_output = True

    def __init__(self, reply="", **kwargs):
        super().__init__(reply, **kwargs)
        self.structured_calls = []

    def complete_structured(self, system, prompt, schema=None, name="response"):
        self.calls.append((system, prompt))
        self.structured_calls.append((schema, name))
        if self.fail_times:
            self.fail_times -= 1
            raise LLMError("temporary")
        return self.reply


class FakeHTTPResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _http_reply(content, usage=None):
    payload = {"choices": [{"message": {"content": content}}]}
    if usage is not None:
        payload["usage"] = usage
    return FakeHTTPResponse(json.dumps(payload).encode())


# --- client -----------------------------------------------------------------


def test_client_from_env_reads_timeout_and_structured_flag(monkeypatch):
    monkeypatch.setenv("PQREADINESS_LLM_API_KEY", "test-key")
    monkeypatch.setenv("PQREADINESS_LLM_BASE_URL", "http://127.0.0.1:8000/v1")
    monkeypatch.setenv("PQREADINESS_LLM_TIMEOUT", "12.5")
    monkeypatch.setenv("PQREADINESS_LLM_STRUCTURED_OUTPUT", "true")
    client = client_from_env()
    assert client.timeout == 12.5
    assert client.structured_output is True

    monkeypatch.setenv("PQREADINESS_LLM_TIMEOUT", "not-a-number")
    assert client_from_env().timeout == 30.0


def test_openai_client_sends_json_schema_and_records_usage(monkeypatch):
    captured = {}

    def fake_urlopen(request, timeout=None):
        captured["body"] = json.loads(request.data.decode())
        captured["timeout"] = timeout
        return _http_reply('{"hypotheses": []}', {"prompt_tokens": 120, "completion_tokens": 30})

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    client = OpenAICompatibleClient(api_key="test-key", timeout=7.0, structured_output=True)
    schema = {"type": "object", "properties": {"hypotheses": {"type": "array"}}}
    out = client.complete_structured("sys", "prompt", schema, name="discovery_reply")

    assert out == '{"hypotheses": []}'
    assert captured["timeout"] == 7.0
    fmt = captured["body"]["response_format"]
    assert fmt["type"] == "json_schema"
    assert fmt["json_schema"]["name"] == "discovery_reply"
    assert fmt["json_schema"]["schema"] == schema
    assert client.last_usage == {"prompt_tokens": 120, "completion_tokens": 30}

    client.complete("sys", "prompt")
    assert captured["body"]["response_format"] == {"type": "json_object"}


@pytest.mark.parametrize("code,retryable", [(429, True), (500, True), (503, True),
                                            (400, False), (401, False)])
def test_openai_client_classifies_http_errors(monkeypatch, code, retryable):
    def fake_urlopen(request, timeout=None):
        raise urllib.error.HTTPError("http://x", code, "err", {"Retry-After": "2"}, None)

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    client = OpenAICompatibleClient(api_key="test-key")
    with pytest.raises(LLMError) as info:
        client.complete("sys", "prompt")
    assert info.value.retryable is retryable
    assert info.value.status == code
    assert info.value.retry_after == (2.0 if retryable else None)


def test_openai_client_timeout_is_retryable(monkeypatch):
    def fake_urlopen(request, timeout=None):
        raise TimeoutError("timed out")

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    with pytest.raises(LLMError) as info:
        OpenAICompatibleClient(api_key="test-key").complete("sys", "prompt")
    assert info.value.retryable is True


# --- retry, budget, usage, tracing ------------------------------------------


def test_non_retryable_error_is_not_retried(tmp_path):
    root = _project(tmp_path)
    pack = build_context(root, "crypto.py", line=5)
    client = FakeClient(error=LLMError("bad request", retryable=False))
    sleeps = []
    audit = AuditLog()
    with pytest.raises(LLMError):
        run_mode("discovery", pack, client, root=root, retries=3, audit=audit,
                 sleep=sleeps.append)
    assert len(client.calls) == 1
    assert sleeps == []
    assert audit.entries[0].attempts == 1
    assert audit.entries[0].status == "error"


def test_retryable_error_uses_exponential_backoff_and_retry_after(tmp_path):
    root = _project(tmp_path)
    pack = build_context(root, "crypto.py", line=5)
    sleeps = []
    audit = AuditLog()
    client = FakeClient(_reply(), fail_times=2)
    result = run_mode("discovery", pack, client, root=root, retries=3, audit=audit,
                      retry_backoff=0.5, sleep=sleeps.append)
    assert sleeps == [0.5, 1.0]
    assert len(client.calls) == 3
    assert audit.entries[0].attempts == 3
    assert len(result.hypotheses) == 1

    sleeps = []
    client = FakeClient(error=LLMError("slow down", retry_after=0.25))
    with pytest.raises(LLMError):
        run_mode("discovery", pack, client, root=root, retries=1,
                 retry_backoff=0.5, sleep=sleeps.append)
    assert sleeps == [0.25]


def test_budget_max_calls_is_enforced_across_calls(tmp_path):
    root = _project(tmp_path)
    pack = build_context(root, "crypto.py", line=5)
    client = FakeClient(_reply())
    usage = UsageTracker()
    budget = Budget(max_calls=2)
    for _ in range(2):
        run_mode("discovery", pack, client, root=root, budget=budget, usage=usage)
    with pytest.raises(LLMError, match="call budget exceeded"):
        run_mode("discovery", pack, client, root=root, budget=budget, usage=usage)
    assert len(client.calls) == 2
    assert usage.calls == 2


def test_cost_limit_and_usage_use_reported_tokens(tmp_path):
    root = _project(tmp_path)
    pack = build_context(root, "crypto.py", line=5)
    client = FakeClient(_reply())
    client.last_usage = {"prompt_tokens": 1000, "completion_tokens": 500}
    usage = UsageTracker()
    budget = Budget(max_calls=5, cost_per_1k_tokens=0.002, max_cost_usd=0.01)
    run_mode("discovery", pack, client, root=root, budget=budget, usage=usage)
    assert usage.cost_usd == pytest.approx(0.003)
    assert usage.prompt_tokens == 1000
    assert usage.completion_tokens == 500

    tight = Budget(max_calls=5, cost_per_1k_tokens=1.0, max_cost_usd=0.000001)
    with pytest.raises(LLMError, match="cost budget exceeded"):
        run_mode("discovery", pack, client, root=root, budget=tight, usage=usage)
    assert len(client.calls) == 1


def test_prompt_version_and_trace_are_recorded(tmp_path):
    root = _project(tmp_path)
    pack = build_context(root, "crypto.py", line=5)
    client = FakeClient(_reply())
    audit = AuditLog()
    usage = UsageTracker()
    run_mode("discovery", pack, client, root=root, audit=audit, usage=usage)
    entry = audit.entries[0]
    assert entry.prompt_version == PROMPT_VERSIONS["discovery"]
    assert entry.duration_ms >= 0
    assert entry.prompt_tokens > 0
    assert entry.completion_tokens > 0
    assert entry.structured is False
    assert usage.calls == 1
    assert usage.estimated_tokens == entry.estimated_tokens


def test_structured_output_is_used_when_client_supports_it(tmp_path):
    root = _project(tmp_path)
    pack = build_context(root, "crypto.py", line=5)
    client = StructuredClient(_reply())
    audit = AuditLog()
    result = run_mode("discovery", pack, client, root=root, audit=audit)
    assert len(client.structured_calls) == 1
    schema, name = client.structured_calls[0]
    assert schema["properties"]["hypotheses"]["type"] == "array"
    assert name == "discovery_reply"
    assert audit.entries[0].structured is True
    assert len(result.hypotheses) == 1


def test_structured_flag_without_method_falls_back_to_plain_complete(tmp_path):
    root = _project(tmp_path)
    pack = build_context(root, "crypto.py", line=5)
    client = FakeClient(_reply())
    client.structured_output = True
    audit = AuditLog()
    run_mode("discovery", pack, client, root=root, audit=audit)
    assert len(client.calls) == 1
    assert audit.entries[0].structured is False


def test_pipeline_writes_prompt_versions_usage_and_budget(tmp_path):
    from pqreadiness.llm.pipeline import run_llm_discovery
    from pqreadiness.models import ScanResult

    root = _project(tmp_path)
    out = tmp_path / "out"
    result = ScanResult()
    fake = FakeClient(_reply())
    payload = run_llm_discovery(result, [str(root)], out, str(root), client=fake,
                                budget=Budget(max_calls=4))
    assert payload["status"] == "ok"
    assert payload["prompt_versions"] == PROMPT_VERSIONS
    assert payload["usage"]["calls"] == payload["sites_analyzed"]
    assert payload["usage"]["calls"] >= 1
    assert payload["usage"]["estimated_tokens"] > 0
    assert payload["budget"]["max_calls"] == 4
    assert payload["audit"]["entries"][0]["prompt_version"] == PROMPT_VERSIONS["discovery"]
    on_disk = json.loads((out / "hypotheses.json").read_text(encoding="utf-8"))
    assert on_disk["prompt_versions"] == PROMPT_VERSIONS
    assert on_disk["usage"]["calls"] == payload["sites_analyzed"]


def test_pipeline_call_budget_stops_further_sites(tmp_path):
    from pqreadiness.llm.pipeline import run_llm_discovery
    from pqreadiness.models import ScanResult

    root = _project(tmp_path)
    (root / "crypto2.py").write_text("def helper():\n    return 1\n", encoding="utf-8")
    out = tmp_path / "out"
    result = ScanResult()
    fake = FakeClient(_reply())
    payload = run_llm_discovery(result, [str(root)], out, str(root), client=fake,
                                budget=Budget(max_calls=1))
    assert payload["sites_analyzed"] == 2
    assert payload["usage"]["calls"] == 1
    assert any("call budget exceeded" in error for error in payload["errors"])
    assert payload["status"] in ("partial", "error")


# --- eval set -----------------------------------------------------------------


def test_eval_set_metrics_on_bundled_fixture():
    report = run_eval(EVAL_SET, repeat=2, cost_per_1k_tokens=0.15)
    metrics = report["metrics"]
    assert report["schema"] == EVAL_REPORT_SCHEMA
    assert report["client"]["replay"] is True
    assert report["prompt_versions"] == PROMPT_VERSIONS
    assert metrics["cases_total"] == 4
    assert metrics["cases_correct"] == 4
    assert metrics["accuracy"] == 1.0
    assert metrics["precision"] == 1.0
    assert metrics["recall"] == 1.0
    assert (metrics["true_positives"], metrics["false_positives"],
            metrics["false_negatives"]) == (2, 0, 0)
    assert metrics["valid_hypotheses"] == 2
    assert metrics["rejected_hypotheses"] == 1
    assert metrics["valid_hypothesis_rate"] == pytest.approx(2 / 3, abs=1e-4)
    assert metrics["unsupported_claim_rate"] == pytest.approx(1 / 3, abs=1e-4)
    assert metrics["evidence_location_accuracy"] == 1.0
    assert metrics["calls"] == 8
    assert metrics["cost_usd"] == pytest.approx(
        (metrics["prompt_tokens"] + metrics["completion_tokens"]) / 1000 * 0.15, abs=1e-6)
    assert metrics["latency_ms_total"] >= 0
    assert report["repeatability"]["rate"] == 1.0
    assert report["repeatability"]["runs"] == 2


def test_eval_scoring_counts_false_positive_and_missed(tmp_path):
    root = _project(tmp_path)
    eval_set = tmp_path / "set.json"
    eval_set.write_text(json.dumps({
        "schema": "pqreadiness-llm-eval/1",
        "project": str(root),
        "cases": [
            {"id": "fp", "file": "crypto.py", "line": 6, "expected": []},
            {"id": "missed", "file": "crypto.py", "line": 5, "expected": [
                {"file": "crypto.py", "line": 5, "vulnerability_class": "cwe-328"}]},
        ],
    }), encoding="utf-8")
    replies = {
        ("crypto.py", 6): _reply(),
        ("crypto.py", 5): '{"hypotheses": []}',
    }
    report = run_eval(eval_set, root, client=ReplayClient(replies))
    metrics = report["metrics"]
    assert (metrics["true_positives"], metrics["false_positives"],
            metrics["false_negatives"]) == (0, 1, 1)
    assert metrics["precision"] == 0.0
    assert metrics["recall"] == 0.0
    statuses = {case["id"]: case["status"] for case in report["cases"]}
    assert statuses == {"fp": "false-positive", "missed": "missed"}


def test_eval_set_validation_and_missing_client(tmp_path, monkeypatch):
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"cases": [
        {"id": "a", "file": "x.py"}, {"id": "a", "file": "y.py"}]}), encoding="utf-8")
    with pytest.raises(ValueError, match="duplicate case id"):
        load_eval_set(bad)

    no_reply = tmp_path / "cases.json"
    no_reply.write_text(json.dumps({"cases": [{"id": "a", "file": "crypto.py"}]}),
                        encoding="utf-8")
    monkeypatch.delenv("PQREADINESS_LLM_API_KEY", raising=False)
    with pytest.raises(ValueError, match="no client"):
        run_eval(no_reply, EVAL_PROJECT)


def test_eval_markdown_contains_metrics_and_limits():
    report = run_eval(EVAL_SET)
    text = report_to_markdown(report)
    for needle in ("Precision", "Recall", "Unsupported claim rate",
                   "latency", "Cost", "Limitations", "md5-key-derivation"):
        assert needle in text


def test_cli_llm_eval_writes_json_and_markdown(tmp_path, capsys):
    out = tmp_path / "eval.json"
    md = tmp_path / "eval.md"
    code = cli.main(["llm-eval", str(EVAL_SET), "--out", str(out), "--markdown", str(md),
                     "--repeat", "2", "--cost-per-1k-tokens", "0.1"])
    assert code == 0
    report = json.loads(out.read_text(encoding="utf-8"))
    assert report["schema"] == EVAL_REPORT_SCHEMA
    assert report["metrics"]["accuracy"] == 1.0
    assert report["repeatability"]["rate"] == 1.0
    assert "Precision" in md.read_text(encoding="utf-8")
    assert "4/4 cases correct" in capsys.readouterr().out


def test_cli_scan_llm_budget_flag_is_passed(tmp_path, monkeypatch):
    root = _project(tmp_path)
    out = tmp_path / "out"
    fake = FakeClient(_reply())
    monkeypatch.setattr("pqreadiness.llm.client_from_env", lambda: fake)
    code = cli.main(["scan", str(root), "--out", str(out), "--llm",
                     "--llm-max-calls", "1", "--llm-retries", "0"])
    assert code == 0
    hypotheses = json.loads((out / "hypotheses.json").read_text(encoding="utf-8"))
    assert hypotheses["budget"]["max_calls"] == 1
    assert hypotheses["usage"]["calls"] == 1
