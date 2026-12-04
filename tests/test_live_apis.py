import datetime
import hashlib
import hmac
import json
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from pqreadiness.cloud import CloudError
from pqreadiness.cloud_live import (
    CloudAPIError,
    aws_kms_inventory,
    aws_sigv4_headers,
    azure_keyvault_inventory,
    gcp_kms_inventory,
    import_live_cloud,
)
from pqreadiness.llm import LLMError, OpenAICompatibleClient
from pqreadiness.models import ScanResult


class _Server:
    """Tiny HTTP server that replays queued responses and records requests."""

    def __init__(self, responses):
        self.responses = list(responses)
        self.requests = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _serve(self):
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length) if length else b""
                outer.requests.append({
                    "method": self.command,
                    "path": self.path,
                    "headers": {k.lower(): v for k, v in self.headers.items()},
                    "body": body,
                })
                status, payload = outer.responses.pop(0) if outer.responses else (500, {})
                raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            do_GET = _serve
            do_POST = _serve

        self.httpd = HTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.httpd.shutdown()
        self.httpd.server_close()


def test_llm_client_talks_to_real_endpoint():
    reply = {"choices": [{"message": {"content": "короткое объяснение"}}]}
    with _Server([(200, reply)]) as server:
        client = OpenAICompatibleClient(
            api_key="test-key", base_url=server.url, model="m-1", timeout=5
        )
        assert client.complete("system", "prompt") == "короткое объяснение"
    request = server.requests[0]
    assert request["path"] == "/chat/completions"
    assert request["headers"]["authorization"] == "Bearer test-key"
    body = json.loads(request["body"])
    assert body["model"] == "m-1"
    assert body["temperature"] == 0
    assert body["messages"][0]["role"] == "system"


def test_llm_client_reports_http_error():
    with _Server([(401, {"error": "bad key"})]) as server:
        client = OpenAICompatibleClient(api_key="k", base_url=server.url, timeout=5)
        with pytest.raises(LLMError, match="401"):
            client.complete("s", "p")


def test_llm_client_rejects_broken_json():
    with _Server([(200, b"<html>not json</html>")]) as server:
        client = OpenAICompatibleClient(api_key="k", base_url=server.url, timeout=5)
        with pytest.raises(LLMError):
            client.complete("s", "p")


def _verify_sigv4(request, secret="secret", region="eu-west-1", service="kms") -> bool:
    """Independent check of the Authorization header sent by the client."""
    auth = request["headers"]["authorization"]
    signed_headers = auth.split("SignedHeaders=")[1].split(",")[0].split(";")
    canonical = "\n".join([
        request["method"],
        urllib.parse.urlsplit(request["path"]).path,
        urllib.parse.urlsplit(request["path"]).query,
        "".join(
            f"{name}:{request['headers'][name].strip()}\n" for name in sorted(signed_headers)
        ),
        ";".join(sorted(signed_headers)),
        hashlib.sha256(request["body"]).hexdigest(),
    ])
    credential = auth.split("Credential=")[1].split(",")[0]
    scope = credential.split("/", 1)[1]
    amz_date = request["headers"]["x-amz-date"]
    string_to_sign = "\n".join([
        "AWS4-HMAC-SHA256",
        amz_date,
        scope,
        hashlib.sha256(canonical.encode()).hexdigest(),
    ])
    date = amz_date[:8]

    def sign(key, message):
        return hmac.new(key, message.encode(), hashlib.sha256).digest()

    key = sign(sign(sign(sign(("AWS4" + secret).encode(), date), region), service), "aws4_request")
    expected = hmac.new(key, string_to_sign.encode(), hashlib.sha256).hexdigest()
    return auth.endswith(f"Signature={expected}")


def test_aws_inventory_paginates_and_signs():
    described = {
        "KeyMetadata": {
            "KeyId": "k1",
            "Arn": "arn:aws:kms:eu-west-1:1:key/k1",
            "KeySpec": "RSA_2048",
            "KeyUsage": "SIGN_VERIFY",
        }
    }
    with _Server([
        (200, {"Keys": [{"KeyId": "k1"}], "NextMarker": "m2"}),
        (200, described),
        (200, {"Keys": []}),
    ]) as server:
        keys = aws_kms_inventory(
            region="eu-west-1",
            access_key="AKIA",
            secret_key="secret",
            endpoint=server.url,
            timeout=5,
        )
    assert [k["KeySpec"] for k in keys] == ["RSA_2048"]
    assert len(server.requests) == 3
    assert server.requests[1]["headers"]["x-amz-target"] == "TrentService.DescribeKey"
    assert json.loads(server.requests[2]["body"])["Marker"] == "m2"
    assert all(_verify_sigv4(r) for r in server.requests)


def test_aws_signature_changes_with_body():
    first = aws_sigv4_headers(
        method="POST", url="https://kms.eu-west-1.amazonaws.com/", body=b"{}",
        region="eu-west-1", service="kms", access_key="A", secret_key="S",
        now=datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc),
    )
    second = aws_sigv4_headers(
        method="POST", url="https://kms.eu-west-1.amazonaws.com/", body=b'{"Limit":1}',
        region="eu-west-1", service="kms", access_key="A", secret_key="S",
        now=datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc),
    )
    assert first["Authorization"] != second["Authorization"]


def test_gcp_inventory_follows_page_token():
    page = {"cryptoKeys": [{"name": "projects/p/locations/l/keyRings/r/cryptoKeys/k",
                            "purpose": "ENCRYPT_DECRYPT",
                            "versionTemplate": {"algorithm": "RSA_SIGN_PKCS1_2048_SHA256"}}],
            "nextPageToken": "t2"}
    with _Server([(200, page), (200, {"cryptoKeys": []})]) as server:
        keys = gcp_kms_inventory(project="p", location="l", token="tok", endpoint=server.url, timeout=5)
    assert len(keys) == 1
    assert server.requests[0]["headers"]["authorization"] == "Bearer tok"
    assert "pageToken=t2" in server.requests[1]["path"]
    assert "/keyRings/-/cryptoKeys" in server.requests[0]["path"]


def test_azure_inventory_follows_next_link():
    with _Server([
        (200, {"value": [{"kid": "https://v/keys/a", "kty": "RSA"}], "nextLink": "/keys?page=2"}),
        (200, {"value": [{"kid": "https://v/keys/b", "kty": "EC", "crv": "P-256"}]}),
    ]) as server:
        keys = azure_keyvault_inventory(vault_url=server.url, token="tok", timeout=5)
    assert len(keys) == 2
    assert "api-version=7.4" in server.requests[0]["path"]
    assert len(server.requests) == 2


def test_import_live_cloud_adds_assets():
    described = {"KeyMetadata": {"KeyId": "k1", "Arn": "arn:k1", "KeySpec": "ML_DSA_65",
                                 "KeyUsage": "SIGN_VERIFY"}}
    with _Server([(200, {"Keys": [{"KeyId": "k1"}]}), (200, described)]) as server:
        result = ScanResult()
        imported, skipped = import_live_cloud(
            "aws", result,
            region="eu-west-1", access_key="A", secret_key="S",
            session_token=None, endpoint=server.url,
        )
    assert imported == 1 and skipped == []
    assert result.assets[0].algorithm.label.startswith("ML-DSA")


def test_import_live_cloud_reports_missing_credentials(monkeypatch):
    for name in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_REGION",
                 "PQREADINESS_AWS_REGION"):
        monkeypatch.delenv(name, raising=False)
    with pytest.raises(CloudAPIError, match="не заданы"):
        import_live_cloud("aws", ScanResult())


def test_unknown_provider_is_rejected():
    with pytest.raises(CloudError, match="unknown cloud provider"):
        import_live_cloud("oracle", ScanResult())
