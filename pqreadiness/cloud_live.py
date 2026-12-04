"""Live cloud key inventories over provider HTTP APIs.

Only the standard library is used: requests are signed in place (AWS SigV4)
or sent with a bearer token (GCP, Azure). Responses are handed to the same
parsers as the exported inventories, so a live scan and an offline import
produce identical assets.

Nothing here reads keys from disk; credentials come from the environment.
"""

from __future__ import annotations

import datetime
import hashlib
import hmac
import json
import os
import urllib.error
import urllib.parse
import urllib.request

from .cloud import CloudError, _aws_key, _azure_key, _gcp_key
from .models import ScanResult

TIMEOUT = 20.0


class CloudAPIError(CloudError):
    pass


def _post(url: str, body: bytes, headers: dict[str, str], timeout: float) -> dict:
    request = urllib.request.Request(url, data=body, headers=headers, method="POST")
    return _read(request, timeout)


def _get(url: str, headers: dict[str, str], timeout: float) -> dict:
    request = urllib.request.Request(url, headers=headers, method="GET")
    return _read(request, timeout)


def _read(request: urllib.request.Request, timeout: float) -> dict:
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read()
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")[:300]
        raise CloudAPIError(f"{request.full_url} returned {exc.code}: {detail}") from exc
    except (urllib.error.URLError, TimeoutError) as exc:
        raise CloudAPIError(f"cannot reach {request.full_url}: {exc}") from exc
    try:
        document = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CloudAPIError(f"{request.full_url} returned non-JSON") from exc
    if not isinstance(document, dict):
        raise CloudAPIError(f"{request.full_url} returned unexpected JSON")
    return document


def _sign(key: bytes, message: str) -> bytes:
    return hmac.new(key, message.encode("utf-8"), hashlib.sha256).digest()


def aws_sigv4_headers(
    *,
    method: str,
    url: str,
    body: bytes,
    region: str,
    service: str,
    access_key: str,
    secret_key: str,
    session_token: str | None = None,
    now: datetime.datetime | None = None,
    extra_headers: dict[str, str] | None = None,
) -> dict[str, str]:
    """Headers for one AWS request, signed with SigV4."""
    parsed = urllib.parse.urlsplit(url)
    moment = now or datetime.datetime.now(datetime.timezone.utc)
    amz_date = moment.strftime("%Y%m%dT%H%M%SZ")
    date = moment.strftime("%Y%m%d")
    payload_hash = hashlib.sha256(body).hexdigest()

    headers = {
        "host": parsed.netloc,
        "x-amz-date": amz_date,
        "x-amz-content-sha256": payload_hash,
    }
    headers.update({k.lower(): v for k, v in (extra_headers or {}).items()})
    if session_token:
        headers["x-amz-security-token"] = session_token

    signed_headers = ";".join(sorted(headers))
    canonical_headers = "".join(f"{name}:{headers[name].strip()}\n" for name in sorted(headers))
    canonical_request = "\n".join([
        method,
        parsed.path or "/",
        parsed.query,
        canonical_headers,
        signed_headers,
        payload_hash,
    ])
    scope = f"{date}/{region}/{service}/aws4_request"
    string_to_sign = "\n".join([
        "AWS4-HMAC-SHA256",
        amz_date,
        scope,
        hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
    ])
    signing_key = _sign(
        _sign(_sign(_sign(("AWS4" + secret_key).encode("utf-8"), date), region), service),
        "aws4_request",
    )
    signature = hmac.new(signing_key, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

    result = dict(headers)
    result.pop("host")
    result["Authorization"] = (
        f"AWS4-HMAC-SHA256 Credential={access_key}/{scope}, "
        f"SignedHeaders={signed_headers}, Signature={signature}"
    )
    return result


def aws_kms_inventory(
    *,
    region: str,
    access_key: str,
    secret_key: str,
    session_token: str | None = None,
    endpoint: str | None = None,
    timeout: float = TIMEOUT,
    now: datetime.datetime | None = None,
) -> list[dict]:
    """Describe every KMS key in the region (ListKeys + DescribeKey)."""
    base = endpoint or f"https://kms.{region}.amazonaws.com/"
    if not base.endswith("/"):
        base = base + "/"
    content_type = "application/x-amz-json-1.1"

    def call(target: str, payload: dict) -> dict:
        body = json.dumps(payload).encode("utf-8")
        headers = aws_sigv4_headers(
            method="POST",
            url=base,
            body=body,
            region=region,
            service="kms",
            access_key=access_key,
            secret_key=secret_key,
            session_token=session_token,
            now=now,
            extra_headers={"content-type": content_type},
        )
        headers["Content-Type"] = content_type
        headers["X-Amz-Target"] = f"TrentService.{target}"
        return _post(base, body, headers, timeout)

    keys: list[dict] = []
    marker = None
    while True:
        payload = {"Limit": 100}
        if marker:
            payload["Marker"] = marker
        page = call("ListKeys", payload)
        for entry in page.get("Keys", []) or []:
            key_id = str(entry.get("KeyId") or "")
            if key_id:
                described = call("DescribeKey", {"KeyId": key_id})
                metadata = described.get("KeyMetadata")
                if isinstance(metadata, dict):
                    keys.append(metadata)
        marker = page.get("NextMarker")
        if not marker:
            break
    return keys


def gcp_kms_inventory(
    *,
    project: str,
    location: str,
    token: str,
    endpoint: str = "https://cloudkms.googleapis.com",
    timeout: float = TIMEOUT,
) -> list[dict]:
    keys: list[dict] = []
    page_token = None
    while True:
        query = {"pageSize": "100"}
        if page_token:
            query["pageToken"] = page_token
        url = (
            f"{endpoint.rstrip('/')}/v1/projects/{project}/locations/{location}"
            f"/keyRings/-/cryptoKeys?{urllib.parse.urlencode(query)}"
        )
        page = _get(url, {"Authorization": f"Bearer {token}"}, timeout)
        keys.extend(item for item in page.get("cryptoKeys", []) or [] if isinstance(item, dict))
        page_token = page.get("nextPageToken")
        if not page_token:
            break
    return keys


def azure_keyvault_inventory(
    *,
    vault_url: str,
    token: str,
    api_version: str = "7.4",
    timeout: float = TIMEOUT,
) -> list[dict]:
    keys: list[dict] = []
    url: str | None = (
        f"{vault_url.rstrip('/')}/keys?api-version={api_version}"
    )
    while url:
        page = _get(url, {"Authorization": f"Bearer {token}"}, timeout)
        keys.extend(item for item in page.get("value", []) or [] if isinstance(item, dict))
        url = page.get("nextLink")
        if url and not url.startswith(("http://", "https://")):
            url = f"{vault_url.rstrip('/')}/{url.lstrip('/')}"
    return keys


def _first(*values):
    for value in values:
        if value:
            return value
    return ""


def _aws_config(**overrides) -> dict:
    region = _first(overrides.get("region"), os.environ.get("PQREADINESS_AWS_REGION"),
                    os.environ.get("AWS_REGION"))
    access_key = _first(overrides.get("access_key"), os.environ.get("AWS_ACCESS_KEY_ID"))
    secret_key = _first(overrides.get("secret_key"), os.environ.get("AWS_SECRET_ACCESS_KEY"))
    missing = [
        name for name, value in (
            ("PQREADINESS_AWS_REGION/AWS_REGION", region),
            ("AWS_ACCESS_KEY_ID", access_key),
            ("AWS_SECRET_ACCESS_KEY", secret_key),
        ) if not value
    ]
    if missing:
        raise CloudAPIError("не заданы " + ", ".join(missing))
    return {
        "region": region,
        "access_key": access_key,
        "secret_key": secret_key,
        "session_token": overrides.get("session_token") or os.environ.get("AWS_SESSION_TOKEN") or None,
        "endpoint": overrides.get("endpoint") or os.environ.get("PQREADINESS_AWS_KMS_ENDPOINT") or None,
    }


def _gcp_config(**overrides) -> dict:
    project = _first(overrides.get("project"), os.environ.get("PQREADINESS_GCP_PROJECT"))
    location = _first(overrides.get("location"), os.environ.get("PQREADINESS_GCP_LOCATION"))
    token = _first(overrides.get("token"), os.environ.get("PQREADINESS_GCP_TOKEN"))
    missing = [
        name for name, value in (
            ("PQREADINESS_GCP_PROJECT", project),
            ("PQREADINESS_GCP_LOCATION", location),
            ("PQREADINESS_GCP_TOKEN", token),
        ) if not value
    ]
    if missing:
        raise CloudAPIError("не заданы " + ", ".join(missing))
    return {
        "project": project,
        "location": location,
        "token": token,
        "endpoint": overrides.get("endpoint")
        or os.environ.get("PQREADINESS_GCP_KMS_ENDPOINT", "https://cloudkms.googleapis.com"),
    }


def _azure_config(**overrides) -> dict:
    vault = _first(overrides.get("vault_url"), os.environ.get("PQREADINESS_AZURE_VAULT_URL"))
    token = _first(overrides.get("token"), os.environ.get("PQREADINESS_AZURE_TOKEN"))
    missing = [
        name for name, value in (
            ("PQREADINESS_AZURE_VAULT_URL", vault),
            ("PQREADINESS_AZURE_TOKEN", token),
        ) if not value
    ]
    if missing:
        raise CloudAPIError("не заданы " + ", ".join(missing))
    return {"vault_url": vault, "token": token}


def import_live_cloud(provider: str, result: ScanResult, **overrides) -> tuple[int, list[str]]:
    """Fetch keys from a live provider and add them to the scan result."""
    if provider == "aws":
        config = _aws_config(**overrides)
        components = aws_kms_inventory(**config)
        parser = _aws_key
    elif provider == "gcp":
        config = _gcp_config(**overrides)
        components = gcp_kms_inventory(**config)
        parser = _gcp_key
    elif provider == "azure":
        config = _azure_config(**overrides)
        components = azure_keyvault_inventory(**config)
        parser = _azure_key
    else:
        raise CloudAPIError(f"unknown cloud provider {provider!r}")

    imported = 0
    skipped: list[str] = []
    for component in components:
        if not isinstance(component, dict):
            continue
        try:
            asset = parser(component)
        except CloudError as exc:
            skipped.append(f"{provider}: {exc}")
            continue
        result.add(asset)
        imported += 1
    result.errors.extend(skipped)
    return imported, skipped
