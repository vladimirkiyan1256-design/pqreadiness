from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Protocol, runtime_checkable

DEFAULT_BASE_URL = "https://api.openai.com/v1"
DEFAULT_MODEL = "gpt-4o-mini"
TIMEOUT = 30.0


class LLMError(RuntimeError):
    """A model call failed; `retryable` tells the caller whether a retry can help."""

    def __init__(self, message: str, *, retryable: bool = True,
                 retry_after: float | None = None, status: int | None = None):
        super().__init__(message)
        self.retryable = retryable
        self.retry_after = retry_after
        self.status = status


@runtime_checkable
class LLMClient(Protocol):
    model: str

    def complete(self, system: str, prompt: str) -> str:
        ...


@dataclass
class OpenAICompatibleClient:
    """Chat-completions client for any OpenAI-compatible endpoint.

    The endpoint, model and key come from PQREADINESS_LLM_BASE_URL,
    PQREADINESS_LLM_MODEL and PQREADINESS_LLM_API_KEY; nothing is read
    from a file and no key is ever written into an artifact.

    `structured_output` asks the endpoint for JSON (`response_format`);
    `complete_structured` additionally sends a JSON schema when the
    provider supports it.  `last_usage` holds the token counts reported by
    the endpoint for the most recent call, when the response includes them.
    """

    api_key: str
    base_url: str = DEFAULT_BASE_URL
    model: str = DEFAULT_MODEL
    timeout: float = TIMEOUT
    structured_output: bool = False
    max_output_tokens: int | None = None
    last_usage: dict[str, int] | None = field(default=None, repr=False)

    def _request(self, system: str, prompt: str,
                 response_format: dict[str, Any] | None,
                 max_tokens: int | None = None) -> str:
        if not self.api_key:
            raise LLMError("PQREADINESS_LLM_API_KEY is not set", retryable=False)
        body: dict[str, Any] = {
            "model": self.model,
            "temperature": 0,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": prompt},
            ],
        }
        limit = self.max_output_tokens
        if max_tokens is not None and max_tokens > 0:
            limit = max_tokens if limit is None else min(limit, max_tokens)
        if limit:
            body["max_tokens"] = limit
        if response_format is not None:
            body["response_format"] = response_format
        request = urllib.request.Request(
            f"{self.base_url.rstrip('/')}/chat/completions",
            data=json.dumps(body).encode(),
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self.api_key}",
            },
            method="POST",
        )
        self.last_usage = None
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                payload = json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            retryable = exc.code == 429 or exc.code >= 500
            retry_after = None
            header = exc.headers.get("Retry-After") if exc.headers else None
            if retryable and header:
                try:
                    retry_after = float(header)
                except ValueError:
                    retry_after = None
            raise LLMError(
                f"model endpoint returned {exc.code}",
                retryable=retryable,
                retry_after=retry_after, status=exc.code,
            ) from exc
        except (urllib.error.URLError, TimeoutError) as exc:
            raise LLMError(f"cannot reach model endpoint: {exc}", retryable=True) from exc
        except json.JSONDecodeError as exc:
            raise LLMError("model endpoint returned non-JSON", retryable=False) from exc
        usage = payload.get("usage") if isinstance(payload, dict) else None
        if isinstance(usage, dict):
            self.last_usage = {
                "prompt_tokens": int(usage.get("prompt_tokens") or 0),
                "completion_tokens": int(usage.get("completion_tokens") or 0),
            }
        try:
            return payload["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError) as exc:
            raise LLMError("unexpected response shape from model endpoint",
                           retryable=False) from exc

    def complete(self, system: str, prompt: str,
                 max_tokens: int | None = None) -> str:
        response_format = {"type": "json_object"} if self.structured_output else None
        return self._request(system, prompt, response_format, max_tokens)

    def complete_structured(self, system: str, prompt: str,
                            schema: dict[str, Any] | None = None,
                            name: str = "response",
                            max_tokens: int | None = None) -> str:
        if schema is not None:
            response_format = {
                "type": "json_schema",
                "json_schema": {"name": name, "schema": schema, "strict": False},
            }
        else:
            response_format = {"type": "json_object"}
        return self._request(system, prompt, response_format, max_tokens)


def _env_float(name: str, default: float) -> float:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = float(raw)
    except ValueError:
        return default
    return value if value > 0 else default


def client_from_env() -> LLMClient | None:
    key = os.environ.get("PQREADINESS_LLM_API_KEY", "").strip()
    if not key:
        return None
    structured = os.environ.get("PQREADINESS_LLM_STRUCTURED_OUTPUT", "").strip().lower()
    return OpenAICompatibleClient(
        api_key=key,
        base_url=os.environ.get("PQREADINESS_LLM_BASE_URL", DEFAULT_BASE_URL).strip() or DEFAULT_BASE_URL,
        model=os.environ.get("PQREADINESS_LLM_MODEL", DEFAULT_MODEL).strip() or DEFAULT_MODEL,
        timeout=_env_float("PQREADINESS_LLM_TIMEOUT", TIMEOUT),
        structured_output=structured in {"1", "true", "yes", "on"},
    )
