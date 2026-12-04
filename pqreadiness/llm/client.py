from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Protocol, runtime_checkable

DEFAULT_BASE_URL = "https://api.openai.com/v1"
DEFAULT_MODEL = "gpt-4o-mini"
TIMEOUT = 30.0


class LLMError(RuntimeError):
    pass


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
    """

    api_key: str
    base_url: str = DEFAULT_BASE_URL
    model: str = DEFAULT_MODEL
    timeout: float = TIMEOUT

    def complete(self, system: str, prompt: str) -> str:
        if not self.api_key:
            raise LLMError("PQREADINESS_LLM_API_KEY is not set")
        body = json.dumps({
            "model": self.model,
            "temperature": 0,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": prompt},
            ],
        }).encode()
        request = urllib.request.Request(
            f"{self.base_url.rstrip('/')}/chat/completions",
            data=body,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self.api_key}",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                payload = json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            raise LLMError(f"model endpoint returned {exc.code}") from exc
        except (urllib.error.URLError, TimeoutError) as exc:
            raise LLMError(f"cannot reach model endpoint: {exc}") from exc
        except json.JSONDecodeError as exc:
            raise LLMError("model endpoint returned non-JSON") from exc
        try:
            return payload["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError) as exc:
            raise LLMError("unexpected response shape from model endpoint") from exc


def client_from_env() -> LLMClient | None:
    key = os.environ.get("PQREADINESS_LLM_API_KEY", "").strip()
    if not key:
        return None
    return OpenAICompatibleClient(
        api_key=key,
        base_url=os.environ.get("PQREADINESS_LLM_BASE_URL", DEFAULT_BASE_URL).strip() or DEFAULT_BASE_URL,
        model=os.environ.get("PQREADINESS_LLM_MODEL", DEFAULT_MODEL).strip() or DEFAULT_MODEL,
    )
