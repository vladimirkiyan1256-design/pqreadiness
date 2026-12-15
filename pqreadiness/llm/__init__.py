from __future__ import annotations

from .client import LLMClient, LLMError, OpenAICompatibleClient, client_from_env
from .context import ContextPack, ContextSection, build_context, untrusted
from .discovery import (
    MODES,
    AuditEntry,
    AuditLog,
    Budget,
    DiscoveryAgent,
    ModeResult,
    is_local_client,
    run_mode,
)
from .explain import Explanation, explain, rule_explanations, to_json, to_markdown
from .hypothesis import (
    HYPOTHESIS_SCHEMA,
    PATCH_SCHEMA,
    Hypothesis,
    Outcome,
    PatchSuggestion,
    validate_hypothesis,
    validate_patch,
)

__all__ = [
    "AuditEntry",
    "AuditLog",
    "Budget",
    "ContextPack",
    "ContextSection",
    "DiscoveryAgent",
    "Explanation",
    "HYPOTHESIS_SCHEMA",
    "Hypothesis",
    "LLMClient",
    "LLMError",
    "MODES",
    "ModeResult",
    "OpenAICompatibleClient",
    "Outcome",
    "PATCH_SCHEMA",
    "PatchSuggestion",
    "build_context",
    "client_from_env",
    "explain",
    "is_local_client",
    "rule_explanations",
    "run_mode",
    "to_json",
    "to_markdown",
    "untrusted",
    "validate_hypothesis",
    "validate_patch",
]
