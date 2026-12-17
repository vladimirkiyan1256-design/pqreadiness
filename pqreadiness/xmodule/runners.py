"""Registry of language runners for generated tests (Integration Plan v4, §7.9).

A language gets a generated test executed only when a runner is registered for
it; otherwise the plan reports the scenario as ``unsupported`` and never as
``passed`` or ``confirmed``.  The Python runner runs through the §6.4 isolated
harness, which requires the bubblewrap OS sandbox; without it the probe is
refused as ``unsupported`` and never executed.  The runner stays marked
``sandboxed=False`` and is not used for arbitrary untrusted code.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable


@dataclass(frozen=True)
class Runner:
    language: str
    probe: Callable[..., str]          # builds the probe source for one test
    evaluate: Callable[..., dict]      # turns a harness.Run into a result
    sandboxed: bool = False            # True only for a real OS-level sandbox


RUNNERS: dict[str, Runner] = {}
_REGISTERED = False


def register(runner: Runner) -> None:
    """Add (or replace) the runner for its language."""
    global _REGISTERED
    _REGISTERED = True
    RUNNERS[runner.language] = runner


def _ensure_python() -> None:
    """Register the built-in Python runner on first use (lazy import)."""
    if "python" in RUNNERS:
        return
    from . import integration  # local import: integration imports this module
    register(Runner(language="python", probe=integration.probe,
                    evaluate=integration.evaluate, sandboxed=False))


def runner_for(language: str) -> Runner | None:
    _ensure_python()
    return RUNNERS.get(language)


def supports(language: str) -> bool:
    _ensure_python()
    return language in RUNNERS
