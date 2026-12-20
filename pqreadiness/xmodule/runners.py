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
    probe: Callable[..., str] = None   # builds the probe source for one test
    evaluate: Callable[..., dict] = None  # turns a harness.Run into a result
    sandboxed: bool = False            # True only for a real OS-level sandbox
    program: Callable[..., dict] = None  # builds a sandboxed program (compiled/JIT)


RUNNERS: dict[str, Runner] = {}
_REGISTERED = False


def register(runner: Runner) -> None:
    """Add (or replace) the runner for its language."""
    global _REGISTERED
    _REGISTERED = True
    RUNNERS[runner.language] = runner


def _ensure_python() -> None:
    """Register the built-in Python runner on first use (lazy import)."""
    global _REGISTERED
    if _REGISTERED:
        return
    from . import integration, languages  # local import: integration imports this module
    register(Runner(language="python", probe=integration.probe,
                    evaluate=integration.evaluate, sandboxed=False))
    for language, builder in (
        ("go", languages.go_program),
        ("java", languages.java_program),
        ("javascript", languages.javascript_program),
        ("rust", languages.rust_program),
        ("c", languages.c_program),
        ("c++", languages.cpp_program),
        ("csharp", languages.csharp_program),
        ("typescript", languages.typescript_program),
        ("kotlin", languages.kotlin_program),
    ):
        register(Runner(language=language, program=builder,
                        evaluate=integration.evaluate, sandboxed=False))


def runner_for(language: str) -> Runner | None:
    _ensure_python()
    return RUNNERS.get(language)


def supports(language: str) -> bool:
    """A registered runner whose required toolchain is actually installed."""
    _ensure_python()
    runner = RUNNERS.get(language)
    if runner is None:
        return False
    if runner.program is None:
        return True
    from . import languages
    return languages.toolchain_available(language)
