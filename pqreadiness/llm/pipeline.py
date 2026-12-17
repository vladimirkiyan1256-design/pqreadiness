"""§5 / Stage 3: run LLM discovery from the scan pipeline.

Hypotheses are stored separately from confirmed findings (``hypotheses.json``)
and never enter ``ScanResult.findings``: promotion is the Verification
Engine's job (§5.7).  The audit log holds hashes and sizes only — never the
prompt, the response or a secret.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

from ..detect.source import looks_like_test
from .client import LLMClient
from .context import build_context
from .discovery import (
    PROMPT_VERSIONS,
    AuditLog,
    Budget,
    DiscoveryAgent,
    UsageTracker,
    is_local_client,
)

HYPOTHESES_SCHEMA = "pqreadiness-hypotheses/1"
_SOURCE_SUFFIXES = {".py", ".go", ".java", ".kt", ".js", ".ts", ".rs", ".c", ".h",
                    ".cc", ".cpp", ".cs", ".rb", ".php", ".swift"}
_SKIP_DIRS = {"__pycache__", "node_modules", ".venv", "venv", "build", "dist", ".git"}


def _roots(paths: list[str]) -> list[tuple[Path, str]]:
    roots: list[tuple[Path, str]] = []
    for raw in paths:
        resolved = Path(raw).resolve()
        root = resolved if resolved.is_dir() else resolved.parent
        if (root, raw) not in roots:
            roots.append((root, raw))
    return roots


def _collect_sites(result, paths: list[str], limit: int) -> list[tuple[Path, str, int | None]]:
    roots = _roots(paths)
    sites: list[tuple[Path, str, int | None]] = []
    seen: set[tuple[Path, str, int | None]] = set()

    def add(root: Path, location: str, line: int | None) -> None:
        rel = Path(location).as_posix()
        candidate = root / rel
        if not candidate.is_file():
            return
        key = (root, rel, line)
        if key in seen:
            return
        seen.add(key)
        sites.append(key)

    for finding in result.findings:
        loc = getattr(finding, "location", "")
        if hasattr(loc, "file"):
            location, line = loc.file, loc.line
        else:
            location, line = str(loc or ""), getattr(finding, "line", None)
        if not location:
            continue
        for root, _ in roots:
            add(root, location, line)
        if len(sites) >= limit:
            return sites[:limit]

    for root, _ in roots:
        if len(sites) >= limit:
            break
        for current, dirs, files in os.walk(root):
            dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS and not d.startswith("."))
            for name in sorted(files):
                if Path(name).suffix not in _SOURCE_SUFFIXES:
                    continue
                full = Path(current) / name
                try:
                    rel = full.relative_to(root).as_posix()
                except ValueError:
                    continue
                if looks_like_test(rel):
                    continue
                add(root, rel, None)
                if len(sites) >= limit:
                    break
            if len(sites) >= limit:
                break
    return sites[:limit]


def run_llm_discovery(result, paths: list[str], out_dir: str | Path, target: str, *,
                      client: LLMClient | None, allow_external: bool = False,
                      budget: Budget | None = None, max_sites: int = 8,
                      audit: AuditLog | None = None, retries: int = 1,
                      retry_backoff: float = 0.5) -> dict:
    audit = audit or AuditLog()
    usage = UsageTracker()
    external = bool(client is not None and not is_local_client(client))
    payload: dict = {
        "schema": HYPOTHESES_SCHEMA,
        "target": target,
        "status": "unavailable",
        "model": str(getattr(client, "model", "") or ""),
        "external": external,
        "sites_analyzed": 0,
        "hypotheses": [],
        "rejected": [],
        "errors": [],
        "prompt_versions": dict(PROMPT_VERSIONS),
        "usage": usage.to_dict(),
        "audit": audit.to_dict(),
        "promotion": "verification-engine-only",
        "note": ("LLM hypotheses are unverified. Only the Verification Engine may "
                 "promote one to a Finding; they are kept out of scan.json."),
    }

    if client is None:
        payload["errors"].append(
            "PQREADINESS_LLM_API_KEY is not set; LLM discovery skipped")
    elif external and not allow_external:
        payload["status"] = "blocked"
        payload["errors"].append(
            "external LLM provider requires explicit consent; pass --llm-allow-external "
            "or use a local endpoint")
    else:
        sites = _collect_sites(result, paths, max_sites)
        settings = budget if budget is not None else Budget(max_calls=max(1, len(sites)))
        agent = DiscoveryAgent(client, allow_external=allow_external, budget=settings,
                               audit=audit, usage=usage, retries=retries,
                               retry_backoff=retry_backoff)
        payload["budget"] = settings.to_dict()
        errors: list[str] = []
        for root, rel, line in sites:
            payload["sites_analyzed"] += 1
            try:
                pack = build_context(root, rel, line=line, findings=result.findings,
                                     assets=result.assets)
                mode_result = agent.discover(pack, root)
            except Exception as exc:  # noqa: BLE001 - recorded per site, scan goes on
                errors.append(f"{rel}: {exc}")
                continue
            for hypothesis in mode_result.hypotheses:
                item = hypothesis.to_dict()
                item["site"] = {"file": rel, "line": line}
                payload["hypotheses"].append(item)
            for rejected in mode_result.rejected:
                payload["rejected"].append({"site": {"file": rel, "line": line}, **rejected})
            errors.extend(f"{rel}: {message}" for message in mode_result.errors)
        payload["errors"] = errors
        found = bool(payload["hypotheses"] or payload["rejected"])
        if not errors:
            payload["status"] = "ok"
        elif found:
            payload["status"] = "partial"
        else:
            payload["status"] = "error"
        payload["usage"] = usage.to_dict()
        payload["audit"] = audit.to_dict()

    out_path = Path(out_dir)
    out_path.mkdir(parents=True, exist_ok=True)
    (out_path / "hypotheses.json").write_text(
        json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return payload
