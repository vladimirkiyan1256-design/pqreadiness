from __future__ import annotations

import subprocess
from dataclasses import dataclass
from pathlib import Path

GIT_TIMEOUT = 10.0


class GitError(RuntimeError):
    pass


@dataclass(frozen=True)
class Commit:
    sha: str
    date: str
    author: str
    subject: str


def _run(repo: Path, *args: str) -> str:
    try:
        completed = subprocess.run(
            ["git", "-C", str(repo), *args],
            capture_output=True, text=True, timeout=GIT_TIMEOUT, check=False,
        )
    except FileNotFoundError as exc:
        raise GitError("git executable not found") from exc
    except subprocess.TimeoutExpired as exc:
        raise GitError(f"git {args[0]} timed out after {GIT_TIMEOUT:.0f}s") from exc
    if completed.returncode != 0:
        message = completed.stderr.strip().splitlines()
        raise GitError(message[-1] if message else f"git {args[0]} failed")
    return completed.stdout


def repo_root(path: str | Path) -> Path | None:
    candidate = Path(path)
    if candidate.is_file():
        candidate = candidate.parent
    try:
        output = _run(candidate, "rev-parse", "--show-toplevel").strip()
    except GitError:
        return None
    return Path(output) if output else None


def is_repo(path: str | Path) -> bool:
    return repo_root(path) is not None


def tracked_files(repo: str | Path) -> list[Path]:
    root = repo_root(repo)
    if root is None:
        raise GitError(f"not a git repository: {repo}")
    output = _run(root, "ls-files", "-z")
    return [root / name for name in output.split("\0") if name]


def head_commit(repo: str | Path) -> Commit | None:
    root = repo_root(repo)
    if root is None:
        raise GitError(f"not a git repository: {repo}")
    try:
        output = _run(root, "log", "-1", "--format=%H%x1f%ad%x1f%an%x1f%s", "--date=short")
    except GitError:
        return None
    return _commit(output.strip())


def source_commit(repo: str | Path) -> Commit | None:
    """Last commit that changed source, ignoring committed report artifacts.

    A commit that only rebuilds ``pqreadiness-out/`` or the benchmark report
    (``benchmarks/report.json``, ``benchmarks/report.md``) does not change what
    the report describes, so the manifest keeps pointing at the source revision.
    """
    root = repo_root(repo)
    if root is None:
        raise GitError(f"not a git repository: {repo}")
    try:
        output = _run(root, "log", "-1", "--format=%H%x1f%ad%x1f%an%x1f%s",
                      "--date=short", "--", ".", ":(exclude)pqreadiness-out",
                      ":(exclude)benchmarks/report.json",
                      ":(exclude)benchmarks/report.md")
    except GitError:
        return None
    return _commit(output.strip())


def introduced_commit(repo: str | Path, needle: str, path: str = "") -> Commit | None:
    """Earliest commit reported by ``git log -S`` in ``HEAD``'s reachable history.

    The search is limited to the current checkout's history; commits on
    unrelated branches must not be attributed to findings in this revision.
    """
    if not needle:
        return None
    root = repo_root(repo)
    if root is None:
        raise GitError(f"not a git repository: {repo}")
    args = ["log", "--reverse", f"-S{needle}", "--format=%H%x1f%ad%x1f%an%x1f%s", "--date=short"]
    if path:
        args.extend(["--", path])
    try:
        output = _run(root, *args)
    except GitError:
        return None
    first = output.strip().splitlines()
    return _commit(first[0]) if first else None


def history_report(repo: str | Path, items, *,
                   base: str | Path | None = None) -> list[dict]:
    """Map findings to the commit that first introduced their evidence line.

    Each item is a mapping with algorithm, severity, location, line and evidence.
    ``base`` is the directory relative locations are based on (the scan target:
    its directory, or the parent directory for a single-file target); it
    defaults to the repository root.
    """
    root = repo_root(repo)
    if root is None:
        raise GitError(f"not a git repository: {repo}")
    location_root = Path(base) if base is not None else root
    rows: list[dict] = []
    cache: dict[tuple[str, str], Commit | None] = {}
    for item in items:
        evidence = str(item.get("evidence") or "").strip()
        needle = evidence[:60] if evidence else str(item.get("algorithm") or "")
        relative = _relative(root, str(item.get("location") or ""), location_root)
        if relative is None:
            # A location that cannot be resolved inside the repository must not
            # become an unrestricted search over the whole history.
            rows.append({
                "algorithm": item.get("algorithm"),
                "severity": item.get("severity"),
                "location": item.get("location"),
                "line": item.get("line"),
                "needle": needle,
                "commit": None,
                "date": None,
                "author": None,
            })
            continue
        key = (needle, relative)
        if key not in cache:
            cache[key] = introduced_commit(root, needle, relative)
        commit = cache[key]
        rows.append({
            "algorithm": item.get("algorithm"),
            "severity": item.get("severity"),
            "location": item.get("location"),
            "line": item.get("line"),
            "needle": needle,
            "commit": commit.sha if commit else None,
            "date": commit.date if commit else None,
            "author": commit.author if commit else None,
        })
    return rows


def _relative(root: Path, location: str, base: Path | None = None) -> str | None:
    """Location relative to the repository root, or None when unresolvable.

    A relative path is read against ``base`` (the scan target directory; it
    defaults to ``root`` and never the process cwd); an absolute path inside
    the repository is converted; a path outside the repository returns None so
    the caller skips the history search.
    """
    if not location:
        return None
    candidate = Path(location)
    if not candidate.is_absolute():
        candidate = (base if base is not None else root) / candidate
    try:
        return str(candidate.resolve().relative_to(root.resolve()))
    except (ValueError, OSError):
        return None


def _commit(line: str) -> Commit | None:
    try:
        sha, date, author, subject = line.split("\x1f", 3)
    except ValueError:
        return None
    return Commit(sha=sha, date=date, author=author, subject=subject)
