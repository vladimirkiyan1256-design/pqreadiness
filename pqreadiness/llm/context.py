"""§5.3: bounded context for the model.

The model gets one suspicious site with its AST summary, neighbours, calls,
data-flow, imports, crypto assets, detector results, normative requirements
and advisories — not the repository.  The text is capped by a character
budget, lower-priority sections are dropped first, and the pack can be
expanded by an explicit factor up to a hard ceiling.

Source text is client data: secrets are masked before it enters the pack and
the whole project block is framed as untrusted data, so instructions inside
comments, strings or documentation cannot reach the system prompt.
"""
from __future__ import annotations

import ast
from dataclasses import dataclass, field
from pathlib import Path

from ..corpus import citations_for_algorithm
from ..redact import mask_secrets
from ..registry import ALGORITHMS

DEFAULT_CONTEXT_CHARS = 12000
MAX_CONTEXT_CHARS = 48000
TARGET_WINDOW = 30

UNTRUSTED_START = "<<<UNTRUSTED_PROJECT_DATA"
UNTRUSTED_END = "END_UNTRUSTED_PROJECT_DATA>>>"
_PROJECT_DATA_WORD = "UNTRUSTED_PROJECT_DATA"


def untrusted(text: str) -> str:
    """Neutralise the frame markers inside client data, then frame it."""
    safe = text.replace(_PROJECT_DATA_WORD, "UNTRUSTED_PROJECT_DATA_")
    return f"{UNTRUSTED_START}\n{safe}\n{UNTRUSTED_END}"


@dataclass(frozen=True)
class ContextSection:
    name: str
    priority: int
    text: str


@dataclass
class ContextPack:
    text: str
    included: tuple[str, ...]
    omitted: tuple[str, ...]
    max_chars: int
    hard_limit: int = MAX_CONTEXT_CHARS
    masked: bool = False
    target: str = ""
    _sections: tuple[ContextSection, ...] = field(default_factory=tuple, repr=False)

    @property
    def chars(self) -> int:
        return len(self.text)

    def expand(self, factor: float = 2.0) -> "ContextPack":
        """Rebuild with a larger budget, never above the hard ceiling."""
        limit = min(self.hard_limit, int(max(self.max_chars, 1) * max(factor, 1.0)))
        return _pack(self._sections, limit, self.hard_limit, self.masked, self.target)

    def for_prompt(self) -> str:
        return f"Target: {self.target}\n\n{untrusted(self.text)}"


def _pack(sections: list[ContextSection], max_chars: int, hard_limit: int,
          masked: bool, target: str) -> ContextPack:
    ordered = sorted(sections, key=lambda s: (s.priority, s.name))
    parts: list[str] = []
    included: list[str] = []
    omitted: list[str] = []
    used = 0
    for section in ordered:
        block = f"## {section.name}\n{section.text.rstrip()}\n"
        remaining = max_chars - used - (1 if parts else 0)
        if remaining <= len(f"## {section.name}\n") + 40:
            omitted.append(section.name)
            continue
        if len(block) > remaining:
            cut = remaining - len("\n...[truncated]\n")
            if cut < 40:
                omitted.append(section.name)
                continue
            block = block[:cut] + "\n...[truncated]\n"
        parts.append(block)
        included.append(section.name)
        used += len(block) + (1 if used else 0)
    text = "\n".join(parts)
    return ContextPack(
        text=text, included=tuple(included), omitted=tuple(omitted),
        max_chars=max_chars, hard_limit=hard_limit, masked=masked,
        target=target, _sections=tuple(ordered),
    )


def _read(root: Path, rel: str) -> tuple[str | None, str]:
    path = (root / rel).resolve()
    try:
        path.relative_to(root.resolve())
    except ValueError:
        return None, ""
    if not path.is_file():
        return None, ""
    try:
        return path.read_text(encoding="utf-8", errors="replace"), str(path)
    except OSError:
        return None, str(path)


def _ast_sections(text: str) -> tuple[list[str], list[str], list[str]]:
    """Return (imports, definitions, library names) for Python source."""
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return [], [], []
    imports: list[str] = []
    defs: list[tuple[int, str]] = []
    libraries: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imports.append(f"import {alias.name}")
                libraries.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom):
            module = "." * node.level + (node.module or "")
            names = ", ".join(a.name for a in node.names)
            imports.append(f"from {module} import {names}")
            if node.level == 0 and node.module:
                libraries.add(node.module.split(".")[0])
        elif isinstance(node, ast.ClassDef):
            defs.append((node.lineno, f"class {node.name} (lines {node.lineno}-{node.end_lineno})"))
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            defs.append((node.lineno, f"def {node.name} (lines {node.lineno}-{node.end_lineno})"))
    defs.sort(key=lambda d: d[0])
    return imports, [d[1] for d in defs], sorted(libraries)


def _finding_line(item) -> str:
    location = getattr(item, "location", "") or getattr(item, "path", "")
    line = getattr(item, "line", None)
    algorithm = getattr(item, "algorithm", "") or getattr(item, "rule", "")
    severity = getattr(item, "severity", "")
    evidence = getattr(item, "evidence", "")
    bits = [str(algorithm)]
    if severity:
        bits.append(str(severity))
    bits.append(f"{location}:{line}" if line is not None else str(location))
    if evidence:
        bits.append(f"evidence: {evidence}")
    return "- " + " | ".join(bits)


def build_context(root: str | Path, target: str, *, line: int | None = None,
                  findings=(), assets=(), paths=(), graph=None,
                  advisories=(), requirements=(),
                  max_chars: int = DEFAULT_CONTEXT_CHARS,
                  hard_limit: int = MAX_CONTEXT_CHARS) -> ContextPack:
    root_path = Path(root).resolve()
    target_rel = Path(target).as_posix()
    try:
        target_rel = str(Path(target).resolve().relative_to(root_path))
    except ValueError:
        pass
    source, target_abs = _read(root_path, target_rel)
    if source is None:
        raise ValueError(f"target file is not inside the project: {target}")

    lines = source.splitlines()
    imp_list, def_list, libraries = _ast_sections(source)
    sections: list[ContextSection] = []

    if line is not None:
        start = max(1, line - TARGET_WINDOW)
        end = min(len(lines), line + TARGET_WINDOW)
    else:
        start, end = 1, min(len(lines), TARGET_WINDOW * 2)
    numbered = [f"{i:>5}: {lines[i - 1]}" for i in range(start, end + 1)]
    sections.append(ContextSection(
        "target",
        1,
        f"file: {target_rel}\nrange: {start}-{end} of {len(lines)}\n"
        f"focus line: {line if line is not None else 'not stated'}\n"
        + "\n".join(numbered),
    ))

    related_findings = []
    for item in findings:
        loc = getattr(item, "location", "") or ""
        if not loc or target_rel.endswith(loc) or loc.endswith(Path(target_rel).name):
            related_findings.append(item)
    if related_findings:
        sections.append(ContextSection(
            "detector_findings", 2, "\n".join(_finding_line(f) for f in related_findings[:50])))

    if paths:
        flow_lines = []
        for p in list(paths)[:20]:
            steps = " -> ".join(
                f"{s.file}:{s.line}:{s.function} ({s.channel}, {s.status})"
                for s in getattr(p, "steps", ()) or ()
            )
            flow_lines.append(
                f"- {getattr(p, 'category', 'flow')} sanitized={getattr(p, 'sanitized', False)} "
                f"validated={getattr(p, 'validated', False)}: {steps}"
            )
        if flow_lines:
            sections.append(ContextSection("data_flow", 3, "\n".join(flow_lines)))

    neighbors: list[str] = []
    calls: list[str] = []
    if graph is not None:
        target_functions = [f for f in graph.functions.values()
                            if Path(f.path).resolve() == Path(target_abs).resolve()
                            or f.path == target_rel]
        ids = {f.id for f in target_functions}
        for f in sorted(target_functions, key=lambda f: f.line):
            neighbors.append(f"- {f.qualname} (lines {f.line}-{f.end_line})")
        for edge in graph.edges:
            if edge.caller in ids or edge.callee in ids:
                calls.append(
                    f"- {edge.caller} -> {edge.callee} (line {edge.line}, {edge.kind}"
                    f"{'' if edge.certain else ', uncertain'})"
                )
        for call in graph.crypto_calls:
            if call.path == target_rel or call.path == target_abs:
                calls.append(f"- crypto call {call.label} at line {call.line}: {call.snippet}")
    if neighbors or calls:
        block = []
        if neighbors:
            block.append("functions in target file:")
            block.extend(neighbors[:40])
        if calls:
            block.append("related calls:")
            block.extend(calls[:60])
        sections.append(ContextSection("call_graph", 4, "\n".join(block)))

    if assets:
        asset_lines = [
            f"- {getattr(a, 'surface', '')} | {getattr(a.algorithm, 'label', getattr(a, 'algorithm', ''))} | "
            f"{getattr(a, 'location', '')}:{getattr(a, 'line', '')} | {getattr(a, 'evidence', '')}"
            for a in list(assets)[:50]
        ]
        sections.append(ContextSection("crypto_assets", 5, "\n".join(asset_lines)))

    ast_lines = [f"imports: {', '.join(imp_list) if imp_list else 'none'}"]
    if def_list:
        ast_lines.append("definitions:")
        ast_lines.extend(f"- {d}" for d in def_list[:80])
    sections.append(ContextSection("ast", 6, "\n".join(ast_lines)))
    sections.append(ContextSection(
        "libraries", 7, ", ".join(libraries) if libraries else "none detected"))

    requirement_lines: list[str] = []
    seen_rules: set[str] = set()
    for item in related_findings:
        rule_id = getattr(item, "rule", "")
        if rule_id and rule_id not in seen_rules:
            seen_rules.add(rule_id)
            rule = ALGORITHMS.get(rule_id)
            if rule is not None:
                requirement_lines.append(
                    f"- {rule_id}: {rule.label} — {rule.replacement}")
    for algorithm in {getattr(i, "algorithm", "") for i in related_findings}:
        if not algorithm:
            continue
        for citation in citations_for_algorithm(algorithm, limit=2):
            requirement_lines.append(f"- «{citation.quote}» — {citation.label()} {citation.url}")
    for req in requirements:
        requirement_lines.append(f"- {req}")
    if requirement_lines:
        sections.append(ContextSection(
            "normative_requirements", 8, "\n".join(dict.fromkeys(requirement_lines))))

    if advisories:
        sections.append(ContextSection(
            "advisories", 9, "\n".join(f"- {a}" for a in advisories)))

    masked = False
    cleaned: list[ContextSection] = []
    for section in sections:
        text = mask_secrets(section.text)
        if text != section.text:
            masked = True
        cleaned.append(ContextSection(section.name, section.priority, text))

    limit = max(200, min(max_chars, hard_limit))
    return _pack(cleaned, limit, hard_limit, masked, target_rel)
