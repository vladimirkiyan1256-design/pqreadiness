"""§5.5 and §5.7: strict hypothesis schema, validation and patch suggestions.

A model reply is a *hypothesis* until the verification engine reproduces it.
The model never assigns `confirmed`: the status is added here as `unverified`
and the schema forbids a `status` field in the model output.

`validate_hypothesis` checks the JSON shape, then the claims against the
repository: every referenced file must exist, every line range must lie inside
the file, every function must be defined there, every backticked API must be
present in the project source, and every reference must carry a confirmable
source (an http(s) URL or a `rule:<id>` rule-pack key).  Evidence must be a
real snippet from the cited line range.

Patch suggestions (§5.7) are validated the same way and returned with
`applied=False`; nothing here writes to disk.
"""
from __future__ import annotations

import ast
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from ..registry import ALGORITHMS

try:  # jsonschema is a dev dependency; the scanner must work without it
    from jsonschema import Draft7Validator
except ImportError:  # pragma: no cover - fallback used only without jsonschema
    Draft7Validator = None  # type: ignore[assignment]

_SKIP_DIRS = {".git", ".venv", "venv", "__pycache__", "node_modules", "build", "dist",
              ".pytest_cache", ".mypy_cache", "pqreadiness-out", "oss-reports"}
_TEXT_SUFFIXES = {".py", ".go", ".java", ".kt", ".c", ".h", ".cc", ".cpp", ".hpp",
                  ".js", ".jsx", ".ts", ".tsx", ".rs", ".rb", ".php", ".cs", ".swift"}
_MAX_SCAN_FILES = 400
_MAX_SCAN_BYTES = 2_000_000

API_TOKEN_RE = re.compile(r"`([A-Za-z_][A-Za-z0-9_.]*(?:\([^`]*\))?)`")

_LOCATION = {
    "type": "object",
    "required": ["file", "line"],
    "additionalProperties": False,
    "properties": {
        "file": {"type": "string", "minLength": 1},
        "line": {"type": "integer", "minimum": 1},
        "end_line": {"type": "integer", "minimum": 1},
    },
}

EVIDENCE = {
    "type": "object",
    "required": ["file", "line", "snippet"],
    "additionalProperties": False,
    "properties": {
        "file": {"type": "string", "minLength": 1},
        "line": {"type": "integer", "minimum": 1},
        "snippet": {"type": "string", "minLength": 1},
    },
}

REFERENCE = {
    "type": "object",
    "required": ["title", "source"],
    "additionalProperties": False,
    "properties": {
        "title": {"type": "string", "minLength": 1},
        "source": {"type": "string", "minLength": 1},
    },
}

HYPOTHESIS_SCHEMA: dict[str, Any] = {
    "$schema": "http://json-schema.org/draft-07/schema#",
    "title": "DiscoveryHypothesis",
    "type": "object",
    "additionalProperties": False,
    "required": [
        "hypothesis_id", "title", "vulnerability_class", "description",
        "affected_locations", "related_functions", "evidence",
        "missing_security_invariant", "attack_preconditions", "potential_impact",
        "verification_plan", "recommended_references", "confidence_rationale",
    ],
    "properties": {
        "hypothesis_id": {"type": "string", "minLength": 1},
        "title": {"type": "string", "minLength": 1},
        "vulnerability_class": {"type": "string", "minLength": 1},
        "description": {"type": "string", "minLength": 1},
        "affected_locations": {"type": "array", "minItems": 1, "items": _LOCATION},
        "related_functions": {"type": "array", "items": {"type": "string", "minLength": 1}},
        "evidence": {"type": "array", "minItems": 1, "items": EVIDENCE},
        "missing_security_invariant": {"type": "string", "minLength": 1},
        "attack_preconditions": {"type": "array", "items": {"type": "string", "minLength": 1}},
        "potential_impact": {"type": "string", "minLength": 1},
        "verification_plan": {"type": "array", "minItems": 1,
                              "items": {"type": "string", "minLength": 1}},
        "recommended_references": {"type": "array", "items": REFERENCE},
        "confidence_rationale": {"type": "string", "minLength": 1},
    },
}

PATCH_SCHEMA: dict[str, Any] = {
    "$schema": "http://json-schema.org/draft-07/schema#",
    "title": "PatchSuggestion",
    "type": "object",
    "additionalProperties": False,
    "required": ["original_location", "change", "reason", "dependencies",
                 "limitations", "verification"],
    "properties": {
        "original_location": _LOCATION,
        "change": {"type": "string", "minLength": 1},
        "reason": {"type": "string", "minLength": 1},
        "dependencies": {"type": "array", "items": {"type": "string", "minLength": 1}},
        "limitations": {"type": "array", "items": {"type": "string", "minLength": 1}},
        "verification": {"type": "string", "minLength": 1},
    },
}

_STATUS_REFUSED = "the model must not assign status; verification does"


@dataclass
class Hypothesis:
    hypothesis_id: str
    title: str
    vulnerability_class: str
    description: str
    affected_locations: list[dict]
    related_functions: list[str]
    evidence: list[dict]
    missing_security_invariant: str
    attack_preconditions: list[str]
    potential_impact: str
    verification_plan: list[str]
    recommended_references: list[dict]
    confidence_rationale: str
    status: str = "unverified"
    model: str = ""
    validation_mode: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class PatchSuggestion:
    original_location: dict
    change: str
    reason: str
    dependencies: list[str]
    limitations: list[str]
    verification: str
    status: str = "suggestion"
    applied: bool = False

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Outcome:
    ok: bool
    errors: list[str] = field(default_factory=list)
    hypothesis: Hypothesis | None = None
    patch: PatchSuggestion | None = None
    validation_mode: str = ""


class _Project:
    """Lazy view of the project files used to check model claims."""

    def __init__(self, root: str | Path):
        self.root = Path(root).resolve()
        self._lines: dict[str, list[str]] = {}
        self._defs: dict[str, set[str]] = {}
        self._text: str | None = None

    def rel_file(self, raw: str) -> tuple[str | None, str]:
        path = Path(raw)
        if path.is_absolute():
            candidate = path.resolve()
            try:
                rel = candidate.relative_to(self.root)
            except ValueError:
                return None, f"file is outside the project: {raw}"
        else:
            candidate = (self.root / path).resolve()
            try:
                rel = candidate.relative_to(self.root)
            except ValueError:
                return None, f"file escapes the project: {raw}"
        if not candidate.is_file():
            return None, f"file does not exist: {raw}"
        return rel.as_posix(), ""

    def lines(self, rel: str) -> list[str]:
        if rel not in self._lines:
            path = self.root / rel
            try:
                self._lines[rel] = path.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                self._lines[rel] = []
        return self._lines[rel]

    def defs(self, rel: str) -> set[str]:
        if rel not in self._defs:
            text = "\n".join(self.lines(rel))
            names: set[str] = set()
            if rel.endswith(".py"):
                try:
                    tree = ast.parse(text)
                except SyntaxError:
                    tree = None
                if tree is not None:
                    for node in ast.walk(tree):
                        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                            names.add(node.name)
            else:
                for match in re.finditer(
                        r"\b(?:func|fn|def|function|class|interface|struct)\s+(?:\([^)]*\)\s*)?"
                        r"([A-Za-z_][A-Za-z0-9_]*)", text):
                    names.add(match.group(1))
            self._defs[rel] = names
        return self._defs[rel]

    def project_text(self) -> str:
        if self._text is None:
            chunks: list[str] = []
            budget = _MAX_SCAN_BYTES
            files = 0
            for path in sorted(self.root.rglob("*")):
                if files >= _MAX_SCAN_FILES or budget <= 0:
                    break
                if not path.is_file() or path.suffix not in _TEXT_SUFFIXES:
                    continue
                if any(part in _SKIP_DIRS for part in path.relative_to(self.root).parts):
                    continue
                try:
                    data = path.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                chunks.append(data)
                budget -= len(data)
                files += 1
            self._text = "\n".join(chunks)
        return self._text


FULL_DRAFT7 = "full_draft7"
PARTIAL_MANUAL = "partial_manual"
UNSUPPORTED_SCHEMA_CONSTRAINT = "unsupported_schema_constraint"
INVALID = "invalid"
VALIDATION_MODES = (FULL_DRAFT7, PARTIAL_MANUAL, UNSUPPORTED_SCHEMA_CONSTRAINT, INVALID)

# Constraints the manual validator actually checks when jsonschema is absent.
_MANUAL_KEYWORDS = frozenset({
    "$schema", "title", "description",
    "type", "required", "properties", "additionalProperties", "items",
    "minLength", "maxLength", "pattern",
    "minItems", "maxItems",
    "minimum", "maximum",
    "enum", "const",
})


def _unsupported_constraints(schema: Any, path: str = "$") -> list[str]:
    if not isinstance(schema, dict):
        return []
    found: list[str] = []
    for key, value in schema.items():
        if key not in _MANUAL_KEYWORDS:
            found.append(f"{path}:{key}")
            continue
        if key == "properties" and isinstance(value, dict):
            for name, sub in value.items():
                found.extend(_unsupported_constraints(sub, f"{path}/properties/{name}"))
        elif key == "items" and isinstance(value, (dict, list)):
            found.extend(_unsupported_constraints(value, f"{path}/items"))
        elif key == "additionalProperties" and isinstance(value, dict):
            found.append(f"{path}:additionalProperties(schema)")
        elif key == "additionalProperties" and not isinstance(value, bool):
            found.append(f"{path}:additionalProperties({type(value).__name__})")
    return found


def schema_validation(payload: Any, schema: dict) -> tuple[list[str], str]:
    """Validate ``payload`` and report how far the validation could go.

    Returns ``(errors, mode)`` where mode is one of ``full_draft7``,
    ``partial_manual``, ``unsupported_schema_constraint`` or ``invalid``.
    """
    if Draft7Validator is not None:
        validator = Draft7Validator(schema)
        errors = []
        for err in sorted(validator.iter_errors(payload), key=lambda e: list(e.path)):
            where = "/".join(str(p) for p in err.path) or "$"
            errors.append(f"schema {where}: {err.message}")
        return errors, INVALID if errors else FULL_DRAFT7
    errors = _manual_errors(payload, schema)
    if errors:
        return errors, INVALID
    if _unsupported_constraints(schema):
        return [], UNSUPPORTED_SCHEMA_CONSTRAINT
    return [], PARTIAL_MANUAL


def _schema_errors(payload: Any, schema: dict) -> list[str]:
    return schema_validation(payload, schema)[0]


def _manual_errors(payload: Any, schema: dict, path: str = "$") -> list[str]:
    if "const" in schema and payload != schema["const"]:
        return [f"schema {path}: does not match const"]
    if "enum" in schema and payload not in schema["enum"]:
        return [f"schema {path}: not one of the allowed values"]
    kind = schema.get("type")
    if kind == "object":
        if not isinstance(payload, dict):
            return [f"schema {path}: expected object"]
        errors = []
        for key in schema.get("required", []):
            if key not in payload:
                errors.append(f"schema {path}: missing {key}")
        if schema.get("additionalProperties") is False:
            for key in payload:
                if key not in schema.get("properties", {}):
                    errors.append(f"schema {path}: unexpected property {key}")
        for key, sub in schema.get("properties", {}).items():
            if key in payload:
                errors.extend(_manual_errors(payload[key], sub, f"{path}/{key}"))
        return errors
    if kind == "array":
        if not isinstance(payload, list):
            return [f"schema {path}: expected array"]
        if len(payload) < schema.get("minItems", 0):
            return [f"schema {path}: too few items"]
        if "maxItems" in schema and len(payload) > schema["maxItems"]:
            return [f"schema {path}: too many items"]
        errors = []
        for i, item in enumerate(payload):
            errors.extend(_manual_errors(item, schema.get("items", {}), f"{path}/{i}"))
        return errors
    if kind == "string":
        if not isinstance(payload, str):
            return [f"schema {path}: expected string"]
        if len(payload) < schema.get("minLength", 0):
            return [f"schema {path}: string too short"]
        if "maxLength" in schema and len(payload) > schema["maxLength"]:
            return [f"schema {path}: string too long"]
        if "pattern" in schema and re.search(schema["pattern"], payload) is None:
            return [f"schema {path}: does not match pattern"]
        return []
    if kind in ("integer", "number"):
        if kind == "integer" and (not isinstance(payload, int) or isinstance(payload, bool)):
            return [f"schema {path}: expected integer"]
        if kind == "number" and (not isinstance(payload, (int, float)) or isinstance(payload, bool)):
            return [f"schema {path}: expected number"]
        if "minimum" in schema and payload < schema["minimum"]:
            return [f"schema {path}: below minimum"]
        if "maximum" in schema and payload > schema["maximum"]:
            return [f"schema {path}: above maximum"]
        return []
    if kind == "boolean":
        if not isinstance(payload, bool):
            return [f"schema {path}: expected boolean"]
        return []
    return []


def _check_location(where: str, loc: dict, project: _Project, errors: list[str],
                    line_ranges: list[tuple[str, int, int]]) -> None:
    rel, err = project.rel_file(loc["file"])
    if rel is None:
        errors.append(f"{where}: {err}")
        return
    total = len(project.lines(rel))
    line = loc["line"]
    end_line = loc.get("end_line", line)
    if line < 1 or line > max(total, 1):
        errors.append(f"{where}: line {line} is outside {rel} (1..{total})")
        return
    if end_line < line or end_line > max(total, 1):
        errors.append(f"{where}: range {line}-{end_line} is outside {rel} (1..{total})")
        return
    line_ranges.append((rel, line, end_line))


def _check_reference(ref: dict, errors: list[str], index: int) -> None:
    source = ref["source"].strip()
    if re.match(r"^https?://\S+$", source):
        return
    if source.startswith("rule:"):
        rule_id = source[len("rule:"):]
        if rule_id in ALGORITHMS:
            return
        errors.append(f"reference {index}: unknown rule-pack key {rule_id!r}")
        return
    errors.append(
        f"reference {index}: source {source!r} is neither an http(s) URL nor a rule:<id> key")


def _check_apis(payload: dict, project: _Project, errors: list[str]) -> None:
    texts = [payload["description"], payload["missing_security_invariant"],
             payload["potential_impact"], payload["confidence_rationale"]]
    texts.extend(str(item) for item in payload.get("verification_plan", []))
    texts.extend(item["snippet"] for item in payload.get("evidence", []))
    tokens: list[str] = []
    for text in texts:
        for match in API_TOKEN_RE.finditer(text):
            tokens.append(match.group(1))
    if not tokens:
        return
    source = project.project_text()
    for token in dict.fromkeys(tokens):
        bare = token.split("(", 1)[0]
        if bare in source or bare.split(".")[-1] in source:
            continue
        errors.append(f"invented API: `{bare}` does not occur in the project source")


def validate_hypothesis(payload: Any, root: str | Path, *, model: str = "") -> Outcome:
    errors, mode = schema_validation(payload, HYPOTHESIS_SCHEMA)
    if isinstance(payload, dict) and "status" in payload:
        errors.append(_STATUS_REFUSED)
    if errors:
        return Outcome(ok=False, errors=errors, validation_mode=INVALID)
    project = _Project(root)
    ranges: list[tuple[str, int, int]] = []

    for i, loc in enumerate(payload["affected_locations"]):
        _check_location(f"affected_locations[{i}]", loc, project, errors, ranges)

    for i, item in enumerate(payload["evidence"]):
        _check_location(f"evidence[{i}]", item, project, errors, ranges)
        rel, _ = project.rel_file(item["file"])
        if rel is None:
            continue
        lines = project.lines(rel)
        line = item["line"]
        snippet = item["snippet"]
        if snippet not in "\n".join(lines):
            errors.append(f"evidence[{i}]: snippet does not occur in {rel}")
        elif 1 <= line <= len(lines):
            window = "\n".join(lines[max(0, line - 2):min(len(lines), line + 2)])
            if snippet not in window:
                errors.append(
                    f"evidence[{i}]: snippet is not at {rel}:{line} (+/-1 line)")

    for i, raw in enumerate(payload["related_functions"]):
        if ":" in raw:
            file_part, name_part = raw.rsplit(":", 1)
            rel, err = project.rel_file(file_part)
            if rel is None:
                errors.append(f"related_functions[{i}]: {err}")
                continue
            name = name_part.split(".")[-1]
        else:
            name = raw.split(".")[-1]
            candidates = {rel for rel, _, _ in ranges}
            rel = None
            for candidate in candidates:
                if name in project.defs(candidate):
                    rel = candidate
                    break
            if rel is None:
                errors.append(f"related_functions[{i}]: function {name!r} is not defined in the affected files")
                continue
        if name not in project.defs(rel):
            errors.append(f"related_functions[{i}]: function {name!r} is not defined in {rel}")

    for i, ref in enumerate(payload["recommended_references"]):
        _check_reference(ref, errors, i)

    _check_apis(payload, project, errors)

    if errors:
        return Outcome(ok=False, errors=errors, validation_mode=INVALID)
    hypothesis = Hypothesis(
        hypothesis_id=payload["hypothesis_id"],
        title=payload["title"],
        vulnerability_class=payload["vulnerability_class"],
        description=payload["description"],
        affected_locations=[dict(x) for x in payload["affected_locations"]],
        related_functions=list(payload["related_functions"]),
        evidence=[dict(x) for x in payload["evidence"]],
        missing_security_invariant=payload["missing_security_invariant"],
        attack_preconditions=list(payload["attack_preconditions"]),
        potential_impact=payload["potential_impact"],
        verification_plan=list(payload["verification_plan"]),
        recommended_references=[dict(x) for x in payload["recommended_references"]],
        confidence_rationale=payload["confidence_rationale"],
        status="unverified",
        model=model,
        validation_mode=mode,
    )
    return Outcome(ok=True, hypothesis=hypothesis, validation_mode=mode)


def validate_patch(payload: Any, root: str | Path) -> Outcome:
    errors, mode = schema_validation(payload, PATCH_SCHEMA)
    if isinstance(payload, dict) and "applied" in payload:
        errors.append("the model must not mark a suggestion as applied")
    if errors:
        return Outcome(ok=False, errors=errors, validation_mode=INVALID)
    project = _Project(root)
    ranges: list[tuple[str, int, int]] = []
    _check_location("original_location", payload["original_location"], project, errors, ranges)
    if errors:
        return Outcome(ok=False, errors=errors, validation_mode=INVALID)
    patch = PatchSuggestion(
        original_location=dict(payload["original_location"]),
        change=payload["change"],
        reason=payload["reason"],
        dependencies=list(payload["dependencies"]),
        limitations=list(payload["limitations"]),
        verification=payload["verification"],
    )
    return Outcome(ok=True, patch=patch, validation_mode=mode)
