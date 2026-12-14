"""Dependency manifests: what the target actually ships, with versions.

A source scan answers "which algorithms does the code call". That cannot tell
whether the OpenSSL a service links against is the version with a published
CVE. Manifests carry the product and version, so this module reads them into a
flat list the dataset layer can match against.

Every dependency also carries its scope: whether it is installed for users
(runtime), only for development or tests (dev), or only to build the artefact
(build). A CVE in a dev-only package is still reported, but the report says so,
because the reader decides whether it ships.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, replace
from functools import partial
from pathlib import Path

from . import excludes

MANIFEST_NAMES = {
    "requirements.txt": "pip",
    "requirements-dev.txt": "pip",
    "constraints.txt": "pip",
    "pyproject.toml": "pip",
    "Pipfile": "pip",
    "setup.py": "pip",
    "setup.cfg": "pip",
    "package.json": "npm",
    "go.mod": "golang",
    "pom.xml": "maven",
    "Gemfile": "gem",
    "composer.json": "composer",
    "Cargo.toml": "cargo",
    "Cargo.lock": "cargo",
}

SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", "build", "dist",
             ".tox", ".mypy_cache", ".pytest_cache", "vendor", "target"}

SCOPES = ("runtime", "dev", "build", "lock")

REQ_RE = re.compile(r"^\s*([A-Za-z0-9_.\-\[\]]+)\s*(?:\[[^\]]*\])?\s*([=<>!~]=?|===)\s*([0-9][\w.\-+]*)",
                    re.MULTILINE)
TOML_DEP_RE = re.compile(r"""["']([A-Za-z0-9_.\-]+)\s*(?:\[[^\]]*\])?\s*(==|>=|~=)\s*([0-9][\w.\-]*)""")
TOML_HEADER_RE = re.compile(r"^\s*\[\[?([^\[\]]+)\]\]?\s*$", re.MULTILINE)
TOML_BARE_RE = re.compile(r'^\s*([A-Za-z0-9_.\-]+)\s*=\s*"([~^>=]|==)?\s*([0-9][\w.\-]*)',
                          re.MULTILINE)
TOML_DEP_LEAVES = {"dependencies", "dev-dependencies", "build-dependencies",
                   "dev-packages", "test-dependencies"}
GO_RE = re.compile(r"^\s*([\w.\-/]+\.[\w.\-/]+)\s+v([0-9][\w.\-+]*)", re.MULTILINE)
GEM_RE = re.compile(r"""^\s*gem\s+["']([^"']+)["']\s*,\s*["'][~>=<]*\s*([0-9][\w.\-]*)""", re.MULTILINE)
POM_RE = re.compile(r"<dependency>(.*?)</dependency>", re.DOTALL)
XML_TAG_RE = re.compile(r"<(\w+)>\s*([^<]+?)\s*</\1>")


@dataclass(frozen=True)
class Dependency:
    name: str
    version: str
    ecosystem: str
    location: str
    line: int | None = None
    exact: bool = True
    scope: str = "runtime"
    # "git+https://...?rev=<sha>#<sha>" for Cargo.lock entries pinned to a fork.
    origin: str = ""

    @property
    def purl(self) -> str:
        return f"pkg:{self.ecosystem}/{self.name}@{self.version}"

    @property
    def label(self) -> str:
        """`openssl 1.1.1` when pinned, `openssl ≥ 42` when only a floor is known."""
        return f"{self.name} {self.version}" if self.exact else f"{self.name} ≥ {self.version}"

    def as_dict(self) -> dict:
        data = {"name": self.name, "version": self.version, "ecosystem": self.ecosystem,
                "location": self.location, "line": self.line, "purl": self.purl,
                "exact": self.exact, "scope": self.scope}
        if self.origin:
            data["origin"] = self.origin
        return data


def _line_of(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def _pip(text: str, location: str, *, scope: str = "runtime") -> list[Dependency]:
    found = []
    for match in REQ_RE.finditer(text):
        name = match.group(1).split("[")[0].strip()
        if name:
            found.append(Dependency(name, match.group(3), "pip", location,
                                    _line_of(text, match.start()),
                                    exact=match.group(2).startswith("="),
                                    scope=scope))
    return found


def _toml_section(text: str, index: int) -> str:
    """Name of the TOML section an offset sits in ("" before the first header)."""
    section = ""
    for header in TOML_HEADER_RE.finditer(text[:index]):
        section = header.group(1).lower()
    return section


TOML_KEY_RE = re.compile(r"^\s*([A-Za-z0-9_.\-]+)\s*=", re.MULTILINE)

# PEP 621: the group name of [project.optional-dependencies] is a key inside
# the section, not part of the header, so the entry's own `group =` line names it.
_OPTIONAL_GROUP_SECTION = "project.optional-dependencies"
_DEV_GROUP_WORDS = {"dev", "test", "tests", "testing", "docs", "lint"}


def _toml_scope(text: str, index: int) -> str:
    """Scope from the TOML section the entry sits in (pyproject, Pipfile, Cargo)."""
    scope = "runtime"
    section = ""
    for header in TOML_HEADER_RE.finditer(text[:index]):
        section = header.group(1).lower()
        name = section
        leaf = name.split(".")[-1]
        if (leaf in {"dev-dependencies", "dev", "tests", "test", "dev-packages",
                     "test-dependencies"}
                or ".dev." in name or ".test." in name or name.endswith((".dev", ".test"))):
            scope = "dev"
        elif leaf in {"build-dependencies", "build", "build-packages"}:
            scope = "build"
        else:
            scope = "runtime"
    if section == "build-system":
        return "build"
    if section == _OPTIONAL_GROUP_SECTION:
        key = TOML_KEY_RE.findall(text[:index])
        group = key[-1].lower() if key else ""
        return "dev" if group in _DEV_GROUP_WORDS else "runtime"
    return scope


def _pip_toml(text: str, location: str) -> list[Dependency]:
    found = []
    for match in TOML_DEP_RE.finditer(text):
        found.append(Dependency(match.group(1), match.group(3), "pip", location,
                                _line_of(text, match.start()),
                                exact=match.group(2) == "==",
                                scope=_toml_scope(text, match.start())))
    # Poetry and PDM write `name = "^1.2.3"` rather than the array form above.
    for match in TOML_BARE_RE.finditer(text):
        if _toml_section(text, match.start()).split(".")[-1] not in TOML_DEP_LEAVES:
            continue
        if match.group(1).lower() == "python":
            continue
        found.append(Dependency(match.group(1), match.group(3), "pip", location,
                                _line_of(text, match.start()),
                                exact=match.group(2) == "==",
                                scope=_toml_scope(text, match.start())))
    return found


def _bracketed(text: str, index: int) -> str | None:
    """The `[...]` literal that starts at or after ``index``; stops at its `]`."""
    start = text.find("[", index)
    if start < 0:
        return None
    depth = 0
    for position in range(start, len(text)):
        char = text[position]
        if char == "[":
            depth += 1
        elif char == "]":
            depth -= 1
            if depth == 0:
                return text[start:position + 1]
    return None


SETUP_KEY_RE = re.compile(r"^\s*install_requires\s*[=:]", re.MULTILINE)


def _setup_py(text: str, location: str) -> list[Dependency]:
    """`install_requires=[...]` in setup.py — the deps older packages ship with.

    Only the runtime list: ``extras_require`` holds test and docs tooling, which
    the project does not ship to its users.
    """
    found = []
    for match in SETUP_KEY_RE.finditer(text):
        block = _bracketed(text, match.end())
        if not block:
            continue
        base = _line_of(text, match.end())
        # Quotes and commas separate entries inside the Python list; blank them
        # so each dependency reads as one line, lengths kept for the line number.
        flat = re.sub(r"""["',]""", " ", block)
        for dep in _pip(flat, location):
            found.append(Dependency(dep.name, dep.version, dep.ecosystem, dep.location,
                                    base + (dep.line or 1) - 1, dep.exact))
    return found


def _setup_cfg(text: str, location: str) -> list[Dependency]:
    """`[options] install_requires =` as a line list; blank line ends the value."""
    match = re.search(r"^\s*install_requires\s*=\s*\n", text, re.MULTILINE)
    if not match:
        return []
    block = []
    for line in text[match.end():].splitlines():
        if not line.strip():
            break
        if not line.startswith((" ", "\t")):
            break
        block.append(line)
    if not block:
        return []
    base = _line_of(text, match.end())
    return [Dependency(dep.name, dep.version, dep.ecosystem, dep.location,
                       base + (dep.line or 1) - 1, dep.exact)
            for dep in _pip("\n".join(block), location)]


NPM_DEV_SECTIONS = {"devDependencies", "require-dev", "dev_dependencies"}


def _npm(text: str, location: str) -> list[Dependency]:
    try:
        data = json.loads(text)
    except ValueError:
        return []
    found = []
    if not isinstance(data, dict):
        return found
    for section in ("dependencies", "devDependencies", "optionalDependencies",
                    "require", "require-dev"):
        block = data.get(section)
        if not isinstance(block, dict):
            continue
        scope = "dev" if section in NPM_DEV_SECTIONS else "runtime"
        for name, spec in block.items():
            raw = str(spec).strip()
            version = re.sub(r"^[~^>=<\s]*", "", raw).split(" ")[0]
            if re.match(r"^[0-9]", version):
                found.append(Dependency(name, version, "npm", location,
                                        exact=not raw[:1] in "~^><",
                                        scope=scope))
    return found


def _go(text: str, location: str) -> list[Dependency]:
    return [Dependency(match.group(1), match.group(2), "golang", location,
                       _line_of(text, match.start()))
            for match in GO_RE.finditer(text)]


def _gem(text: str, location: str) -> list[Dependency]:
    found = []
    for match in GEM_RE.finditer(text):
        end = text.find("\n", match.end())
        rest = text[match.end():end if end >= 0 else len(text)].lower()
        scope = "dev" if re.search(r"group[s]?:[^\n]*:test|:test[^\n]*group", rest) else "runtime"
        found.append(Dependency(match.group(1), match.group(2), "gem", location,
                                _line_of(text, match.start()), scope=scope))
    return found


def _pom(text: str, location: str) -> list[Dependency]:
    found = []
    for block in POM_RE.finditer(text):
        values = {tag: value for tag, value in XML_TAG_RE.findall(block.group(1))}
        name = values.get("artifactId")
        version = values.get("version")
        if not name or not version or not re.match(r"^[0-9]", version):
            continue
        scope = "dev" if values.get("scope", "").strip() == "test" else "runtime"
        found.append(Dependency(name, version, "maven", location,
                                _line_of(text, block.start()), scope=scope))
    return found


CARGO_PACKAGE_RE = re.compile(r"\[\[package\]\]")
CARGO_FIELD_RE = re.compile(r'^(\w+)\s*=\s*"([^"]*)"', re.MULTILINE)
CARGO_SECTIONS = {"dependencies", "dev-dependencies", "build-dependencies"}
CARGO_TOML_RE = re.compile(
    r'^\s*([A-Za-z0-9_-]+)\s*=\s*(?:"([^"]*)"|\{[^}]*?version\s*=\s*"([^"]*)")'
)


def _cargo_lock(text: str, location: str) -> list[Dependency]:
    """Cargo.lock pins versions but never says dev or runtime; marked "lock".

    A package pinned to a git fork carries ``source = "git+...#<sha>"``; its version
    string says nothing about the upstream crate, so the origin is kept with it and
    the caller must not match that version against the advisory base.
    """
    found = []
    matches = list(CARGO_PACKAGE_RE.finditer(text))
    for index, match in enumerate(matches):
        end = matches[index + 1].start() if index + 1 < len(matches) else len(text)
        fields = dict(CARGO_FIELD_RE.findall(text[match.end():end]))
        name, version = fields.get("name"), fields.get("version")
        if not name or not version:
            continue
        source = fields.get("source", "")
        origin = source if source.startswith("git+") else ""
        found.append(Dependency(name, version, "cargo", location,
                                _line_of(text, match.start()), scope="lock", origin=origin))
    return found


def _cargo_toml(text: str, location: str) -> list[Dependency]:
    found = []
    section = ""
    for number, line in enumerate(text.splitlines(), start=1):
        header = re.match(r"\s*\[([^\]]+)\]", line)
        if header:
            section = header.group(1).strip()
            continue
        leaf = section.split(".")[-1]
        if leaf not in CARGO_SECTIONS:
            continue
        match = CARGO_TOML_RE.match(line)
        if not match:
            continue
        version = match.group(2) or match.group(3) or ""
        version = re.sub(r"^[~^>=<\s]*", "", version).split(",")[0].strip()
        if re.match(r"^[0-9]", version):
            found.append(Dependency(match.group(1), version, "cargo", location, number,
                                    exact=line.strip().startswith(("'=", '"=')),
                                    scope={"dev-dependencies": "dev",
                                           "build-dependencies": "build"}.get(leaf, "runtime")))
    return found


PARSERS = {
    "requirements.txt": _pip,
    "requirements-dev.txt": partial(_pip, scope="dev"),
    "constraints.txt": _pip,
    "Pipfile": _pip_toml,
    "pyproject.toml": _pip_toml,
    "setup.py": _setup_py,
    "setup.cfg": _setup_cfg,
    "package.json": _npm,
    "go.mod": _go,
    "pom.xml": _pom,
    "Gemfile": _gem,
    "composer.json": _npm,
    "Cargo.toml": _cargo_toml,
    "Cargo.lock": _cargo_lock,
}


def parse(name: str, text: str, location: str) -> list[Dependency]:
    parser = PARSERS.get(name)
    return parser(text, location) if parser else []


def manifest_files(root: str | Path, *, exclude=()) -> list[Path]:
    """Every manifest under root, so a zero count can say what it read."""
    root_path = Path(root)
    if not root_path.exists():
        return []
    if root_path.is_file():
        return [root_path] if root_path.name in MANIFEST_NAMES else []
    files = []
    for path in sorted(root_path.rglob("*")):
        if not path.is_file() or path.name not in MANIFEST_NAMES:
            continue
        if SKIP_DIRS & set(path.relative_to(root_path).parts):
            continue
        if excludes.matches(str(path.relative_to(root_path)), exclude):
            continue
        files.append(path)
    return files


def scan_path(root: str | Path, *, limit: int = 2000, exclude=()) -> list[Dependency]:
    """Read every manifest under root; duplicates by (name, version) collapse."""
    root_path = Path(root)
    files = manifest_files(root_path, exclude=exclude)
    base = root_path.parent if root_path.is_file() else root_path
    seen: set[tuple[str, str]] = set()
    cargo: dict[str, int] = {}
    found: list[Dependency] = []
    for path in files:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for dep in parse(path.name, text, str(path.relative_to(base))):
            key = (dep.name.lower(), dep.version)
            if dep.ecosystem == "cargo":
                # Cargo.lock pins the version Cargo.toml only constrains, and
                # only Cargo.toml knows dev or runtime; the two are merged by
                # name before the duplicate check, since the versions differ.
                index = cargo.get(dep.name.lower())
                if index is not None:
                    current = found[index]
                    if dep.exact and not current.exact:
                        seen.discard((current.name.lower(), current.version))
                        found[index] = replace(dep, scope=current.scope)
                        seen.add(key)
                    elif current.scope == "lock" and dep.scope != "lock":
                        found[index] = replace(current, scope=dep.scope)
                    continue
                cargo[dep.name.lower()] = len(found)
            if key in seen:
                continue
            seen.add(key)
            found.append(dep)
            if len(found) >= limit:
                return found
    return found
