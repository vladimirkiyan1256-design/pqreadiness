"""Dependency, call and interaction graph across modules (ТЗ §7.2).

The graph answers what a per-file scan cannot: where a component's crypto
material is produced, where it is consumed, and how those files are wired
together.  It is built on top of the analyzers that already run, never by
re-parsing a source: function bodies and their call sites come from
``detect.reach`` (C) and ``detect.reach_lite`` (everything else), and the
Python AST findings keep their own detector.

Two honest limits are part of the data, not of a comment somewhere:

* ``resolved: false`` marks an import or a call whose target is outside the
  scanned tree or ambiguous within it (``detail`` names the candidates).
* a name shared by several files is not guessed at: the edge stays unresolved,
  because picking one would invent a call path.

Incremental update: every file is fingerprinted, its parsed facts are stored in
the document, and a rebuild parses only the files whose digest changed.
Import and call resolution is re-run over the whole (cheap) index, so an
unchanged file still gains an edge when the file it imports starts to exist.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any, Iterable

from .. import excludes
from ..detect import reach, reach_lite
from ..detect.source import _iter_files, looks_like_test
from ..finding import language_of

GRAPH_SCHEMA = "pqreadiness-graph/1"

PRODUCER_PRIMITIVES = frozenset({"random", "kdf", "key-material"})
CONSUMER_PRIMITIVES = frozenset({
    "aes", "block-cipher", "stream-cipher", "mac", "hash", "signature",
    "rsa", "kem", "key-agree", "tls", "pairing",
})

_PY_IMPORT = re.compile(
    r"(?m)^[ \t]*import[ \t]+([\w.]+)"
    r"|^[ \t]*from[ \t]+(\.*[\w.]*)[ \t]+import\b")
_GO_IMPORT = re.compile(r'(?m)^[ \t]*import[ \t]+(?:\(([^)]*)\)|"([^"]+)")')
_GO_QUOTED = re.compile(r'"([^"]+)"')
_RUST_MOD = re.compile(r"(?m)^[ \t]*(?:pub[ \t]+)?mod[ \t]+([A-Za-z_]\w*)[ \t]*;")
_RUST_USE = re.compile(r"(?m)^[ \t]*use[ \t]+([\w:{}* ,]+);")
_JVM_IMPORT = re.compile(r"(?m)^[ \t]*import[ \t]+(?:static[ \t]+)?([\w.]+)")
_CS_USING = re.compile(r"(?m)^[ \t]*using[ \t]+([\w.]+)[ \t]*;")
_JS_IMPORT = re.compile(
    r"""(?m)^[ \t]*import[^\n]*?\bfrom[ \t]*["']([^"']+)["']"""
    r"""|require\(\s*["']([^"']+)["']\s*\)"""
    r"""|^[ \t]*import[ \t]*["']([^"']+)["']""")
_PROTOCOL = re.compile(
    r"\b(tls\.Config|ssl\.Context|SSLContext|https\.Server|IPsec|NOISE_[A-Za-z_]*"
    r"|Noise_[A-Za-z_]*|SecureChannel|SSLSocket)\b")
_CLASS = re.compile(r"(?m)^[ \t]*(?:public[ \t]+|export[ \t]+|abstract[ \t]+|final[ \t]+)*"
                    r"class[ \t]+([A-Za-z_]\w*)")
_URL = re.compile(r"https?://([A-Za-z0-9_.\-]+)")
_HTTP_CLIENT = re.compile(
    r"\b(?:requests\.(?:get|post|put|delete)|http\.(?:Get|Post|NewRequest)"
    r"|axios\.|fetch\(|urllib\.request|HttpClient|reqwest::|okhttp3|urlopen\()")

_JS_SUFFIXES = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs")
_JVM_SUFFIXES = (".java", ".kt", ".kts", ".scala", ".cs")


@dataclass(frozen=True)
class Node:
    id: str
    kind: str            # file | package | function | site | service | external
    language: str = ""
    package: str = ""
    path: str = ""


@dataclass(frozen=True)
class Edge:
    source: str
    target: str
    kind: str            # import | include | package | calls | service-call | provides
    line: int | None = None
    detail: str = ""
    resolved: bool = True
    confidence: float | None = None  # rating 0..1, None for legacy documents
    confidence_kind: str = "unknown"  # syntactic | heuristic | unknown
    provenance: str = ""
    evidence: str = ""


@dataclass(frozen=True)
class FileFacts:
    """What one file contributes; stored so an unchanged file is not re-parsed."""
    digest: str
    language: str
    family: str = ""
    package: str = ""
    imports: tuple[dict[str, Any], ...] = ()
    functions: tuple[dict[str, Any], ...] = ()
    services: tuple[str, ...] = ()
    globals: tuple[dict[str, Any], ...] = ()
    classes: tuple[str, ...] = ()
    protocols: tuple[str, ...] = ()


@dataclass
class Graph:
    root: str = ""
    files: dict[str, FileFacts] = field(default_factory=dict)
    reused: int = 0     # files whose facts came from the previous build
    nodes: dict[str, Node] = field(default_factory=dict)
    edges: list[Edge] = field(default_factory=list)

    def add(self, node: Node) -> str:
        self.nodes.setdefault(node.id, node)
        return node.id

    def link(self, edge: Edge) -> None:
        if edge not in self.edges:
            self.edges.append(edge)

    def of_kind(self, kind: str) -> list[Edge]:
        return [edge for edge in self.edges if edge.kind == kind]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": GRAPH_SCHEMA,
            "root": self.root,
            "files": {path: asdict(facts) for path, facts in sorted(self.files.items())},
            "nodes": [asdict(node) for node in sorted(self.nodes.values(), key=lambda n: n.id)],
            "edges": [asdict(edge) for edge in sorted(
                self.edges, key=lambda e: (e.source, e.kind, e.target, e.line or 0))],
        }

    def dump(self, path: str | Path) -> None:
        Path(path).write_text(json.dumps(self.to_dict(), indent=2, ensure_ascii=False) + "\n",
                              encoding="utf-8")


def load(path: str | Path) -> Graph:
    """Read a graph back; a document from another schema version is refused."""
    document = json.loads(Path(path).read_text(encoding="utf-8"))
    if document.get("schema") != GRAPH_SCHEMA:
        raise ValueError(f"not a {GRAPH_SCHEMA} document: {document.get('schema')!r}")
    graph = Graph(root=document.get("root", ""))
    for path_name, facts in document.get("files", {}).items():
        graph.files[path_name] = FileFacts(
            digest=facts["digest"], language=facts.get("language", ""),
            family=facts.get("family", ""), package=facts.get("package", ""),
            imports=tuple(facts.get("imports", ())),
            functions=tuple(facts.get("functions", ())),
            services=tuple(facts.get("services", ())),
            globals=tuple(facts.get("globals", ())),
            classes=tuple(facts.get("classes", ())),
            protocols=tuple(facts.get("protocols", ())))
    for node in document.get("nodes", []):
        graph.nodes[node["id"]] = Node(**node)
    known = set(Edge.__dataclass_fields__)
    for edge in document.get("edges", []):
        graph.edges.append(Edge(**{key: value for key, value in edge.items()
                                   if key in known}))
    return graph


def merge(previous: Graph | None, current: Graph) -> Graph:
    """Carry facts for files the rebuild did not parse (same digest)."""
    if previous is None:
        return current
    for path, facts in previous.files.items():
        if path not in current.files:
            current.files[path] = facts
    return current


def _package_of(relative: str, family: str, text: str) -> str:
    directory = str(PurePosixPath(relative).parent)
    if directory == ".":
        directory = ""
    if family == "jvm":
        match = re.search(r"(?m)^[ \t]*package[ \t]+([\w.]+)", text)
        if match:
            return match.group(1)
    return directory


def _imports(relative: str, family: str, text: str) -> tuple[dict[str, Any], ...]:
    found: list[dict[str, Any]] = []

    def add(raw: str, line: int, kind: str) -> None:
        if raw and not any(item["raw"] == raw and item["line"] == line for item in found):
            found.append({"raw": raw, "line": line, "kind": kind})

    if family == "python":
        for match in _PY_IMPORT.finditer(text):
            raw = match.group(1) or match.group(2)
            add(raw, text.count("\n", 0, match.start()) + 1, "import")
    elif family == "go":
        for match in _GO_IMPORT.finditer(text):
            line = text.count("\n", 0, match.start()) + 1
            if match.group(2):
                add(match.group(2), line, "import")
            for quoted in _GO_QUOTED.finditer(match.group(1) or ""):
                add(quoted.group(1), line, "import")
    elif family == "rust":
        for match in _RUST_MOD.finditer(text):
            add(match.group(1), text.count("\n", 0, match.start()) + 1, "mod")
        for match in _RUST_USE.finditer(text):
            add(match.group(1).split("{")[0].rstrip(" ,*"),
                text.count("\n", 0, match.start()) + 1, "use")
    elif family == "jvm":
        pattern = _CS_USING if relative.lower().endswith(".cs") else _JVM_IMPORT
        for match in pattern.finditer(text):
            add(match.group(1), text.count("\n", 0, match.start()) + 1, "import")
    elif family == "js":
        for match in _JS_IMPORT.finditer(text):
            raw = match.group(1) or match.group(2) or match.group(3)
            add(raw, text.count("\n", 0, match.start()) + 1, "import")
    else:
        for match in reach.INCLUDE_RE.finditer(text):
            add(match.group(1), text.count("\n", 0, match.start()) + 1, "include")
    return tuple(found)


_CALL_SITE = re.compile(r"(?<![\w.])([A-Za-z_]\w*)\s*\(([^()]*)\)")
_ASSIGN = re.compile(r"(?m)^[ \t]*([A-Za-z_][\w.]*)[ \t]*=[^=]([^\n]*)$")


def _identifiers(text: str) -> list[str]:
    found = []
    for raw in text.split(","):
        name = raw.strip().split(".")[0].strip()
        match = re.fullmatch(r"[A-Za-z_]\w*", name)
        if match and name not in reach.KEYWORDS:
            found.append(name)
    return found


def _target(text: str) -> str:
    """Assigned name; an attribute is kept dotted so a field stays a field."""
    name = text.strip().split("(")[0].strip()
    return name if re.fullmatch(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*", name) else ""


def _functions(relative: str, family: str, text: str) -> tuple[dict[str, Any], ...]:
    """Functions with the call sites and assignments a data flow can follow.

    Parsed once, by the semantic engine's own parser; the call and assignment
    facts are read off the body it returns so that §7.3 never re-parses.
    """
    parser = reach_lite._PARSERS.get(family) if family else None
    if parser is None:
        return ()
    lines = text.splitlines()
    functions: list[dict[str, Any]] = []
    for function in parser(text):
        body = "\n".join(lines[function.first_line - 1:function.last_line])
        calls = {match.group(1) for match in reach.CALL_RE.finditer(body)}
        calls -= reach.KEYWORDS
        calls.discard(function.name)
        sites = []
        for match in _CALL_SITE.finditer(body):
            callee = match.group(1)
            if callee in reach.KEYWORDS:
                continue
            sites.append({
                "callee": callee,
                "line": function.first_line + body.count("\n", 0, match.start()),
                "args": _identifiers(match.group(2)),
            })
        assigned = []
        for match in _ASSIGN.finditer(body):
            rhs = match.group(2)
            line = function.first_line + body.count("\n", 0, match.start())
            sources = _identifiers(rhs)
            if not sources and "(" in rhs and ")" in rhs:
                sources = _identifiers(rhs[rhs.find("(") + 1:rhs.rfind(")")])
            assigned.append({
                "target": _target(match.group(1)),
                "line": line,
                "sources": sources,
                "calls": sorted({item["callee"] for item in sites if item["line"] == line}),
            })
        functions.append({
            "name": function.name,
            "line": function.first_line,
            "end": function.last_line,
            "exported": bool(function.exported),
            "params": sorted(function.params),
            "calls": sorted(calls),
            "call_args": sites,
            "assigned": [item for item in assigned if item["target"]],
        })
    return tuple(functions)


def _globals(text: str) -> tuple[dict[str, Any], ...]:
    """Names assigned at module level: the config and constant channels."""
    found: list[dict[str, Any]] = []
    for number, line in enumerate(text.splitlines(), start=1):
        match = re.match(r"^([A-Za-z_]\w*)[ \t]*=[^=](.*)$", line)
        if match:
            found.append({"name": match.group(1), "line": number,
                          "value": match.group(2).strip()})
    return tuple(found)


def _facts(relative: str, text: str) -> FileFacts:
    suffix = PurePosixPath(relative).suffix.lower().lstrip(".")
    family = reach_lite.LANGUAGES.get(suffix, "")
    hosts = set()
    if _HTTP_CLIENT.search(text):
        hosts = {match.group(1) for match in _URL.finditer(text)}
    return FileFacts(
        digest=hashlib.sha256(text.encode("utf-8", "replace")).hexdigest(),
        language=language_of(relative) or suffix,
        family=family,
        package=_package_of(relative, family, text),
        imports=_imports(relative, family, text),
        functions=_functions(relative, family, text),
        services=tuple(sorted(hosts)),
        globals=_globals(text),
        classes=tuple(sorted({match.group(1) for match in _CLASS.finditer(text)})),
        protocols=tuple(sorted({match.group(1) for match in _PROTOCOL.finditer(text)})),
    )


def _read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


class _Index:
    """Lookups used to resolve imports and calls; rebuilt on every build."""

    def __init__(self, files: Iterable[str], tree: dict[str, FileFacts],
                 module: str = "") -> None:
        self.files = sorted(files)
        self.tree = tree
        self.module = module
        self.by_dotted: dict[str, list[str]] = {}
        self.by_dir: dict[str, list[str]] = {}
        self.by_name: dict[str, list[str]] = {}
        self.functions: dict[str, list[tuple[str, str]]] = {}
        for path in self.files:
            pure = PurePosixPath(path)
            stem = str(pure.with_suffix(""))
            self.by_dotted.setdefault(stem.replace("/", "."), []).append(path)
            self.by_dotted.setdefault(stem, []).append(path)
            directory = str(pure.parent)
            self.by_dir.setdefault("" if directory == "." else directory, []).append(path)
            self.by_name.setdefault(pure.name, []).append(path)
            for function in tree[path].functions:
                self.functions.setdefault(function["name"], []).append(
                    (path, f"fn:{path}:{function['name']}"))

    def directory(self, directory: str, suffixes: tuple[str, ...] = ()) -> list[str]:
        found = [path for path in self.by_dir.get(directory, [])]
        if suffixes:
            found = [path for path in found if path.endswith(suffixes)]
        return found


def _resolve(index: _Index, relative: str, item: dict[str, Any],
             family: str) -> tuple[str | None, str]:
    """Where an import lands: (node id or None, reason when unresolved)."""
    raw = item["raw"]
    directory = str(PurePosixPath(relative).parent)
    directory = "" if directory == "." else directory
    if item["kind"] == "include":
        matches = index.by_name.get(PurePosixPath(raw).name, [])
        if len(matches) == 1:
            return f"file:{matches[0]}", ""
        return None, ("outside the scanned tree" if not matches
                      else "several headers share the name: " + ", ".join(sorted(matches)))
    if item["kind"] == "mod":
        for candidate in (f"{directory}/{raw}.rs", f"{directory}/{raw}/mod.rs"):
            candidate = candidate.lstrip("/")
            if candidate in index.tree:
                return f"file:{candidate}", ""
        return None, "module file not found under the scanned tree"
    if family == "python":
        level = len(raw) - len(raw.lstrip("."))
        dotted = raw[level:]
        base = PurePosixPath(relative).parent
        if level:
            for _ in range(level - 1):
                base = base.parent
            prefix = "" if str(base) in (".", "") else str(base).replace("/", ".")
            dotted = f"{prefix}.{dotted}" if prefix and dotted else (dotted or prefix)
        matches = index.by_dotted.get(dotted, [])
        if matches:
            return f"file:{matches[0]}", ""
        return None, "no module file matches this import"
    if family == "js":
        if raw.startswith("."):
            base = f"{directory}/{raw}" if directory else raw
            parts: list[str] = []
            for part in PurePosixPath(base).parts:
                if part == "..":
                    if parts:
                        parts.pop()
                elif part != ".":
                    parts.append(part)
            stem = "/".join(parts)
            candidates = [stem + suffix for suffix in _JS_SUFFIXES]
            candidates += [f"{stem}/index{suffix}" for suffix in _JS_SUFFIXES]
            candidates += [path for path in index.files if path == stem]
            for candidate in candidates:
                if candidate in index.tree:
                    return f"file:{candidate}", ""
            return None, "relative import not found under the scanned tree"
        return None, "package import (outside the scanned tree)"
    if family in ("go", "jvm", "rust"):
        dotted = raw.strip(":")
        if family == "rust":
            dotted = re.sub(r"^(?:crate|self|super)::", "", dotted)
            dotted = dotted.replace("::", ".")
        if family == "go" and index.module:
            # A Go import names the module, not a directory of the tree.
            if dotted == index.module:
                return f"package:.", ""
            if dotted.startswith(index.module + "/"):
                dotted = dotted[len(index.module) + 1:].replace("/", ".")
        matches = index.by_dotted.get(dotted, [])
        if matches:
            return f"file:{matches[0]}", ""
        if family != "rust":
            segments = dotted.split(".")
            for depth in range(len(segments), 0, -1):
                suffix = "/".join(segments[-depth:])
                if index.directory(suffix):
                    return f"package:{suffix}", ""
        matches = [path for path in index.by_dotted.get(dotted.replace(".", "/"), [])]
        if matches:
            return f"file:{matches[0]}", ""
        return None, "package or module outside the scanned tree"
    return None, "unsupported language"


def _go_module(base: Path) -> str:
    """The ``module`` line of go.mod, which Go imports are prefixed with."""
    text = _read_text(base / "go.mod")
    match = re.search(r"(?m)^module[ \t]+(\S+)", text)
    return match.group(1) if match else ""


def _package_node(graph: Graph, package: str, language: str) -> str:
    return graph.add(Node(id=f"package:{package or '.'}", kind="package",
                          language=language, package=package, path=package))


def build(root: str | Path, previous: Graph | None = None,
          files: Iterable[str] | None = None, *,
          exclude: Iterable[str] = (), exclude_tests: bool = False) -> Graph:
    """Build the graph under ``root``, parsing only files that changed.

    ``previous`` is a graph from an earlier build of the same tree; a
    ``files`` argument restricts the build to those relative paths (tests).
    ``exclude`` patterns and ``exclude_tests`` filter discovery the same way
    a scan does, so the graph never reaches through files the scan skips.
    """
    base = Path(root)
    if files is None:
        discovered = [path for path in _iter_files(base)
                      if path.suffix.lower().lstrip(".") in reach_lite.LANGUAGES
                      or path.suffix.lower() in (".c", ".h", ".cc", ".cpp", ".hpp", ".cs")]
        relatives = []
        for path in discovered:
            relative = path.name if path == base else str(path.relative_to(base))
            if excludes.matches(relative, exclude):
                continue
            if exclude_tests and looks_like_test(relative):
                continue
            relatives.append(relative)
        relatives.sort()
    else:
        relatives = sorted(files)

    graph = Graph(root=str(base))
    reused = 0
    for relative in relatives:
        text = _read_text(base / relative)
        content_hash = hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()
        old = previous.files.get(relative) if previous else None
        if old is not None and old.digest == content_hash:
            graph.files[relative] = old
            reused += 1
        else:
            graph.files[relative] = _facts(relative, text)
    graph.reused = reused
    if previous is not None:
        merge(previous, graph)

    index = _Index(graph.files, graph.files, module=_go_module(base))
    imported: dict[str, set[str]] = {}
    for relative, facts in sorted(graph.files.items()):
        file_id = graph.add(Node(id=f"file:{relative}", kind="file",
                                 language=facts.language, package=facts.package,
                                 path=relative))
        if facts.package:
            package_id = _package_node(graph, facts.package, facts.language)
            graph.link(Edge(source=file_id, target=package_id, kind="package",
                            confidence=0.9, confidence_kind="syntactic",
                            provenance="module-declaration", evidence=facts.package))
        for item in facts.imports:
            target, reason = _resolve(index, relative, item, facts.family)
            if target is None:
                target = graph.add(Node(id=f"external:{item['raw']}", kind="external",
                                        path=item["raw"]))
            elif target.startswith("file:"):
                imported.setdefault(relative, set()).add(target.removeprefix("file:"))
            graph.link(Edge(source=file_id, target=target, kind=item["kind"],
                            line=item["line"], detail=reason or item["raw"],
                            resolved=not reason,
                            confidence=0.95 if not reason else 0.5,
                            confidence_kind="syntactic" if not reason else "heuristic",
                            provenance="import-statement",
                            evidence=item["raw"]))
        for host in facts.services:
            service = graph.add(Node(id=f"service:{host}", kind="service", path=host))
            graph.link(Edge(source=file_id, target=service, kind="service-call",
                            detail=host, confidence=0.7, confidence_kind="heuristic",
                            provenance="url-literal", evidence=host))
        for protocol_name in facts.protocols:
            protocol = graph.add(Node(id=f"protocol:{protocol_name}", kind="protocol",
                                      path=protocol_name))
            graph.link(Edge(source=file_id, target=protocol, kind="uses-protocol",
                            detail=protocol_name, confidence=0.8,
                            confidence_kind="heuristic",
                            provenance="regex-heuristic", evidence=protocol_name))
        for class_name in facts.classes:
            graph.add(Node(id=f"class:{relative}:{class_name}", kind="class",
                           language=facts.language, path=relative))

    # Calls are resolved after every file's imports are known: a bare name that
    # matches one file the caller never imports is a coincidence of naming, not
    # a call, and an edge to it would invent a cross-module path.
    for relative, facts in sorted(graph.files.items()):
        for function in facts.functions:
            caller = graph.add(Node(id=f"fn:{relative}:{function['name']}", kind="function",
                                    language=facts.language, package=facts.package,
                                    path=relative))
            for callee in function["calls"]:
                targets = index.functions.get(callee, [])
                local = sorted({node for path, node in targets if path == relative})
                files = sorted({path for path, _ in targets})
                if local:
                    graph.link(Edge(source=caller, target=local[0], kind="calls",
                                    line=function["line"], detail=callee,
                                    confidence=1.0, confidence_kind="syntactic",
                                    provenance="same-file-definition", evidence=callee))
                elif len(files) > 1:
                    graph.link(Edge(source=caller, target=f"fn:*:{callee}", kind="calls",
                                    line=function["line"], resolved=False,
                                    detail="ambiguous: " + ", ".join(files),
                                    confidence=0.3, confidence_kind="heuristic",
                                    provenance="name-only", evidence=callee))
                elif files:
                    target_file = files[0]
                    joined = (target_file in imported.get(relative, set())
                              or (facts.package
                                  and graph.files[target_file].package == facts.package))
                    if joined:
                        node = next(node for path, node in targets if path == target_file)
                        graph.link(Edge(source=caller, target=node, kind="calls",
                                        line=function["line"], detail=callee,
                                        confidence=0.9, confidence_kind="syntactic",
                                        provenance="imported-call", evidence=callee))
                    else:
                        graph.link(Edge(source=caller, target=f"fn:*:{callee}",
                                        kind="calls", line=function["line"], resolved=False,
                                        detail=f"name matches {target_file}, "
                                               "which the caller does not import",
                                        confidence=0.2, confidence_kind="heuristic",
                                        provenance="name-only", evidence=callee))
    return graph


def interaction(graph: Graph, assets: Iterable[Any]) -> list[Edge]:
    """Producers and consumers of crypto material, wired by the import graph.

    A producer is a site that makes key material or randomness; a consumer is
    a site that uses it.  The edge is drawn only when the consumer's file
    imports the producer's file or they share a package — a claim about how
    the components are joined, not about a value that travelled (§7.3 does
    that).  Guessing the rest would be a data-flow claim without data flow.
    """
    producers: dict[str, list[tuple[str, str]]] = {}
    consumers: dict[str, list[tuple[str, str]]] = {}
    for asset in assets:
        primitive = asset.algorithm.primitive
        site = f"site:{asset.location}:{asset.line or 0}"
        if primitive in PRODUCER_PRIMITIVES:
            producers.setdefault(asset.location, []).append((site, asset.algorithm.key))
        elif primitive in CONSUMER_PRIMITIVES:
            consumers.setdefault(asset.location, []).append((site, asset.algorithm.key))

    imports: dict[str, set[str]] = {}
    packages: dict[str, str] = {}
    for edge in graph.edges:
        if edge.kind in ("import", "include", "mod", "use") and edge.target.startswith("file:"):
            imports.setdefault(edge.source.removeprefix("file:"), set()).add(
                edge.target.removeprefix("file:"))
    for node in graph.nodes.values():
        if node.kind == "file":
            packages[node.path] = node.package

    edges: list[Edge] = []
    for source_file, made in producers.items():
        for consumer_file, used in consumers.items():
            if source_file == consumer_file:
                continue
            joined = (
                consumer_file in imports.get(source_file, set())
                or source_file in imports.get(consumer_file, set())
                or bool(packages.get(source_file)
                        and packages.get(source_file) == packages.get(consumer_file)))
            if not joined:
                continue
            for site, key in sorted(made):
                for consumer_site, consumer_key in sorted(used):
                    direct = consumer_file in imports.get(source_file, set())
                    edges.append(Edge(
                        source=site, target=consumer_site, kind="provides",
                        detail=f"{key} -> {consumer_key}",
                        resolved=direct,
                        confidence=0.8 if direct else 0.5,
                        confidence_kind="syntactic" if direct else "heuristic",
                        provenance="import-graph" if direct else "shared-package",
                        evidence=f"{source_file} -> {consumer_file}"))
    return edges
