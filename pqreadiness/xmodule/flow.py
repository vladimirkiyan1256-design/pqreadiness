"""Cross-module data flow for sensitive crypto material (ТЗ §7.3).

Sensitive material — keys, nonces/IVs/salts, signatures, certificates and
tokens — is tracked by name through parameters, locals, struct fields, module
constants and configuration, and across modules along the resolved calls of the
§7.2 graph.  The material kind comes from the name (``hmac_key``, ``nonce``,
``session_token``), which is the one thing a language without type information
offers; the limits below are stated instead of hidden:

* a value returned by a call is followed into the caller as a ``return`` hop,
  but it downgrades the path to ``hypothetical`` — a callee returning a value
  built from a parameter is evidence, not proof, that the material travelled;
* a hop through a struct field or a transport call (JSON, network, storage) is
  ``hypothetical``, because two components sharing a field name is not proof
  that one value travelled;
* a value that is never passed to a crypto call produces no path at all.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path as FsPath
from typing import Any, Iterable, Iterator

from .graph import CONSUMER_PRIMITIVES, Graph, build

MAX_DEPTH = 8
MAX_PATHS_PER_SINK = 5

MATERIALS = {
    "public_key": ("pubkey", "public_key", "verify_key", "verification_key"),
    "key": ("key", "keys", "secret", "privkey", "private_key", "signing",
            "kek", "dek", "psk"),
    "password": ("password", "passwd", "passphrase", "pwd", "pin"),
    "nonce": ("nonce", "iv", "counter", "seq", "sequence"),
    "salt": ("salt", "pepper"),
    "certificate": ("cert", "certificate"),
    "signature": ("signature", "sig"),
    "mac": ("mac", "tag", "hmac"),
    "token": ("token", "ticket", "assertion", "jwt", "bearer"),
    "session": ("session", "session_id", "sessionid"),
    "hash": ("hash", "digest", "checksum"),
    "hash_input": ("preimage", "hash_input"),
    "input": ("input", "request", "body", "query", "params", "payload"),
}
VALIDATION_KINDS = (
    ("schema", re.compile(
        r"\b(?:validate\w*|is_valid\w*|check_schema|validate_schema|schema\.validate|"
        r"assert_valid\w*)\b", flags=re.IGNORECASE)),
    ("crypto", re.compile(
        r"\b(?:verify\w*|check_signature|check_mac|compare_digest|constant.?time\w*|"
        r"authenticate_tag)\b", flags=re.IGNORECASE)),
    ("authentication", re.compile(
        r"\b(?:authenticate\w*|check_password|verify_password|login|require_auth\w*|"
        r"authenticate_user)\b", flags=re.IGNORECASE)),
    ("authorization", re.compile(
        r"\b(?:authorize\w*|is_authorized|has_permission|require_permission|"
        r"check_permission|rbac|acl)\b", flags=re.IGNORECASE)),
    ("parsing", re.compile(
        r"\b(?:from_json|json\.loads|loads|parse_json|deserialize\w*|decode_json|"
        r"unmarshal|pickle\.loads)\b", flags=re.IGNORECASE)),
)
SECURITY_VALIDATION = frozenset({"schema", "crypto", "authentication", "authorization"})


def validation_kinds_of(callee: str) -> set[str]:
    return {kind for kind, pattern in VALIDATION_KINDS if pattern.search(callee)}
SERIALIZATION = re.compile(
    r"\b(?:json\.(?:dumps|loads)|pickle\.(?:dumps|loads)|yaml\.(?:dump|load|safe_dump|safe_load)"
    r"|msgpack\.(?:packb|unpackb|pack|unpack)|marshal\.(?:dumps|loads)|serialize|deserialize"
    r"|to_json|from_json)\b", flags=re.IGNORECASE)
UNTRUSTED = re.compile(
    r"(?i)(?:^|_)(?:input|request|body|query|params|user|client|external|raw"
    r"|untrusted|env|argv|payload)(?:_|$)")
CIPHER_PRIMITIVES = {"block-cipher", "stream-cipher", "aead"}
AUTH_PRIMITIVES = {"mac", "signature"}
TRANSPORT = re.compile(
    r"^(?:json\.(?:dumps|loads)|pickle\.(?:dumps|loads)|yaml\."
    r"|requests\.|http\.|axios\.|fetch|redis\.|put_object|get_object"
    r"|publish|send|produce|emit)",
    flags=re.IGNORECASE)
CONFIG_SUFFIXES = (".json", ".yaml", ".yml", ".toml", ".ini", ".env", ".conf")


@dataclass(frozen=True)
class Step:
    file: str
    line: int
    function: str
    name: str
    channel: str        # param | local | field | global | config


@dataclass(frozen=True)
class Path:
    material: str
    source: Step
    sink: Step
    steps: tuple[Step, ...]
    status: str         # confirmed | hypothetical | unreachable
    reason: str = ""
    sink_primitive: str = ""
    boundary: str = ""
    validation: str = ""  # validated | unvalidated | not-applicable
    validation_kinds: tuple[str, ...] = ()
    parsing: str = ""  # deserialized | none | not-applicable


def material_of(name: str) -> str:
    """Which sensitive material a name denotes, or "" for an ordinary value."""
    lowered = name.lower()
    if lowered in ("iv", "iv_hex") or lowered.endswith("_iv"):
        return "nonce"
    if lowered in ("pubkey", "public_key", "verify_key", "verification_key"):
        return "public_key"
    pieces = set(re.split(r"[^a-z0-9]+", lowered))
    for material, words in MATERIALS.items():
        if pieces & set(words):
            return material
    return ""


def _enclosing(functions: Iterable[dict], line: int) -> dict | None:
    for function in functions:
        if function["line"] <= line <= function["end"]:
            return function
    return None


def _mentions(text: str, name: str) -> bool:
    """Whether ``name`` is used as a value in ``text``, not as an attribute.

    An attribute access does not pass the object itself: neither
    ``self.key`` (the tracked name is the attribute) nor ``key.other``
    (the tracked name is only the base of an attribute) counts.
    """
    return re.search(rf"(?<![\w.]){re.escape(name)}(?![\w.])", text) is not None


class _Walker:
    def __init__(self, graph: Graph, sinks: dict[tuple[str, int], Any]) -> None:
        self.graph = graph
        self.sinks = sinks
        self.by_file: dict[str, list[tuple[int, Any]]] = {}
        for (file, line), asset in sinks.items():
            self.by_file.setdefault(file, []).append((line, asset))
        for entries in self.by_file.values():
            entries.sort()
        self.callee: dict[tuple[str, str], str] = {}
        for edge in graph.edges:
            if edge.kind == "calls" and edge.resolved:
                self.callee[(edge.source, edge.detail)] = edge.target

    def functions(self, file: str) -> list[dict]:
        facts = self.graph.files.get(file)
        return list(facts.functions) if facts else []

    def function(self, file: str, name: str) -> dict | None:
        for candidate in self.functions(file):
            if candidate["name"] == name:
                return candidate
        return None

    def resolve(self, file: str, caller: str, callee: str) -> tuple[str, str] | None:
        """(file, function name) of a called project function, via §7.2 edges."""
        target = self.callee.get((f"fn:{file}:{caller}", callee))
        if not target or not target.startswith("fn:"):
            return None
        _, path, name = target.split(":", 2)
        return path, name

    def paths_for(self, file: str, function: dict, name: str, material: str,
                  steps: tuple[Step, ...], confirmed: bool, reason: str,
                  seen: frozenset[tuple[str, str, str]],
                  boundary: str = "", validation_kinds: frozenset[str] = frozenset(),
                  parsed: bool = False) -> list[tuple]:
        if len(steps) >= MAX_DEPTH or (file, function["name"], name) in seen:
            return []
        seen = seen | {(file, function["name"], name)}
        found: list[tuple] = []
        previous_line = steps[-1].line if steps else function["line"]

        def kinds_before(line: int) -> tuple[frozenset[str], bool]:
            kinds = set(validation_kinds)
            seen_parse = parsed
            for site in function.get("call_args", ()):
                if not (function["line"] <= site.get("line", 0) <= line):
                    continue
                if name not in site.get("args", ()):
                    continue
                found = validation_kinds_of(site.get("callee", ""))
                if "parsing" in found:
                    seen_parse = True
                kinds |= found - {"parsing"}
            return frozenset(kinds), seen_parse

        untrusted = bool(UNTRUSTED.search(steps[0].name)) and steps[0].channel == "param"
        for line, sink_asset in self.by_file.get(file, ()):
            if line < function["line"] or line > function["end"]:
                continue
            if not _mentions(sink_asset.evidence, name):
                continue
            # Path-sensitive refinement: if the tracked name is reassigned
            # between the function's entry and the sink line to a value that
            # does not come from the tracked flow, the value at the sink may
            # be the new one, so a confirmed path is downgraded.
            previous_line = steps[-1].line if steps else 0
            previous = steps[-1].name if steps else name
            reassigned = any(
                item.get("target") == name and function["line"] < item.get("line", 0) < line
                and item.get("line") != previous_line
                and previous not in item.get("sources", ())
                and not any(item.get("calls"))
                for item in function.get("assigned", ()))
            if confirmed and reassigned:
                confirmed, reason = False, reason or \
                    "the name is reassigned between the source and the sink"
            sink = Step(file=file, line=line, function=function["name"],
                        name=name, channel="sink")
            status = "unreachable" if (sink_asset.reachability or "") == "unreachable" \
                else ("confirmed" if confirmed else "hypothetical")
            kinds, seen_parse = kinds_before(line)
            if not untrusted:
                validation, parsing_name = "not-applicable", "not-applicable"
            else:
                validation = "validated" if kinds & SECURITY_VALIDATION else "unvalidated"
                parsing_name = "deserialized" if seen_parse else "none"
            found.append((material, steps[0], sink, steps + (sink,), status, reason,
                          getattr(sink_asset.algorithm, "primitive", ""), boundary,
                          validation, tuple(sorted(kinds)), parsing_name))
        for site in function.get("call_args", ()):
            if name not in site["args"]:
                continue
            callee = site["callee"]
            if TRANSPORT.match(callee):
                continue
            target = self.resolve(file, function["name"], callee)
            if target is None:
                continue
            target_file, target_name = target
            callee_fn = self.function(target_file, target_name)
            if callee_fn is None:
                continue
            index = site["args"].index(name)
            params = callee_fn.get("params", [])
            if index >= len(params):
                continue
            parameter = params[index]
            hop = Step(file=target_file, line=callee_fn["line"],
                       function=callee_fn["name"], name=parameter, channel="param")
            pass_kinds, pass_parsed = kinds_before(site.get("line", 0))
            found += self.paths_for(target_file, callee_fn, parameter, material,
                                    steps + (hop,), confirmed, reason, seen,
                                    boundary, pass_kinds, pass_parsed)
        for assignment in function.get("assigned", ()):
            if name not in assignment.get("sources", ()):
                continue
            target_name = assignment["target"]
            via_calls = [call for call in assignment.get("calls", ())
                         if call and call != function["name"]]
            next_boundary = "serialization" if any(
                SERIALIZATION.search(call) for call in via_calls) else boundary
            assign_kinds, assign_parsed = kinds_before(assignment["line"])
            if via_calls:
                # The tracked value is an argument of a call whose result is
                # kept: follow the return value, but never as confirmed — the
                # callee may not have carried the material into its result.
                hop = Step(file=file, line=assignment["line"],
                           function=function["name"], name=target_name,
                           channel="return")
                found += self.paths_for(
                    file, function, target_name, material, steps + (hop,),
                    False, reason or "through a return value", seen,
                    next_boundary, assign_kinds, assign_parsed)
                continue
            field_hop = "." in target_name
            channel = "field" if field_hop else "local"
            hop = Step(file=file, line=assignment["line"], function=function["name"],
                       name=target_name, channel=channel)
            found += self.paths_for(
                file, function, target_name, material, steps + (hop,),
                confirmed and not field_hop,
                reason or ("through a struct field" if field_hop else ""), seen,
                next_boundary, assign_kinds, assign_parsed)
        return found


def analyse(graph: Graph, assets: Iterable[Any]) -> list[Path]:
    """Paths from a sensitive source to a crypto sink, worst first."""
    sinks = {}
    for asset in assets:
        if asset.algorithm.primitive in CONSUMER_PRIMITIVES and asset.line:
            sinks[(asset.location, asset.line)] = asset
    walker = _Walker(graph, sinks)
    results: list[Path] = []
    for file, facts in sorted(graph.files.items()):
        for function in facts.functions:
            sources = [
                Step(file=file, line=function["line"], function=function["name"],
                     name=name, channel="param")
                for name in function.get("params", ()) if material_of(name)
            ]
            for global_name in facts.globals:
                material = material_of(global_name["name"])
                if not material:
                    continue
                channel = "config" if file.lower().endswith(CONFIG_SUFFIXES) else "global"
                sources.append(Step(file=file, line=global_name["line"],
                                    function="", name=global_name["name"],
                                    channel=channel))
            for source in sources:
                material = material_of(source.name)
                for raw in walker.paths_for(file, function, source.name, material,
                                            (source,), True, "",
                                            frozenset()):
                    path = Path(*raw)
                    if path not in results:
                        results.append(path)
    order = {"unreachable": 0, "confirmed": 1, "hypothetical": 2}
    results.sort(key=lambda p: (order.get(p.status, 3), p.sink.file, p.sink.line,
                                p.source.file, p.source.line))
    per_sink: dict[tuple[str, int], int] = {}
    kept: list[Path] = []
    for path in results:
        key = (path.sink.file, path.sink.line)
        per_sink[key] = per_sink.get(key, 0) + 1
        if per_sink[key] <= MAX_PATHS_PER_SINK:
            kept.append(path)
    return kept


def record(path: Path) -> dict[str, Any]:
    """A path as the ``data_flow`` entry of the §2.2 finding model."""
    return {
        "material": path.material,
        "status": path.status,
        "reason": path.reason,
        "sink_primitive": path.sink_primitive,
        "boundary": path.boundary,
        "validation": path.validation,
        "validation_kinds": list(path.validation_kinds),
        "parsing": path.parsing,
        "source": {"file": path.source.file, "line": path.source.line,
                   "function": path.source.function, "name": path.source.name,
                   "channel": path.source.channel},
        "sink": {"file": path.sink.file, "line": path.sink.line,
                 "function": path.sink.function, "name": path.sink.name},
        "steps": [{"file": step.file, "line": step.line, "function": step.function,
                   "name": step.name, "channel": step.channel} for step in path.steps],
    }


def key_separation(paths: Iterable[Path]) -> list[dict[str, Any]]:
    """Keys whose one source reaches both a cipher and a MAC/signature.

    One key used for two primitives (encrypt-and-MAC with the same key) is a
    key-separation violation §8.2.  Only paths from the same source site count.
    """
    grouped: dict[tuple[str, int, str, str], list[Path]] = {}
    for path in paths:
        if path.material != "key":
            continue
        key = (path.source.file, path.source.line, path.source.function,
               path.source.name)
        grouped.setdefault(key, []).append(path)
    violations: list[dict[str, Any]] = []
    for (file, line, function, name), group in sorted(grouped.items()):
        primitives = {path.sink_primitive for path in group if path.sink_primitive}
        if not (primitives & CIPHER_PRIMITIVES and primitives & AUTH_PRIMITIVES):
            continue
        violations.append({
            "file": file, "line": line, "function": function, "name": name,
            "primitives": sorted(primitives),
            "sinks": sorted({(path.sink.file, path.sink.line) for path in group}),
        })
    return violations


def apply(assets: Iterable[Any], paths: Iterable[Path]) -> int:
    """Attach the paths to the assets they end in; returns how many were set."""
    by_sink: dict[tuple[str, int], list[Path]] = {}
    for path in paths:
        by_sink.setdefault((path.sink.file, path.sink.line), []).append(path)
    touched = 0
    for asset in assets:
        found = by_sink.get((asset.location, asset.line))
        if not found:
            continue
        asset.data_flow_paths = [record(path) for path in found]
        touched += 1
    return touched


def attach(roots: Iterable[str | FsPath], assets: Iterable[Any], *,
           exclude: Iterable[str] = (), exclude_tests: bool = True) -> int:
    """Build the graph over the scan roots and attach §7.3 paths to assets.

    Files the scan skips stay out of the graph, so a path never runs through
    excluded code; assets outside the graph's files simply keep no path.
    """
    assets = [asset for asset in assets if asset.line and asset.location]
    if not assets:
        return 0
    touched = 0
    for _base, graph in graphs(roots, exclude=exclude, exclude_tests=exclude_tests):
        touched += attach_graph(graph, assets)
    return touched


def graphs(roots: Iterable[str | FsPath], *, exclude: Iterable[str] = (),
           exclude_tests: bool = True) -> Iterator[tuple[FsPath, Graph]]:
    """One graph per existing scan root, with the scan's own exclusions."""
    for root in roots:
        base = FsPath(root)
        if not base.exists():
            continue
        graph = build(base, exclude=exclude, exclude_tests=exclude_tests)
        if graph.files:
            yield base, graph


def attach_graph(graph: Graph, assets: Iterable[Any]) -> int:
    """Attach §7.3 paths for one already-built graph to the assets."""
    assets = [asset for asset in assets if asset.line and asset.location]
    if not assets:
        return 0
    paths = analyse(graph, assets)
    return apply(assets, paths) if paths else 0
