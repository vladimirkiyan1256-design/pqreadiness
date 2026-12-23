"""Package advisories: OSV records for package ecosystems, matched by version.

NVD describes C libraries. It has almost nothing on a crate or a Python
package, so "no vulnerable versions" there really meant "not in that base".
This module answers the same question for package ecosystems from an offline
extract of the OSV database (osv.dev): is the version the manifest states
inside a published advisory range, and which version fixes it. A `==` pin is
that version; a `>=` floor is only a lower bound, so its answer is labelled
`≥` in the report and means "this floor is inside the range", not "the
resolved build is".

The extract ships with the package (``data/osv/<ecosystem>.json.gz``) and is
rebuilt with ``scripts/fetch_osv.py``. Every answer carries the extract date,
because an offline base is only as good as its slice.
"""
from __future__ import annotations

import gzip
import json
import re
from dataclasses import dataclass
from pathlib import Path

DATA_DIR = Path(__file__).with_name("data") / "osv"

# manifest ecosystem -> OSV ecosystem (the name of the archive on osv.dev)
MANIFEST_TO_OSV = {
    "cargo": "crates.io",
    "pip": "PyPI",
    "npm": "npm",
    "golang": "Go",
    "maven": "Maven",
    "gem": "RubyGems",
    "composer": "Packagist",
    "nuget": "NuGet",
}
OSV_TO_MANIFEST = {osv: name for name, osv in MANIFEST_TO_OSV.items()}
ECOSYSTEMS = tuple(MANIFEST_TO_OSV.values())

POST_RELEASE = {"post", "rev", "r"}
# PEP 440 orders the spelled-out stages: .dev < a/alpha < b/beta < rc < release < post
STAGE_RANK = {"dev": -5, "a": -4, "alpha": -4, "b": -3, "beta": -3,
              "c": -2, "rc": -2, "pre": -2, "preview": -2,
              "post": 1, "rev": 1, "r": 1}
_TOKEN = re.compile(r"\d+|[a-zA-Z]+")
_cache: dict[str, dict | None] = {}
_index_cache: dict[str, dict[str, list]] = {}


@dataclass(frozen=True)
class Advisory:
    id: str
    summary: str
    severity: str
    cvss: float | None
    url: str
    published: str
    ranges: tuple
    versions: tuple
    aliases: tuple = ()

    def fix_for(self, version: str) -> str:
        """The nearest fixed version above this one, or '' when none is stated."""
        fixes = [value for block in self.ranges for name, value in block
                 if name == "fixed" and compare(value, version) > 0]
        return min(fixes, key=Key) if fixes else ""

    def applies_to(self, version: str) -> bool:
        if any(inside(events, version) for events in self.ranges):
            return True
        return any(compare(version, pinned) == 0 for pinned in self.versions)


def index_path(ecosystem: str) -> Path:
    key = MANIFEST_TO_OSV.get(ecosystem, ecosystem)
    return DATA_DIR / f"{key}.json.gz"


def available(ecosystem: str) -> bool:
    return index_path(ecosystem).is_file()


def load(ecosystem: str) -> dict | None:
    """The package index for one OSV ecosystem, or None when it was not shipped."""
    key = MANIFEST_TO_OSV.get(ecosystem, ecosystem)
    if key in _cache:
        return _cache[key]
    path = index_path(key)
    document = None
    if path.is_file():
        with gzip.open(path, "rt", encoding="utf-8") as handle:
            document = json.load(handle)
    _cache[key] = document
    return document


def describe() -> dict[str, dict]:
    """Counts and slice date per shipped ecosystem, for the report header."""
    meta = {}
    for ecosystem in ECOSYSTEMS:
        document = load(ecosystem)
        if document:
            meta[ecosystem] = {"count": document.get("count", 0),
                               "generated": document.get("generated", ""),
                               "modified": document.get("upstream", "")}
    return meta


def normalize(name: str, ecosystem: str) -> str:
    """Package names are compared the way their own registry compares them.

    PyPI follows PEP 503, and the registries that are case-insensitive
    (including Go module paths, which advisories write in one casing) compare
    lowercased.
    """
    text = (name or "").strip()
    key = MANIFEST_TO_OSV.get(ecosystem, ecosystem)
    if key in {"PyPI", "npm", "crates.io", "NuGet", "RubyGems", "Packagist", "Go"}:
        text = text.lower()
    if key == "PyPI":
        text = re.sub(r"[-_.]+", "-", text)
    if key == "crates.io":
        text = text.replace("_", "-")
    return text


def _package_index(ecosystem: str) -> dict[str, list]:
    key = MANIFEST_TO_OSV.get(ecosystem, ecosystem)
    if key in _index_cache:
        return _index_cache[key]
    document = load(ecosystem)
    index: dict[str, list] = {}
    if document:
        for name, items in document.get("packages", {}).items():
            index.setdefault(normalize(name, ecosystem), []).extend(items)
    _index_cache[key] = index
    return index


def advisories(name: str, ecosystem: str) -> list[Advisory]:
    package = _package_index(ecosystem).get(normalize(name, ecosystem))
    if not package:
        return []
    merged: dict[str, dict] = {}
    for item in package:
        current = merged.get(item["id"])
        if current is None:
            current = {**item,
                       "ranges": list(item.get("ranges") or []),
                       "versions": list(item.get("versions") or []),
                       "aliases": list(item.get("aliases") or [])}
            merged[item["id"]] = current
            continue
        for field in ("ranges", "versions", "aliases"):
            for value in item.get(field) or []:
                if value not in current[field]:
                    current[field].append(value)
    return [_advisory(item) for item in merged.values()]


def findings(dependencies) -> list[tuple]:
    """(dependency, advisory) for every version inside a published range."""
    out = []
    for dep in dependencies:
        if not getattr(dep, "version", ""):
            continue
        for advisory in advisories(dep.name, getattr(dep, "ecosystem", "")):
            if advisory.applies_to(dep.version):
                out.append((dep, advisory))
    return out


def _advisory(item: dict) -> Advisory:
    return Advisory(
        id=item["id"],
        summary=item.get("summary") or "",
        severity=(item.get("severity") or "").lower(),
        cvss=item.get("cvss"),
        url=item.get("url") or "",
        published=item.get("published") or "",
        ranges=tuple(item.get("ranges") or ()),
        versions=tuple(item.get("versions") or ()),
        aliases=tuple(item.get("aliases") or ()),
    )


def inside(events, version: str) -> bool:
    """OSV range events: introduced opens the window, fixed/last_affected close it."""
    affected = False
    for kind, value in events:
        if kind == "introduced":
            if compare(version, value) >= 0:
                affected = True
        elif kind == "fixed":
            if compare(version, value) >= 0:
                affected = False
        elif kind == "last_affected":
            if compare(version, value) > 0:
                affected = False
        elif kind == "limit":
            if compare(version, value) >= 0:
                affected = False
    return affected


def compare(left: str, right: str) -> int:
    """-1/0/1 over the version syntaxes the registries use.

    Handles semver with prereleases (``1.2.3-rc.1``), Python releases
    (``1.0a1``, ``1.9.post2``), Go pseudo-versions and a leading ``v``.
    Trailing zeros inside the release are ignored, so ``2.0`` equals ``2.0.0``;
    a suffix makes a version lower than its release (``rc1``) or higher when it
    is a post-release (``post1``, ``rev2``).
    """
    a = _parts(left)
    b = _parts(right)
    if a[0] != b[0]:
        return -1 if a[0] < b[0] else 1
    release_a, suffix_a = a[1], a[2]
    release_b, suffix_b = b[1], b[2]
    width = max(len(release_a), len(release_b))
    padded_a = release_a + (0,) * (width - len(release_a))
    padded_b = release_b + (0,) * (width - len(release_b))
    if padded_a != padded_b:
        return 1 if padded_a > padded_b else -1
    if not suffix_a and not suffix_b:
        return 0
    if not suffix_a or not suffix_b:
        first = (suffix_a or suffix_b)[0]
        # a bare release beats a prerelease, but a post-release beats it
        bare_greater = not (first[0] == "s" and first[1] in POST_RELEASE)
        if not suffix_a:
            return 1 if bare_greater else -1
        return -1 if bare_greater else 1
    for (kind_a, value_a), (kind_b, value_b) in zip(suffix_a, suffix_b):
        if kind_a == kind_b:
            if value_a == value_b:
                continue
            if kind_a == "s":
                rank_a = STAGE_RANK.get(value_a)
                rank_b = STAGE_RANK.get(value_b)
                if rank_a is not None and rank_b is not None and rank_a != rank_b:
                    return 1 if rank_a > rank_b else -1
            return 1 if value_a > value_b else -1
        # a number outranks a word: 1.0.rc1.1 > 1.0.rc1
        return 1 if kind_a == "n" else -1
    if len(suffix_a) == len(suffix_b):
        return 0
    longer, sign = (suffix_a, 1) if len(suffix_a) > len(suffix_b) else (suffix_b, -1)
    rest = longer[min(len(suffix_a), len(suffix_b)):]
    if rest[0][0] == "s" and rest[0][1] not in POST_RELEASE:
        sign = -sign
    return sign


class Key:
    """Sort key: versions in order, so ``min(..., key=Key)`` works."""

    __slots__ = ("text",)

    def __init__(self, text: str):
        self.text = text

    def __lt__(self, other: "Key") -> bool:
        return compare(self.text, other.text) < 0

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Key) and compare(self.text, other.text) == 0


def _parts(text: str) -> tuple[int, tuple, tuple]:
    """epoch, release numbers, suffix tokens — the three parts versions compare by."""
    raw = str(text).strip().lower().split("+", 1)[0]
    if raw.startswith("v") and raw[1:2].isdigit():
        raw = raw[1:]
    epoch = 0
    if "!" in raw:
        head, _, rest = raw.partition("!")
        if head.isdigit():
            epoch, raw = int(head), rest
    # a dash ends the release: 2.0.0-2 is a prerelease of 2.0.0, not release 2.0.0.2
    core, dash, pre = raw.partition("-")
    release: list[int] = []
    suffix: list[tuple[str, object]] = []
    for chunk in _TOKEN.findall(core):
        token = ("n", int(chunk)) if chunk.isdigit() else ("s", chunk)
        if not suffix and token[0] == "n":
            release.append(token[1])
        else:
            suffix.append(token)
    for chunk in _TOKEN.findall(pre):
        suffix.append(("n", int(chunk)) if chunk.isdigit() else ("s", chunk))
    while release and release[-1] == 0:
        release.pop()
    return epoch, tuple(release), tuple(suffix)


def slice_date() -> str:
    """The oldest extract date among shipped ecosystems ('' when none)."""
    dates = [meta["generated"] for meta in describe().values() if meta.get("generated")]
    return min(dates) if dates else ""
