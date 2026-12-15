from __future__ import annotations

import base64
import datetime
import os
import re
from pathlib import Path

from .. import excludes, registry
from ..models import CryptoAsset, ScanResult
from . import binary, config, lexer, misuse, patterns, python_ast, reach, reach_lite
from .der import DerError, parse_certificate
from .tls import certificate_assets

SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "__pycache__", ".venv", "venv",
    "dist", "build", ".tox", ".mypy_cache", ".pytest_cache", "target",
    ".idea", ".gradle", "site-packages",
}

CODE_EXTENSIONS = {
    "py", "java", "kt", "scala", "go", "js", "ts", "jsx", "tsx",
    "c", "h", "cc", "cpp", "hpp", "cs", "php", "rb", "rs", "swift",
    "pl", "sh", "sol",
}

CONFIG_NAMES = {
    "nginx.conf", "apache2.conf", "httpd.conf", "haproxy.cfg",
    "sshd_config", "ssh_config", "openssl.cnf", "java.security",
}

MAX_FILE_BYTES = 2_000_000
MAX_BINARY_BYTES = 64_000_000
# Above MAX_FILE_BYTES a source file is cut into function-aligned chunks instead of skipped:
# generated field arithmetic (risc0, sp1) lives in files of several megabytes and the whole
# point of the scan is the crypto inside them.
MAX_TEXT_BYTES = 64_000_000
CHUNK_BYTES = 256_000
# A chunk starts where a top-level definition does, so a rule never sees half a function.
_CHUNK_START = re.compile(
    r"^\s{0,8}(?:pub(?:\([^)]*\))?\s+|async\s+|unsafe\s+|extern\s+\"C\"\s+)*"
    r"(?:fn|func|function|def|impl|mod|class|struct|enum|trait|contract|interface|library)\b"
    r"|^\s{0,4}(?:pub\s+)?(?:static\s+)?(?:inline\s+)?[A-Za-z_][\w:<>\[\], \*&]*\s+\**[A-Za-z_]\w*\s*\([^;{]*$"
)

# Containers and documents: string markers inside them are coincidence, not use.
C_EXTENSIONS = {"c", "h", "cc", "cpp", "cxx", "hpp"}

SKIP_EXTENSIONS = {
    "pdf", "doc", "docx", "odt", "rtf", "xls", "xlsx", "ods", "ppt", "pptx", "odp",
    "zip", "gz", "tgz", "bz2", "xz", "7z", "rar", "whl", "egg", "deb", "rpm",
    "png", "jpg", "jpeg", "gif", "bmp", "ico", "webp", "tif", "tiff",
    "mp3", "mp4", "avi", "mov", "mkv", "wav", "ogg",
    "ttf", "otf", "woff", "woff2", "eot",
    "sqlite", "sqlite3", "db", "pyc",
}

CERT_EXTENSIONS = {"pem", "crt", "cer", "der"}
_PEM_CERT = re.compile(
    rb"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", re.S
)


def _iter_files(root: Path):
    if root.is_file():
        yield root
        return
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            yield Path(dirpath) / name


def _relative(path: Path, root: Path) -> str:
    try:
        return str(path.relative_to(root))
    except ValueError:
        return str(path)


def split_chunks(text: str, chunk_bytes: int = CHUNK_BYTES) -> list[tuple[int, str]]:
    """Cut text into byte-bounded pieces that begin at a function boundary.

    Returns ``(first_line, chunk)`` pairs, 1-based lines in the original file, so every
    finding can be mapped back to the line a human would open in an editor.
    """
    lines = text.splitlines(keepends=True)
    if not lines:
        return [(1, text)]
    prefix = [0]
    for line in lines:
        prefix.append(prefix[-1] + len(line))

    chunks: list[tuple[int, str]] = []
    start = 0
    boundary: int | None = None
    for index, line in enumerate(lines):
        if index > start and prefix[index + 1] - prefix[start] > chunk_bytes:
            cut = boundary if boundary is not None and boundary > start and \
                prefix[boundary] - prefix[start] >= chunk_bytes // 2 else index
            chunks.append((start + 1, "".join(lines[start:cut])))
            start = cut
            boundary = None
        if _CHUNK_START.match(line):
            boundary = index
    if start < len(lines):
        chunks.append((start + 1, "".join(lines[start:])))
    return chunks


def _scan_code(location: str, text: str, extension: str) -> list[tuple]:
    found: list[tuple] = []
    header = _chunk_header(text)
    for first_line, chunk in split_chunks(text):
        for info, line, snippet in patterns.scan_text(location, chunk, extension):
            found.append((info, line + first_line - 1, snippet))
        for info, line, snippet in misuse.scan_file(location, chunk, extension,
                                                    context=header):
            found.append((info, line + first_line - 1, snippet))
    return found


def _chunk_header(text: str, lines: int = 200) -> str:
    """Imports and declarations sit at the top of a file; a later chunk starts
    mid-file, so alias resolution gets this prefix as context."""
    return "\n".join(text.splitlines()[:lines])


def scan_file(path: Path, root: Path, result: ScanResult) -> None:
    try:
        size = path.stat().st_size
    except OSError as exc:
        result.errors.append(f"{path}: {exc}")
        return
    is_binary = binary.is_binary(path)
    if is_binary and size > MAX_BINARY_BYTES:
        result.errors.append(f"{path}: skipped, {size} bytes exceeds {MAX_BINARY_BYTES} byte limit")
        return
    if not is_binary and size > MAX_TEXT_BYTES:
        result.errors.append(f"{path}: skipped, {size} bytes exceeds {MAX_TEXT_BYTES} byte limit")
        return

    location = _relative(path, root)
    extension = path.suffix.lower().lstrip(".")

    if extension in CERT_EXTENSIONS:
        scan_certificates(path, location, result)
        return

    if is_binary:
        try:
            data = path.read_bytes()
        except OSError as exc:
            result.errors.append(f"{path}: {exc}")
            return
        for info, offset, snippet in binary.scan_binary(location, data):
            result.add(CryptoAsset(algorithm=info, surface="binary", location=location,
                                   line=offset, evidence=snippet))
        return

    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        result.errors.append(f"{path}: {exc}")
        return

    found: list[tuple] = []

    if extension == "py":
        try:
            found = python_ast.scan_python(location, text)
            # Bug classes (ecb-mode, static-iv, …) live in the misuse scanner;
            # the AST walker only knows algorithms. The textual fallback below
            # already merges both, so the parsed path must not lose them.
            found += misuse.scan_file(location, text, extension)
        except SyntaxError as exc:
            result.errors.append(f"{path}: python parse failed ({exc.msg}), used pattern fallback")
            found = patterns.scan_text(location, text, extension)
    elif extension in CODE_EXTENSIONS:
        if size > MAX_FILE_BYTES:
            if len(split_chunks(text)) > 1:
                result.chunked_files.append(location)
            found = _scan_code(location, text, extension)
        else:
            found = patterns.scan_text(location, text, extension)
            found += misuse.scan_file(location, text, extension)
    elif path.name in CONFIG_NAMES or config.looks_like_config(str(path), text):
        found = config.scan_config(location, text)

    for rule in getattr(result, "project_rules", ()):
        if rule.languages and extension not in rule.languages:
            continue
        info = registry.lookup(rule.algorithm)
        if info is None:
            continue
        for match in rule.pattern.finditer(text):
            line = text.count("\n", 0, match.start()) + 1
            found.append((info, line, match.group(0)[:120]))

    for info, line, snippet in found:
        if info is None:
            continue
        if _hybrid_covers(text, info, line, extension, path.stem):
            # Classical half of a hybrid ML-KEM exchange (e.g. mlkem768x25519-sha256).
            result.hybrid_covered += 1
            continue
        result.add(CryptoAsset(
            algorithm=info,
            surface="config" if path.name in CONFIG_NAMES or config.looks_like_config(str(path), text) else "source",
            location=location,
            line=line,
            evidence=snippet,
        ))


# An explicit hybrid group name (X25519MLKEM768, SecP256r1MLKEM768,
# mlkem768x25519) covers the classical half by itself: the two names are one
# identifier, so there is nothing to guess. A bare ML-KEM token only counts
# within a few lines, so a mention elsewhere in the file no longer hides an
# unrelated X25519 exchange.
_HYBRID_GROUP = re.compile(
    r"(?:ml[-_]?kem\w*|mlkem\w*|kyber\w*)(?:[-_]?(?:x25519|curve25519|secp256r1|p256|prime256v1)\w*)"
    r"|(?:x25519|curve25519|secp256r1|p256|prime256v1)(?:[-_]?(?:ml[-_]?kem\w*|mlkem\w*|kyber\w*))",
    re.I,
)
_HYBRID_TOKEN = re.compile(r"\bml[-_]?kem\w*|\bmlkem\w*|\bkyber\w*", re.I)
_HYBRID_WINDOW = 3
_HYBRID_GROUP_LINES = 40
_HYBRID_SCOPE = re.compile(r"hybrid|ml[-_]?kem|mlkem|kyber", re.I)
_SCOPE_DEF = re.compile(
    r"^[ \t]*(?:export\s+)?(?:pub(?:\([^)]*\))?\s+)?"
    r"(?:class|interface|struct|impl|trait|module|object)\s+(?P<name>\w+)", re.M)
_FUNC_DEF = re.compile(
    r"^[ \t]*(?:export\s+)?(?:pub(?:\([^)]*\))?\s+)?"
    r"(?:def|func|fn|function)\s+(?P<name>\w+)", re.M)


def _enclosing_names(text: str, offset: int) -> list[str]:
    """Names of the nearest class-like and function-like definitions above offset.

    A module that implements a hybrid suite names it in the file or the class,
    and then every exchange inside is one half of that suite. The nearest
    definitions are enough: an unrelated class elsewhere in the file must not
    cover an exchange in this one.
    """
    lines = text[:offset].splitlines()
    if not lines:
        return []
    names: list[str] = []
    limit = len(lines[-1]) - len(lines[-1].lstrip(" \t"))
    for row in reversed(lines):
        if not row.strip():
            continue
        indent = len(row) - len(row.lstrip(" \t"))
        if indent >= limit:
            continue
        function = _FUNC_DEF.match(row)
        if function and not names:
            names.append(function.group("name"))
            limit = indent
            continue
        scope = _SCOPE_DEF.match(row)
        if scope:
            names.append(scope.group("name"))
            break
    return names


_CLOSERS = {"(": ")", "[": "]"}


def _enclosing_group(text: str, offset: int, extension: str) -> tuple[int, int] | None:
    """Span of the innermost `(...)` or `[...]` that contains offset.

    Braces are left out on purpose: `{` opens a block as often as a literal, so
    a PQ name anywhere in a function body would cover every exchange in it.
    Comments and string literals are skipped, so a bracket inside text does not
    unbalance the count.
    """
    try:
        masked = lexer.Text(text, extension)
    except Exception:
        return None
    stack: list[tuple[str, int]] = []
    for index in range(offset):
        if masked.kind(index):
            continue
        char = text[index]
        if char in _CLOSERS:
            stack.append((char, index))
        elif char in (")", "]") and stack and _CLOSERS[stack[-1][0]] == char:
            stack.pop()
    if not stack or stack[-1][0] not in _CLOSERS:
        return None
    opener, start = stack[-1]
    closer = _CLOSERS[opener]
    depth = 0
    for index in range(start, len(text)):
        if index > start and masked.kind(index):
            continue
        char = text[index]
        if char == opener:
            depth += 1
        elif char == closer:
            depth -= 1
            if depth == 0:
                return start, index + 1
    return None


def _hybrid_covers(text: str, info, line: int, extension: str = "",
                   scope: str = "") -> bool:
    """Cover a classical key exchange only by a hybrid operation near it.

    A hybrid identifier anywhere in the file says nothing about this call:
    `suite = "X25519MLKEM768"` above an unrelated `X25519()` does not make the
    latter quantum-safe. Coverage needs a combined name (`X25519MLKEM768`), a
    PQ-KEM token in the operation itself — the enclosing call or array literal,
    however many lines it takes — a few lines of context, or a scope that names
    the hybrid suite: `kex_mlkem.py`, `class KexMLKEM768X25519`.
    """
    if info.family != "key-agreement" or not info.quantum_vulnerable:
        return False
    lines = text.splitlines()
    if not lines:
        return False
    index = min(max(line - 1, 0), len(lines) - 1)
    offset = sum(len(row) + 1 for row in lines[:index])
    if _HYBRID_SCOPE.search(scope):
        return True
    if any(_HYBRID_SCOPE.search(name) for name in _enclosing_names(text, offset)):
        return True
    windows = ["\n".join(lines[max(0, index - _HYBRID_WINDOW):index + _HYBRID_WINDOW + 1])]
    if extension:
        group = _enclosing_group(text, offset, extension)
        if group is not None and text.count("\n", *group) <= _HYBRID_GROUP_LINES:
            windows.append(text[group[0]:group[1]])
    for window in windows:
        if _HYBRID_GROUP.search(window) or _HYBRID_TOKEN.search(window):
            return True
    return False

TEST_PATTERNS = (
    "test_", "_test.", ".test.", "_test.go", "Test.java", "Tests.cs",
    "conftest.py", "tests", "__tests__", "spec",
)


_TEST_DIRS = {
    "tests", "test", "__tests__", "spec", "specs",
    "testdata", "test-data", "test-vectors", "testvectors",
    "bogo", "bogo_shim", "fuzz", "fuzzers", "fuzzing",
    "testool", "patch-testing", "patch_testing",
    "test-artifacts", "test_artifacts", "test-artifact",
}


_VENDORED_DIRS = {"vendor", "third_party", "third-party", "vendored"}


def looks_vendored(relative: str) -> bool:
    return any(part in _VENDORED_DIRS for part in relative.replace("\\", "/").split("/")[:-1])


def _is_test_dir(name: str) -> bool:
    return name in _TEST_DIRS or name.endswith(("-test", "_test", "-tests", "_tests"))


def looks_like_test(relative: str) -> bool:
    parts = relative.replace("\\", "/").split("/")
    if any(_is_test_dir(part) for part in parts[:-1]):
        return True
    name = parts[-1]
    return (
        name.startswith("test_")
        or name in {"test.rs", "tests.rs", "test.py", "tests.py"}
        or "_test." in name
        or ".test." in name
        or ".spec." in name
        or name.endswith(("Test.java", "Tests.cs", "IT.java"))
    )


def _decode_pem(block: bytes) -> bytes | None:
    try:
        return base64.b64decode(b"".join(block.split()), validate=False)
    except (ValueError, TypeError):
        return None


def scan_certificates(path: Path, location: str, result: ScanResult) -> None:
    """Inventory X.509 certificates shipped in the repository."""
    try:
        data = path.read_bytes()
    except OSError as exc:
        result.errors.append(f"{path}: {exc}")
        return
    blanks = _PEM_CERT.findall(data)
    chunks = [_decode_pem(block) for block in blanks] if blanks else [data]
    now = datetime.datetime.now(datetime.timezone.utc)
    for der in chunks:
        if not der:
            continue
        try:
            cert = parse_certificate(der)
        except DerError as exc:
            result.errors.append(f"{location}: not an X.509 certificate ({exc})")
            continue
        detail = (
            f"certificate signature {cert.signature_algorithm}, "
            f"public key {cert.public_key_algorithm}"
        )
        if cert.not_after:
            detail += f", expires {cert.not_after}"
        for info in certificate_assets(cert):
            result.add(CryptoAsset(algorithm=info, surface="certificate",
                                   location=location, line=1, evidence=detail))
        if cert.not_after and cert.not_after < now.strftime("%Y-%m-%dT%H:%M:%SZ"):
            result.warnings.append(f"{location}: certificate expired on {cert.not_after}")
        elif cert.not_after and _expires_soon(cert.not_after, now):
            result.warnings.append(f"{location}: certificate expires soon ({cert.not_after})")


def _expires_soon(iso: str, now: datetime.datetime, days: int = 30) -> bool:
    try:
        moment = datetime.datetime.strptime(iso, "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=datetime.timezone.utc
        )
    except ValueError:
        return False
    return moment - now <= datetime.timedelta(days=days)


def scan_path(root: str | Path, result: ScanResult | None = None, *,
              exclude_tests: bool = False, exclude=()) -> ScanResult:
    root_path = Path(root)
    if not root_path.exists():
        raise FileNotFoundError(f"path does not exist: {root}")
    result = result or ScanResult()
    base = root_path if root_path.is_dir() else root_path.parent
    c_files: list[str] = []
    lite_files: list[str] = []
    for path in _iter_files(root_path):
        extension = path.suffix.lower().lstrip(".")
        if extension in SKIP_EXTENSIONS:
            continue
        if excludes.matches(_relative(path, base), exclude):
            result.excluded += 1
            continue
        if exclude_tests and looks_like_test(str(_relative(path, root_path if root_path.is_dir() else root_path.parent))):
            result.skipped_tests += 1
            continue
        if extension not in CODE_EXTENSIONS and path.name not in CONFIG_NAMES:
            if (extension not in CERT_EXTENSIONS
                    and not binary.is_binary(path)
                    and not config.looks_like_config(str(path), "")):
                continue
        result.scanned_files += 1
        base_for_scan = root_path if root_path.is_dir() else root_path.parent
        before = len(result.assets)
        scan_file(path, base_for_scan, result)
        if extension in C_EXTENSIONS:
            c_files.append(_relative(path, base_for_scan))
        elif extension in CODE_EXTENSIONS:
            lite_files.append(_relative(path, base_for_scan))
        if looks_vendored(_relative(path, base_for_scan)):
            for asset in result.assets[before:]:
                asset.vendored = True
    if c_files:
        analysis = reach.analyze(base, c_files)
        if analysis is not None:
            for asset in result.assets:
                if asset.algorithm.key in reach.AUDIT_KEYS:
                    asset.reachability, asset.reach_entry, asset.tainted = (
                        analysis.classify(asset.location, asset.line))
                    asset.reach_targets = sorted(
                        analysis.site_targets.get(
                            (asset.location, asset.line), ()))
                    asset.reach_unknown_reason = analysis.unknown_reason(
                        asset.location, asset.line)
    candidate_keys = reach.AUDIT_KEYS | registry.BUG_KEYS
    needed = sorted({asset.location for asset in result.assets
                     if not asset.reachability and asset.algorithm.key in candidate_keys})
    if needed:
        lite = reach_lite.analyze(base, [f for f in needed if f in set(lite_files)])
        for asset in result.assets:
            if asset.reachability or asset.location not in lite.files:
                continue
            if asset.algorithm.key not in candidate_keys:
                continue
            asset.reachability, asset.reach_entry, asset.tainted = lite.classify(
                asset.location, asset.line)
            asset.reach_unknown_reason = lite.unknown_reason(asset.location, asset.line)
    result.dedupe()
    return result
