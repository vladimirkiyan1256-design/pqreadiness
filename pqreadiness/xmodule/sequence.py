"""Operation order, session state and error handling for crypto calls (§7.4).

Four static checks over one function at a time, on the same file set the
scan uses:

* ``decrypt-before-verify`` — ciphertext decrypted before it is authenticated
  anywhere in the function (AEAD code is skipped: the check is inside decrypt);
* ``key-reuse-across-primitives`` — one name driving both a cipher and a MAC;
* ``verify-error-swallowed`` — a verification inside try whose except does
  nothing, so a failed check becomes a success path;
* ``shared-cipher-state`` — a module-level cipher/context object used from more
  than one function, the shape a state race needs (it is never claimed as one);
* ``shared-key-no-rotation`` — a module-level literal key shared by several
  functions with no rotation/rekey function in the file;
* ``shared-nonce-state`` — a module-level nonce/IV/counter used by several
  functions that perform encryption;
* ``session-not-invalidated`` — a session is created in the file and no
  invalidation/expiry/revocation path exists anywhere in it.

What static analysis cannot see is stated, not guessed: a session state machine
whose transitions live in a framework, a rotation policy held in configuration,
and the timing of two threads are all outside what these checks can decide, so
a quiet result is not evidence that the order is right at run time.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Iterable

from .graph import Graph, build

_DECRYPT = re.compile(r"\.decryptor\s*\(|\.decrypt\s*\(|\bdecrypt\s*\(|\bdecrypt_file\s*\(")
_VERIFY = re.compile(
    r"\.verify\s*\(|\bverify\s*\(|\bverify_tag\s*\(|\bverifyTag\s*\(|compare_digest|"
    r"timingSafeEqual|ConstantTimeCompare|MessageDigest\.isEqual|\bcheckTag\s*\("
)
_AEAD = re.compile(r"\b(?:gcm|GCM|AESGCM|AESCCM|chacha20|ChaCha20|poly1305|Poly1305|aead|AEAD|ccm|CCM|"
                   r"ocb|OCB|seal\s*\(|open\s*\()")

_CIPHER_KEY = re.compile(
    r"\b(?:AES|DES|Blowfish|ARC4|ChaCha20|ChaCha|Cipher|createCipheriv|createDecipheriv|"
    r"createCipher|createDecipher|EVP_\w+|aes\.new|AES\.new)\s*\(([^)\n]*)"
)
_MAC_KEY = re.compile(
    r"\b(?:hmac\.new|HMAC\.new|createHmac|HMAC|Mac\.getInstance|new_hmac|mac\.New|"
    r"compute_hmac|hmac_new)\s*\(([^)\n]*)"
)
_NAME = re.compile(r"[A-Za-z_]\w*")
_NOT_A_KEY = frozenset({
    "self", "none", "None", "true", "false", "True", "False", "AES", "DES", "Cipher",
    "algorithms", "sha256", "sha1",
    "md5", "sha512", "SHA256", "SHA1", "MD5", "padding", "iv", "nonce", "data", "plaintext",
    "ciphertext", "hashlib", "getBytes", "toString", "utf8", "utf-8",
})

_SHARED_OBJECT = re.compile(
    r"(?m)^(?P<name>[A-Za-z_]\w*)\s*=\s*[^\n]*\b(?:Cipher\b|createCipheriv\b|createCipher\b|"
    r"AES\.new\b|ChaCha20\b|SSLContext\b|Cipher\.getInstance\b|new\s+Cipher\b|"
    r"Fernet\b|Context\()"
)
_TRY = re.compile(r"(?m)^(?P<indent>[ \t]*)try\s*:")
_EXCEPT = re.compile(r"(?m)^(?P<indent>[ \t]*)(?:except\b[^:\n]*|catch\s*\([^)\n]*\)|catch\b[^:\n]*):")
_SWALLOW = re.compile(r"(?m)^[ \t]+(?:pass|continue|return\s+None|return\s+false|return\s+False|"
                      r"return\s*;|break)\s*$")
_MODULE_CONST = re.compile(
    r"(?m)^(?P<name>[A-Za-z_]\w*)\s*=\s*(?P<value>[^\n#]+)")
_SECRET_NAME = re.compile(r"(?i)(?:^|_)(?:key|keys|secret|psk|kek|dek)(?:_|$)")
_NONCE_NAME = re.compile(r"(?i)(?:^|_)(?:nonce|iv|counter|seq|sequence)(?:_|$)")
_LITERAL = re.compile(r"""^(?:b["'][^"']+["']|bytes\.fromhex\(|bytearray\(|bytes\(|0x[0-9a-fA-F]+|\d+$)""")
_ROTATION = re.compile(r"(?im)^[ \t]*(?:async[ \t]+)?def[ \t]+\w*(?:rotat|rekey|refresh|expire)\w*"
                       r"|\b(?:rotate_key|rekey|rotate_secret|refresh_key)\s*\(")
_SESSION_CREATE = re.compile(
    r"(?i)\b(?:new_session|create_session|start_session|generate_session|session\s*=\s*"
    r"(?:Session|new_session|create_session|uuid|secrets|sessions\.new)\w*|"
    r"session\s*[:=]\s*[A-Za-z_]\w*\s*\()")
_SESSION_END = re.compile(
    r"(?i)\b(?:invalidate|expire|revoke|logout|end_session|close_session|destroy_session|"
    r"delete_session|delete\s+\w*session\w*)\b")


def _names(raw: str) -> set[str]:
    return {name for name in _NAME.findall(raw) if name not in _NOT_A_KEY
            and not name.isdigit() and not name.startswith("MODE_")
            and name.lower() not in ("b", "r", "f", "u")}


def _function_lines(lines: list[str], function: dict[str, Any]) -> list[str]:
    start = max(function["line"] - 1, 0)
    return lines[start:function["end"]]


def _first(patterns, lines: list[str]) -> int | None:
    """Index within ``lines`` of the first line matching any pattern."""
    for index, line in enumerate(lines):
        if patterns.search(line):
            return index
    return None


def _findings_for_function(location: str, function: dict[str, Any],
                           lines: list[str]) -> list[tuple[str, int, str]]:
    """Sequence defects inside one function, as (rule key, line, snippet)."""
    body = _function_lines(lines, function)
    if not body:
        return []
    found: list[tuple[str, int, str]] = []
    offset = function["line"] - 1

    text = "\n".join(body)
    if not _AEAD.search(text):
        decrypt = _first(_DECRYPT, body)
        verify = _first(_VERIFY, body)
        if decrypt is not None and verify is not None and decrypt < verify:
            found.append(("decrypt-before-verify", offset + decrypt + 1,
                          body[decrypt].strip()))

    cipher_keys: set[str] = set()
    for line in body:
        match = _CIPHER_KEY.search(line)
        if match:
            cipher_keys |= _names(match.group(1))
    if cipher_keys:
        for index, line in enumerate(body):
            match = _MAC_KEY.search(line)
            if not match:
                continue
            shared = cipher_keys & _names(match.group(1))
            if shared:
                found.append(("key-reuse-across-primitives", offset + index + 1,
                              line.strip()))
                break

    verify_line = _first(_VERIFY, body)
    if verify_line is None:
        verify_line = _first(_DECRYPT, body)
    if verify_line is not None:
        swallowed = _swallowed_handler(body, verify_line)
        if swallowed is not None:
            found.append(("verify-error-swallowed", offset + swallowed + 1,
                          body[swallowed].strip()))
    return found


def _swallowed_handler(body: list[str], check_line: int) -> int | None:
    """Line of an except that empties out a verification, or None.

    The handler counts only when it swallows: the try block is above the
    check, the handler sits at the same indent as the try, and its body is a
    bare pass/continue/return — a raise or a re-use of the result is a fix,
    not a defect.
    """
    tries = [(index, match) for index in range(len(body))
             for match in [_TRY.match(body[index])] if match]
    for try_index, match in tries:
        if try_index > check_line:
            continue
        indent = len(match.group("indent").expandtabs())
        except_index = None
        for index in range(try_index + 1, len(body)):
            found = _EXCEPT.match(body[index])
            if found and len(found.group("indent").expandtabs()) == indent:
                except_index = index
                break
            if body[index].strip() and len(body[index]) - len(body[index].lstrip()) <= indent:
                break
        if except_index is None or not (try_index < check_line < except_index):
            continue
        for index in range(except_index + 1, len(body)):
            line = body[index]
            if not line.strip():
                continue
            if len(line) - len(line.lstrip()) <= indent:
                break
            if _SWALLOW.match(line):
                return except_index
            break
    return None


def _shared_state(location: str, text: str, functions: list[dict[str, Any]]) -> list[tuple[str, int, str]]:
    """Module-level cipher/context objects touched from more than one function."""
    lines = text.splitlines()
    found = []
    for match in _SHARED_OBJECT.finditer(text):
        line_no = text.count("\n", 0, match.start()) + 1
        name = match.group("name")
        pattern = re.compile(rf"\b{re.escape(name)}\b")
        users = 0
        for function in functions:
            body = "\n".join(_function_lines(lines, function))
            if pattern.search(body):
                users += 1
        if users < 2:
            continue
        if _AEAD.search(lines[line_no - 1]):
            continue
        found.append(("shared-cipher-state", line_no, lines[line_no - 1].strip()))
    return found


def _lifecycle(location: str, text: str, functions: list[dict[str, Any]]) -> list[tuple[str, int, str]]:
    """Rotation, shared nonce state and session lifecycle checks (§8.3)."""
    lines = text.splitlines()
    found: list[tuple[str, int, str]] = []
    rotation = bool(_ROTATION.search(text))
    for match in _MODULE_CONST.finditer(text):
        name = match.group("name")
        if not _LITERAL.match(match.group("value").strip()):
            continue
        line_no = text.count("\n", 0, match.start()) + 1
        pattern = re.compile(rf"\b{re.escape(name)}\b")
        users = [function for function in functions
                 if pattern.search("\n".join(_function_lines(lines, function)))]
        if len(users) < 2:
            continue
        snippet = lines[line_no - 1].strip()
        if _SECRET_NAME.search(name) and not rotation:
            found.append(("shared-key-no-rotation", line_no, snippet))
        elif _NONCE_NAME.search(name) and any(
                _AEAD.search("\n".join(_function_lines(lines, function))) for function in users):
            found.append(("shared-nonce-state", line_no, snippet))
    if _SESSION_CREATE.search(text) and not _SESSION_END.search(text):
        match = _SESSION_CREATE.search(text)
        line_no = text.count("\n", 0, match.start()) + 1
        found.append(("session-not-invalidated", line_no, lines[line_no - 1].strip()))
    return found


def scan_graph(graph: Graph, root: str | Path) -> list[tuple[str, str, int, str]]:
    """Sequence defects for one graph, as (rule key, location, line, snippet)."""
    base = Path(root)
    out: list[tuple[str, str, int, str]] = []
    for relative, facts in graph.files.items():
        try:
            text = (base / relative).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        lines = text.splitlines()
        for function in facts.functions:
            for key, line, snippet in _findings_for_function(relative, function, lines):
                out.append((key, relative, line, snippet))
        for key, line, snippet in _shared_state(relative, text, facts.functions):
            out.append((key, relative, line, snippet))
        for key, line, snippet in _lifecycle(relative, text, facts.functions):
            out.append((key, relative, line, snippet))
    return out


def add(graph: Graph, root: str | Path, result: Any) -> int:
    """Add the §7.4 findings of one graph to ``result``; returns the count."""
    from .. import registry
    from ..models import CryptoAsset

    added = 0
    for key, location, line, snippet in scan_graph(graph, root):
        result.add(CryptoAsset(
            algorithm=registry.lookup(key),
            surface="source",
            location=location,
            line=line,
            evidence=snippet,
        ))
        added += 1
    return added


def attach(roots: Iterable[str | Path], result: Any, *, exclude: Iterable[str] = (),
           exclude_tests: bool = True) -> int:
    """Add §7.4 findings for the scan roots to ``result``; returns the count."""
    from .flow import graphs

    added = 0
    for root, graph in graphs(roots, exclude=exclude, exclude_tests=exclude_tests):
        added += add(graph, root, result)
    return added
