"""Path exclusion for --exclude, shared by the source scan and the manifest scan.

The syntax is deliberately narrow so a wrongly written pattern is visible:

- a segment matches one path segment, `*` and `?` never cross `/`;
- `**` matches any number of segments, including none (`examples/**`);
- a pattern without `/` matches a segment at any depth (`vendor` skips
  `vendor/` wherever it appears);
- a pattern that matches a directory also covers everything below it
  (`examples/legacy-go` hides every file under it).

Relative paths are compared against each scan root, so the same pattern means
the same thing whether the target is a repository or a single package folder.
"""
from __future__ import annotations

import fnmatch

__all__ = ["DEFAULT_PATTERNS", "matches"]

# Тестовые корпуса, примеры и бенчмарки: сертификаты, векторы и фикстуры с заведомо
# просроченными или слабыми ключами, плюс демонстрационный код, который не поставляется
# (rustls: 12 таких сертификатов в benches/data занижали оценку; sp1: примеры и
# examples/Cargo.lock давали 29 крейтов форка и десятки находок). Поэтому по умолчанию
# не сканируются. Отключается флагом --include-test-data.
DEFAULT_PATTERNS = (
    "testdata",
    "test-data",
    "test_data",
    "testvectors",
    "test-vectors",
    "test_vectors",
    "vectors",
    "test-ca",
    "test-certs",
    "test-keys",
    "examples",
    "benches",
    "benchmarks",
    "**/testdata",
    "**/test-data",
    "**/test_data",
    "**/testvectors",
    "**/test-vectors",
    "**/test_vectors",
    "**/vectors",
    "**/benches/data",
    "**/tests/data",
    "**/tests/fixtures",
    "**/fuzz/corpus*",
    "**/bogo/keys",
)


def _match_segments(parts: list[str], pattern_parts: list[str]) -> bool:
    if not pattern_parts:
        return True
    head, rest = pattern_parts[0], pattern_parts[1:]
    if head == "**":
        return any(_match_segments(parts[index:], rest) for index in range(len(parts) + 1))
    if not parts:
        return False
    if not fnmatch.fnmatchcase(parts[0], head):
        return False
    return _match_segments(parts[1:], rest)


def matches(relative: str, patterns) -> bool:
    """True when the path falls under any pattern."""
    if not patterns:
        return False
    parts = [part for part in str(relative).replace("\\", "/").split("/") if part]
    if not parts:
        return False
    for pattern in patterns:
        text = str(pattern).replace("\\", "/").strip().strip("/")
        if not text:
            continue
        if "/" not in text:
            if any(fnmatch.fnmatchcase(part, text) for part in parts):
                return True
            continue
        if _match_segments(parts, text.split("/")):
            return True
    return False
