"""Семантический поиск по отчётам и заметкам через MemPalace.

MemPalace — внешний пакет: тяжёлые зависимости (chromadb, ONNX-модель
эмбеддингов) и сотни мегабайт на диске. Поэтому он не входит в базовую
установку, а импортируется лениво: сканер без него работает как раньше,
а `recall` честно говорит, чего не хватает.

Здесь только обёртка над двумя публичными функциями MemPalace:
`service.run_mine` (индексация) и `searcher.search_memories` (поиск).
Ничего не пишется, пока пользователь сам не вызовет `recall index`.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path

DEFAULT_WING = "pqreadiness"


class SemanticUnavailable(RuntimeError):
    pass


class SemanticError(RuntimeError):
    pass


def available() -> bool:
    return importlib.util.find_spec("mempalace") is not None


def _require() -> None:
    if not available():
        raise SemanticUnavailable(
            "mempalace is not installed; install it with: "
            "pip install 'pqreadiness[mempalace]'"
        )


def default_palace() -> Path:
    _require()
    from mempalace.config import MempalaceConfig

    return Path(MempalaceConfig().palace_path).expanduser()


def index(paths, *, palace=None, wing: str | None = None) -> list[dict]:
    """Сложить файлы (отчёты, заметки, вывод сканов) в хранилище MemPalace."""
    _require()
    from mempalace.service import run_mine

    palace_path = str(palace or default_palace())
    results = []
    for raw in paths:
        path = Path(raw).expanduser()
        if not path.exists():
            raise SemanticError(f"no such path: {raw}")
        if path.is_file():
            payload = {
                "source": str(path.parent),
                "files": [path.name],
                "palace_path": palace_path,
                "mode": "projects",
                "wing": wing or DEFAULT_WING,
            }
        else:
            payload = {
                "source": str(path),
                "palace_path": palace_path,
                "mode": "projects",
                "wing": wing or DEFAULT_WING,
            }
        result = run_mine(payload)
        if not result.get("success"):
            raise SemanticError(str(result.get("error") or f"mine failed for {raw}"))
        results.append(result)
    return results


def search(
    query: str,
    *,
    palace=None,
    wing: str | None = None,
    limit: int = 5,
    since: str | None = None,
) -> list[dict]:
    """Найти в проиндексированном тексте то, что относится к вопросу."""
    _require()
    from mempalace.searcher import search_memories

    result = search_memories(
        query=query,
        palace_path=str(palace or default_palace()),
        wing=wing or DEFAULT_WING,
        n_results=limit,
        since=since,
    )
    if result.get("error"):
        raise SemanticError(str(result["error"]))
    return list(result.get("results") or [])


__all__ = [
    "DEFAULT_WING",
    "SemanticError",
    "SemanticUnavailable",
    "available",
    "default_palace",
    "index",
    "search",
]
