"""§4.2: generate docs/ast-frontends.md from detect/ast_frontends.py.

Usage: `python scripts/ast_frontends.py [--write|--check]`.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from pqreadiness.detect import ast_frontends  # noqa: E402

OUT = Path("docs/ast-frontends.md")


def main() -> int:
    parser = argparse.ArgumentParser()
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--write", action="store_true")
    group.add_argument("--check", action="store_true")
    args = parser.parse_args()
    rendered = ast_frontends.render_markdown()
    if args.write:
        OUT.write_text(rendered, encoding="utf-8")
        print(f"written: {OUT}")
        return 0
    if not OUT.exists() or OUT.read_text(encoding="utf-8") != rendered:
        print(f"{OUT} does not match pqreadiness/detect/ast_frontends.py; run --write")
        return 1
    print(f"{OUT} соответствует коду")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
