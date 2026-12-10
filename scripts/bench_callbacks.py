#!/usr/bin/env python3
"""Measure the callback analysis on a real C project.

The reachability analysis links a call through a struct field or an array
element to the function that actually runs there. This script reports how much
of that happens on a given repository, and — when a ground truth is supplied —
how often the link is right.

    python scripts/bench_callbacks.py /tmp/mbedtls-src --dump /tmp/sites.tsv
    python scripts/bench_callbacks.py /tmp/mbedtls-src --truth truth.json

`--dump` writes one line per call site (file, line, function, key, targets) so
a human can curate the truth file. The truth file is JSON:

    [{"file": "library/ssl_msg.c", "line": 1956,
      "expected": ["mbedtls_ssl_net_recv"]}]

Precision counts resolved call sites whose target set is exactly the expected
one; recall counts expected call sites that were resolved at all.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from pqreadiness.detect import reach  # noqa: E402

SOURCE_SUFFIXES = (".c", ".h", ".cc", ".cpp", ".hpp", ".hh", ".hxx")


def source_files(base: Path) -> list[str]:
    return sorted(str(path.relative_to(base)) for path in base.rglob("*")
                  if path.suffix in SOURCE_SUFFIXES and path.is_file())


def call_sites(analysis: reach.Reachability):
    """(file, line, function, key, sorted targets) for every callback call."""
    for functions in analysis.functions.values():
        for function in functions:
            for index, (key, pinned) in enumerate(function.callback_calls):
                offset = (function.callback_offsets[index]
                          if index < len(function.callback_offsets) else 0)
                line = function.body_line + function.body.count("\n", 0, offset)
                targets = ({pinned} if pinned
                           else analysis.callback_targets.get(key, set()))
                yield (function.path, line, function.name, key, sorted(targets))


def reachable_count(analysis: reach.Reachability) -> int:
    return sum(1 for functions in analysis.functions.values()
               for function in functions
               if analysis.classify(function.path, function.body_line)[0] == "reachable")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repo", type=Path, help="project directory to analyse")
    parser.add_argument("--truth", type=Path, help="JSON ground truth of call sites")
    parser.add_argument("--dump", type=Path, help="write every call site here")
    parser.add_argument("--json", action="store_true", help="print JSON only")
    arguments = parser.parse_args()

    files = source_files(arguments.repo)
    with_callbacks = reach.analyze(arguments.repo, files, callback_edges=True)
    if with_callbacks is None:
        print("нет исходников", file=sys.stderr)
        return 2
    plain = reach.analyze(arguments.repo, files, callback_edges=False)

    sites = list(call_sites(with_callbacks))
    pinned = sum(1 for site in sites if site[3] in
                 {key for functions in with_callbacks.functions.values()
                  for function in functions
                  for key, target in function.callback_calls if target})
    added = reachable_count(with_callbacks) - reachable_count(plain)

    report = {
        "repo": str(arguments.repo),
        "files": len(with_callbacks.files),
        "functions": len(with_callbacks.names),
        "entries": len(with_callbacks.entries),
        "callback_sites": len(sites),
        "callback_sites_resolved": sum(1 for site in sites if site[4]),
        "callback_sites_pinned": pinned,
        "callback_types": len(with_callbacks.callback_targets),
        "undecided_functions": len(with_callbacks.undecided),
        "reachable_with_callbacks": reachable_count(with_callbacks),
        "reachable_plain": reachable_count(plain),
        "reachable_added": added,
    }

    if arguments.dump:
        with arguments.dump.open("w", encoding="utf-8") as handle:
            for path, line, name, key, targets in sites:
                handle.write("%s\t%d\t%s\t%s\t%s\n"
                             % (path, line, name, key, ",".join(targets)))

    if arguments.truth:
        truth = json.loads(arguments.truth.read_text(encoding="utf-8"))
        by_position = {(site[0], site[1]): site for site in sites}
        exact = found = 0
        missing = []
        for item in truth:
            site = by_position.get((item["file"], item["line"]))
            if site and set(site[4]) == set(item["expected"]):
                exact += 1
            if site and site[4]:
                found += 1
            else:
                missing.append(item)
        report["truth_sites"] = len(truth)
        report["precision"] = round(exact / len(truth), 3) if truth else None
        report["recall"] = round(found / len(truth), 3) if truth else None
        report["missing"] = missing[:20]

    if arguments.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print("репозиторий: %s" % report["repo"])
        print("файлов %d, функций %d, точек входа %d"
              % (report["files"], report["functions"], report["entries"]))
        print("callback-вызовов %d, из них с целью %d (привязано локально %d)"
              % (report["callback_sites"], report["callback_sites_resolved"],
                 report["callback_sites_pinned"]))
        print("типов callback-хранилищ %d, функций с неопределённым вызовом %d"
              % (report["callback_types"], report["undecided_functions"]))
        print("достижимо: %d с рёбрами callbacks, %d без них (+%d)"
              % (report["reachable_with_callbacks"], report["reachable_plain"],
                 report["reachable_added"]))
        if arguments.truth:
            print("эталон: %d мест, precision %.3f, recall %.3f"
                  % (report["truth_sites"], report["precision"], report["recall"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
