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

`expected` lists the functions that really run at that site. The report gives
three numbers over the truth: `resolved` (a call site was linked at all),
`containment` (every expected function is among the targets, though the
analysis may list other functions with the same signature too) and
`precision` (the targets are exactly the expected set). Targets are taken per
site: a call through an object whose install is known names only that
function, and an object wired up outside the scanned sources keeps every
implementation of the field type. `tests/callbacks/` holds a curated truth for
mbedTLS. `--only REGEX` restricts the analysed files, which shows what the
targets look like when only one program can call into the library.
"""
from __future__ import annotations

import argparse
import json
import re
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
                targets = analysis.site_targets.get(
                    (function.path, line),
                    analysis.callback_targets.get(key, set()))
                yield (function.path, line, function.name, key, sorted(targets))


def reachable_count(analysis: reach.Reachability) -> int:
    return sum(1 for functions in analysis.functions.values()
               for function in functions
               if analysis.classify(function.path, function.body_line)[0] == "reachable")


def score_truth(sites, truth) -> dict:
    """Compare resolved call sites with the curated ground truth.

    Three numbers, because they answer different questions: `resolved` is how
    often a call site was linked at all, `contained` is how often every
    function that really runs there is among the targets (the analysis may
    also list other functions of the same signature), and `exact` is how often
    the targets are exactly the expected set.
    """
    by_position = {(site[0], site[1]): site for site in sites}
    by_key = {(site[0], site[1], site[3]): site for site in sites}
    resolved = contained = exact = 0
    wrong: list[dict] = []
    missing: list[dict] = []
    for item in truth:
        site = (by_key.get((item["file"], item["line"], item["key"]))
                if item.get("key") else by_position.get((item["file"], item["line"])))
        expected = set(item["expected"])
        targets = set(site[4]) if site else set()
        if not targets:
            missing.append(item)
            continue
        resolved += 1
        if expected and expected <= targets:
            contained += 1
        if targets == expected:
            exact += 1
        elif expected and not expected <= targets:
            wrong.append({"file": item["file"], "line": item["line"],
                          "expected": sorted(expected), "targets": sorted(targets)})
    total = len(truth)
    return {
        "truth_sites": total,
        "resolved": resolved,
        "recall": round(resolved / total, 3) if total else None,
        "contained": contained,
        "containment": round(contained / resolved, 3) if resolved else None,
        "exact": exact,
        "precision": round(exact / resolved, 3) if resolved else None,
        "missing": missing[:20],
        "wrong": wrong[:20],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repo", type=Path, help="project directory to analyse")
    parser.add_argument("--truth", type=Path, help="JSON ground truth of call sites")
    parser.add_argument("--only", help="regex: analyse only files whose path matches")
    parser.add_argument("--dump", type=Path, help="write every call site here")
    parser.add_argument("--json", action="store_true", help="print JSON only")
    arguments = parser.parse_args()

    files = source_files(arguments.repo)
    if arguments.only:
        pattern = re.compile(arguments.only)
        files = [name for name in files if pattern.search(name)]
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
        report.update(score_truth(sites, truth))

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
            print("эталон: %d мест, найдено %d, precision %.3f (все цели совпали), "
                  "покрытие эталонной функции %.3f"
                  % (report["truth_sites"], report["resolved"],
                     report["precision"] or 0.0, report["containment"] or 0.0))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
