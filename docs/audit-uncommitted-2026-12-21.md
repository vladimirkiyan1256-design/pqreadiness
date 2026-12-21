# Audit of uncommitted probe-evidence changes (2026-12-21)

Audit of the working tree on `feat/detector-backlog` at
`060f6a051ca7aa4bddd357ad5c8b82edbea302e9` after the trust-boundary fix.
Nothing was committed, pushed or dispatched; remote branches were not changed.

## 1. Uncommitted state

Modified:

- `pqreadiness/harness.py`
- `pqreadiness/verification/engine.py`
- `pqreadiness/verification/evidence.py`
- `pqreadiness/xmodule/fuzzing.py`
- `pqreadiness/xmodule/integration.py`
- `pqreadiness/xmodule/languages.py`
- `pqreadiness/xmodule/properties.py`
- `tests/test_integration_smoke.py`
- `tests/test_phase7_verification.py`
- `tests/test_phase9_correlation_risk.py`
- `tests/test_phase11_final_integration.py`
- `tests/test_stage4_verification.py`
- `pqreadiness-out/{cbom,report,scan,snapshot,vex}.json`, `report.html`, `report.md`, `report.pdf`
- `.mlai/CONVENTIONS.md` (pre-existing user edit, not touched)

Untracked: `docs/audit-uncommitted-2026-12-21.md` (this note) and
`docs/master-technical-specification.md` (pre-existing user file, not touched).

## 2. Trust boundary (protocol /3)

- Trusted markers are no longer public helpers. `generated_source`,
  `generated_program` and their public marker API were removed from
  `pqreadiness/verification/evidence.py`; markers are minted only by allowlisted
  generators (`_TRUSTED_GENERATORS`) with a closure-held key and a MAC over
  origin and content digest.
- Each generator is registered once by its decorator at module import time
  (`_register_builder`); minting checks that the exact registered callable is
  still the module-bound generator, so spoofing `__module__`/`__qualname__` or
  replacing a module attribute cannot mint trusted text. Pinned by
  `test_no_public_api_mints_trusted_generated_markers`,
  `test_spoofed_module_and_qualname_cannot_mint_trusted_markers`,
  `test_generator_identity_is_bound_at_decoration` and
  `test_origin_marker_is_bound_to_content_and_generator`.
- `harness.py` signs and verifies `generated_origin` together with the run
  provenance; program provenance binds files, commands and environment. Engine
  code only normalizes trusted generated descriptors
  (`pqreadiness/verification/engine.py`).
- Observations from caller-supplied probes (JSON/CLI/plain Python strings) are
  downgraded (`observations_trusted: False`); such probes can no longer confirm
  or reject a defect and produce `needs-manual-review`/`inconclusive`.
- Threat-model limit: the MAC lives inside one Python process and is not a
  defence against arbitrary in-process code with access to that process's
  memory. Only caller-supplied probe/evidence input is untrusted, not
  in-process Python code itself.

## 3. Changed existing assertions vs original contract

- `tests/test_phase7_verification.py`: assertions that read the probe-declared
  `outcome` now check the engine-assessed `probe_assessment`/`verdict`
  (protocol v2 makes the run's own outcome non-authoritative); negative checks
  for forged/outside observations were added. Language-probe tests that used a
  public generated wrapper now use the real engine generator or assert refusal.
- `tests/test_stage4_verification.py`: caller-supplied JSON probe tests that
  previously expected `confirmed`/`rejected` now expect the untrusted outcome
  (`needs-manual-review`); the CLI JSON-probe check expects zero confirmed.
  The genuine generated-probe path remains covered.
- `tests/test_phase11_final_integration.py`: `outcome` assertions moved to the
  assessed verdict while the confirmed-count assertion for the engine-generated
  path was preserved.
- `tests/test_integration_smoke.py`: the old expectation
  `{"confirmed": 1, "needs-manual-review": 2, "rejected": 1}` depended on a
  caller JSON probe confirming H-1; it now asserts all four hypotheses as
  `needs-manual-review` and no promoted findings. Other invariants
  (`test-assisted` mode, `scan.json` unchanged) are kept.
- `tests/test_phase9_correlation_risk.py`: the `derived` assertion was kept;
  added `observations_trusted is False`, `inconclusive` outside outcome and an
  explicit assessed verdict check. Caller-supplied outside scripts no longer
  confirm; the trusted path uses an engine-generated probe.

None of these changes relax assertions to obtain a green run: they replace
expectations that relied on the forged/untrusted path with the stated contract.

## 4. Scenario verification

- Group A (untrusted/forged probes do not confirm or reject): covered by the
  spoof/identity tests above, the phase 9 outside-outcome checks, the phase 7
  forged-provenance tests and the stage4/CLI JSON-probe expectations.
- Group B (engine-generated probes still drive real detection): generators in
  `properties.py`, `integration.py`, `fuzzing.py` and `languages.py` are
  registered and mint protocol `/3` evidence; non-sandbox marker/origin tests
  and generated-program/assessment tests pass. Dynamic sandbox-gated tests that
  execute real probes could not run locally because `bwrap` is unavailable.

## 5. Checks run on the final tree

- `scripts/check_reports.py`: exit 0, `8 файлов, 41 находок` (reports match
  the generator after `--write`).
- Affected test files with Kotlin/TypeScript on PATH:
  `315 passed, 49 skipped`.
- Full suite with Kotlin 2.0.21 and TypeScript 5.9.3 on PATH:
  `1 failed, 1675 passed, 54 skipped` in 164.79 s.
  - Failure is pre-existing `tests/test_benchmark_dataset.py:48`
    (benchmark metrics assertion; already failing before this change).
  - Skips: 51 `bubblewrap` sandbox unavailable, 3 C# toolchain unavailable.
- `python -m compileall -q pqreadiness tests scripts`: OK.
- Visual checks: `pqreadiness-out/report.html` rendered in the browser at
  390 px and 1280 px without page errors; `report.pdf` (11 pages) pages 1, 2,
  6, 10, 11 rendered to PNG and inspected clean, with updated line references
  (`languages.py` 513/626/655).
- Toolchains: Go, Java, Rust, gcc/g++, Node present; Kotlin/TypeScript unpacked
  under `/tmp/toolchains`; `bwrap`, .NET/Mono/C# and `ruff` are absent (no
  `sudo` in this container, so they could not be installed).

## 6. Open items

- Sandbox-gated dynamic tests (51 skips) were not executed locally; they need
  CI or a host with `bwrap`. C#/.NET tests (3 skips) need that toolchain.
- `tests/test_benchmark_dataset.py` pre-existing failure remains untouched.
- `ruff` is not installed, so no lint pass was run.
