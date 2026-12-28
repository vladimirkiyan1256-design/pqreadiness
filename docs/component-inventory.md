# Инвентаризация существующих компонентов (мастер-ТЗ §1.1)

Состояние подтверждено на baseline-коммите `45459215a08438380ffdebb6ae12640e24530e96`
(`integration/proof-merge-v4` после merge PR #42): полный `pytest -q` —
1209 passed, `scripts/check_reports.py` — 8 файлов / 24 находки, два
повторных скана `examples/demo-app` совпали в `scan.json`, `sarif.json`,
`report.md`, `report.html`, `snapshot.json`. При изменении сканера цифры
ниже нужно обновлять вместе с кодом.

## Компоненты и модули

* **CLI и конфигурация** — `cli.py` (`scan`, `baseline`, `serve`, `history`,
  `graph`, `xmodule`, `research`, `verify`, `agent`, `memory`, `recall`,
  `dataset`), `.pqreadiness.yaml`, `policy.py`, `waivers.py`, `profiles.py`.
* **Область скана и вход** — `scope.py`, `excludes.py`, `git.py`,
  `manifests.py`, `collect.py`, `external.py`, `cloud.py`, `cloud_live.py`.
* **Детекторы** — `registry.py` (83 алгоритма, 36 bug-классов `BUG_KEYS`,
  5 протоколов), `detect/patterns.py`, `detect/misuse.py`, `detect/source.py`,
  `detect/binary.py`, `detect/config.py`, `detect/ctypes.py`, `detect/der.py`,
  `detect/tls.py`, `detect/lexer.py`.
* **Языковые фронтенды и достижимость** — `detect/python_ast.py`,
  `detect/ast_frontends.py`, `detect/reach.py` (C), `detect/reach_lite.py`
  (12 расширений: Go, Rust, JVM, JS/TS, C#, Python).
* **Семантический анализ (§5)** — `detect/semantic.py`,
  `detect/py_callgraph.py`, `detect/py_taint.py`, `detect/py_state.py`.
  Межпроцедурный call graph и taint — только Python; для остальных языков
  работает `reach_lite` и текстовые правила.
* **Единая модель находки** — `finding.py` (`FIELDS` — 27 полей, `Location`,
  `DataFlow`, адаптеры CryptoAsset/dependency/xmodule/verification/LLM),
  `models.py`, `canonical.py` (`pqreadiness-scan/1`).
* **Межмодульный анализ (§7.2–§7.10 старого ТЗ / §8 нового)** —
  `xmodule/graph.py`, `flow.py`, `sequence.py`, `integration.py`,
  `attack_paths.py`, `fuzzing.py`, `properties.py`, `modes.py`, `runners.py`.
* **LLM Discovery** — `llm/client.py`, `llm/context.py`, `llm/discovery.py`,
  `llm/hypothesis.py`, `llm/pipeline.py`, `llm/explain.py`. Гипотеза
  проходит строгую проверку, факты внешнего мира — через `research/`.
* **Верификация** — `verify.py`, `harness.py`, `verification/engine.py`,
  `verification/methods.py`, `verification/dossier.py`.
* **Research Intelligence** — `research/sources.py` (provenance, checksum,
  trust), `research/extract.py` (цитата с `source_id`), `research/candidates.py`,
  `research/gate.py` (human review gate), `corpus.py`,
  `data/crypto-corpus/` (срез `corpus-v2`: 1272 документа, 46.7 млн символов;
  старый `corpus.jsonl.gz` — 816 документов).
* **Оценки и отчётность** — `score.py`, `context.py`, `profiles.py`,
  `report.py` (MD/HTML), `pdf/document.py`, `sarif.py`, `cbom.py`, `vex.py`,
  `snapshot.py`, `changes.py`, `backfill.py`.
* **Проверки и данные** — 76 файлов `tests/test_*.py` (1209 тестов на
  baseline), golden-корпус `tests/corpus/`, схемы `tests/schemas/`,
  `scripts/check_reports.py` в CI, `scripts/bench_*.py`.

## Наблюдения

* Публичные форматы — 8 артефактов: `scan.json`, `sarif.json`, `cbom.json`,
  `vex.json`, `report.md`, `report.html`, `report.pdf`, `snapshot.json`.
* На baseline известны дефекты: CBOM `serialNumber` (uuid4) и
  `metadata.timestamp`, VEX `timestamp`, время в PDF — отчёты по байтам
  детерминированы не полностью (см. `docs/MASTER_COMPLETION_AUDIT.md`).
