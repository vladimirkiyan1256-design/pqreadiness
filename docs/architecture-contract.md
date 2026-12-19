# Архитектурный контракт (мастер-ТЗ §2)

Документ фиксирует, как 16 логических компонентов §2.1 ложатся на
существующий код, и правила §2.2–§2.3. Состояние кода — baseline
`45459215a08438380ffdebb6ae12640e24530e96` (`integration/proof-merge-v4`
после merge PR #42).

Правило по §2.1 выполнено: компоненты — логические роли существующих
модулей, а не 16 новых пакетов; параллельных реализаций нет.

## 2.1. Компоненты → код

| # | Компонент ТЗ | Где живёт | Статус |
| --- | --- | --- | --- |
| 1 | Repository Intake | `cli.py`, `scope.py`, `excludes.py`, `git.py`, `manifests.py`, `policy.py` | есть |
| 2 | Source Discovery | `detect/source.py`, `detect/binary.py`, `detect/config.py`, `external.py`, `cloud.py` | есть |
| 3 | Language Analysis | `detect/python_ast.py`, `detect/ast_frontends.py`, `detect/reach_lite.py`, `detect/lexer.py`, `detect/ctypes.py` | есть, глубина по языкам различается |
| 4 | Cryptographic Asset Discovery | `registry.py` (83 алгоритма, 36 bug-классов `BUG_KEYS`, 5 протоколов), `models.py` | есть |
| 5 | Rule-Based Detection | `detect/patterns.py`, `rulepack.py`, `detect/misuse.py` | есть |
| 6 | Semantic Analysis Engine | `detect/reach.py` (C), `detect/python_ast.py`, `detect/semantic.py`, `detect/py_callgraph.py`, `detect/py_taint.py`, `detect/py_state.py` | частично: полный межпроцедурный анализ — Python |
| 7 | Interprocedural Data-Flow Engine | `xmodule/flow.py` (каналы параметров/локалей/полей, return-value, path-sensitive перезапись) | есть для поддерживаемых каналов; за пределами Python — эвристика |
| 8 | Protocol and Crypto Misuse | `detect/misuse.py`, `detect/tls.py`, `detect/der.py` | есть |
| 9 | LLM Discovery Engine | `llm/discovery.py`, `llm/context.py`, `llm/hypothesis.py`, `llm/pipeline.py`, `llm/client.py` | есть (Stage 3); сеть только с явным согласием |
| 10 | Vulnerability Verification Engine | `verify.py`, `harness.py`, `verification/engine.py`, `verification/methods.py`, `verification/dossier.py`, `xmodule/integration.py` | есть; статус `confirmed` — только из движка |
| 11 | Cross-Module Analysis & Integration Testing | `xmodule/graph.py`, `flow.py`, `sequence.py`, `integration.py`, `attack_paths.py`, `fuzzing.py`, `properties.py`, `modes.py`, `runners.py`, `languages.py` | есть; раннеры Python/Go/Java/JS/Rust/C/C++/C# через bwrap-harness, Kotlin/TS и остальные `unsupported` |
| 12 | Crypto Research Intelligence | `research/sources.py`, `extract.py`, `candidates.py`, `gate.py`, `corpus.py`, `data/crypto-corpus/` (1272 документа `corpus-v2`) | частично: ingestion подготовленных документов и human gate есть; живых коннекторов нет |
| 13 | Finding Correlation & Deduplication | `canonical.py`, `changes.py`, `backfill.py` | частично: канонизация крипто-активов и стабильные ID; корреляции независимых находок (§10) нет |
| 14 | Risk and Exploitability Assessment | `score.py`, `context.py`, `profiles.py`, `finding.py` (exploitability) | есть для PQ/risk/bounty-шкал; Exposure не введена |
| 15 | Reporting and Export | `report.py` (MD/HTML), `pdf/document.py`, `sarif.py`, `cbom.py`, `vex.py`, `snapshot.py` | есть, 8 форматов |
| 16 | Regression & Benchmark Infrastructure | golden-корпус `tests/corpus/`, 76 тест-файлов (1209 тестов на baseline), `scripts/check_reports.py` в CI, `scripts/bench_*.py` | есть |

## 2.2. Единая модель находки

Реализована в `pqreadiness/finding.py`: контракт `Finding` (27 полей,
включая `reachability`, `data_flow_status`, `analysis_completeness`) и
адаптеры CryptoAsset, dependency, xmodule, verification, LLM-гипотез; вложена
в каждый крипто-актив в `scan.json`. Покрыта `tests/test_finding_model.py`.

Неизвестное остаётся явным (`unknown` / `not_analyzed`), а не выдуманным.
`data_flow` заполняет §7.3, `tests` — §7.5, `verification_status` —
`verification/engine.py`. Поля `attack_preconditions`, `references`,
`validation` структурно есть и заполняются там, где есть источник (research
цитаты/verification), иначе остаются пустыми.

Совместимость: вторая модель не создавалась; SARIF/CBOM/VEX строятся из тех
же данных (`sarif.py`, `cbom.py`, `vex.py`).

## 2.3. Разделение оценок

Пять понятий не смешиваются ни в одном отчёте:

* **severity** — тяжесть дефекта по правилу (реестр);
* **confidence** — уверенность детекции (только от анализатора, `finding.py`);
* **exploitability** — reachability + taint, не результат верификации;
* **verification_status** — подтверждённость (`verification/engine.py`:
  `confirmed` / `refuted` / `unknown`; низкая уверенность не повышает статус);
* **exposure** — доступность поверхности; **понятие пока не введено**,
  относится к Phase 6 (§11).

PQ-readiness и Risk Today живут в `score.py`/`context.py` и не зависят от
bounty-находок; bounty-ось считается отдельной шкалой профиля
(`profiles.py`, `tests/test_bounty_profile.py`).

Отдельная модель оценки подтверждённых криптографических дефектов не
реализована и не дублируется существующими шкалами — её место Phase 6
(Correlation and Risk).
