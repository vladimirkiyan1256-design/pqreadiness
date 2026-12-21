# Архитектурный контракт (мастер-ТЗ §2)

Документ фиксирует, как 16 логических компонентов §2.1 ложатся на
существующий код, и правила §2.2–§2.3. Состояние кода актуализировано
2026-12-20 по `feat/detector-backlog` (92 тест-файла, 1705 тестов).

Правило по §2.1 выполнено: компоненты — логические роли существующих
модулей, а не 16 новых пакетов; параллельных реализаций нет.

## 2.1. Компоненты → код

| # | Компонент ТЗ | Где живёт | Статус |
| --- | --- | --- | --- |
| 1 | Repository Intake | `cli.py`, `scope.py`, `excludes.py`, `git.py`, `manifests.py`, `policy.py` | есть |
| 2 | Source Discovery | `detect/source.py`, `detect/binary.py`, `detect/config.py`, `external.py`, `cloud.py` | есть |
| 3 | Language Analysis | `detect/python_ast.py`, `detect/ast_frontends.py`, `detect/reach_lite.py`, `detect/lexer.py`, `detect/ctypes.py` | есть, глубина по языкам различается |
| 4 | Cryptographic Asset Discovery | `registry.py` (102 алгоритма, 55 bug-классов `BUG_KEYS`, 5 протоколов), `models.py` | есть |
| 5 | Rule-Based Detection | `detect/patterns.py`, `rulepack.py`, `detect/misuse.py` | есть |
| 6 | Semantic Analysis Engine | `detect/reach.py` (C), `detect/python_ast.py`, `detect/semantic.py`, `detect/py_callgraph.py`, `detect/py_taint.py`, `detect/py_state.py` | частично: полный межпроцедурный анализ — Python |
| 7 | Interprocedural Data-Flow Engine | `xmodule/flow.py` (каналы параметров/локалей/полей, return-value, path-sensitive перезапись) | есть для поддерживаемых каналов; за пределами Python — эвристика |
| 8 | Protocol and Crypto Misuse | `detect/misuse.py`, `detect/tls.py`, `detect/der.py` | есть |
| 9 | LLM Discovery Engine | `llm/discovery.py`, `llm/context.py`, `llm/hypothesis.py`, `llm/pipeline.py`, `llm/client.py` | есть (Stage 3); сеть только с явным согласием |
| 10 | Vulnerability Verification Engine | `verify.py`, `harness.py`, `verification/engine.py`, `verification/methods.py`, `verification/evidence.py`, `verification/dossier.py`, `xmodule/integration.py`, `xmodule/properties.py` | есть; статус `confirmed` — только из движка; property-пробы сообщают типизированные наблюдения (`pqreadiness-probe/2`), вердикт и исход выводит движок (`verification/evidence.py`), самозаявленные поля пробы игнорируются |
| 11 | Cross-Module Analysis & Integration Testing | `xmodule/graph.py`, `flow.py`, `sequence.py`, `integration.py`, `attack_paths.py`, `fuzzing.py`, `properties.py`, `modes.py`, `runners.py`, `languages.py` | есть; раннеры Python/Go/Java/JS/TS/Kotlin/Rust/C/C++/C# через bwrap-harness, остальные `unsupported`; property-проверки помечены `assessment` (§2.6) |
| 12 | Crypto Research Intelligence | `research/sources.py`, `extract.py`, `candidates.py`, `conflicts.py`, `gate.py`, `connectors.py`, `corpus.py` (верхний уровень), `data/crypto-corpus/` (1272 документа `corpus-v2`) | частично: ingestion подготовленных документов, human gate и коннекторы с привязкой DNS/сертификата (`connectors.py`: `NetworkTransport` в production, `MockTransport` только в тестах) есть; автоматического поиска и пассивного сетевого обхода нет, сеть только через явный транспорт/согласие, ручное ревью rule pack обязательно |
| 13 | Finding Correlation & Deduplication | `canonical.py`, `changes.py`, `backfill.py`, `correlation.py` (§9, `pqreadiness-correlation/1`) | есть: канонизация крипто-активов и стабильные ID; корреляции строятся только по доказанным связям (`attack_paths`/links, data-flow, call graph, sequence), эвристические совпадения остаются `related`, а не гипотезами; дубликаты гипотез подавляются с записью; подключено в `scan --deep` и `analysis-correlation.json` |
| 14 | Risk and Exploitability Assessment | `score.py`, `context.py`, `profiles.py`, `finding.py` (exploitability), `risk.py` (§10, `crypto-defect-risk/1`) | есть для PQ/risk/bounty-шкал и per-class `risk.py`: рубрики по классам дефектов, `confirmed` только по статусу Verification Engine, каждый фактор с входом и баллами; отдельной метрики Exposure нет (`remote_exposure` — фактор предпосылок внутри рубрики) |
| 15 | Reporting and Export | `report.py` (MD/HTML/PDF), `reporting.py` (карточки и разделы), `pdf/document.py`, `sarif.py`, `cbom.py`, `vex.py`, `snapshot.py` | есть, 8 форматов в `pqreadiness-out/`; `--deep`/`--verify` дополнительно пишут `analysis-*.json` |
| 16 | Regression & Benchmark Infrastructure | golden-корпус `tests/corpus/`, 92 тест-файла, `scripts/check_reports.py` в CI, `scripts/bench_*.py`, `benchmarks/dataset.json` + `scripts/run_benchmark.py` → `benchmarks/report.json`/`report.md` (включая TP/FP-матрицу «язык × библиотека» по golden-корпусу и `tests/corpus/benchmark`, число случаев и исключённые пробелы покрытия) | есть |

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
* **verification_status** — подтверждённость (`verification/engine.py` и
  `verify.py`): жизненный цикл `candidate` → `under-analysis` / `probable` /
  `confirmed` / `rejected`, плюс `needs-manual-review` и `not-verified` для
  утверждений без проверяемых свидетельств; `confirmed` присваивается только
  движком верификации по изолированному запуску harness или его собственному
  инварианту, а не по полю `status` в записи или мнению LLM; низкая
  уверенность статус не повышает;
* **exposure** — доступность поверхности; **отдельное понятие пока не
  введено** (в `risk.py` есть только фактор предпосылок `remote_exposure`).

PQ-readiness и Risk Today живут в `score.py`/`context.py` и не зависят от
bounty-находок; bounty-ось считается отдельной шкалой профиля
(`profiles.py`, `tests/test_bounty_profile.py`).

Модель оценки подтверждённых криптографических дефектов реализована
отдельно в `risk.py` (per-class рубрики, полоса и баллы внутри класса) и не
смешивается с PQ/risk-грейдом `score.py`.

## 2.4. Паспорт ревизии и `source_commit()`

Ревизия, которую описывает отчёт, берётся из `git.source_commit()`:

* манифест скана (`cli._manifest_target` → `scan.json.manifest.project_commit`,
  SARIF, CBOM);
* паспорт отчёта (`report._project_commit`: первые 12 символов и дата в
  `report.md`/`report.html`/PDF).

`source_commit()` возвращает последний коммит, который менял что-либо, кроме
отчётных артефактов: исключены `pqreadiness-out/`, `benchmarks/report.json`
и `benchmarks/report.md`. Коммит, который только пересобирает эти артефакты,
не меняет описываемую ревизию, поэтому паспорт остаётся на исходном
коммите; изменение кода, правил, тестов, датасета, документации или
`benchmarks/dataset.json` сдвигает `source_commit()`. `head_commit()` —
фактический HEAD — для паспорта не используется. Покрыто
`tests/test_git.py::test_head_and_history_report` и тестом манифеста в
`tests/test_phase10_reporting.py`.

`scripts/check_reports.py` сверяет закоммиченные 8 артефактов с генератором,
включая `project_commit`: полный SHA в `scan.json`/SARIF/CBOM и 12-символьная
форма в отчётах приводятся к одному виду и сравниваются между форматами и с
`source_commit()`, поэтому устаревший паспорт ловится
(`tests/test_check_reports.py::test_stale_commit_in_committed_json_is_reported`,
`test_commit_sha_is_cross_checked_between_formats`,
`test_full_and_short_commit_are_the_same_snapshot`).

## 2.5. Benchmark и семантика `coverage`

Постоянный benchmark (§14.3): `scripts/run_benchmark.py` читает
`benchmarks/dataset.json` (`schema: pqreadiness-benchmark-dataset/1`:
`static_targets` с эталонными id находок и `llm_eval`) и строит отчёт
`benchmark.evaluate()` + `benchmark.evaluate_llm()`; `--write` обновляет
`benchmarks/report.json`/`report.md`, без флага markdown печатается в stdout.
Публикация без `dataset` и `methodology` запрещена
(`benchmark.require_publication_context`).

Версия набора и версия сканера разделены: собственный ярлык датасета лежит в
`dataset_version`, а `rule_pack_version` отчёта всегда берётся из
`pqreadiness.rulepack.RULE_PACK_VERSION` (текущее значение `2026.12.1`).
Если в датасете указан `rule_pack_version`, не совпадающий с версией сканера,
генерация завершается `ValueError` и отчёты не перезаписываются.

Структура отчёта (`pqreadiness-benchmark/1`):

* `counts` — `tp`/`fp`/`fn`/`tn` по помеченным случаям;
* `cases`/`evaluated_cases`/`excluded_cases` — всего случаев, учтено в метриках,
  исключено как неподдерживаемые комбинации (не считаются `TN`);
* `unsupported` — список исключённых пробелов покрытия (`file`, `language`,
  `library`, `expected`, `reason`), в markdown — раздел «Detector coverage gaps
  (excluded from metrics)»;
* `limitations` — ограничения датасета, выводятся строкой в markdown;
* `metrics` — `precision = tp/(tp+fp)`, `recall = tp/(tp+fn)`,
  `f1 = 2tp/(2tp+fp+fn)`, `coverage`, `verification_rate`, `avg_time_s`;
* `matrix` — ячейки «язык × библиотека» с `cases`, `counts`, precision/recall;
  в markdown — таблица с колонкой `Cases`;
* `by_detector` — те же счётчики, precision/recall и `avg_time_s` по
  детекторам (`static`, `llm`, …);
* `llm` — отдельный блок (`scope: llm-eval-hypotheses`): доля валидных
  гипотез, точность свидетельств, неподтверждённые утверждения, успех
  верификации, средние токены на случай, стоимость на случай, задержка.
  Статические и LLM-метрики не смешиваются;
* в отчёте скрипта `metrics_scope: static-detector` для статического блока.

Семантика `metrics.coverage` (важно при чтении отчёта):
`coverage = detected / evaluated_cases`, где `detected` — число случаев, в
которых детектор что-то пометил, то есть `TP + FP`; знаменатель включает
оцениваемые случаи, в том числе чистые (`TN`) и пропущенные (`FN`), но не
исключённые неподдерживаемые (`excluded_cases`). Поэтому `coverage` — это
доля случаев с срабатыванием, а не полнота обнаружения: при наличии чистых
случаев она не может достичь 1 (на текущем датасете 27 из 39 = 0.6923 при
precision = recall = f1 = 1, 12 `TN` и 1 исключённом пробеле покрытия —
`python/cryptography_weak.py`). Датасет включает golden-корпус, безопасную
фикстуру и `cross-ecosystem-corpus` (`tests/corpus/benchmark`) с парами
weak/safe для Python (hashlib, cryptography, pycryptodome), Java JCA, C/C++
(OpenSSL, mbedTLS), JavaScript/TypeScript (node), Go и Rust. Полноту по размеченным
позитивам даёт `recall`. Имя `coverage` сохранено для совместимости схемы;
более точное имя `case_detection_rate` рассматривалось и не вводилось, чтобы
не ломать поле отчёта. Формула закреплена тестом
`tests/test_phase10_reporting.py::test_benchmark_metrics_and_zero_denominators`
(`coverage == 0.5` при `tp=fp=fn=tn=1`).

CLI скрипта (`main`, `--write`, `--dataset`, ошибки входного файла) покрыт
тестами в `tests/test_benchmark_dataset.py`.

## 2.6. Достоверность property-проверок (§8.6)

Каждый результат `xmodule/properties.py` и общий ответ содержат блок
`assessment`:

* `input_completeness`: `partial` (в объекте — `complete: False`) —
  синтезированы только аргументы из сигнатуры, входы программы не покрыты;
* `scenario_quality`: `name-heuristic` — сценарий выбран по имени/сигнатуре
  функции;
* `proof`: `false` — ни один статус не является доказательством свойства;
* `limitations` / `result_limitations` — ограничения; `interpretation` у
  каждого результата объясняет, что означает его статус (в том числе
  `rejected` — не доказательство отсутствия дефекта).

Покрыто `tests/test_stage5_xmodule.py` (`test_property_assessment_*`).
