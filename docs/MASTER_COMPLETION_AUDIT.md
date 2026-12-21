# MASTER_COMPLETION_AUDIT

Phase 0 мастер-ТЗ «Master Completion, Integration & Security Development
Specification» (2026-12-16).

Точка аудита Phase 0: ветка `feat/plan-v4-gaps`, HEAD `0df3d84` (это
`origin/integration/proof-merge-v4` `85007f1` + открытый PR #42).
После Phase 1: PR #42 слит в `integration/proof-merge-v4` (merge-коммит
`45459215a08438380ffdebb6ae12640e24530e96`), и baseline переснят на этом
HEAD.

Методика: чтение кода и документов, список PR через GitHub API, проверка
ancestry через `git merge-base --is-ancestor`, полный прогон тестов, два
повторных скана `examples/demo-app` со сравнением байтов отчётов, разбор
`pqreadiness-out/*`. Ниже везде указано, что проверено запуском, а что —
только чтением кода.

## 0. Phase 1 — Integration Baseline (выполнено)

* **PR #42** слит в `integration/proof-merge-v4`; merge-коммит
  `45459215a08438380ffdebb6ae12640e24530e96`.
* **Baseline на `4545921`** (полный прогон, заново):
  * `pytest -q` — **1209 passed** (132.32 s).
  * `scripts/check_reports.py` — «отчёты соответствуют генератору: 8 файлов,
    24 находок».
  * Два скана `examples/demo-app --pdf` подряд: `scan.json`, `sarif.json`,
    `report.md`, `report.html`, `snapshot.json` байт-в-байт идентичны;
    `cbom.json` различается только `serialNumber` (uuid4) и
    `metadata.timestamp`; `vex.json` — только `timestamp`.
  * PDF: 5 страниц, визуально просмотрен (рендер pymupdf) — обрезков,
    наложений и ошибок нет; текст двух запусков совпал, потому что оба
    попали в одну минуту (в футере/шапке есть время запуска, поэтому
    побайтовая воспроизводимость PDF между минутами не гарантирована).
  * Метаданные: `manifest.project_commit = 45459215a084...` совпадает с
    фактическим HEAD во всех форматах; `rule_pack 2026.12.1`, hash
    `6606ba1b...`, `config_hash 4a1741...` совпадают в `scan.json` и
    паспорте отчёта; `report.md`/`report.html` показывают до 3 совпадений
    на пакет при полном списке 16 в `scan.json`/`sarif.json` (лимит вывода,
    не расхождение данных).
  * CVE/package/evidence: все 16 записей зависимостей и 4 находки по коду
    присутствуют в `scan.json` и `sarif.json` (20 результатов SARIF = 16
    dependency + 4 finding); `report.md` и `report.html` показывают по 3
    первых совпадения на пакет (7 из 16) с общим счётчиком («Совпадений по
    версии: 11/4/1»), лишних записей нет.
* **PR #43**: обновлён с учётом Phase 1 и миграции #15–#17, затем слит в
  `integration/proof-merge-v4`.
* **Устаревшие PR**: #13 и #18–#35 закрыты как superseded (их head —
  предок интеграционной ветки); #15–#17 перенесены в актуальные
  `docs/component-inventory.md`, `docs/architecture-contract.md`,
  `docs/detector-coverage.md` и тест `batch-verification`, после чего закрыты.
* **Осталось из Phase 1**: единый integration smoke-скрипт/тест, прогоняющий
  `scan` + semantic + xmodule + llm (без сети) + verify + research + все
  отчёты и сверяющий commit во всех форматах, пока не добавлен — это
  следующий шаг перед Phase 2.

## 1. Базовая проверка

- `pytest -q` на `0df3d84`: **1209 passed** (130.76 s). Это единственный
  прогнанный полный набор; профильные тесты из истории не заменяют его.
- `docs/language-tiers.md` и `docs/ast-frontends.md` генерируются из кода и
  защищены тестами `tests/test_language_tiers.py`,
  `tests/test_ast_frontends.py` — расходятся только при правке кода без
  перегенерации.
- В рабочем дереве пользователя на `feat/plan-v4-gaps` есть незакоммиченные
  файлы (не трогались): изменённый `.mlai/CONVENTIONS.md` и неотслеживаемый
  `docs/master-technical-specification.md` (старая версия ТЗ, не эта).

## 2. Фактическая архитектура

Единая точка входа — `pqreadiness/cli.py` (`main`, команды `scan`, `baseline`,
`serve`, `history`, `graph`, `xmodule`, `research`, `verify`, `agent`, `memory`,
`recall`, `dataset`).

Поток `scan`:

1. `cli.main` → `run_scan()` (`cli.py:41`) → сбор `CryptoAsset` детекторами
   (`detect/patterns.py`, `detect/misuse.py`, `detect/binary.py`,
   `detect/config.py`, `detect/ctypes.py`, `detect/der.py`, `deps.py`,
   `cloud.py`) с достижимостью `detect/reach.py` (C) и
   `detect/reach_lite.py` (остальные языки).
2. Семантический проход `detect/semantic.py` (по умолчанию включён): AST-
   фронтенды, Python call graph (`py_callgraph.py`), taint (`py_taint.py`),
   state (`py_state.py`).
3. `run_scan` возвращает `ScanResult`; сериализация идёт через
   `finding.py` (единый контракт `Finding`) и `canonical.py`
   (`SCAN_SCHEMA = "pqreadiness-scan/1"`).
4. `cli.write_outputs` пишет `scan.json` (из canonical), `sarif.json`,
   `cbom.json`, `vex.json`, `report.md`, `report.html`, `report.pdf`,
   `snapshot.json`. Все форматы строятся из одного `ScanResult`/canonical,
   кроме CBOM/VEX, которые добавляют собственные метаданные.
5. `llm` (`llm/pipeline.py`, `client.py`, `hypothesis.py`), `xmodule/*`,
   `verification/*`, `research/*` вызываются отдельными подкомандами или
   флагами `scan --llm`, `scan --integration-tests`; в обычный `scan` они не
   входят. `verification/engine.py` — единственное место повышения гипотезы
   до `confirmed`; LLM-гипотезы лежат отдельно (`hypotheses.json`).

## 3. Инвентаризация PR

Всего PR 43. Merged: #1–#12, #14 (основная ветка `main`), #36–#43
(`integration/proof-merge-v4`). Закрыты как superseded после Phase 1: #13,
#15–#35. Открытых PR нет.

| PR | Состояние | В integration? | Замечание |
|---|---|---|---|
| #1–#12, #14 | merged в `main` | да (предок) | базовые исправления и детекторы |
| #13, #18–#35 | closed (superseded) | **да**, head является предком `integration` | закрыты после merge #42 со ссылкой на integration |
| #15–#17 | closed (superseded) | нет кода | актуальное содержимое перенесено в `docs/component-inventory.md`, `docs/architecture-contract.md`, `docs/detector-coverage.md` и тест `batch-verification`; старые PR закрыты |
| #36–#41 | merged | — | Stage 1–6, влиты в `integration/proof-merge-v4` |
| #42 | merged | да | `feat/plan-v4-gaps` (`0df3d84`), merge-коммит `4545921`; baseline переснят на нём |
| #43 | merged | да | этот аудит + обновление PR-таблицы и baseline |

Вывод: дублировать код PR #18–#35 и Stages 1–6 нельзя; история PR приведена
в соответствие с содержимым integration.

## 4. Соответствие мастер-ТЗ по разделам

Таблица актуализирована по состоянию `integration/proof-merge-v4` на
`86982525a4049fa7ae02e9f6d053912463d4bc41` (после слияния Phase 11,
PR #54). Снимок Phase 0 и хронология PR остаются в §0–§3 и §7–§14.

| Раздел ТЗ | Статус | Что есть | Чего нет / риски |
|---|---|---|---|
| §4 Bounty Engine V2 | Частично | 102 записи в `registry.ALGORITHMS`; классы A–J покрыты правилами (`aead-nonce-reuse`, `bls-*`, `hash-domain-separation`, `fs-*`, `hkdf-missing-info`, `jwt-*`, `constant-time-compare`, `secret-logged`, `secret-in-exception`, `sigverify-*`, `rsa-no-padding`, `rsa-pkcs1-encrypt` и др.). Бэклог 15 классов P0–P2 из `docs/detector-backlog.md` реализован в `pqreadiness/detect/backlog.py` (`padding-oracle`, `cbc-without-mac`, `rsa-key-too-small`, `rsa-public-exponent`, `rsa-keygen-weak-random`, `ec-custom-curve`, `ec-unchecked-point`, `small-subgroup`, `tls-min-version-weak`, `transcript-without-domain-label`, `key-reuse-across-protocols`, `tls-client-auth-optional`, `secret-dependent-branch`, `unsafe-custom-crypto`, `random-seeded-from-time`) с тестами в `tests/test_detector_backlog.py` | «e != 65537» само по себе уязвимостью не считается и помечено medium. Эвристические правила (transcript label, custom crypto, secret branch) дают ручную проверку. Нет постоянной матрицы TP/FP по библиотекам и языкам |
| §5 Semantic Analysis | Частично | Python: `detect/py_callgraph.py`, `py_taint.py`, `py_state.py`, `library_models.py`, AST-фронтенды (`detect/ast_frontends.py`); C: `reach.py`; прочие языки: `reach_lite.py` (экспортированная функция + использование параметров на строке вызова) | Межфункциональный taint/call graph вне Python отсутствует; нет моделей классов/пакетов/сервисов за пределами графа; потоки через исключения и обратные вызовы — только в задокументированных ограничениях |
| §6 Verification Engine | Частично | `verification/engine.py`, `methods.py` (каталог методов, неизвестный метод отклоняется), `dossier.py`; статус пересчитывается из записей движка, не принимается от вызывающего; `confirmed` возможен только при `execute=True` (test-assisted) через harness; статические/non-confirmed случаи покрыты тестами | Test-assisted подтверждение поддерживает строковую Python-пробу и языковую программу-пробу (`{language, files, commands, env}`); сгенерированные §8.5 тесты умеют исполняться для Go/Java/JavaScript/TypeScript/Kotlin/Rust/C/C++/C# (через `harness.run_program`; C# требует `mono` и компилятор `csc`/`mcs`/`mono-csc`, иначе `unsupported`), но автоматически в verification не запускаются; для остальных языков и неуспешных запусков — `unsupported`/`needs-manual-review` |
| §7 XModule | Частично (реализовано) | `xmodule/modes.py` (`static-only` по умолчанию, `test-assisted`, `generated-tests`, `deep-testing`), `graph.py`, `flow.py`, `sequence.py`, `integration.py`, `fuzzing.py`, `properties.py`, `attack_paths.py`, `runners.py`, `languages.py` | Раннеры Python, Go, Java, JavaScript, TypeScript, Kotlin, Rust, C, C++ и C# исполняют сгенерированные пробы в bwrap (`harness.run_program`), `sandboxed=False` — изоляция в harness; TypeScript требует `tsc`+`node`, Kotlin — `kotlinc`+`java`; для остальных — `unsupported`/`needs-manual-review` (C# требует `mono` и компилятор `csc`/`mcs`/`mono-csc`, иначе `unsupported`); в `integration.py` каждый путь §7.3 получает запись теста; путь `unreachable`, путь без координат приёмника и тест сверх `MAX_TESTS = 25` записываются как `not-run`/`not-verified` с причиной, а не теряются |
| §8 Cross-Module Discovery & Integration Security | Частично (расширено в Phase 4) | Граф импортов/вызовов/взаимодействий, flow с evidence, узлы Protocol/Class, `confidence`/`provenance`/`evidence` на рёбрах, `modes.level_details`; типизированные материалы (public_key, password, salt, mac, token, input), `boundary=serialization`, `validation`, `flow.key_separation`; `shared-key-no-rotation`, `shared-nonce-state`, `session-not-invalidated`; attack paths с `finding_sequence`, `links`, `confidence`; §8.8 — hypotheses.json и передача в verification; §8.7 attack paths связаны с корреляцией и риском через `scan --deep` | §8.5 — изолированные динамические раннеры Go/Rust/Java/JS/TS/Kotlin/C/C++/C# реализованы через `harness.run_program` (инструментированная копия файла + драйвер в bwrap, лимиты, provenance); ограничения: только одиночный файл, аргументы — типизированные нулевые значения из сигнатуры; C# требует `mono` и один из компиляторов `csc`/`mcs`/`mono-csc` (иначе `unsupported`), TS требует `tsc`+`node`, Kotlin — `kotlinc`+`java`; в C/C++ буфер указателя хешируется только при достоверной длине (строковый литерал, константные `malloc`/`calloc`, C++ `new T[n]` = `n * sizeof(T)`, где размер типов гарантированной ширины (`char`, `char8_t`, `std::byte`, `int8_t`/`uint8_t`…`int64_t`/`uint64_t`) зафиксирован стандартом, для ABI-зависимых стандартных типов (`short`, `int`, `long`, `long long`, `float`, `double`, `long double`, `char16_t`, `char32_t`, `wchar_t`) подставляется `sizeof(T)` компилятора целевой платформы, а указатели, ссылки, шаблоны, массивы и пользовательские типы дают `inconclusive`); арифметика указателя (в инициализаторе/присваивании или через `++`/`--`/`+=`/`-=`) и неизвестный тип/длина дают `inconclusive`, а не хеш по неверному размеру; §8.6 — property-проверки (`properties.py`: serialization-roundtrip, domain-separation, transcript-consistency) исполняют реальные вызовы; выбор функций и аргументов эвристический, поэтому каждый результат и общий ответ содержат `assessment` (`input_completeness: partial`, `scenario_quality: name-heuristic`, `proof: false`, `result_limitations`, `interpretation` по статусу), а `not-reproduced` явно означает прохождение сценария, не доказательство свойства; §8.8 — маршрутизация в `integration.plan()` даёт явный статус каждому пути и каждой гипотезе (`deferred`/`unreachable`/`missing-sink` → `not-run`) |
| §9 Cryptographic Research Intelligence | Частично (реализовано в Phase 8) | `research/connectors.py` (локальные файлы и URL только через явный `Transport`, проверка DNS rebinding/редиректов/размера), `sources.py` (provenance, checksum, trust, уникальные path-based source_id, даты источника отдельно от mtime), `extract.py` (grounded quote с `source_id`), `candidates.py`, `conflicts.py`, `gate.py` (human approval, экспорт только approved), CLI `research` | Нет автоматического поиска/обновления источников и пассивного сетевого обхода: сеть только по явному транспорту; ручное ревью rule pack остаётся обязательным |
| §10 Finding Correlation Engine | Реализовано (Phase 9) | `correlation.py` (SCHEMA `pqreadiness-correlation/1`): корреляция только по доказанным связям (attack paths/links), root cause только при полной линейной уникальной последовательности ≥ 2 участников, цикл/неполная/дублирующая последовательность — `determined: False`; цикл и связи сохраняются в payload; подключено в `scan --deep`, в `analysis-correlation.json` и разделы отчёта | Корреляция ограничена связями, которые поставляет `attack_paths`; не все сценарии из §10 (weak RNG + ECDSA + nonce reuse и т.п.) имеют источники доказанных связей |
| §11 Risk / Prioritization | Реализовано (Phase 9) | `risk.py` (SCHEMA `pqreadiness-risk/1`, MODEL `crypto-defect-risk/1`): рубрики по классам дефектов, impact × likelihood × preconditions × verification, статус `confirmed`/`rejected` только из записей с валидной harness-provenance; `score.py` для PQC-готовности; оценки в `analysis-risk.json` и карточках отчёта | Веса и рубрики — модельные; калибровка на реальных bounty-данных не проводилась |
| §12 Reporting V2 и целостность | Реализовано (Phase 10–11) | `reporting.py` (SCHEMA `pqreadiness-reporting/2`): карточки уязвимостей §11.3, 14 разделов `report_sections`, статусы confirmed/probable/ai_hypothesis/recommendation; рендер карточек и всех 14 разделов в Markdown, HTML и PDF; детерминированный порядок карточек; `report.py`, `pdf/document.py`, `canonical.py`, `cbom.py`, `sarif.py`, `vex.py`; `scripts/check_reports.py` сверяет 8 артефактов с генератором | `check_reports.py` сверяет 8 артефактов с генератором, включая `project_commit` против `source_commit()`; `project_commit` приводится к одним и тем же 12 символам (полный SHA в `scan.json`/SARIF/CBOM, короткий в отчётах), поэтому устаревшая ревизия ловится (`test_stale_commit_in_committed_json_is_reported`, `test_commit_sha_is_cross_checked_between_formats`); PDF/HTML-вёрстка проверяется тестами и визуально, но без эталонных снапшотов |
| §13 CLI/config | Реализовано | `scan` с `--deep`, `--verify`, `--hypotheses`, `--research`, `--research-db`, `--llm`, `--profile`, `--fail-on`, `--fail-on-pq`, `--fail-on-new`; команды `verify`, `research`, `xmodule`, `graph`, `benchmark`, `agent`, `memory`, `dataset`, `serve`, `history`, `baseline`; конфигурация `.pqreadiness.yaml` через `policy.py` | — |
| §14 Security/Privacy | Реализовано с ограничениями | LLM: ключ из env, внешний провайдер требует явного согласия, секреты маскируются (`llm/context.py`), данные проекта untrusted, бюджет/лимиты ответа; harness требует реальный bubblewrap, plain-subprocess fallback удалён, в песочницу монтируются только минимальные read-only пути; сеть в semantic/verify по умолчанию выключена | Системная изоляция исполнения клиентского кода — через bwrap для Python-раннера, test-assisted verification и компилируемых раннеров (Go/Java/JS/TS/Kotlin/Rust/C/C++/C#, `harness.run_program`); языки без раннера не исполняются; без bwrap динамика отказывает как `unsupported` |
| §15 Testing/Benchmarks | Реализовано | 1722 теста в 92 файлах `tests/` (собираются на `feat/detector-backlog`), включая TypeScript и Kotlin раннеры (toolchains `tsc`/`node`, `kotlinc`/`java`); полный локальный прогон — 1665 passed, 57 skipped (sandbox/недоступные локально toolchain-тесты пропускаются по §1.2), полный CI-прогон зелёный; `tests/test_integration_smoke.py` — сквозной сценарий; `tests/test_phase11_final_integration.py` — один прогон Repository → Detection → Semantic → Cross-Module → LLM → Verification → Correlation → Risk → Reports на одном git-коммите с согласованностью форматов и реальным harness-подтверждением при доступном sandbox; `benchmark.py` и команда `benchmark` (публикация только с датасетом); фикстуры `tests/corpus`, `tests/schemas`; постоянный набор `benchmarks/dataset.json` (golden-корпус + безопасная фикстура + `cross-ecosystem-corpus` с парами weak/safe для Python/Java/C/C++/JS/TS/Go/Rust + LLM replay) и опубликованные `benchmarks/report.json`/`report.md`, воспроизводимые `scripts/run_benchmark.py` (тест `tests/test_benchmark_dataset.py`); precision/recall/FP, матрица TP/FP по языку и библиотеке (`matrix.<language>.<library>` с `cases` и раздел «TP/FP matrix by language and library» в `report.md`), latency по детекторам (`by_detector.*.avg_time_s`) и LLM (`avg_time_s`/`avg_latency_ms`, токены, стоимость); неподдерживаемые комбинации (например `python/cryptography_weak.py`) исключаются из TP/FP/FN/TN (`excluded_cases`, `unsupported`, раздел «Detector coverage gaps»), а не считаются `TN`; `limitations` выводятся в отчёте | LLM-блок — replay-прогон записанных ответов (измеряет путь валидации, не качество живой модели); метрики статического детектора — на синтетических фикстурах, не на реальном коде; безопасная фикстура считается `TN`, только если сканер не выдал ни одного crypto asset |
| §16 Инварианты и достоверность старых результатов | Исправлено (Phase 2, 10, 11) | Детерминизм отчётов: фиксированный timestamp, стабильный порядок карточек; `unsupported` не превращается в pass; VEX waivers приведены к фактическому поведению; `scan.json`/SARIF/VEX/CBOM/отчёты согласованы по идентификаторам и коммиту (Phase 11 test); `check_reports.py` — 8 артефактов; `project_commit` в scan/SARIF/CBOM больше не отбрасывается при нормализации, а приводится к первым 12 символам, поэтому устаревший паспорт ловится сверкой (тест `test_stale_commit_in_committed_json_is_reported`) | Отдельные проверки по BLS12-381/BN254 ограничены правилами в `registry` |
| §17 Roadmap Phase 0–11 | Все фазы выполнены | Phase 0–11 слиты: #42–#54 (`integration/proof-merge-v4`, `8698252`). Phase 11 — Final Integration Test; новых фаз сверх Phase 11 нет | Остаточные пункты вне роадмапа: §8.5 — раннеры Go/Java/JS/TS/Kotlin/Rust/C/C++/C# добавлены (C# требует `mono` и `csc`/`mcs`/`mono-csc`, TS — `tsc`+`node`, Kotlin — `kotlinc`+`java`); §8.6 достоверность property-проверок (`assessment` в каждом результате) и постоянный benchmark (`benchmarks/`, `scripts/run_benchmark.py`, матрица «язык × библиотека» с пробелами покрытия) закрыты; детекторы из `docs/detector-backlog.md` и маршрутизация §8.8 реализованы; известный пробел покрытия детектора — `cryptography.hazmat` `hashes.MD5/SHA1` в Python (исключён из метрик benchmark как `unsupported`) |

## 5. Подтверждённые дефекты (воспроизведены или установлены по коду)

1. **Недетерминизм отчётов.** Два одинаковых `scan examples/demo-app` подряд:
   `scan.json`, `sarif.json`, `report.md`, `report.html`, `snapshot.json` —
   байт-в-байт одинаковы; `cbom.json` отличается полем `serialNumber`
   (`uuid.uuid4()` в `cbom.py:140`) и `metadata.timestamp`
   (`cbom.py:143`); `vex.json` отличается `timestamp` (`vex.py:55`).
   `report.pdf` содержит время в футере (`pdf/document.py:575`,
   `datetime.now()`), т.е. PDF разных запусков тоже различаются (код
   прочитан; побайтовое сравнение PDF в этом прогоне не выполнялось).
   Нарушает §15.4.
2. **VEX.** Для `suppressed`-находок `statements_for_suppressed`
   (`vex.py`) пишет `justification = vulnerable_code_not_in_execute_path`
   для любого waiver, хотя причина — исключение из baseline, а не
   недостижимость; `vulnerability.name` — fingerprint вместо алгоритма,
   что затрудняет сопоставление с finding/алгоритмом. В `build_vex` то же
   justification ставится для всех `not_affected` без доказательства
   недостижимости.
3. **Детерминизм идентификаторов.** В CBOM `bom-ref` использует
   `uuid.uuid5` от `asset_id` — стабилен, но `serialNumber` — `uuid4()`.
4. **BLS12-381 / BN254.** В `registry.py` оба присутствуют как `pairing`,
   `score.py:187` исключает `pairing` из PQ-оценки при
   `exclude_zk_curves`. При этом правила распознавания вызовов библиотек
   для BLS12-381/BN254 в детекторах не системные (в `patterns.py` есть
   `blst`, но отдельная классификация использования BLS12-381 в
   консенсусе/registry и BN254 в prove_batches не проверяется тестами
   сканера — требуется отдельный аудит и тесты).
5. **`n_tokens`/счётчики токенов** — исправлены (PR #38), тесты
   `tests/test_misuse.py:1572–1595` покрывают `tokens`, `token_count`,
   `token_budget`, `max_tokens`, `n_tokens`, `token_limit`; `auth_token` и
   `api_key` по-прежнему флагуются.
6. **`unsupported`/неизвестные статусы** — в `verification/methods.py` и
   `xmodule/integration.py` `unsupported` ведёт к `needs-manual-review`/
   `not-verified`, не к подтверждению; покрыто stage-тестами.
7. **HTML/отчёт.** На текущем `pqreadiness-out/report.html`: вложенных
   таблиц 0, символов замены/мохибейка 0; PDF и HTML визуально проверялись
   в предыдущих задачах, в этом аудите визуальная проверка не повторялась.
   Пункты старого ТЗ про количество CVE, имена пакетов, несколько PDF и
   ссылки на evidence требуют отдельного теста на датасете — в текущем
   коммите отчёт без dataset/advisories (0 CVE), поэтому они не
   подтверждены и не опровергнуты.
8. **Счётчик в backlog.** `docs/detector-backlog.md` приведён к фактическому
   числу записей реестра (102).
9. **Docstring-номера разделов.** Модули Stage 3–6 ссылаются на номера
   старого ТЗ (§5/§7/§8), а новый мастер-ТЗ перенумеровал разделы
   (LLM §5? проверить при интеграции; research теперь §9, cross-module
   §8). Это не баг поведения, но путает при трассировке.

## 6. Языки и библиотеки

- Языковые уровни описаны в `docs/language-tiers.md` (генерируется из
  `detect/ast_frontends.py`/`reach_lite.py`): Tier 1 — Python (AST,
  call graph, taint, state, harness); Tier 2 — языки с разбором функций и
  достижимостью `reach_lite` (Go, Rust, JVM, JS/TS, C# и др.); Tier 3 —
  только текстовые правила/паттерны/библиотечный импорт.
- Библиотечное покрытие задаётся таблицами паттернов
  (`detect/patterns.py`), dependency-эвристиками (`deps.py`) и
  языковыми моделями; сводной матрицы «библиотека × правило × язык» в
  репозитории нет — её нужно построить в Phase 1/2 из реестра и паттернов.
- Межмодульный граф (`xmodule/graph.py`) поддерживает импорты Python, Go,
  Rust, JVM, C#, JS/TS, C/C++ include; flow/taint за пределами Python
  ограничен эвристиками и не является полноценным межпроцедурным анализом.

## 7. План устранения (зависимости и границы PR)

1. **Phase 1 — Integration Baseline.** **Выполнено** (см. §0): #42 влит
   (`4545921`), baseline переснят, #43 обновлён и влит, #13/#18–#35 закрыты
   как superseded, содержимое #15–#17 перенесено и закрыто. Осталось из
   Phase 1: добавить единый integration smoke-скрипт/тест, который
   прогоняет `scan` + semantic + xmodule + llm (без сети) + verify +
   research (локально) + все отчёты и сверяет commit во всех форматах.
2. **Phase 2 — Fix Reliability (§16, §12.4).** Сделать CBOM/VEX/PDF
   детерминированными: `uuid5`/детерминированный serialNumber, время из
   manifest/fixed timestamp или исключение из canonical-сравнения; исправить
   VEX justification по типу waiver/доказательству; добавить тесты
   «два запуска → одинаковые байты» для JSON/SARIF/CBOM/VEX/MD/HTML/PDF;
   проверить и закрыть BLS12-381/BN254 тестами сканера; проверить
   CVE/package/evidence/multiple PDF на dataset-фикстуре; обновить
   `docs/detector-backlog.md` (число записей).
3. **Phase 3 — Bounty Engine V2 (§4).** Расширять существующий
   `misuse.py`/`registry.py`/`patterns.py`, а не создавать второй движок:
   закрыть P0-классы backlog (padding oracle, CBC, RSA params/keygen,
   invalid point, small subgroup), затем P1/P2; на каждый класс — позитивные
   и тихие тесты, запись в реестр, пересборка отчётов. Построить
   постоянный benchmark (TP/FP/recall по классам/языкам/библиотекам).
4. **Phase 4 — Semantic Analysis (§5).** Расширять `py_callgraph`/`py_taint`/
   `py_state` и межъязыковые модели только там, где тесты доказывают
   покрытие; явно маркировать неподдерживаемые уровни (`unavailable`,
   `not_applicable`), не выдавать эвристику за доказанный путь.
5. **Phase 5 — Cross-Module & Integration Testing (§8).** Не дублировать
   `xmodule`: расширить `graph.py` (Service/Protocol, уверенность и
   provenance рёбер), `flow.py` (типы данных §8.2, key separation,
   serialization), `sequence.py` (§8.3), `integration.py`/`fuzzing.py`/
   `properties.py` (§8.4–8.6), `attack_paths.py` (§8.7) и передачу
   гипотез в `verification` (§8.8); для не-Python — изолированные раннеры
   Go/Java/JS/TS/Kotlin/Rust/C/C++/C# в `languages.py`, явный `unsupported`
   только там, где нет раннера или toolchain.
6. **Phase 6 — LLM Discovery (§5/§3).** Дорастить существующий `llm/`
   (prompt-версии, structured output, лимиты токенов/стоимости, retry,
   таймауты, трассировка промптов/вызовов, eval-набор с метриками
   accuracy/latency/cost), не заменяя его новой реализацией.
7. **Phase 7 — Verification (§6).** Расширить `verification/` и harness:
   связка generated tests/fuzzing/property с verification, реальная
   изоляция или явный отказ от исполнения, лимиты ресурсов, отсутствие
   сети по умолчанию; статус `confirmed` только из движка.
8. **Phase 8 — Research Intelligence (§9).** Добавить ingestion-коннекторы
   источников с provenance/checksum/trust, дедупликацию и конфликтный
   анализ, оставить human review gate обязательным.
9. **Phase 9 — Correlation & Risk (§10–§11).** Новый модуль корреляции
   findings (с доказанной связью, без объединения независимых), модель
   риска/приоритизации, интеграция с attack paths и verification.
10. **Phase 10 — Reporting V2 & Product Integration (§12–§14).** Полная
    структура отчёта и карточка уязвимости, согласованность JSON/SARIF/
    CBOM/VEX/MD/HTML/PDF на одном commit, CLI `scan --deep --verify
    --research`, профили, privacy/security controls, документация,
    benchmark reporting.
11. **Phase 11 — Final Integration Test (§17, §18).** Один полный прогон на
    одном и том же commit цепочки Repository → Detection → Semantic →
    Cross-Module → LLM → Verification → Correlation → Risk → Reports с
    проверкой согласованности всех форматов и зелёным CI.

## 8. Открытые вопросы и ограничения аудита

- Визуальная проверка PDF на baseline `4545921` выполнена (5 страниц,
  рендер pymupdf, обрезков/наложений нет); HTML отдельно визуально не
  перепроверялся в этом прогоне.
- Побайтовое сравнение двух PDF выполнено (оба запуска в одну минуту —
  совпали); между минутами PDF различается временем в шапке/футере
  (`pdf/document.py:575` по коду).
- Пункты старого ТЗ про CVE/package/evidence проверены на
  `examples/demo-app` (16 записей зависимостей, 4 находки, SARIF 20
  результатов, совпадение с отчётом); multiple PDF на dataset-фикстуре не
  проверялось.
- Открытых PR после Phase 1 нет; решение по переносу #15–#17 выполнено:
  содержимое перенесено в `docs/component-inventory.md`,
  `docs/architecture-contract.md`, `docs/detector-coverage.md` и тест
  `batch-verification`.

## 9. Доработка PR #47 по техническому ревью (Phase 4)

- `xmodule/attack_paths.py`: цепочка строится только из доказанных связей
  (`data-flow`, `call-graph`, `state-transition`, `operation-sequence`);
  same-file union удалён, одиночная находка не цепочка, `severity` —
  максимум участвующих, эвристические группы вынесены в `related`,
  `confidence` и статус берутся из верификатора.
- `xmodule/sequence.py` и `registry.py`: ротация и инвалидация проверяются
  для конкретного ключа/сессии; `shared-nonce-state` — доказанный общий
  nonce и ключ на шифровании в нескольких функциях, потенциальный случай
  вынесен в отдельное `shared-nonce-potential`.
- `xmodule/flow.py`: отдельные материалы (`certificate`, `signature`,
  `mac`, `token`, `session`, `hash`, `input`), `from_json` — только
  `parsing`, виды проверки `validation_kinds`.
- `xmodule/graph.py` и `xmodule/modes.py`: старые рёбра без confidence
  читаются как `None`/`unknown`, свежие — `syntactic`/`heuristic`,
  protocol/class помечены как regex-эвристика без понимания протокола.
- `xmodule/properties.py` и `xmodule/integration.py`: добавлены
  `signature-verification` (включая неверный ключ), `serialization-roundtrip`,
  `domain-separation`, `transcript-consistency`; `invariants()` —
  key separation, authentication before use, state transitions; честно
  указано, что harness — лимитируемый подпроцесс, не OS-sandbox.
- `tests/test_phase4_review.py` — регрессионные positive/negative тесты по
  всем пунктам.

## 10. Phase 6 — LLM Discovery (§5, выполнено)

- `llm/client.py`: классификация ошибок (`LLMError.retryable`,
  `retry_after`, HTTP 429/5xx и таймаут — повторяемые, 4xx и не-JSON — нет),
  `complete_structured` с `response_format` (`json_schema` / `json_object`),
  `last_usage` из ответа endpoint, `PQREADINESS_LLM_TIMEOUT` и
  `PQREADINESS_LLM_STRUCTURED_OUTPUT`.
- `llm/discovery.py`: `PROMPT_VERSIONS` для трёх режимов; промпт-версия,
  `structured`, `duration_ms`, токены и число попыток в каждой записи audit
  log; общий `UsageTracker` (вызовы, токены, стоимость, задержка) с
  проверкой бюджета по вызовам и стоимости суммарно за прогон; ретраи с
  экспоненциальным backoff и учётом `Retry-After`, без повтора
  не-повторяемых ошибок; structured output используется, только если клиент
  его поддерживает, иначе обычный `complete`.
- `llm/pipeline.py` и `cli.py`: `hypotheses.json` содержит `prompt_versions`,
  `usage`, `budget`; у `scan --llm` флаги `--llm-max-calls`,
  `--llm-max-tokens`, `--llm-max-cost-usd`, `--llm-cost-per-1k-tokens`,
  `--llm-retries`.
- `llm/evals.py`, `tests/fixtures/llm_eval/`, `pqreadiness llm-eval`: набор
  кейсов (2 дефекта, безопасный код, выдуманное evidence), replay-клиент для
  детерминированного CI и метрики accuracy/precision/recall/F1,
  valid_hypothesis_rate, unsupported_claim_rate, evidence_location_accuracy,
  latency, tokens, cost, repeatability; отчёт JSON + Markdown.
- `tests/test_phase6_llm.py` — регрессионные тесты на всё перечисленное;
  `docs/llm-discovery.md` — описание и ограничения eval-набора.

### 10.1. Уточнения по ревью Phase 6

- `UsageTracker`: `runs` — логические вызовы (`Budget.max_calls`), `calls` —
  фактические попытки с ретраями; `Budget.max_attempts` ограничивает попытки,
  ретраи ограничены 10; `max_attempts` и `max_cost_usd` проверяются до вызова,
  превышение стоимости после вызова фиксируется в `errors` и audit
  (`budget-exceeded`).
- Стоимость: раздельные цены prompt/completion (`prompt_cost_per_1k`,
  `completion_cost_per_1k`), таблица моделей `PQREADINESS_LLM_PRICES` с
  совпадением по имени/префиксу, общая ставка как fallback; в отчёт — `model`
  и `prices`.
- Eval: ошибка кейса больше не считается правильным ответом (`status: error`,
  `cases_errored`, общий `status: ok/partial/error`, CLI возвращает 1 при
  `error`); replay-клиент хранит очередь ответов на `(file, line)`, сообщает
  `replays_planned/used/unused` и перематывается при `--repeat`; в отчёт
  добавлены `usage` и основание расчёта стоимости.

## 11. Phase 7 — Verification Engine (§6)

- `harness.py`: probe hash (SHA-256 скрипта), признак `isolated`, Python
  version и лимиты в `Run.provenance()`; preamble дополнительно блокирует
  `sendto`/`sendmsg`/`bind`/`listen`, `subprocess.Popen`, `os.system`/
  `popen`/`fork`/`posix_spawn`/`exec*` (`ProcessBlocked`). Явные
  ограничения: абсолютные пути, `ctypes` и `os._exit` не изолируются —
  это не OS-sandbox, а защита оператора от сети, процессов, CPU, памяти и
  зависаний.
- `verification/engine.py`: динамическая запись (`unit-test`, `fuzzing`,
  `property-based-test`, `reproduction-harness`, …) допускается только с
  блоком `harness` (`engine`, `isolated: true`, полные `limits`; для
  `reproduced`/`not-reproduced` — `timed_out: false` и hex-хеш
  `probe_sha256`). Вызов движка без доступного harness не исполняет пробу:
  запись `unsupported` с причиной отказа, `execution` в выводе показывает
  `requested`/`performed`/`refusal`/`isolation`. `confirmed` — только из
  движка и только по исполненному в harness доказательству или
  детерминированному инварианту.
- `xmodule/fuzzing.py`, `properties.py`, `integration.py`: в записи
  добавляются `harness` provenance и `probe_sha256`, поэтому их
  подтверждения проходят ту же проверку.
- `cli.py verify --test-assisted`: при недоступном harness завершает работу
  с кодом 2 и явным сообщением, файл отчёта не пишется.
- `tests/test_phase7_verification.py` — регрессионные тесты: отказ
  поддельным/неполным provenance, provenance реальной пробы, отказ движка
  и CLI без изоляции, блокировка сети/процессов, воспроизводимость
  `probe_sha256`.

## 12. Phase 8 — Crypto Research Intelligence (§8)

- `research/connectors.py` — коннекторы источников: `from_file`,
  `from_directory` (детерминированный порядок), `from_url`/`from_urls` с
  обязательным явным `fetch` (сеть не используется неявно) и проверкой
  ожидаемой суммы; каждый источник получает provenance, checksum и
  trust-класс через `sources.ingest`.
- `research/sources.py` — дедупликация одинакового содержимого под разными
  `source_id` (`duplicates`), ревизии того же URL с изменённым содержимым
  (`revisions`) и конфликт `source-revision-or-conflict` с
  `resolution: human-review`.
- `research/conflicts.py` — конфликтный анализ знаний по классу уязвимости
  и алгоритмам: расхождения в `attack_model`, `mitigations`,
  `known_safe_patterns`, `required_security_properties` перечисляются с
  позициями, trust-рангами и `resolution: human-review`; автоматического
  разрешения нет.
- `research/gate.py` — автоматический ревьюер (`system`/`auto`) запрещён на
  стадии ревью; выгрузка одобренного правила добавляет
  `source_provenance` (checksum, trust, даты, версия).
- `cli.py research ingest-files|conflicts` — загрузка файла/каталога,
  отчёт о конфликтах, статус с их количеством.
- `tests/test_phase8_research.py` — 9 регрессионных тестов.

## 13. Remediation Phase 7–8 — Trust Integrity & Research Validation

Отдельный PR поверх `integration/proof-merge-v4` (не смешан с Phase 9).

- P0 `harness.py` / `verification/engine.py`:
  - `Run.provenance()` подписывает весь результат: `outcome`, `detail`,
    `probe_sha256`, `limits`, `exit_code`, `run_id`, временные метки
    запуска/завершения и `result_sha256`; отдельные случайные ключи процесса
    для attestation и подписи не экспортируются.
  - Аттестация выдаётся только `harness.run()` после реального исполнения
    (или управляемого отказа `unsupported`); собранный вручную `Run` или
    `Run` с изменённым после запуска результатом получает
    `attested: false` и пустую подпись. `verify_provenance` проверяет
    протокол, версию harness, подпись, реестр выданных в этом процессе
    `run_id`, совпадение с запечатанным снимком запуска и ожидаемые поля
    записи (outcome, probe hash, exit code, run id, limits, detail);
    повтор provenance другого запуска отклоняется.
  - `verification/engine.py` принимает только записи с `run_id`,
    совпавшим с аттестацией; `unsupported` не становится подтверждением.
- P1 `research/sources.py`:
  - Доверие не берётся из `source_type`: `claimed_source_type` сверяется с
    правилами `TRUST_RULES` (домен, путь, издатель); при несовпадении,
    отсутствии URL/издателя или неизвестном типе — `unverified`, rank 1.
  - URL обязателен для доверенного источника, только HTTPS, без
    учётных данных, loopback/private/link-local/internal/metadata адресов и
    нестандартных портов (общий `validate_url`).
  - Дедупликация по `content_fingerprint` (игнорирует форматирование,
    переводы строк, `\ufeff`/`\u200b`) и `canonical_url` (без fragment и
    tracking-параметров `utm_*`, `fbclid`, `gclid`, …); все публикации
    остаются в `provenance`.
  - Независимость считается по происхождению (`independence_group`,
    `reprint_of`/`mirror_of`/`synthetic`): одинаковый издатель на двух URL,
    перепечатка и недоверенное зеркало не дают `independent_confirmations`;
    два независимых проверенных издателя дают.
- P1 `research/connectors.py`:
  - `from_url` проверяет URL до вызова `fetch`, валидирует все переходы
    редиректов (не более `max_redirects`), ограничивает размер
    `max_bytes`, проверяет `content_type` по списку и сверяет checksum;
    `check_resolved_addresses` и `resolver` закрывают DNS rebinding для
    сетевого адаптера.
- P1/P2 `research/conflicts.py`, `research/sources.py`:
  - Временная ревизия (`temporal-revision`) отделена от семантического
    конфликта (`semantic-conflict`); конфликты классифицированы по доверию
    сторон (`authoritative_vs_authoritative`, `authoritative_vs_unverified`,
    `verified_vs_unverified`, `unverified_vs_unverified`), у позиций есть
    `trust_status`, `trust_rank`, `url`, `publisher`, `provenance`; решения
    человека пишутся в `resolution_history`, автоматический ревьюер
    отклоняется; `unresolved_critical` перечисляет блокирующие открытые
    конфликты.
- P2 `research/gate.py`:
  - Статус и стадия валидируются; переход только на следующий этап;
    `passed` принимается только как булево `True` при обязательных и
    согласованных полях evidence (`benchmark`: benchmark_id, cases_total,
    cases_passed, false_positives, false_negatives и `cases_passed ==
    cases_total`; `regression_tests`: suite, tests_total, tests_passed,
    tests_failed и `tests_failed == 0`, `tests_passed == tests_total`);
    история переходов не перезаписывается; добавлен `audit` trail;
    `approved_rule_pack` и выгрузка блокируются при открытых критических
    конфликтах.
- `tests/test_remediation_phase7_8.py` — регрессии P0–P2 (подделка и повтор
  provenance, ручной `Run`, подлинность источников, опасные URL/редиректы/
  DNS rebinding, независимость и перепечатки, категории конфликтов, gate и
  блокировка rule pack); `tests/test_phase7_verification.py`,
  `tests/test_phase8_research.py`, `tests/test_stage6_research.py`
  обновлены под новые правила доверия и evidence.

## 14. Phase 11 — Final Integration Test (§17–§18)

PR #53 (Phase 10) слит в `integration/proof-merge-v4` (merge-коммит
`b34dd751847b14dbcb2ee4f6992bd0ebe0f368c1`).

- `pqreadiness/cli.py` — в `scan --verify --deep` этапы идут в порядке
  LLM → Verification → Correlation/Risk → Reports: блок `--deep` перенесён
  после `--verify`, а записи для корреляции и риска включают найденные
  верификатором (`analysis["findings"]`), поэтому подтверждённые находки
  попадают в корреляцию, оценку риска и карточки одного прогона.
- `tests/test_phase11_final_integration.py` — один сквозной прогон CLI
  (`scan --llm --verify --deep --pdf`) на фиксированном git-репозитории
  (фикстура `tests/fixtures/integration_smoke`) проверяет всю цепочку
  Repository → Detection → Semantic → Cross-Module → LLM → Verification →
  Correlation → Risk → Reports и согласованность форматов:
  * один commit (`manifest.project_commit`, свойства SARIF/CBOM, паспорт
    Markdown/HTML/PDF);
  * одинаковые идентификаторы находок в `scan.json`, `sarif.json`,
    `vex.json` и координаты в `cbom.json`;
  * все карточки и 14 разделов `report_sections` доходят до JSON, Markdown,
    HTML и PDF; гипотезы LLM остаются `ai_hypothesis` без подтверждения
    движком;
  * оценки риска и корреляции покрывают ровно находки прогона плюс
    зависимости;
  * отдельная регрессия: находка, подтверждённая верификатором, видна и в
    `analysis-risk.json`, и в `analysis-correlation.json`;
  * все 14 заголовков `report_sections` присутствуют в Markdown, HTML и
    тексте PDF: `reporting.sections_markdown`/`sections_html` и
    `pdf.document._sections_pdf` подключаются из `report.py`/PDF-рендера
    через `--out` (`sections=`);
  * `test_real_verifier_confirmation_reaches_risk_and_cards` (выполняется
    при доступном bubblewrap, в CI) подтверждает гипотезу настоящим
    `run_verification(..., execute=True)` через harness, затем проверяет,
    что подтверждённая находка попадает в оценку риска как `confirmed` и
    в карточку класса `confirmed`.
