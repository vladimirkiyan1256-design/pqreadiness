# MASTER_COMPLETION_AUDIT

Phase 0 мастер-ТЗ «Master Completion, Integration & Security Development
Specification» (2026-12-16).

Точка аудита: ветка `feat/plan-v4-gaps`, HEAD `0df3d84` (это
`origin/integration/proof-merge-v4` `85007f1` + открытый PR #42). Ветка этого
документа — `docs/master-completion-audit` от `85007f1`; код в ней не менялся.

Методика: чтение кода и документов, список PR через GitHub API, проверка
ancestry через `git merge-base --is-ancestor`, полный прогон тестов, два
повторных скана `examples/demo-app` со сравнением байтов отчётов, разбор
`pqreadiness-out/*`. Ниже везде указано, что проверено запуском, а что —
только чтением кода.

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

Всего PR 42. Merged: #1–#12, #14 (основная ветка `main`), #36–#41 (в
`integration/proof-merge-v4`). Open: #13, #15–#35, #42.

| PR | Состояние | В integration? | Замечание |
|---|---|---|---|
| #1–#12, #14 | merged в `main` | да (предок) | базовые исправления и детекторы |
| #13, #18–#35 | open, стекированные | **да**, head является предком `integration` | код уже в integration; PR устарели из-за стековых баз и не закрыты |
| #15–#17 | open | нет | ранние docs-ветки (§1–§3); их head не предок integration, содержимое перекрыто более поздними docs |
| #36–#41 | merged | — | Stage 1–6, влиты в `integration/proof-merge-v4` (`85007f1`) |
| #42 | open | нет | `feat/plan-v4-gaps` (`0df3d84`): доделанные пробелы v4 + правки flow; ждёт merge, в аудит включён как HEAD |

Вывод: дублировать код PR #18–#35 и Stages 1–6 нельзя. Перед новыми этапами
стоит закрыть/переоформить устаревшие open-PR #13, #15–#35 и принять решение
по #42; иначе история PR будет противоречить содержимому integration.

## 4. Соответствие мастер-ТЗ по разделам

| Раздел ТЗ | Статус | Что есть | Чего нет / риски |
|---|---|---|---|
| §4 Bounty Engine V2 | Частично | 83 записи в `registry.ALGORITHMS`, 51 правило-идентификатора с дефисом; классы A–J в основном есть правилами (`aead-nonce-reuse`, `bls-*`, `hash-domain-separation`, `fs-*`, `hkdf-missing-info`, `jwt-*`, `constant-time-compare`, `secret-logged`, `secret-in-exception`, `sigverify-*` и др.). Backlog классов в `docs/detector-backlog.md` (14 классов, P0–P2) — это описание, не реализация | Из §4.2 не закрыты систематически: padding oracle, CBC misuse, RSA keygen/малый размер ключа, invalid point для ECDH/ECDSA (только BLS), small subgroup, downgrade, серверные TLS-auth ошибки, unsafe custom crypto; §4.1 «каждый детектор» — нет постоянной матрицы TP/FP по библиотекам и языкам. В `docs/detector-backlog.md` указано «79 записей», в реестре уже 83 — устаревший текст |
| §5 Semantic Analysis | Частично | Python: call graph, taint, state, межмодульные пути, валидаторы path-sensitive. C: `reach.py`. Остальные языки: `reach_lite.py` (только «в экспортируемой функции и использует ли строка параметры») | Межфункциональный/межмодульный taint и call graph за пределами Python отсутствуют; нет моделей классов/пакетов/сервисов за пределами эвристик графа; нет потоков через исключения и обратные вызовы вне задокументированных ограничений |
| §6 Verification Engine | Частично | `verification/engine.py`, `methods.py` (каталог, статусы, unknown метод отклоняется), `dossier.py`; статус пересчитывается, не принимается от вызывающего; probe исполняется только при `execute=True` (test-assisted); отдельные тесты статических/неподтверждённых случаев | Нет автоматического запуска generated tests/fuzzing/property tests из verification для не-Python; исполнение идёт в локальном harness без системной изоляции (см. §8.10); methods для runtime-подтверждения ограничены Python |
| §7 XModule | Частично | `xmodule/modes.py` (`static-only` по умолчанию, `test-assisted`, `generated-tests`, `deep-testing`), `graph.py`, `flow.py`, `sequence.py`, `integration.py`, `fuzzing.py` (граничные key/IV/nonce, seed воспроизводим), `properties.py`, `attack_paths.py`, `runners.py` | Реальный раннер только Python (`sandboxed=False`), для остальных языков — `unsupported`/`needs-manual-review`; attack paths не связаны с риском/correlation (только повышение severity в отчёте xmodule) |
| §8 Cross-Module Discovery & Integration Security (новый номер) | Частично — **не переписывать**, расширять существующее | §8.1–8.5, 8.7–8.9 уже покрыты `xmodule` PR #40: граф импортов/вызовов/взаимодействий (Python/Go/Rust/JVM/C#/JS/C/C++), flow с evidence, интеграционные тесты, fuzzing и property-проверки, attack paths, режимы, `unsupported` явно. §8.8 — передача гипотез в `verification`. §8.11 согласован | Нет уровней Service/Protocol и уверенности рёбер там, где сейчас regex-эвристика; taint-модели типов данных §8.2 неполны (только Python и базовые ключевые каналы); §8.3 sequence-анализ частичен (нет rotation, session lifecycle, race); §8.5 fuzzing только для Python-раннера; §8.6 property-проверки не покрывают transcript/domain separation/serialization полностью; §8.8 не все межмодульные гипотезы автоматически уходят в Verification; §8.10 — нет реальной изоляции исполнения. В старых docstring модулей стоит номер §7/§8 старого ТЗ — не путать с новым §8 |
| §9 Cryptographic Research Intelligence | Частично | `research/sources.py` (provenance, checksum, trust-статусы), `extract.py` (только grounded quote с `source_id`), `candidates.py`, `gate.py` (human approval, экспорт только approved), CLI `research` | Нет загрузчиков/ingestion-коннекторов по типам источников (RFC, NIST, IETF, CISA, CVE, GHSA, advisories, docs библиотек, IACR ePrint, публикации) — работает ingestion уже подготовленных документов; нет автоматического поиска/обновления и оценки конфликтов между источниками |
| §10 Finding Correlation Engine | **Не реализовано** | Есть только поля `Finding` (impact/evidence) и `xmodule/attack_paths.py` для цепочек внутри xmodule | Нет модуля корреляции независимых findings, доказанной связи, объединения weak RNG + ECDSA + nonce reuse и т.д., правил «не связывать без доказательства» |
| §11 Risk / Prioritization | Частично | `score.py` (оценка PQC-готовности, severity, поверхности, профили), `finding.py` (exploitability = reachability+taint) | Нет отдельной модели риска/приоритизации bounty-уязвимостей по impact × likelihood × preconditions × verification; нет корреляции с §10 |
| §12 Reporting V2 и целостность | Частично | `report.py` (HTML/MD), `pdf/document.py` + `fonts.py`, `cbom.py`, `sarif.py`, `vex.py`, `canonical.py`; `scripts/check_reports.py` сверяет 8 артефактов с генератором; PDF/HTML проверяются тестами | Нет полной 14-секционной структуры отчёта и карточки уязвимости §12.2; VEX-дефекты (см. §5); PDF время в футере и нестабильность; CBOM/VEX содержат нестабильные байты |
| §13 CLI/config | Частично | `scan --profile bounty` уже есть; отдельные команды `verify`, `research`, `xmodule`, `graph`, `scan --llm --integration-tests`; `--fail-on`, `--fail-on-pq`, `--fail-on-new`; `.pqreadiness.yaml` | Нет флагов `scan --deep`, `scan --verify`, `scan --research`; нет единого прогона всей цепочки одной командой |
| §14 Security/Privacy | Частично | LLM: ключ из env, внешний провайдер требует явного согласия, секреты маскируются (`llm/context.py`), данные проекта помечаются untrusted; сеть в semantic/verify по умолчанию выключена, resource limits в harness | Нет системной изоляции исполнения клиентского кода (`sandboxed=False` у Python-раннера), нет полного контроля ФС/зависимостей исполняемых тестов; проверить отсутствие сети по умолчанию у xmodule-исполнения |
| §15 Testing/Benchmarks | Частично | 76 тестовых файлов, 1209 тестов; stage-тесты; фикстуры `tests/corpus`, `tests/schemas`; скрипты `scripts/bench_callbacks.py`, `bench_disclosures.py` и др. | Нет опубликованного постоянного benchmark-набора с метриками precision/recall/FP и latency/cost по каждому детектору и LLM; нет полного интеграционного прогона одной командой на одном commit |
| §16 Инварианты и достоверность старых результатов | **Есть подтверждённые дефекты** | n_tokens/token_count в исключениях исправлены и покрыты тестом (`tests/test_misuse.py:1572`); BLS12-381 и BN254 есть в реестре как `pairing`; nested tables в HTML — 0, mojibake/`\ufffd` в `report.html`/`report.md` — 0; `unsupported` не превращается в pass | Детерминизм нарушен (п.5); BLS12-381/BN254: распознавание в исходном коде ограничено (`blst` есть в deps-паттернах, отдельных сигнатурных правил для BN254/BLS12-381 мало — проверить расширение); VEX justification захардкожен (п.5); целостность между форматами не проверяется на идентичность commit/статусов, кроме `check_reports` |
| §17 Roadmap Phase 0–10 | Phase 0 выполняется этим документом | — | Phase 1–10 впереди; зависимости см. §7 |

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
8. **Устаревший счётчик в backlog.** `docs/detector-backlog.md` говорит о
   79 записях реестра; фактически 83.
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

1. **Phase 1 — Integration Baseline.** Принять решение по open PR: закрыть
   устаревшие #13, #15–#17, #18–#35 (их код уже в integration) или
   переоформить; влить #42 после проверки; зафиксировать точный commit как
   baseline и добавить единый integration smoke-скрипт/тест, который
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
   гипотез в `verification` (§8.8); для не-Python — явный `unsupported`
   до появления реального изолированного раннера.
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

- Визуальная проверка PDF/HTML в этом аудите не повторялась (только
  предыдущие прогоны и проверка HTML-парсером).
- Побайтовое сравнение двух PDF не выполнялось (вывод сделан по
  `pdf/document.py:575`).
- Пункты старого ТЗ про CVE/package/evidence/multiple PDF не проверены на
  dataset-фикстуре в этом прогоне.
- Решение о закрытии/merge PR (#42 и устаревших стековых) остаётся за
  пользователем; код и ветки в рамках Phase 0 не менялись.
