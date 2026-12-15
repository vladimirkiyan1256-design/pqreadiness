# Инвентаризация существующих компонентов (мастер-ТЗ §1.1)

Состояние подтверждено на коммите, для которого прогнан полный набор тестов
и выполнен дымовой прогон сканера; при каждом изменении сканера этот документ
нужно обновлять (см. правило в конце).

## Метод проверки

1. Полный набор тестов: `pytest -q` — 926 тестов, все зелёные.
2. Дымовой прогон: `pqreadiness scan examples/demo-app --out …` — все
   форматы экспорта собраны (`scan.json`, `report.md`, `report.html`,
   `cbom.json`, `sarif.json`, `vex.json`, `snapshot.json`).
3. Для каждого компонента ниже перечислены его точка входа и факты,
   проверенные импортом/чтением кода на этом коммите.

## 1. Сканер крипто-активов (устаревшие и небезопасные алгоритмы)

* Код: `pqreadiness/detect/source.py` — поиск по исходникам; поверхности
  source, dependency, binary, config, protocol (см. `pqreadiness/models.py`,
  `CryptoAsset.surface`).
* Реестр: `pqreadiness/registry.py` — 62 алгоритма (`ALGORITHMS`), 15 классов
  ошибок использования (`BUG_KEYS`), 5 протоколов (`PROTOCOLS`), порядок
  серьёзности `SEVERITY_ORDER`, список слабых кривых `WEAK_EC_CURVES`.
* Проверено: smoke-прогон нашёл в демо-приложении 1 quantum-vulnerable
  и 3 deprecated алгоритма; идентификация по `sha1` из реестра.

## 2. Детектор misuse (некорректное использование современных алгоритмов)

* Код: `pqreadiness/detect/misuse.py`.
* Охват: ECB-режим, статический IV, RSA без padding, MAC-сравнение через
  `==`, константное время, аллокации и окна вызовов (константы
  `ALLOC_CALL`, `BATCH_CALL`, `COMPARE_CALL`, `CONSTANT_TIME` и др.).
* Проверено: 99 тестов в `tests/test_misuse.py`, включая guard-правила
  (класс/файл с именем примитива не даёт ложных срабатываний).

## 3. Достижимость (reachable/unknown)

* Код: `pqreadiness/detect/reach_lite.py` — лёгкий анализ «находка сидит
  в экспортированной функции, вызов использует её параметры»;
  12 расширений (`LANGUAGES`: Go, Rust, JVM, JS/TS, Python).
* Код: `pqreadiness/detect/reach.py` — более глубокий разбор для C
  (функции, аргументы, граф вызовов внутри файла).
* Проверено: 5 тестов `tests/test_reach_lite.py`, включая Python-функции
  с аннотацией возврата и многострочной сигнатурой.
* Ограничение: `reach_lite` не утверждает путь вызова — только
  достижимость из экспортированного входа.

## 4. Python AST (точный разбор Python)

* Код: `pqreadiness/detect/python_ast.py` — разрешение имён через
  импорты (алиасы, относительные импорты, области видимости классов),
  точечные вызовы, ключевые аргументы.
* Проверено: покрытие через тесты misuse и golden-корпуса.

## 5. LLM-объяснения (не discovery)

* Код: `pqreadiness/llm/client.py`, `pqreadiness/llm/explain.py`.
* Факты: OpenAI-совместимый endpoint, параметры из окружения
  (`PQREADINESS_LLM_BASE_URL`, `PQREADINESS_LLM_MODEL`); ошибки сети и
  формы ответа превращаются в `LLMError`, сканер от этого не падает.
* Ограничение: это объяснение готовых находок, а не LLM Discovery Engine
  из §5 мастер-ТЗ (тот не реализован — см. таблицу пробелов).

## 6. Мультиагентный оркестратор

* Код: `pqreadiness/agents/` — `IntakeAgent`, `DiscoveryAgent`,
  `RiskAgent`, `PlannerAgent`, этап `verify artifacts` в
  `orchestrator.py` (упавшие проверки блокируют отчёт).
* Проверено: `tests/test_agents.py`.

## 7. Корпус знаний по криптографии

* Данные: `data/crypto-corpus/` — 2875 документов (NIST, FIPS, RFC,
  вендорские руководства) + индекс `index.csv` и цитаты
  `citations-v2.json.gz`.
* Код: `pqreadiness/corpus.py` — поиск, нормы, квантовые статусы,
  алиасы; цитаты попадают в отчёты.
* Обновление: `scripts/collect_crypto_corpus.py`, кэш страниц и правил
  правки текста (`text-broken.json`, `formula-fixes.json`).

## 8. Генератор отчётов и экспорт

* Код: `pqreadiness/report.py`, `pqreadiness/pdf/document.py`.
* Форматы: markdown, HTML, PDF + машинные `scan.json`,
  `cbom.json` (CBOM), `sarif.json` (SARIF), `vex.json` (VEX),
  `snapshot.json` (паспорт прогона с хешем набора правил).
* Проверено: smoke-прогон собрал все семь файлов; 15 тестов PDF
  (`tests/test_pdf.py`), консистентность форматов —
  `tests/test_report_consistency.py`.

## 9. База рисков и профили

* Код: `pqreadiness/score.py`, `pqreadiness/context.py` — сводный скор,
  профили (enterprise, bounty и др.), разделение оценки риска сегодня и
  PQ-риска (§1.3 ТЗ).

## 10. Управление скоупом и подавлениями

* Код: `pqreadiness/scope.py` (исключения, `exclude_tests`),
  `pqreadiness/waivers.py` (подавления с отпечатками, попадают в VEX).

## 11. Зависимости и адвизории

* Код: `pqreadiness/deps.py`, `pqreadiness/manifests.py`,
  `pqreadiness/freshness.py`, `pqreadiness/collect.py` — CVE/GHSA/OSV,
  возраст базы, EPSS; проходят через собственную ветку отчёта,
  а не через крипто-находки (см. пробел ниже).

## Пробелы относительно мастер-ТЗ

| Пробел | Где закрывается |
| --- | --- |
| `attack_preconditions`, `references`, `validation` модели находки пустые | Phase 6 (Correlation and Risk) |
| Единая модель находки применяется только к крипто-активам | Phase 6 + §2.2 |
| LLM Discovery Engine (§5) отсутствует | Phase 4 |
| Semantic Analysis Engine (§4) полный — только C и Python | Phase 2, по языкам |
| Crypto Research Intelligence: генерация правил и review (§8) | Phase 5 |
| Отдельная модель оценки подтверждённых дефектов + Exposure | Phase 6 |

## Правило сопровождения

Любое изменение сканера (набор правил, форматы экспорта, модель находки)
должно обновлять цифры этого документа в том же PR: это часть определения
готовности, а не отдельная работа.
