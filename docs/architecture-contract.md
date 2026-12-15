# Архитектурный контракт (мастер-ТЗ §2)

Документ фиксирует, как 16 логических компонентов §2.1 ложатся на
существующий код, и правила §2.2–§2.3, которым подчиняются новые
анализаторы. Состояние кода — на том же HEAD, что и
`docs/component-inventory.md` (§1.1); цифры реестра там же.

Правило по §2.1 выполнено: компоненты — логические роли существующих
модулей, а не 16 новых пакетов; параллельных реализаций нет.

## 2.1. Компоненты → код

| # | Компонент ТЗ | Где живёт | Статус |
| --- | --- | --- | --- |
| 1 | Repository Intake | `cli.py` (`scan/baseline/serve/history/agent`), `scope.py`, `excludes.py`, `git.py`, `manifests.py` | есть |
| 2 | Source Discovery | `detect/source.py`, `detect/binary.py`, `detect/config.py`, `external.py` (внешний CBOM) | есть |
| 3 | Language Analysis | `detect/python_ast.py` (точный Python), `detect/reach_lite.py` (12 расширений), `detect/lexer.py`, `detect/ctypes.py` | есть, глубина по языкам различается |
| 4 | Cryptographic Asset Discovery | `registry.py` (62 алгоритма, 15 bug-классов, 5 протоколов), `models.py` (`CryptoAsset`) | есть |
| 5 | Rule-Based Detection | `detect/patterns.py`, `rulepack.py` (версионированный набор правил + хеш в паспорте), `detect/misuse.py` | есть |
| 6 | Semantic Analysis Engine | `detect/reach.py` (C), `detect/python_ast.py` (Python); для остальных языков — лёгкая reachability | частично, по языкам |
| 7 | Interprocedural Data-Flow Engine | `xmodule/flow.py` (§7.3: ключи, nonce, подписи, сертификаты, токены — от источника до стока) | есть |
| 8 | Protocol and Crypto Misuse | `detect/misuse.py`, `detect/tls.py`, `detect/der.py` | есть |
| 9 | LLM Discovery Engine | — | нет (Phase 4); есть только объяснение готовых находок (`llm/explain.py`) |
| 10 | Vulnerability Verification Engine | `verify.py` (статусы §6.2), `harness.py` (изоляция проб §7.5), `xmodule/integration.py` | есть |
| 11 | Cross-Module Analysis & Integration Testing | `xmodule/graph.py` (§7.2), `flow.py` (§7.3), `sequence.py` (§7.4), `integration.py` (§7.5) | есть |
| 12 | Crypto Research Intelligence | `corpus.py` + `data/crypto-corpus/` (2875 документов), цитаты в отчётах | частично: генерация правил и review-workflow (§8) нет |
| 13 | Finding Correlation & Deduplication | `canonical.py` (канонизация + стабильные ID `PQ-<hash>`), `changes.py`, `backfill.py` | есть для крипто-активов; адвизории — отдельным потоком |
| 14 | Risk and Exploitability Assessment | `score.py`, `context.py`, `profiles.py` (профили, включая bounty-ось) | есть; Exposure — Phase 6 |
| 15 | Reporting and Export | `report.py` (md/html), `pdf/document.py`, `sarif.py`, `cbom.py`, `vex.py`, `snapshot.py` | есть, 7 форматов |
| 16 | Regression & Benchmark Infrastructure | golden-корпус (`tests/corpus/golden/`), 65 тест-файлов, `scripts/check_reports.py` в CI, бенчмарки `scripts/bench_*.py` | есть |

Точки подключения для новых анализаторов: находка — через общую модель
(§2.2), вход в отчёты, SARIF и гейты — через `cli.run_scan`, оценки — по
правилам §2.3. Новых шкал и модель-двойников создавать нельзя.

## 2.2. Единая модель находки

Реализована в `pqreadiness/finding.py` (`finding(asset)`) и вложена в
каждый крипто-актив в `scan.json` (`canonical.py:47`); протестирована
в `tests/test_finding_model.py`.

Все 23 поля из ТЗ присутствуют и заполнены тем, что известно на момент
скана; неизвестное остаётся пустым, а не выдуманным: `data_flow`
заполняет §7.3, `tests` — §7.5, `verification_status` — `verify.py`
(пустая строка = проверка не запускалась). Поля `attack_preconditions`,
`references`, `validation` структурно есть и пока пустые — их источники
(Phase 6, §8) ещё не реализованы; пустота фиксируется явно, чтобы
потребители не гадали.

Совместимость: вторая модель не создавалась — `CryptoAsset` остаётся
единицей скана, единая запись встроена в него; SARIF/CBOM/VEX строятся
из тех же данных (`sarif.py`, `cbom.py`, `vex.py`).

## 2.3. Разделение оценок

Пять понятий не смешиваются ни в одном отчёте:

* **severity** — тяжесть дефекта по правилу (реестр);
* **confidence** — уверенность детекции (`finding.py`);
* **exploitability** — реалистичность эксплуатации (отдельное поле);
* **verification_status** — подтверждённость (`verify.py`: `confirmed` /
  `refuted` / `unknown`; низкая уверенность никогда не повышает статус);
* **exposure** — доступность поверхности; **понятие пока не введено** —
  закладка под него в модели есть (`related_locations`, `data_flow`),
  сама оценка относится к Phase 6.

Существующие расчёты сохранены: PQ-readiness и Risk Today живут в
`score.py`/`context.py` и не зависят от bounty-находок — bounty-ось
считается отдельной шкалой профиля (`profiles.py`, тесты
`tests/test_bounty_profile.py`: bug-ось отсутствует в чужих профилях и
считает только дефекты реализации).

Отдельная модель оценки подтверждённых криптографических дефектов —
не реализована и сознательно не дублируется существующими шкалами:
её место Phase 6 (Correlation and Risk), вместе с Exposure и
заполнением пустых полей §2.2.
