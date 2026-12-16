# Отчёт о готовности к постквантовой миграции: текущий каталог

Дата: 2026-12-16 10:00 UTC. Инструмент: pqreadiness.

Источник: https://github.com/vladimirkiyan1256-design/pqreadiness

## Сводка

- Риск сегодня: A (85.0 из 100) — сломанной криптографии не найдено
- Готовность к постквантовой миграции: A (100.0 из 100) — квантово-уязвимые, но рабочие сегодня алгоритмы
- Найдено активов: 22 (критично 0, высоких 0, средних 3, низких 0)
- Квантово-уязвимых: 0; устаревших: 3
- Просканировано файлов: 100; эндпоинтов: 0
- По категориям: implementation_bug 2, weak_primitive 20
- По контексту использования: хеширование 19, не определён 3
- Зависимостей в манифестах: 8 — уязвимых версий не найдено (сверено по: снимок CVE: 468268 записей; OSV, срез 2026-12-11: 8 экосистем, 293329 записей)
- Подавлено по базе исключений: 5
- Пропущено тестовых файлов (юнит-тесты, по умолчанию): 79
- Исключено по умолчанию: 12 файлов (тестовые корпуса, примеры и бенчмарки по умолчанию)

## Что делать в первую очередь

| Актив | Где | Риск | Контекст | Замена |
|---|---|---|---|---|
| Untrusted input reaches a cryptographic sink | pqreadiness/detect/ctypes.py:638 | средний | не определён |  |
| Untrusted input reaches a cryptographic sink | pqreadiness/detect/ctypes.py:770 | средний | не определён |  |
| Secret value embedded in a raised exception | pqreadiness/llm/discovery.py:185 | средний | не определён | Raise over static text; keep the value out of the message |

## Модель угроз

- Защищаемые активы: криптографические материалы, видимые статическому анализу, — 22 актив(ов) на поверхностях: код (код, конфигурации, TLS-пробы эндпоинтов).
- Нарушитель не персонифицирован; рассматриваются три класса возможностей: пассивный перехват записанного трафика, подделка подписи или MAC через баг реализации, внедрение уязвимой зависимости в цепочке поставки.
- HNDL: квантово-уязвимых активов в найденном инвентаре нет.
- Подделка данных: 1 баг(ов) реализации криптографии — на уязвимом пути возможны обход проверки подписи или MAC и утечка секрета.
- Ограничения: вне области анализа остаются ключевой материал, HSM, прошивки и содержимое шифрованных каналов; отсутствие находки не доказывает отсутствие проблемы.
- Это структурное описание угроз по данным сканирования, а не полноценный аудит безопасности системы.

## План миграции

### Волна 2 — код и конфигурация, 1–6 месяцев

Замены локальные и проверяются обычными тестами: Secret value embedded in a raised exception и Untrusted input reaches a cryptographic sink.

- Разобрать найденное в коде и конфигурациях: Secret value embedded in a raised exception и Untrusted input reaches a cryptographic sink


Как проверить, что проблема устранена: после исправлений перезапустите скан по тому же пути — `pqreadiness scan <путь> --out <каталог> --pdf`; в CI ставьте гейт `--fail-on C --fail-on-new high`, чтобы сборка падала при появлении новых находок уровня critical/high. Совпадение находок до и после видно по стабильным ID в `scan.json`.

## Проблемные места

Показаны находки с риском выше информационного: файл, строка, фрагмент кода и замена. Дальше по убыванию риска.

### pqreadiness/detect/ctypes.py

**код · строка 638 · Untrusted input reaches a cryptographic sink · средний**

Причина: Алгоритм ослаблен: параметры или режим не соответствуют текущим требованиям.

Замена: 

Достижимость: Достижимость не определена: место вне распознанных функций. Выполняется `body`.

Первоисточник: «It identifies existing quantum-vulnerable cryptographic standards and the quantum-resistant standards to which information technology products and services will need to transition.» — NIST IR 8547, § Abstract — https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf

```
analyse_body -> analyse_body: body
```

**код · строка 770 · Untrusted input reaches a cryptographic sink · средний**

Причина: Алгоритм ослаблен: параметры или режим не соответствуют текущим требованиям.

Замена: 

Достижимость: Достижимость не определена: место вне распознанных функций. Выполняется `body`.

Первоисточник: «It identifies existing quantum-vulnerable cryptographic standards and the quantum-resistant standards to which information technology products and services will need to transition.» — NIST IR 8547, § Abstract — https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf

```
reach_assignments -> reach_assignments: body
```

### pqreadiness/llm/discovery.py

**код · строка 185 · Secret value embedded in a raised exception · средний**

Причина: Ошибка реализации: алгоритм может быть верным, но код ослабляет его.

Почему это баг: An f-string or concatenation that embeds a variable naming key material (private_key, secret, token, api_key, password, ...) into a raised exception hands the value to whoever catches it and to every diagnostic and log that prints the message (CWE-209/CWE-532). A raise over static text or a bare re-raise stays quiet.

Замена: Raise over static text; keep the value out of the message

Достижимость: Достижимость не определена: место внутри приватной функции `_check_budget` — до неё нет пути от публичного API в пределах файла.

Первоисточник: «Quantum-vulnerable digital signature algorithms NIST's long-term cryptographic algorithm transition plans are outlined in SP 800-57pt1 (Part 1) [SP80057].» — NIST IR 8547, § 4.1.1. Digital Signatures — https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf

```
raise LLMError(f"LLM token budget exceeded ({tokens} > {budget.max_tokens})")
```

## Полный список активов

| Поверхность | Расположение | Строка | Алгоритм | Риск |
|---|---|---|---|---|
| код | pqreadiness/bankdata.py | 332 | SHA-1 | информационно |
| код | pqreadiness/cloud_live.py | 82 | SHA-256 | информационно |
| код | pqreadiness/cloud_live.py | 108 | SHA-256 | информационно |
| код | pqreadiness/collect.py | 211 | SHA-1 | информационно |
| код | pqreadiness/detect/ctypes.py | 638 | Untrusted input reaches a cryptographic sink | средний |
| код | pqreadiness/detect/ctypes.py | 770 | Untrusted input reaches a cryptographic sink | средний |
| код | pqreadiness/identity.py | 31 | SHA-256 | информационно |
| код | pqreadiness/llm/discovery.py | 185 | Secret value embedded in a raised exception | средний |
| код | pqreadiness/llm/discovery.py | 227 | SHA-256 | информационно |
| код | pqreadiness/memory.py | 54 | SHA-256 | информационно |
| код | pqreadiness/memory.py | 62 | SHA-256 | информационно |
| код | pqreadiness/rulepack.py | 34 | SHA-256 | информационно |
| код | pqreadiness/vex.py | 24 | SHA-256 | информационно |
| код | pqreadiness/waivers.py | 20 | SHA-256 | информационно |
| код | pqreadiness/xmodule/graph.py | 300 | SHA-256 | информационно |
| код | pqreadiness/xmodule/graph.py | 469 | SHA-256 | информационно |
| код | pqreadiness/xmodule/integration.py | 151 | SHA-256 | информационно |
| код | scripts/build_corpus_citations.py | 110 | SHA-256 | информационно |
| код | scripts/build_crypto_corpus_v2.py | 758 | SHA-1 | информационно |
| код | scripts/build_crypto_corpus_v2.py | 875 | SHA-256 | информационно |
| код | scripts/build_crypto_corpus_v2.py | 1113 | SHA-256 | информационно |
| код | scripts/collect_crypto_corpus.py | 451 | SHA-256 | информационно |
## Охват и свежесть

- Статус проверки: полный. Файлов просмотрено 100, исключено 12, тестовых пропущено 79.
- База: снимок CVE: 468268 записей; OSV, срез 2026-12-11: 8 экосистем, 293329 записей, 2026-12-08 (свежая).
- Учтено в оценке: 22 активов на поверхности source; TLS-эндпоинтов проверено 0.
- Подавлено настройкой: 5 активов; причины и сроки — в политике проекта.

## Паспорт прогона

- Сканер: pqreadiness 0.1.0; профиль: enterprise.
- Проект: `текущий каталог`; версия: 29dc177e9ca7 (2026-12-16).
- Набор правил: rule pack 2026.12.1, хеш правил `6606ba1b40a4080bd54bebbaa53e857bd3441adb4606888c82b164aafa241555`.
- Конфигурация: хеш `1a0d4eaced6428039f2cee958b72c8ba656c0f302dc92f95081f1c6f10a01fe6` (профиль, исключения, подавления, база данных).
- Свежесть данных: 2026-12-16.
- Что входит: исходники, конфигурации, манифесты зависимостей, TLS-проба живого эндпоинта, если она запускалась.
- Тестовые файлы по умолчанию пропускаются (`--include-tests` включает их обратно), поэтому баги реализации в тестах в баллы не входят.
- Вендорный код (`vendor/`, `third_party/`) виден в списке активов (0 шт.), но штраф за него не начисляется.
- Единица учёта — строка файла с одним алгоритмом; одинаковые (поверхность, файл, строка, алгоритм) считаются один раз.
- Повторы одного алгоритма в разных местах дают отдельные строки, а штраф за них затухает внутри одного компонента (папки), не по всему репозиторию.
- Количество активов между прогонами меняется вместе с набором файлов и этими правилами: сравнение по числу активов без учета коммита и профиля не показывает динамику риска.
- Достижимость: для C строится граф вызовов от внешнего ввода; для Go, Rust, Java/Kotlin/C#, JS/TS и Python — эвристика «вызов лежит в экспортируемой функции, и её параметры используются на строке вызова». Статус «неизвестна» значит, что доказать не удалось: это не доказательство недостижимости, и риск она не снижает.


## Методика и ограничения

- Оценка считается детерминированно по правилам реестра алгоритмов, без участия языковой модели.
- Оценок две. «Риск сегодня» считает сломанное и устаревшее: MD5, SHA-1, DES, RC4, TLS 1.0. «PQ-готовность» считает квантово-уязвимое, что пока работает штатно: RSA, ECDH, ECDSA, DH.
- Штраф за повторные находки одного алгоритма затухает (100%, 50%, 25%, дальше 10%), поэтому десять адресов с ECDH не стоят столько же, сколько десять разных дефектов.
- Буква может быть ниже балла: критичная находка ограничивает оценку буквой D, высокая — буквой B, критичный CVE в зависимости — тоже буквой D. Причина ограничения печатается под оценкой, чтобы D при 76 баллах не читалась как ошибка.
- Источники: статический анализ кода, конфигураций и живая TLS-проба эндпоинтов.
- Не проверяются: ключевой материал, HSM, прошивки устройств, трафик внутри шифрованных каналов.
- Отсутствие находки не доказывает отсутствие проблемы: правила покрывают известные API и шаблоны.
- Код в каталогах vendor/ и third_party/ помечен как вендорный: он есть в инвентаре, но не снижает оценку — его чинят обновлением зависимости, а не правкой у себя.
