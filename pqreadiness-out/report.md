# Отчёт о готовности к постквантовой миграции: текущий каталог

Дата: 2026-12-26 16:42 UTC. Инструмент: pqreadiness.

Источник: https://github.com/vladimirkiyan1256-design/pqreadiness

## Сводка

- Риск сегодня: B (83.5 из 100) — единичные слабые места, не критичные
- Готовность к постквантовой миграции: A (100.0 из 100) — квантово-уязвимые, но рабочие сегодня алгоритмы
- Криптографическая реализация (сегодня): B (83.5 из 100) — слабые и устаревшие алгоритмы в собственном коде, вклад в штраф 16.5; информационные находки с нулевым штрафом не считаются подтверждёнными проблемами
- Уязвимости зависимостей: A (100.0 из 100) — уязвимых версий 0, штраф 0 к «Риску сегодня»; на PQ-готовность не влияют
- Постквантовая готовность: A (100.0 из 100) — квантово-уязвимых алгоритмов 0, штраф 0; уязвимости зависимостей в эту оценку не входят
- Найдено активов: 41 (критично 0, высоких 0, средних 4, низких 0)
- Квантово-уязвимых: 0; устаревших: 3
- Просканировано файлов: 128; эндпоинтов: 0
- По категориям: weak_primitive 41
- По контексту использования: хеширование 41
- Зависимостей в манифестах: 8 — уязвимых версий не найдено (сверено по: снимок CVE: 468268 записей; OSV, срез 2026-12-11: 8 экосистем, 293329 записей)
- Подавлено по базе исключений: 5
- Пропущено тестовых файлов (юнит-тесты, по умолчанию): 128
- Исключено по умолчанию: 27 файлов (тестовые корпуса, примеры и бенчмарки по умолчанию)

## Что делать в первую очередь

| Актив | Где | Риск | Контекст | Замена |
|---|---|---|---|---|
| Hash reused across contexts without a domain tag | pqreadiness/harness.py:2320 | средний | хеширование | Prefix every hash input with its purpose: sha256(b"sig-challenge" + …), hash_to_field(msg, DST), HKDF with an info argument |
| Hash reused across contexts without a domain tag | pqreadiness/xmodule/languages.py:523 | средний | хеширование | Prefix every hash input with its purpose: sha256(b"sig-challenge" + …), hash_to_field(msg, DST), HKDF with an info argument |
| Hash reused across contexts without a domain tag | pqreadiness/xmodule/languages.py:640 | средний | хеширование | Prefix every hash input with its purpose: sha256(b"sig-challenge" + …), hash_to_field(msg, DST), HKDF with an info argument |
| Hash reused across contexts without a domain tag | pqreadiness/xmodule/languages.py:669 | средний | хеширование | Prefix every hash input with its purpose: sha256(b"sig-challenge" + …), hash_to_field(msg, DST), HKDF with an info argument |

## Модель угроз

- Защищаемые активы: криптографические материалы, видимые статическому анализу, — 41 актив(ов) на поверхностях: код (код, конфигурации, TLS-пробы эндпоинтов).
- Нарушитель не персонифицирован; рассматриваются три класса возможностей: пассивный перехват записанного трафика, подделка подписи или MAC через баг реализации, внедрение уязвимой зависимости в цепочке поставки.
- HNDL: квантово-уязвимых активов в найденном инвентаре нет.
- Подделка данных: 4 баг(ов) реализации криптографии — на уязвимом пути возможны обход проверки подписи или MAC и утечка секрета.
- Ограничения: вне области анализа остаются ключевой материал, HSM, прошивки и содержимое шифрованных каналов; отсутствие находки не доказывает отсутствие проблемы.
- Это структурное описание угроз по данным сканирования, а не полноценный аудит безопасности системы.

## План миграции

### Волна 2 — код и конфигурация, 1–6 месяцев

Замены локальные и проверяются обычными тестами: Hash reused across contexts without a domain tag.

- Разобрать найденное в коде и конфигурациях: Hash reused across contexts without a domain tag


Как проверить, что проблема устранена: после исправлений перезапустите скан по тому же пути — `pqreadiness scan <путь> --out <каталог> --pdf`; в CI ставьте гейт `--fail-on C --fail-on-new high`, чтобы сборка падала при появлении новых находок уровня critical/high. Совпадение находок до и после видно по стабильным ID в `scan.json`.

## Проблемные места

Показаны находки с риском выше информационного: файл, строка, фрагмент кода и замена. Дальше по убыванию риска.

### pqreadiness/harness.py

**код · строка 2320 · Hash reused across contexts without a domain tag · средний**

Причина: Ошибка реализации: алгоритм может быть верным, но код ослабляет его.

Почему это баг: Two hash calls in one file, neither carrying a prefix, label or context argument, share one input space: a challenge from one protocol can be replayed as a commitment in another. A bare sha256 without a prefix is NOT a vulnerability by itself — the rule fires only when two untagged hashes coexist in the same file, and one hash call alone is never reported.

Замена: Prefix every hash input with its purpose: sha256(b"sig-challenge" + …), hash_to_field(msg, DST), HKDF with an info argument

Достижимость: Достижимость не определена: место внутри приватной функции `_execute_program` — до неё нет пути от публичного API в пределах файла.

Первоисточник: «Execution of PQC Migration ( OMB Memorandum M-26-15 & OMB Memorandum M-23-02 ) : CISA helps drive the federal migration to PQC through migration planning, working with cloud service providers, identifying systems most vulnerable to quantum attacks, and assessing cryptographic inventory submissions from across the Federal Civilian Executive Branch (FCEB).» — CISA PQC, § CISA Approach — https://www.cisa.gov/quantum

```
probe_hash = hashlib.sha256(_canonical(
```

### pqreadiness/xmodule/languages.py

**код · строки 523–669 (3 вхождения) · Hash reused across contexts without a domain tag · средний**

Причина: Ошибка реализации: алгоритм может быть верным, но код ослабляет его.

Почему это баг: Two hash calls in one file, neither carrying a prefix, label or context argument, share one input space: a challenge from one protocol can be replayed as a commitment in another. A bare sha256 without a prefix is NOT a vulnerability by itself — the rule fires only when two untagged hashes coexist in the same file, and one hash call alone is never reported.

Замена: Prefix every hash input with its purpose: sha256(b"sig-challenge" + …), hash_to_field(msg, DST), HKDF with an info argument

Достижимость: Достижимость не определена: место вне распознанных функций.

Первоисточник: «Execution of PQC Migration ( OMB Memorandum M-26-15 & OMB Memorandum M-23-02 ) : CISA helps drive the federal migration to PQC through migration planning, working with cloud service providers, identifying systems most vulnerable to quantum attacks, and assessing cryptographic inventory submissions from across the Federal Civilian Executive Branch (FCEB).» — CISA PQC, § CISA Approach — https://www.cisa.gov/quantum

```
\tsum := sha256.Sum256([]byte(text))
```

## Полный список активов

| Поверхность | Расположение | Строка | Алгоритм | Риск |
|---|---|---|---|---|
| код | pqreadiness/bankdata.py | 332 | SHA-1 | информационно |
| код | pqreadiness/cbom.py | 132 | SHA-256 | информационно |
| код | pqreadiness/cloud_live.py | 82 | SHA-256 | информационно |
| код | pqreadiness/cloud_live.py | 108 | SHA-256 | информационно |
| код | pqreadiness/collect.py | 211 | SHA-1 | информационно |
| код | pqreadiness/correlation.py | 114 | SHA-256 | информационно |
| код | pqreadiness/harness.py | 862 | SHA-256 | информационно |
| код | pqreadiness/harness.py | 910 | SHA-256 | информационно |
| код | pqreadiness/harness.py | 1238 | SHA-256 | информационно |
| код | pqreadiness/harness.py | 2320 | SHA-256 | информационно |
| код | pqreadiness/harness.py | 2320 | Hash reused across contexts without a domain tag | средний |
| код | pqreadiness/identity.py | 31 | SHA-256 | информационно |
| код | pqreadiness/llm/discovery.py | 474 | SHA-256 | информационно |
| код | pqreadiness/memory.py | 54 | SHA-256 | информационно |
| код | pqreadiness/memory.py | 62 | SHA-256 | информационно |
| код | pqreadiness/research/conflicts.py | 162 | SHA-256 | информационно |
| код | pqreadiness/research/gate.py | 86 | SHA-256 | информационно |
| код | pqreadiness/research/sources.py | 247 | SHA-256 | информационно |
| код | pqreadiness/research/sources.py | 310 | SHA-256 | информационно |
| код | pqreadiness/research/sources.py | 557 | SHA-256 | информационно |
| код | pqreadiness/rulepack.py | 34 | SHA-256 | информационно |
| код | pqreadiness/verification/evidence.py | 361 | SHA-256 | информационно |
| код | pqreadiness/verification/evidence.py | 368 | SHA-256 | информационно |
| код | pqreadiness/vex.py | 166 | SHA-256 | информационно |
| код | pqreadiness/waivers.py | 20 | SHA-256 | информационно |
| код | pqreadiness/xmodule/attack_paths.py | 386 | SHA-256 | информационно |
| код | pqreadiness/xmodule/fuzzing.py | 177 | SHA-256 | информационно |
| код | pqreadiness/xmodule/graph.py | 317 | SHA-256 | информационно |
| код | pqreadiness/xmodule/graph.py | 488 | SHA-256 | информационно |
| код | pqreadiness/xmodule/integration.py | 220 | SHA-256 | информационно |
| код | pqreadiness/xmodule/languages.py | 523 | Hash reused across contexts without a domain tag | средний |
| код | pqreadiness/xmodule/languages.py | 640 | Hash reused across contexts without a domain tag | средний |
| код | pqreadiness/xmodule/languages.py | 669 | Hash reused across contexts without a domain tag | средний |
| код | pqreadiness/xmodule/properties.py | 153 | SHA-256 | информационно |
| код | pqreadiness/xmodule/properties.py | 181 | SHA-256 | информационно |
| код | pqreadiness/xmodule/properties.py | 199 | SHA-256 | информационно |
| код | scripts/build_corpus_citations.py | 110 | SHA-256 | информационно |
| код | scripts/build_crypto_corpus_v2.py | 758 | SHA-1 | информационно |
| код | scripts/build_crypto_corpus_v2.py | 875 | SHA-256 | информационно |
| код | scripts/build_crypto_corpus_v2.py | 1113 | SHA-256 | информационно |
| код | scripts/collect_crypto_corpus.py | 451 | SHA-256 | информационно |
## Охват и свежесть

- Статус проверки: полный. Файлов просмотрено 128, исключено 27, тестовых пропущено 128.
- База: снимок CVE: 468268 записей; OSV, срез 2026-12-11: 8 экосистем, 293329 записей, 2026-12-08 (свежая).
- Учтено в оценке: 41 активов на поверхности source; TLS-эндпоинтов проверено 0.
- Подавлено настройкой: 5 активов; причины и сроки — в политике проекта.

## Паспорт прогона

- Сканер: pqreadiness 0.1.0; профиль: enterprise.
- Проект: `текущий каталог`; версия: 86188452dba2 (2026-12-26).
- Набор правил: rule pack 2026.12.1, хеш правил `4fb93b7aa60ca6a6fc5d7a927b7847cccfecc23acc1705e81d71439d7d74511c`.
- Конфигурация: хеш `1a0d4eaced6428039f2cee958b72c8ba656c0f302dc92f95081f1c6f10a01fe6` (профиль, исключения, подавления, база данных).
- Свежесть данных: 2026-12-26.
- Что входит: исходники, конфигурации, манифесты зависимостей, TLS-проба живого эндпоинта, если она запускалась.
- Тестовые файлы по умолчанию пропускаются (`--include-tests` включает их обратно), поэтому баги реализации в тестах в баллы не входят.
- Вендорный код (`vendor/`, `third_party/`) виден в списке активов (0 шт.), но штраф за него не начисляется.
- Единица учёта — строка файла с одним алгоритмом; одинаковые (поверхность, файл, строка, алгоритм) считаются один раз.
- Повторы одного алгоритма в разных местах дают отдельные строки, а штраф за них затухает внутри одного компонента (папки), не по всему репозиторию.
- Количество активов между прогонами меняется вместе с набором файлов и этими правилами: сравнение по числу активов без учета коммита и профиля не показывает динамику риска.
- Достижимость: для C строится граф вызовов от внешнего ввода; для Go, Rust, Java/Kotlin/C#, JS/TS и Python — эвристика «вызов лежит в экспортируемой функции, и её параметры используются на строке вызова». Статус «неизвестна» значит, что доказать не удалось: это не доказательство недостижимости, и риск она не снижает.


## Методика и ограничения

- Оценка считается детерминированно по правилам реестра алгоритмов, без участия языковой модели.
- Риск разделён на три измерения и не смешивается. «Криптографическая реализация (сегодня)» — слабые и устаревшие алгоритмы в собственном коде: MD5, SHA-1, DES, RC4, TLS 1.0; информационные находки с нулевым штрафом не считаются подтверждёнными проблемами. «Уязвимости зависимостей» — совпадения версий в манифестах с базой уязвимостей; штраф снижает «Риск сегодня», но не PQ-готовность. «PQ-готовность» — квантово-уязвимое, что пока работает штатно: RSA, ECDH, ECDSA, DH. «Риск сегодня» = реализация + зависимости.
- Штраф за повторные находки одного алгоритма затухает (100%, 50%, 25%, дальше 10%), поэтому десять адресов с ECDH не стоят столько же, сколько десять разных дефектов.
- Буква может быть ниже балла: критичная находка ограничивает оценку буквой D, высокая — буквой B, критичный CVE в зависимости — тоже буквой D. Причина ограничения печатается под оценкой, чтобы D при 76 баллах не читалась как ошибка.
- Источники: статический анализ кода, конфигураций и живая TLS-проба эндпоинтов.
- Не проверяются: ключевой материал, HSM, прошивки устройств, трафик внутри шифрованных каналов.
- Отсутствие находки не доказывает отсутствие проблемы: правила покрывают известные API и шаблоны.
- Код в каталогах vendor/ и third_party/ помечен как вендорный: он есть в инвентаре, но не снижает оценку — его чинят обновлением зависимости, а не правкой у себя.

## Карточки уязвимостей

Классы: подтверждённый дефект, вероятный дефект, гипотеза AI, криптографическая рекомендация.

### PQ-62e2fd8f4ff6e5cd — Hash reused across contexts without a domain tag

**Класс:** Вероятный дефект (`probable`, статус проверки `not-verified`)

- **Критичность:** medium
- **Уверенность:** unknown
- **Компонент:** Hash reused across contexts without a domain tag
- **Расположение:** pqreadiness/xmodule/languages.py:669
- **Описание:** Hash reused across contexts without a domain tag
- **Техническое объяснение:** Two hash calls in one file, neither carrying a prefix, label or context argument, share one input space: a challenge from one protocol can be replayed as a commitment in another. A bare sha256 without a prefix is NOT a vulnerability by itself — the rule fires only when two untagged hashes coexist in the same file, and one hash call alone is never reported.
- **Почему это проблема безопасности:** Two hash calls in one file, neither carrying a prefix, label or context argument, share one input space: a challenge from one protocol can be replayed as a commitment in another. A bare sha256 without a prefix is NOT a vulnerability by itself — the rule fires only when two untagged hashes coexist in the same file, and one hash call alone is never reported.
- **Потенциальное влияние:** Two hash calls in one file, neither carrying a prefix, label or context argument, share one input space: a challenge from one protocol can be replayed as a commitment in another. A bare sha256 without a prefix is NOT a vulnerability by itself — the rule fires only when two untagged hashes coexist in the same file, and one hash call alone is never reported.
- **Рекомендации по исправлению:** Prefix every hash input with its purpose: sha256(b"sig-challenge" + …), hash_to_field(msg, DST), HKDF with an info argument
- **Что проверить:** Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- **Доказательства:** String[] pair = new String[]{name, sha256(render(value))};

### PQ-8319644cd672de2e — Hash reused across contexts without a domain tag

**Класс:** Вероятный дефект (`probable`, статус проверки `not-verified`)

- **Критичность:** medium
- **Уверенность:** unknown
- **Компонент:** Hash reused across contexts without a domain tag
- **Расположение:** pqreadiness/xmodule/languages.py:640
- **Описание:** Hash reused across contexts without a domain tag
- **Техническое объяснение:** Two hash calls in one file, neither carrying a prefix, label or context argument, share one input space: a challenge from one protocol can be replayed as a commitment in another. A bare sha256 without a prefix is NOT a vulnerability by itself — the rule fires only when two untagged hashes coexist in the same file, and one hash call alone is never reported.
- **Почему это проблема безопасности:** Two hash calls in one file, neither carrying a prefix, label or context argument, share one input space: a challenge from one protocol can be replayed as a commitment in another. A bare sha256 without a prefix is NOT a vulnerability by itself — the rule fires only when two untagged hashes coexist in the same file, and one hash call alone is never reported.
- **Потенциальное влияние:** Two hash calls in one file, neither carrying a prefix, label or context argument, share one input space: a challenge from one protocol can be replayed as a commitment in another. A bare sha256 without a prefix is NOT a vulnerability by itself — the rule fires only when two untagged hashes coexist in the same file, and one hash call alone is never reported.
- **Рекомендации по исправлению:** Prefix every hash input with its purpose: sha256(b"sig-challenge" + …), hash_to_field(msg, DST), HKDF with an info argument
- **Что проверить:** Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- **Доказательства:** public static String sha256(String text) {

### PQ-91b7558b8a9040d6 — Hash reused across contexts without a domain tag

**Класс:** Вероятный дефект (`probable`, статус проверки `not-verified`)

- **Критичность:** medium
- **Уверенность:** unknown
- **Компонент:** Hash reused across contexts without a domain tag
- **Расположение:** pqreadiness/xmodule/languages.py:523
- **Описание:** Hash reused across contexts without a domain tag
- **Техническое объяснение:** Two hash calls in one file, neither carrying a prefix, label or context argument, share one input space: a challenge from one protocol can be replayed as a commitment in another. A bare sha256 without a prefix is NOT a vulnerability by itself — the rule fires only when two untagged hashes coexist in the same file, and one hash call alone is never reported.
- **Почему это проблема безопасности:** Two hash calls in one file, neither carrying a prefix, label or context argument, share one input space: a challenge from one protocol can be replayed as a commitment in another. A bare sha256 without a prefix is NOT a vulnerability by itself — the rule fires only when two untagged hashes coexist in the same file, and one hash call alone is never reported.
- **Потенциальное влияние:** Two hash calls in one file, neither carrying a prefix, label or context argument, share one input space: a challenge from one protocol can be replayed as a commitment in another. A bare sha256 without a prefix is NOT a vulnerability by itself — the rule fires only when two untagged hashes coexist in the same file, and one hash call alone is never reported.
- **Рекомендации по исправлению:** Prefix every hash input with its purpose: sha256(b"sig-challenge" + …), hash_to_field(msg, DST), HKDF with an info argument
- **Что проверить:** Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- **Доказательства:** \tsum := sha256.Sum256([]byte(text))

### PQ-d0c802da9d90290e — Hash reused across contexts without a domain tag

**Класс:** Вероятный дефект (`probable`, статус проверки `not-verified`)

- **Критичность:** medium
- **Уверенность:** unknown
- **Компонент:** Hash reused across contexts without a domain tag
- **Расположение:** pqreadiness/harness.py:2320
- **Описание:** Hash reused across contexts without a domain tag
- **Техническое объяснение:** Two hash calls in one file, neither carrying a prefix, label or context argument, share one input space: a challenge from one protocol can be replayed as a commitment in another. A bare sha256 without a prefix is NOT a vulnerability by itself — the rule fires only when two untagged hashes coexist in the same file, and one hash call alone is never reported.
- **Почему это проблема безопасности:** Two hash calls in one file, neither carrying a prefix, label or context argument, share one input space: a challenge from one protocol can be replayed as a commitment in another. A bare sha256 without a prefix is NOT a vulnerability by itself — the rule fires only when two untagged hashes coexist in the same file, and one hash call alone is never reported.
- **Потенциальное влияние:** Two hash calls in one file, neither carrying a prefix, label or context argument, share one input space: a challenge from one protocol can be replayed as a commitment in another. A bare sha256 without a prefix is NOT a vulnerability by itself — the rule fires only when two untagged hashes coexist in the same file, and one hash call alone is never reported.
- **Рекомендации по исправлению:** Prefix every hash input with its purpose: sha256(b"sig-challenge" + …), hash_to_field(msg, DST), HKDF with an info argument
- **Что проверить:** Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- **Доказательства:** probe_hash = hashlib.sha256(_canonical(

### PQ-06095c1a7593af5b — SHA-256

**Класс:** Криптографическая рекомендация (`recommendation`, статус проверки `not-verified`)

- **Критичность:** info
- **Уверенность:** unknown
- **Компонент:** SHA-256
- **Расположение:** pqreadiness/waivers.py:20
- **Описание:** SHA-256
- **Техническое объяснение:** No post-quantum exposure for this use today.
- **Почему это проблема безопасности:** No post-quantum exposure for this use today.
- **Потенциальное влияние:** No post-quantum exposure for this use today.
- **Рекомендации по исправлению:** no change
- **Что проверить:** Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- **Доказательства:** return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]

### PQ-0cb553e484c6cbe2 — SHA-256

**Класс:** Криптографическая рекомендация (`recommendation`, статус проверки `not-verified`)

- **Критичность:** info
- **Уверенность:** unknown
- **Компонент:** SHA-256
- **Расположение:** pqreadiness/harness.py:862
- **Описание:** SHA-256
- **Техническое объяснение:** No post-quantum exposure for this use today.
- **Почему это проблема безопасности:** No post-quantum exposure for this use today.
- **Потенциальное влияние:** No post-quantum exposure for this use today.
- **Рекомендации по исправлению:** no change
- **Что проверить:** Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- **Доказательства:** return hashlib.sha256(_canonical(result).encode("utf-8")).hexdigest()

### PQ-18f9d98e80e8bc45 — SHA-256

**Класс:** Криптографическая рекомендация (`recommendation`, статус проверки `not-verified`)

- **Критичность:** info
- **Уверенность:** unknown
- **Компонент:** SHA-256
- **Расположение:** pqreadiness/memory.py:54
- **Описание:** SHA-256
- **Техническое объяснение:** No post-quantum exposure for this use today.
- **Почему это проблема безопасности:** No post-quantum exposure for this use today.
- **Потенциальное влияние:** No post-quantum exposure for this use today.
- **Рекомендации по исправлению:** no change
- **Что проверить:** Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- **Доказательства:** return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]

### PQ-27703c1ff1cb1e3c — SHA-256

**Класс:** Криптографическая рекомендация (`recommendation`, статус проверки `not-verified`)

- **Критичность:** info
- **Уверенность:** unknown
- **Компонент:** SHA-256
- **Расположение:** pqreadiness/verification/evidence.py:361
- **Описание:** SHA-256
- **Техническое объяснение:** No post-quantum exposure for this use today.
- **Почему это проблема безопасности:** No post-quantum exposure for this use today.
- **Потенциальное влияние:** No post-quantum exposure for this use today.
- **Рекомендации по исправлению:** no change
- **Что проверить:** Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- **Доказательства:** return hashlib.sha256(text.encode("utf-8")).hexdigest()

### PQ-2826a33a8528f80e — SHA-256

**Класс:** Криптографическая рекомендация (`recommendation`, статус проверки `not-verified`)

- **Критичность:** info
- **Уверенность:** unknown
- **Компонент:** SHA-256
- **Расположение:** pqreadiness/identity.py:31
- **Описание:** SHA-256
- **Техническое объяснение:** No post-quantum exposure for this use today.
- **Почему это проблема безопасности:** No post-quantum exposure for this use today.
- **Потенциальное влияние:** No post-quantum exposure for this use today.
- **Рекомендации по исправлению:** no change
- **Что проверить:** Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- **Доказательства:** return "PQ-" + hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]

### PQ-29855ac459d1997c — SHA-256

**Класс:** Криптографическая рекомендация (`recommendation`, статус проверки `not-verified`)

- **Критичность:** info
- **Уверенность:** unknown
- **Компонент:** SHA-256
- **Расположение:** pqreadiness/research/sources.py:247
- **Описание:** SHA-256
- **Техническое объяснение:** No post-quantum exposure for this use today.
- **Почему это проблема безопасности:** No post-quantum exposure for this use today.
- **Потенциальное влияние:** No post-quantum exposure for this use today.
- **Рекомендации по исправлению:** no change
- **Что проверить:** Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- **Доказательства:** return "doc:" + hashlib.sha256(text.encode("utf-8")).hexdigest()

### PQ-2e07491cd6794de9 — SHA-256

**Класс:** Криптографическая рекомендация (`recommendation`, статус проверки `not-verified`)

- **Критичность:** info
- **Уверенность:** unknown
- **Компонент:** SHA-256
- **Расположение:** pqreadiness/xmodule/properties.py:153
- **Описание:** SHA-256
- **Техническое объяснение:** No post-quantum exposure for this use today.
- **Почему это проблема безопасности:** No post-quantum exposure for this use today.
- **Потенциальное влияние:** No post-quantum exposure for this use today.
- **Рекомендации по исправлению:** no change
- **Что проверить:** Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- **Доказательства:** return hashlib.sha256(":".join(parts).encode()).hexdigest()[:12]

### PQ-3571a0c0fb73286c — SHA-256

**Класс:** Криптографическая рекомендация (`recommendation`, статус проверки `not-verified`)

- **Критичность:** info
- **Уверенность:** unknown
- **Компонент:** SHA-256
- **Расположение:** pqreadiness/cbom.py:132
- **Описание:** SHA-256
- **Техническое объяснение:** No post-quantum exposure for this use today.
- **Почему это проблема безопасности:** No post-quantum exposure for this use today.
- **Потенциальное влияние:** No post-quantum exposure for this use today.
- **Рекомендации по исправлению:** no change
- **Что проверить:** Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- **Доказательства:** digest = hashlib.sha256(payload).hexdigest()

### PQ-3750a7504f802849 — SHA-256

**Класс:** Криптографическая рекомендация (`recommendation`, статус проверки `not-verified`)

- **Критичность:** info
- **Уверенность:** unknown
- **Компонент:** SHA-256
- **Расположение:** scripts/build_crypto_corpus_v2.py:875
- **Описание:** SHA-256
- **Техническое объяснение:** No post-quantum exposure for this use today.
- **Почему это проблема безопасности:** No post-quantum exposure for this use today.
- **Потенциальное влияние:** No post-quantum exposure for this use today.
- **Рекомендации по исправлению:** no change
- **Что проверить:** Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- **Доказательства:** "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),

### PQ-3867f7a9c56ae192 — SHA-256

**Класс:** Криптографическая рекомендация (`recommendation`, статус проверки `not-verified`)

- **Критичность:** info
- **Уверенность:** unknown
- **Компонент:** SHA-256
- **Расположение:** pqreadiness/xmodule/fuzzing.py:177
- **Описание:** SHA-256
- **Техническое объяснение:** No post-quantum exposure for this use today.
- **Почему это проблема безопасности:** No post-quantum exposure for this use today.
- **Потенциальное влияние:** No post-quantum exposure for this use today.
- **Рекомендации по исправлению:** no change
- **Что проверить:** Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- **Доказательства:** digest = hashlib.sha256(

### PQ-3c5034e9c000187f — SHA-256

**Класс:** Криптографическая рекомендация (`recommendation`, статус проверки `not-verified`)

- **Критичность:** info
- **Уверенность:** unknown
- **Компонент:** SHA-256
- **Расположение:** pqreadiness/memory.py:62
- **Описание:** SHA-256
- **Техническое объяснение:** No post-quantum exposure for this use today.
- **Почему это проблема безопасности:** No post-quantum exposure for this use today.
- **Потенциальное влияние:** No post-quantum exposure for this use today.
- **Рекомендации по исправлению:** no change
- **Что проверить:** Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- **Доказательства:** return hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]

### PQ-402be6b1e4abd053 — SHA-256

**Класс:** Криптографическая рекомендация (`recommendation`, статус проверки `not-verified`)

- **Критичность:** info
- **Уверенность:** unknown
- **Компонент:** SHA-256
- **Расположение:** pqreadiness/harness.py:910
- **Описание:** SHA-256
- **Техническое объяснение:** No post-quantum exposure for this use today.
- **Почему это проблема безопасности:** No post-quantum exposure for this use today.
- **Потенциальное влияние:** No post-quantum exposure for this use today.
- **Рекомендации по исправлению:** no change
- **Что проверить:** Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- **Доказательства:** return len(raw) == hashlib.sha256().digest_size

### PQ-50a041d89874f663 — SHA-256

**Класс:** Криптографическая рекомендация (`recommendation`, статус проверки `not-verified`)

- **Критичность:** info
- **Уверенность:** unknown
- **Компонент:** SHA-256
- **Расположение:** pqreadiness/harness.py:1238
- **Описание:** SHA-256
- **Техническое объяснение:** No post-quantum exposure for this use today.
- **Почему это проблема безопасности:** No post-quantum exposure for this use today.
- **Потенциальное влияние:** No post-quantum exposure for this use today.
- **Рекомендации по исправлению:** no change
- **Что проверить:** Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- **Доказательства:** probe_hash = hashlib.sha256(script.encode("utf-8")).hexdigest()

### PQ-54d7fd8a21423ca7 — SHA-1

**Класс:** Криптографическая рекомендация (`recommendation`, статус проверки `not-verified`)

- **Критичность:** info
- **Уверенность:** unknown
- **Компонент:** SHA-1
- **Расположение:** pqreadiness/collect.py:211
- **Описание:** SHA-1
- **Техническое объяснение:** SHA-1 is deprecated by its own ecosystem and fails current policy.
- **Почему это проблема безопасности:** SHA-1 is deprecated by its own ecosystem and fails current policy.
- **Потенциальное влияние:** SHA-1 is deprecated by its own ecosystem and fails current policy.
- **Рекомендации по исправлению:** SHA-256 or SHA-3
- **Что проверить:** Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- **Доказательства:** return self.root / (hashlib.sha1(url.encode(), usedforsecurity=False).hexdigest() + ".json")

### PQ-590c653282a775d2 — SHA-256

**Класс:** Криптографическая рекомендация (`recommendation`, статус проверки `not-verified`)

- **Критичность:** info
- **Уверенность:** unknown
- **Компонент:** SHA-256
- **Расположение:** pqreadiness/research/sources.py:557
- **Описание:** SHA-256
- **Техническое объяснение:** No post-quantum exposure for this use today.
- **Почему это проблема безопасности:** No post-quantum exposure for this use today.
- **Потенциальное влияние:** No post-quantum exposure for this use today.
- **Рекомендации по исправлению:** no change
- **Что проверить:** Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- **Доказательства:** "conflict_id": "conf-" + hashlib.sha256(

### PQ-5e75a29d90f62c36 — SHA-256

**Класс:** Криптографическая рекомендация (`recommendation`, статус проверки `not-verified`)

- **Критичность:** info
- **Уверенность:** unknown
- **Компонент:** SHA-256
- **Расположение:** pqreadiness/xmodule/properties.py:181
- **Описание:** SHA-256
- **Техническое объяснение:** No post-quantum exposure for this use today.
- **Почему это проблема безопасности:** No post-quantum exposure for this use today.
- **Потенциальное влияние:** No post-quantum exposure for this use today.
- **Рекомендации по исправлению:** no change
- **Что проверить:** Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- **Доказательства:** digest = hashlib.sha256(

### PQ-66fad923feed4071 — SHA-256

**Класс:** Криптографическая рекомендация (`recommendation`, статус проверки `not-verified`)

- **Критичность:** info
- **Уверенность:** unknown
- **Компонент:** SHA-256
- **Расположение:** pqreadiness/cloud_live.py:82
- **Описание:** SHA-256
- **Техническое объяснение:** No post-quantum exposure for this use today.
- **Почему это проблема безопасности:** No post-quantum exposure for this use today.
- **Потенциальное влияние:** No post-quantum exposure for this use today.
- **Рекомендации по исправлению:** no change
- **Что проверить:** Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- **Доказательства:** payload_hash = hashlib.sha256(body).hexdigest()
- **Связанные участки кода:** pqreadiness/cloud_live.py:64; pqreadiness/cloud_live.py:82

### PQ-7cdfd9af35135bfa — SHA-256

**Класс:** Криптографическая рекомендация (`recommendation`, статус проверки `not-verified`)

- **Критичность:** info
- **Уверенность:** unknown
- **Компонент:** SHA-256
- **Расположение:** pqreadiness/rulepack.py:34
- **Описание:** SHA-256
- **Техническое объяснение:** No post-quantum exposure for this use today.
- **Почему это проблема безопасности:** No post-quantum exposure for this use today.
- **Потенциальное влияние:** No post-quantum exposure for this use today.
- **Рекомендации по исправлению:** no change
- **Что проверить:** Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- **Доказательства:** return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()
- **Связанные участки кода:** pqreadiness/policy.py:543; pqreadiness/rulepack.py:33; pqreadiness/rulepack.py:34

### PQ-7f5a6be79fff0c02 — SHA-256

**Класс:** Криптографическая рекомендация (`recommendation`, статус проверки `not-verified`)

- **Критичность:** info
- **Уверенность:** unknown
- **Компонент:** SHA-256
- **Расположение:** pqreadiness/llm/discovery.py:474
- **Описание:** SHA-256
- **Техническое объяснение:** No post-quantum exposure for this use today.
- **Почему это проблема безопасности:** No post-quantum exposure for this use today.
- **Потенциальное влияние:** No post-quantum exposure for this use today.
- **Рекомендации по исправлению:** no change
- **Что проверить:** Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- **Доказательства:** prompt_chars=len(prompt), prompt_sha256=hashlib.sha256(prompt.encode("utf-8")).hexdigest(),

### PQ-854bdd4309bbf70d — SHA-256

**Класс:** Криптографическая рекомендация (`recommendation`, статус проверки `not-verified`)

- **Критичность:** info
- **Уверенность:** unknown
- **Компонент:** SHA-256
- **Расположение:** scripts/collect_crypto_corpus.py:451
- **Описание:** SHA-256
- **Техническое объяснение:** No post-quantum exposure for this use today.
- **Почему это проблема безопасности:** No post-quantum exposure for this use today.
- **Потенциальное влияние:** No post-quantum exposure for this use today.
- **Рекомендации по исправлению:** no change
- **Что проверить:** Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- **Доказательства:** doc["sha256"] = hashlib.sha256(doc["text"].encode("utf-8")).hexdigest()

### PQ-8f3fbf3cf7306104 — SHA-256

**Класс:** Криптографическая рекомендация (`recommendation`, статус проверки `not-verified`)

- **Критичность:** info
- **Уверенность:** unknown
- **Компонент:** SHA-256
- **Расположение:** pqreadiness/harness.py:2320
- **Описание:** SHA-256
- **Техническое объяснение:** No post-quantum exposure for this use today.
- **Почему это проблема безопасности:** No post-quantum exposure for this use today.
- **Потенциальное влияние:** No post-quantum exposure for this use today.
- **Рекомендации по исправлению:** no change
- **Что проверить:** Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- **Доказательства:** probe_hash = hashlib.sha256(_canonical(

### PQ-a9b8f8e021b2510a — SHA-256

**Класс:** Криптографическая рекомендация (`recommendation`, статус проверки `not-verified`)

- **Критичность:** info
- **Уверенность:** unknown
- **Компонент:** SHA-256
- **Расположение:** pqreadiness/vex.py:166
- **Описание:** SHA-256
- **Техническое объяснение:** No post-quantum exposure for this use today.
- **Почему это проблема безопасности:** No post-quantum exposure for this use today.
- **Потенциальное влияние:** No post-quantum exposure for this use today.
- **Рекомендации по исправлению:** no change
- **Что проверить:** Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- **Доказательства:** digest = hashlib.sha256(f"{scan_target}|{finding_id}".encode("utf-8")).hexdigest()

### PQ-ad074decc2943295 — SHA-256

**Класс:** Криптографическая рекомендация (`recommendation`, статус проверки `not-verified`)

- **Критичность:** info
- **Уверенность:** unknown
- **Компонент:** SHA-256
- **Расположение:** scripts/build_crypto_corpus_v2.py:1113
- **Описание:** SHA-256
- **Техническое объяснение:** No post-quantum exposure for this use today.
- **Почему это проблема безопасности:** No post-quantum exposure for this use today.
- **Потенциальное влияние:** No post-quantum exposure for this use today.
- **Рекомендации по исправлению:** no change
- **Что проверить:** Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- **Доказательства:** doc["sha256"] = hashlib.sha256(text.encode("utf-8")).hexdigest()

### PQ-aeb0543468f2927e — SHA-256

**Класс:** Криптографическая рекомендация (`recommendation`, статус проверки `not-verified`)

- **Критичность:** info
- **Уверенность:** unknown
- **Компонент:** SHA-256
- **Расположение:** pqreadiness/correlation.py:114
- **Описание:** SHA-256
- **Техническое объяснение:** No post-quantum exposure for this use today.
- **Почему это проблема безопасности:** No post-quantum exposure for this use today.
- **Потенциальное влияние:** No post-quantum exposure for this use today.
- **Рекомендации по исправлению:** no change
- **Что проверить:** Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- **Доказательства:** fingerprint = hashlib.sha256("|".join(sorted(member_ids)).encode("utf-8")).hexdigest()[:12]

### PQ-b54b8fdb1e1fca1b — SHA-256

**Класс:** Криптографическая рекомендация (`recommendation`, статус проверки `not-verified`)

- **Критичность:** info
- **Уверенность:** unknown
- **Компонент:** SHA-256
- **Расположение:** pqreadiness/cloud_live.py:108
- **Описание:** SHA-256
- **Техническое объяснение:** No post-quantum exposure for this use today.
- **Почему это проблема безопасности:** No post-quantum exposure for this use today.
- **Потенциальное влияние:** No post-quantum exposure for this use today.
- **Рекомендации по исправлению:** no change
- **Что проверить:** Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- **Доказательства:** hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),

### PQ-ce876a7d4eca9686 — SHA-256

**Класс:** Криптографическая рекомендация (`recommendation`, статус проверки `not-verified`)

- **Критичность:** info
- **Уверенность:** unknown
- **Компонент:** SHA-256
- **Расположение:** pqreadiness/research/sources.py:310
- **Описание:** SHA-256
- **Техническое объяснение:** No post-quantum exposure for this use today.
- **Почему это проблема безопасности:** No post-quantum exposure for this use today.
- **Потенциальное влияние:** No post-quantum exposure for this use today.
- **Рекомендации по исправлению:** no change
- **Что проверить:** Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- **Доказательства:** return "sha256:" + hashlib.sha256(content).hexdigest()

### PQ-ce8932b9de2776e6 — SHA-1

**Класс:** Криптографическая рекомендация (`recommendation`, статус проверки `not-verified`)

- **Критичность:** info
- **Уверенность:** unknown
- **Компонент:** SHA-1
- **Расположение:** pqreadiness/bankdata.py:332
- **Описание:** SHA-1
- **Техническое объяснение:** SHA-1 is deprecated by its own ecosystem and fails current policy.
- **Почему это проблема безопасности:** SHA-1 is deprecated by its own ecosystem and fails current policy.
- **Потенциальное влияние:** SHA-1 is deprecated by its own ecosystem and fails current policy.
- **Рекомендации по исправлению:** SHA-256 or SHA-3
- **Что проверить:** Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- **Доказательства:** digest = hashlib.sha1(usedforsecurity=False)

### PQ-cfced637ae303a0d — SHA-256

**Класс:** Криптографическая рекомендация (`recommendation`, статус проверки `not-verified`)

- **Критичность:** info
- **Уверенность:** unknown
- **Компонент:** SHA-256
- **Расположение:** scripts/build_corpus_citations.py:110
- **Описание:** SHA-256
- **Техническое объяснение:** No post-quantum exposure for this use today.
- **Почему это проблема безопасности:** No post-quantum exposure for this use today.
- **Потенциальное влияние:** No post-quantum exposure for this use today.
- **Рекомендации по исправлению:** no change
- **Что проверить:** Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- **Доказательства:** digest = hashlib.sha256(corpus_path.read_bytes()).hexdigest()[:16]

### PQ-d6888c29e80d59d1 — SHA-256

**Класс:** Криптографическая рекомендация (`recommendation`, статус проверки `not-verified`)

- **Критичность:** info
- **Уверенность:** unknown
- **Компонент:** SHA-256
- **Расположение:** pqreadiness/xmodule/integration.py:220
- **Описание:** SHA-256
- **Техническое объяснение:** No post-quantum exposure for this use today.
- **Почему это проблема безопасности:** No post-quantum exposure for this use today.
- **Потенциальное влияние:** No post-quantum exposure for this use today.
- **Рекомендации по исправлению:** no change
- **Что проверить:** Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- **Доказательства:** content_hash = hashlib.sha256(identity.encode("utf-8")).hexdigest()

### PQ-da9d5fc40ad038a4 — SHA-256

**Класс:** Криптографическая рекомендация (`recommendation`, статус проверки `not-verified`)

- **Критичность:** info
- **Уверенность:** unknown
- **Компонент:** SHA-256
- **Расположение:** pqreadiness/xmodule/graph.py:488
- **Описание:** SHA-256
- **Техническое объяснение:** No post-quantum exposure for this use today.
- **Почему это проблема безопасности:** No post-quantum exposure for this use today.
- **Потенциальное влияние:** No post-quantum exposure for this use today.
- **Рекомендации по исправлению:** no change
- **Что проверить:** Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- **Доказательства:** content_hash = hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()

### PQ-e6ae91389ac98c2a — SHA-256

**Класс:** Криптографическая рекомендация (`recommendation`, статус проверки `not-verified`)

- **Критичность:** info
- **Уверенность:** unknown
- **Компонент:** SHA-256
- **Расположение:** pqreadiness/research/gate.py:86
- **Описание:** SHA-256
- **Техническое объяснение:** No post-quantum exposure for this use today.
- **Почему это проблема безопасности:** No post-quantum exposure for this use today.
- **Потенциальное влияние:** No post-quantum exposure for this use today.
- **Рекомендации по исправлению:** no change
- **Что проверить:** Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- **Доказательства:** return hashlib.sha256(encoded).hexdigest()

### PQ-ed9ee498f08dc7a1 — SHA-256

**Класс:** Криптографическая рекомендация (`recommendation`, статус проверки `not-verified`)

- **Критичность:** info
- **Уверенность:** unknown
- **Компонент:** SHA-256
- **Расположение:** pqreadiness/research/conflicts.py:162
- **Описание:** SHA-256
- **Техническое объяснение:** No post-quantum exposure for this use today.
- **Почему это проблема безопасности:** No post-quantum exposure for this use today.
- **Потенциальное влияние:** No post-quantum exposure for this use today.
- **Рекомендации по исправлению:** no change
- **Что проверить:** Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- **Доказательства:** conflict_id = "conf-" + hashlib.sha256(seed.encode("utf-8")).hexdigest()[:16]

### PQ-edc860963a287671 — SHA-1

**Класс:** Криптографическая рекомендация (`recommendation`, статус проверки `not-verified`)

- **Критичность:** info
- **Уверенность:** unknown
- **Компонент:** SHA-1
- **Расположение:** scripts/build_crypto_corpus_v2.py:758
- **Описание:** SHA-1
- **Техническое объяснение:** SHA-1 is deprecated by its own ecosystem and fails current policy.
- **Почему это проблема безопасности:** SHA-1 is deprecated by its own ecosystem and fails current policy.
- **Потенциальное влияние:** SHA-1 is deprecated by its own ecosystem and fails current policy.
- **Рекомендации по исправлению:** SHA-256 or SHA-3
- **Что проверить:** Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- **Доказательства:** hashlib.sha1("\n".join(block_text(b) for b in run).encode(),

### PQ-fab34beed4abcb7d — SHA-256

**Класс:** Криптографическая рекомендация (`recommendation`, статус проверки `not-verified`)

- **Критичность:** info
- **Уверенность:** unknown
- **Компонент:** SHA-256
- **Расположение:** pqreadiness/xmodule/graph.py:317
- **Описание:** SHA-256
- **Техническое объяснение:** No post-quantum exposure for this use today.
- **Почему это проблема безопасности:** No post-quantum exposure for this use today.
- **Потенциальное влияние:** No post-quantum exposure for this use today.
- **Рекомендации по исправлению:** no change
- **Что проверить:** Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- **Доказательства:** digest=hashlib.sha256(text.encode("utf-8", "replace")).hexdigest(),

### PQ-feae9be00d0bf768 — SHA-256

**Класс:** Криптографическая рекомендация (`recommendation`, статус проверки `not-verified`)

- **Критичность:** info
- **Уверенность:** unknown
- **Компонент:** SHA-256
- **Расположение:** pqreadiness/xmodule/attack_paths.py:386
- **Описание:** SHA-256
- **Техническое объяснение:** No post-quantum exposure for this use today.
- **Почему это проблема безопасности:** No post-quantum exposure for this use today.
- **Потенциальное влияние:** No post-quantum exposure for this use today.
- **Рекомендации по исправлению:** no change
- **Что проверить:** Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- **Доказательства:** chain_id = "AP-" + hashlib.sha256(


## Краткое резюме

- Карточек уязвимостей: 39 (подтверждено 0, вероятных 4, гипотез AI 0, рекомендаций 35).
- Цель: .

## Область анализа

- Цель сканирования: ..

## Методика

- Статический анализ криптографических примитивов и реализации; необязательные модули: deep-анализ путей атаки и корреляции, проверка гипотез движком Verification Engine, локальная research-база.

## Ограничения анализа

- Результат показывает области риска, а не гарантирует отсутствие уязвимостей.
- Динамическое подтверждение возможно только в изолированном harness; без него дефект остаётся вероятным.
- Гипотезы AI не считаются подтверждёнными без подтверждения Verification Engine.

## Подтверждённые дефекты

- Нет подтверждённых дефектов.

## Вероятные дефекты

- PQ-62e2fd8f4ff6e5cd: Hash reused across contexts without a domain tag
- PQ-8319644cd672de2e: Hash reused across contexts without a domain tag
- PQ-91b7558b8a9040d6: Hash reused across contexts without a domain tag
- PQ-d0c802da9d90290e: Hash reused across contexts without a domain tag

## Выявленные гипотезы AI

- Гипотез AI нет.

## Требует ручной проверки

- PQ-62e2fd8f4ff6e5cd: Hash reused across contexts without a domain tag
- PQ-8319644cd672de2e: Hash reused across contexts without a domain tag
- PQ-91b7558b8a9040d6: Hash reused across contexts without a domain tag
- PQ-d0c802da9d90290e: Hash reused across contexts without a domain tag
- PQ-06095c1a7593af5b: SHA-256
- PQ-0cb553e484c6cbe2: SHA-256
- PQ-18f9d98e80e8bc45: SHA-256
- PQ-27703c1ff1cb1e3c: SHA-256
- PQ-2826a33a8528f80e: SHA-256
- PQ-29855ac459d1997c: SHA-256
- PQ-2e07491cd6794de9: SHA-256
- PQ-3571a0c0fb73286c: SHA-256
- PQ-3750a7504f802849: SHA-256
- PQ-3867f7a9c56ae192: SHA-256
- PQ-3c5034e9c000187f: SHA-256
- PQ-402be6b1e4abd053: SHA-256
- PQ-50a041d89874f663: SHA-256
- PQ-54d7fd8a21423ca7: SHA-1
- PQ-590c653282a775d2: SHA-256
- PQ-5e75a29d90f62c36: SHA-256
- PQ-66fad923feed4071: SHA-256
- PQ-7cdfd9af35135bfa: SHA-256
- PQ-7f5a6be79fff0c02: SHA-256
- PQ-854bdd4309bbf70d: SHA-256
- PQ-8f3fbf3cf7306104: SHA-256
- PQ-a9b8f8e021b2510a: SHA-256
- PQ-ad074decc2943295: SHA-256
- PQ-aeb0543468f2927e: SHA-256
- PQ-b54b8fdb1e1fca1b: SHA-256
- PQ-ce876a7d4eca9686: SHA-256
- PQ-ce8932b9de2776e6: SHA-1
- PQ-cfced637ae303a0d: SHA-256
- PQ-d6888c29e80d59d1: SHA-256
- PQ-da9d5fc40ad038a4: SHA-256
- PQ-e6ae91389ac98c2a: SHA-256
- PQ-ed9ee498f08dc7a1: SHA-256
- PQ-edc860963a287671: SHA-1
- PQ-fab34beed4abcb7d: SHA-256
- PQ-feae9be00d0bf768: SHA-256

## Пути атаки

- Пути атаки не строились или не найдены.

## Анализ эксплуатируемости

- Оценка эксплуатируемости не запрашивалась.

## План устранения

- PQ-62e2fd8f4ff6e5cd: Prefix every hash input with its purpose: sha256(b"sig-challenge" + …), hash_to_field(msg, DST), HKDF with an info argument
- PQ-8319644cd672de2e: Prefix every hash input with its purpose: sha256(b"sig-challenge" + …), hash_to_field(msg, DST), HKDF with an info argument
- PQ-91b7558b8a9040d6: Prefix every hash input with its purpose: sha256(b"sig-challenge" + …), hash_to_field(msg, DST), HKDF with an info argument
- PQ-d0c802da9d90290e: Prefix every hash input with its purpose: sha256(b"sig-challenge" + …), hash_to_field(msg, DST), HKDF with an info argument
- PQ-06095c1a7593af5b: no change
- PQ-0cb553e484c6cbe2: no change
- PQ-18f9d98e80e8bc45: no change
- PQ-27703c1ff1cb1e3c: no change
- PQ-2826a33a8528f80e: no change
- PQ-29855ac459d1997c: no change
- PQ-2e07491cd6794de9: no change
- PQ-3571a0c0fb73286c: no change
- PQ-3750a7504f802849: no change
- PQ-3867f7a9c56ae192: no change
- PQ-3c5034e9c000187f: no change
- PQ-402be6b1e4abd053: no change
- PQ-50a041d89874f663: no change
- PQ-54d7fd8a21423ca7: SHA-256 or SHA-3
- PQ-590c653282a775d2: no change
- PQ-5e75a29d90f62c36: no change
- PQ-66fad923feed4071: no change
- PQ-7cdfd9af35135bfa: no change
- PQ-7f5a6be79fff0c02: no change
- PQ-854bdd4309bbf70d: no change
- PQ-8f3fbf3cf7306104: no change
- PQ-a9b8f8e021b2510a: no change
- PQ-ad074decc2943295: no change
- PQ-aeb0543468f2927e: no change
- PQ-b54b8fdb1e1fca1b: no change
- PQ-ce876a7d4eca9686: no change
- PQ-ce8932b9de2776e6: SHA-256 or SHA-3
- PQ-cfced637ae303a0d: no change
- PQ-d6888c29e80d59d1: no change
- PQ-da9d5fc40ad038a4: no change
- PQ-e6ae91389ac98c2a: no change
- PQ-ed9ee498f08dc7a1: no change
- PQ-edc860963a287671: SHA-256 or SHA-3
- PQ-fab34beed4abcb7d: no change
- PQ-feae9be00d0bf768: no change

## Рекомендации по проверке

- PQ-62e2fd8f4ff6e5cd: Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- PQ-8319644cd672de2e: Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- PQ-91b7558b8a9040d6: Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- PQ-d0c802da9d90290e: Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- PQ-06095c1a7593af5b: Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- PQ-0cb553e484c6cbe2: Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- PQ-18f9d98e80e8bc45: Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- PQ-27703c1ff1cb1e3c: Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- PQ-2826a33a8528f80e: Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- PQ-29855ac459d1997c: Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- PQ-2e07491cd6794de9: Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- PQ-3571a0c0fb73286c: Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- PQ-3750a7504f802849: Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- PQ-3867f7a9c56ae192: Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- PQ-3c5034e9c000187f: Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- PQ-402be6b1e4abd053: Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- PQ-50a041d89874f663: Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- PQ-54d7fd8a21423ca7: Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- PQ-590c653282a775d2: Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- PQ-5e75a29d90f62c36: Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- PQ-66fad923feed4071: Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- PQ-7cdfd9af35135bfa: Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- PQ-7f5a6be79fff0c02: Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- PQ-854bdd4309bbf70d: Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- PQ-8f3fbf3cf7306104: Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- PQ-a9b8f8e021b2510a: Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- PQ-ad074decc2943295: Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- PQ-aeb0543468f2927e: Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- PQ-b54b8fdb1e1fca1b: Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- PQ-ce876a7d4eca9686: Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- PQ-ce8932b9de2776e6: Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- PQ-cfced637ae303a0d: Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- PQ-d6888c29e80d59d1: Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- PQ-da9d5fc40ad038a4: Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- PQ-e6ae91389ac98c2a: Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- PQ-ed9ee498f08dc7a1: Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- PQ-edc860963a287671: Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- PQ-fab34beed4abcb7d: Повторить проверку в изолированном harness и приложить результат подтверждающего теста.
- PQ-feae9be00d0bf768: Повторить проверку в изолированном harness и приложить результат подтверждающего теста.

## Технические источники

- Технические источники не указаны.

## Приложение: криптографический профиль

- Профиль: enterprise.
