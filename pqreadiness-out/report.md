# Отчёт о готовности к постквантовой миграции: текущий каталог

Дата: 2026-12-17 06:52 UTC. Инструмент: pqreadiness.

Источник: https://github.com/vladimirkiyan1256-design/pqreadiness

## Сводка

- Риск сегодня: C (61.0 из 100) — заметные слабости: устаревшие режимы, короткие ключи
- Готовность к постквантовой миграции: A (100.0 из 100) — квантово-уязвимые, но рабочие сегодня алгоритмы
- Найдено активов: 30 (критично 0, высоких 4, средних 1, низких 0)
- Квантово-уязвимых: 0; устаревших: 3
- Просканировано файлов: 117; эндпоинтов: 0
- По категориям: implementation_bug 1, weak_primitive 29
- По контексту использования: хеширование 25, MAC 1, подпись 2, не определён 2
- Зависимостей в манифестах: 8 — уязвимых версий не найдено (сверено по: снимок CVE: 468268 записей; OSV, срез 2026-12-11: 8 экосистем, 293329 записей)
- Подавлено по базе исключений: 5
- Пропущено тестовых файлов (юнит-тесты, по умолчанию): 87
- Исключено по умолчанию: 17 файлов (тестовые корпуса, примеры и бенчмарки по умолчанию)

## Что делать в первую очередь

| Актив | Где | Риск | Контекст | Замена |
|---|---|---|---|---|
| MAC verified with a key the signer does not use | pqreadiness/detect/library_models.py:106 | высокий | MAC | Derive both MAC keys from one shared secret with an explicit context |
| TLS certificate verification disabled | pqreadiness/detect/py_state.py:219 | высокий | подпись | Verify the chain: drop InsecureSkipVerify / rejectUnauthorized:false / verify=False and pin or trust the CA instead |
| TLS certificate verification disabled | pqreadiness/detect/py_state.py:307 | высокий | подпись | Verify the chain: drop InsecureSkipVerify / rejectUnauthorized:false / verify=False and pin or trust the CA instead |
| TLS certificate verification disabled | pqreadiness/detect/py_state.py:315 | высокий | не определён | Verify the chain: drop InsecureSkipVerify / rejectUnauthorized:false / verify=False and pin or trust the CA instead |
| Weak TLS/SSL protocol configured | examples/demo-app/app.py:16 | средний | не определён |  |

## Модель угроз

- Защищаемые активы: криптографические материалы, видимые статическому анализу, — 30 актив(ов) на поверхностях: код (код, конфигурации, TLS-пробы эндпоинтов).
- Нарушитель не персонифицирован; рассматриваются три класса возможностей: пассивный перехват записанного трафика, подделка подписи или MAC через баг реализации, внедрение уязвимой зависимости в цепочке поставки.
- HNDL: квантово-уязвимых активов в найденном инвентаре нет.
- Подделка данных: 4 баг(ов) реализации криптографии — на уязвимом пути возможны обход проверки подписи или MAC и утечка секрета.
- Ограничения: вне области анализа остаются ключевой материал, HSM, прошивки и содержимое шифрованных каналов; отсутствие находки не доказывает отсутствие проблемы.
- Это структурное описание угроз по данным сканирования, а не полноценный аудит безопасности системы.

## План миграции

### Волна 2 — код и конфигурация, 1–6 месяцев

Замены локальные и проверяются обычными тестами: TLS certificate verification disabled, MAC verified with a key the signer does not use и Weak TLS/SSL protocol configured.

- Разобрать найденное в коде и конфигурациях: TLS certificate verification disabled, MAC verified with a key the signer does not use и Weak TLS/SSL protocol configured


Как проверить, что проблема устранена: после исправлений перезапустите скан по тому же пути — `pqreadiness scan <путь> --out <каталог> --pdf`; в CI ставьте гейт `--fail-on C --fail-on-new high`, чтобы сборка падала при появлении новых находок уровня critical/high. Совпадение находок до и после видно по стабильным ID в `scan.json`.

## Проблемные места

Показаны находки с риском выше информационного: файл, строка, фрагмент кода и замена. Дальше по убыванию риска.

### pqreadiness/detect/library_models.py

**код · строка 106 · MAC verified with a key the signer does not use · высокий**

Причина: Ошибка реализации: алгоритм может быть верным, но код ослабляет его.

Почему это баг: The verification function builds its own HMAC with a literal key or a variable the signing function never receives, so the two sides compute over different key material: honest tags fail, and a tag over a different message can validate (CWE-347). The rule judges a verify function that constructs the MAC itself; comparing tags without a constant-time guard or ignoring the verify result are the other authentication rules' business.

Замена: Derive both MAC keys from one shared secret with an explicit context

Достижимость: Достижимость не определена: место вне распознанных функций.

Первоисточник: «In 2027, NIAP will no longer accept products for certification that have not started their quantum transition, and will begin archiving certificates of products that do not conform to these PPs.» — NSA-CNSA-2.0-FAQ, § Q: What policies should I follow to meet NSS algorithm requirements? — https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF

```
"hmac.New takes the authentication key",
```

### pqreadiness/detect/py_state.py

**код · строка 219 · TLS certificate verification disabled · высокий**

Причина: Ошибка реализации: алгоритм может быть верным, но код ослабляет его.

Почему это баг: With verification off any certificate is accepted, so a network attacker answers with their own key and reads or rewrites the traffic (CWE-295). It is the usual shortcut on a self-signed test endpoint that then ships, and bounty programmes pay for it. Confirm the call sits on a path that reaches a network peer: a client built for a test harness is not a bug.

Замена: Verify the chain: drop InsecureSkipVerify / rejectUnauthorized:false / verify=False and pin or trust the CA instead

Достижимость: Достижимость не определена: место вне распознанных функций.

Первоисточник: «The TLS 1.3 handshake protocol employs key agreement algorithms and digital signature algorithms that could be broken by the development of a large-scale quantum computer TRANSITION.» — RFC 8773, § Motivation and Design Rationale — https://www.rfc-editor.org/rfc/rfc8773.txt

```
_TLS_VERIFY_CONST = re.compile(r"(?i)(CERT_NONE|verify_none)")
```

**код · строки 307–315 (2 вхождения) · TLS certificate verification disabled · высокий**

Причина: Ошибка реализации: алгоритм может быть верным, но код ослабляет его.

Почему это баг: With verification off any certificate is accepted, so a network attacker answers with their own key and reads or rewrites the traffic (CWE-295). It is the usual shortcut on a self-signed test endpoint that then ships, and bounty programmes pay for it. Confirm the call sits on a path that reaches a network peer: a client built for a test harness is not a bug.

Замена: Verify the chain: drop InsecureSkipVerify / rejectUnauthorized:false / verify=False and pin or trust the CA instead

Достижимость: Достижимость не определена: место внутри приватной функции `_check_tls` — до неё нет пути от публичного API в пределах файла.

Первоисточник: «The TLS 1.3 handshake protocol employs key agreement algorithms and digital signature algorithms that could be broken by the development of a large-scale quantum computer TRANSITION.» — RFC 8773, § Motivation and Design Rationale — https://www.rfc-editor.org/rfc/rfc8773.txt

```
message="verify_mode выставлен в CERT_NONE: "
```

### examples/demo-app/app.py

**код · строка 16 · Weak TLS/SSL protocol configured · средний**

Причина: Алгоритм ослаблен: параметры или режим не соответствуют текущим требованиям.

Замена: 

Достижимость: Достижимость не определена: место вне распознанных функций.

Первоисточник: «The TLS 1.3 handshake protocol employs key agreement algorithms and digital signature algorithms that could be broken by the development of a large-scale quantum computer TRANSITION.» — RFC 8773, § Motivation and Design Rationale — https://www.rfc-editor.org/rfc/rfc8773.txt

```
вызов ssl.SSLContext использует устаревший протокол SSL/TLS
```

## Полный список активов

| Поверхность | Расположение | Строка | Алгоритм | Риск |
|---|---|---|---|---|
| код | examples/demo-app/app.py | 16 | Weak TLS/SSL protocol configured | средний |
| код | pqreadiness/bankdata.py | 332 | SHA-1 | информационно |
| код | pqreadiness/cbom.py | 132 | SHA-256 | информационно |
| код | pqreadiness/cloud_live.py | 82 | SHA-256 | информационно |
| код | pqreadiness/cloud_live.py | 108 | SHA-256 | информационно |
| код | pqreadiness/collect.py | 211 | SHA-1 | информационно |
| код | pqreadiness/detect/library_models.py | 106 | MAC verified with a key the signer does not use | высокий |
| код | pqreadiness/detect/py_state.py | 219 | TLS certificate verification disabled | высокий |
| код | pqreadiness/detect/py_state.py | 307 | TLS certificate verification disabled | высокий |
| код | pqreadiness/detect/py_state.py | 315 | TLS certificate verification disabled | высокий |
| код | pqreadiness/identity.py | 31 | SHA-256 | информационно |
| код | pqreadiness/llm/discovery.py | 227 | SHA-256 | информационно |
| код | pqreadiness/memory.py | 54 | SHA-256 | информационно |
| код | pqreadiness/memory.py | 62 | SHA-256 | информационно |
| код | pqreadiness/research/sources.py | 43 | SHA-256 | информационно |
| код | pqreadiness/rulepack.py | 34 | SHA-256 | информационно |
| код | pqreadiness/vex.py | 166 | SHA-256 | информационно |
| код | pqreadiness/waivers.py | 20 | SHA-256 | информационно |
| код | pqreadiness/xmodule/attack_paths.py | 140 | SHA-256 | информационно |
| код | pqreadiness/xmodule/fuzzing.py | 152 | SHA-256 | информационно |
| код | pqreadiness/xmodule/graph.py | 302 | SHA-256 | информационно |
| код | pqreadiness/xmodule/graph.py | 471 | SHA-256 | информационно |
| код | pqreadiness/xmodule/integration.py | 172 | SHA-256 | информационно |
| код | pqreadiness/xmodule/properties.py | 116 | SHA-256 | информационно |
| код | pqreadiness/xmodule/properties.py | 131 | SHA-256 | информационно |
| код | scripts/build_corpus_citations.py | 110 | SHA-256 | информационно |
| код | scripts/build_crypto_corpus_v2.py | 758 | SHA-1 | информационно |
| код | scripts/build_crypto_corpus_v2.py | 875 | SHA-256 | информационно |
| код | scripts/build_crypto_corpus_v2.py | 1113 | SHA-256 | информационно |
| код | scripts/collect_crypto_corpus.py | 451 | SHA-256 | информационно |
## Охват и свежесть

- Статус проверки: полный. Файлов просмотрено 117, исключено 17, тестовых пропущено 87.
- База: снимок CVE: 468268 записей; OSV, срез 2026-12-11: 8 экосистем, 293329 записей, 2026-12-08 (свежая).
- Учтено в оценке: 30 активов на поверхности source; TLS-эндпоинтов проверено 0.
- Подавлено настройкой: 5 активов; причины и сроки — в политике проекта.

## Паспорт прогона

- Сканер: pqreadiness 0.1.0; профиль: enterprise.
- Проект: `текущий каталог`; версия: 1985b6589f78 (2026-12-17).
- Набор правил: rule pack 2026.12.1, хеш правил `eb470ce7d03ea032249dbff3f92fcaa9a267cafd1cf937637ba8126a8644da6a`.
- Конфигурация: хеш `1a0d4eaced6428039f2cee958b72c8ba656c0f302dc92f95081f1c6f10a01fe6` (профиль, исключения, подавления, база данных).
- Свежесть данных: 2026-12-17.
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
