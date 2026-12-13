# Отчёт о готовности к постквантовой миграции: текущий каталог

Дата: 2026-12-13 23:51 UTC. Инструмент: pqreadiness.

Источник: https://github.com/vladimirkiyan1256-design/pqreadiness

## Сводка

- Риск сегодня: C (56.2 из 100) — сломанная и устаревшая криптография
- Готовность к постквантовой миграции: A (100.0 из 100) — квантово-уязвимые, но рабочие сегодня алгоритмы
- Найдено активов: 12 (критично 0, высоких 3, средних 0, низких 0)
- Квантово-уязвимых: 0; устаревших: 3
- Просканировано файлов: 73; эндпоинтов: 0
- Уязвимых версий в манифестах: 13 (−13.8 к оценке)
- Сверено по: снимок CVE: 468268 записей; OSV, срез 2026-12-11: 8 экосистем, 293329 записей
- Пропущено тестовых файлов (юнит-тесты, по умолчанию): 55
- Исключено по умолчанию: 12 файлов (тестовые корпуса, примеры и бенчмарки по умолчанию)

## Что делать в первую очередь

| Актив | Где | Риск | Замена |
|---|---|---|---|
| SHA-1 | pqreadiness/bankdata.py:332 | высокий | SHA-256 or SHA-3 |
| SHA-1 | pqreadiness/collect.py:211 | высокий | SHA-256 or SHA-3 |
| SHA-1 | scripts/build_crypto_corpus_v2.py:758 | высокий | SHA-256 or SHA-3 |

## План миграции

### Волна 2 — код и конфигурация, 1–6 месяцев

Замены локальные и проверяются обычными тестами: SHA-1.

- SHA-1 в коде заменить на SHA-256 или SHA-3

## Проблемные места

Показаны находки с риском выше информационного: файл, строка, фрагмент кода и замена. Дальше по убыванию риска.

### pqreadiness/bankdata.py

**код · строка 332 · SHA-1 · высокий**

Причина: Устаревший: практические атаки известны, современные стандарты его запрещают или он снят с поддержки.

Замена: SHA-256 or SHA-3

Первоисточник: «SHA-1 provides less collision resistance than was originally expected, and collision resistance has been shown to affect some (but not all) applications that use digital signatures.» — RFC 6194, § 4 Conclusions — https://www.rfc-editor.org/rfc/rfc6194.txt

```
digest = hashlib.sha1()
```

### pqreadiness/collect.py

**код · строка 211 · SHA-1 · высокий**

Причина: Устаревший: практические атаки известны, современные стандарты его запрещают или он снят с поддержки.

Замена: SHA-256 or SHA-3

Первоисточник: «SHA-1 provides less collision resistance than was originally expected, and collision resistance has been shown to affect some (but not all) applications that use digital signatures.» — RFC 6194, § 4 Conclusions — https://www.rfc-editor.org/rfc/rfc6194.txt

```
return self.root / (hashlib.sha1(url.encode()).hexdigest() + ".json")
```

### scripts/build_crypto_corpus_v2.py

**код · строка 758 · SHA-1 · высокий**

Причина: Устаревший: практические атаки известны, современные стандарты его запрещают или он снят с поддержки.

Замена: SHA-256 or SHA-3

Первоисточник: «SHA-1 provides less collision resistance than was originally expected, and collision resistance has been shown to affect some (but not all) applications that use digital signatures.» — RFC 6194, § 4 Conclusions — https://www.rfc-editor.org/rfc/rfc6194.txt

```
hashlib.sha1("\n".join(block_text(b) for b in run).encode()) \
```

## Полный список активов

| Поверхность | Расположение | Строка | Алгоритм | Риск |
|---|---|---|---|---|
| код | pqreadiness/bankdata.py | 332 | SHA-1 | высокий |
| код | pqreadiness/cloud_live.py | 82 | SHA-256 | информационно |
| код | pqreadiness/cloud_live.py | 108 | SHA-256 | информационно |
| код | pqreadiness/collect.py | 211 | SHA-1 | высокий |
| код | pqreadiness/memory.py | 54 | SHA-256 | информационно |
| код | pqreadiness/memory.py | 62 | SHA-256 | информационно |
| код | pqreadiness/waivers.py | 20 | SHA-256 | информационно |
| код | scripts/build_corpus_citations.py | 110 | SHA-256 | информационно |
| код | scripts/build_crypto_corpus_v2.py | 758 | SHA-1 | высокий |
| код | scripts/build_crypto_corpus_v2.py | 845 | SHA-256 | информационно |
| код | scripts/build_crypto_corpus_v2.py | 1035 | SHA-256 | информационно |
| код | scripts/collect_crypto_corpus.py | 403 | SHA-256 | информационно |
## Версии зависимостей

Здесь связь не по словам, а по продукту и версии: версия из манифеста попадает в диапазон, указанный в CVE или в записи OSV. Записи без явного диапазона не в счёт. Пакетные экосистемы (crates.io, PyPI, npm, Go и другие) сверяются по офлайн-срезу базы OSV, который поставляется вместе со сканером. Dev- и build-зависимости тоже проверяются и остаются в списке, но помечены: решает читатель, попадают они в поставку или нет.

Совпадение по версии — это не подтверждённая уязвимость. Применимость CVE к проекту (достижимость уязвимого кода из внешнего ввода, включённость функции в сборку, наличие смягчающих настроек) остаётся неизвестной и помечена `применимость: неизвестна (unknown)`. Каталог CISA KEV говорит, что уязвимость эксплуатируют в реальных атаках; он повышает вес находки, но не заменяет оценку применимости. Дата публикации CVE — дата записи в базе, а не дата сканирования проекта.

### setuptools ≥ 68

Манифест: `pyproject.toml`. Совпадений по версии: 4.

- `CVE-2024-6345` · OSV · CVSS 8.8 · применимость: неизвестна (unknown) — setuptools vulnerable to Command Injection via package URL. Исправлено в 70.0.0 (https://osv.dev/vulnerability/CVE-2024-6345)
- `CVE-2025-47273` · OSV · CVSS 8 · применимость: неизвестна (unknown) — setuptools has a path traversal vulnerability in PackageIndex.download that leads to Arbitrary File Write. Исправлено в 78.1.1 (https://osv.dev/vulnerability/CVE-2025-47273)
- `CVE-2026-59890` · OSV · CVSS 6.1 · применимость: неизвестна (unknown) — setuptools: MANIFEST.in exclusion bypass in sdist via Unicode normalization collision (NFC/NFD) on macOS APFS/HFS+. Исправлено в 83.0.0 (https://osv.dev/vulnerability/CVE-2026-59890)

### cryptography ≥ 42

Манифест: `pyproject.toml`. Совпадений по версии: 8.

- `CVE-2026-26007` · OSV · CVSS 8 · применимость: неизвестна (unknown) — cryptography Vulnerable to a Subgroup Attack Due to Missing Subgroup Validation for SECT Curves. Исправлено в 46.0.5 (https://osv.dev/vulnerability/CVE-2026-26007)
- `CVE-2026-69249` · OSV · CVSS 8 · применимость: неизвестна (unknown) — python-cryptography: Duplicate self-signed intermediates can cause exponential path-building. Исправлено в 49.0.0 (https://osv.dev/vulnerability/CVE-2026-69249)
- `CVE-2024-26130` · OSV · CVSS 7.5 · применимость: неизвестна (unknown) — cryptography NULL pointer dereference with pkcs12.serialize_key_and_certificates when called with a non-matching certificate and private key and an hmac_hash override. Исправлено в 42.0.4 (https://osv.dev/vulnerability/CVE-2024-26130)

### pytest ≥ 8

Манифест: `pyproject.toml`. Совпадений по версии: 1.

- `CVE-2025-71176` · OSV · CVSS 6.8 · применимость: неизвестна (unknown) — pytest has vulnerable tmpdir handling. Исправлено в 9.0.3 (https://osv.dev/vulnerability/CVE-2025-71176)

## Паспорт прогона

- Сканер: pqreadiness 0.1.0; профиль: enterprise.
- Проект: `текущий каталог`; версия: a33b691c2dc7 (2026-12-13).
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
