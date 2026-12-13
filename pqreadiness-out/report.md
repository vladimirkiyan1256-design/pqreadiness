# Отчёт о готовности к постквантовой миграции: examples/demo-app

Дата: 2026-12-13 18:58 UTC. Инструмент: pqreadiness.

Источник: https://github.com/vladimirkiyan1256-design/pqreadiness

## Сводка

- Риск сегодня: D (40.3 из 100) — сломанная и устаревшая криптография
- Готовность к постквантовой миграции: B (78.0 из 100) — квантово-уязвимые, но рабочие сегодня алгоритмы
- Найдено активов: 4 (критично 2, высоких 2, средних 0, низких 0)
- Квантово-уязвимых: 1; устаревших: 3
- Просканировано файлов: 1; эндпоинтов: 0
- Уязвимых версий в манифестах: 16 (−13.7 к оценке)
- Сверено по: снимок CVE: 468268 записей; OSV, срез 2026-12-11: 8 экосистем, 293329 записей

## Что делать в первую очередь

| Актив | Где | Риск | Замена |
|---|---|---|---|
| MD5 | app.py:8 | критично | SHA-256 or SHA-3 |
| RSA-1024 | app.py:20 | критично | Hybrid first: X25519MLKEM768 for key exchange, ML-DSA-65 alongside RSA for signatures |
| TLS 1.0 | app.py:16 | высокий | TLS 1.3 (1.2 minimum) |
| SHA-1 | app.py:12 | высокий | SHA-256 or SHA-3 |

## План миграции

### Волна 2 — код и конфигурация, 1–6 месяцев

Замены локальные и проверяются обычными тестами: RSA-1024, TLS 1.0, MD5 и SHA-1.

- MD5 и SHA-1 в коде заменить на SHA-256 или SHA-3
- Подписи на RSA-1024 перевести на гибрид ECDSA/ML-DSA, не дожидаясь квантового компьютера

### Волна 3 — переработка схемы и корни доверия, 6–18 месяцев

Самая долгая часть: требует поддержки на стороне всех верификаторов.

- Перевести подписи на RSA-1024 и сертификаты на ML-DSA после того, как гибридный обмен ключами заработал
- Инвентаризировать прошивки и корни доверия — их нельзя обновить после поставки
- Зафиксировать криптоагильность: смена алгоритма не должна требовать перевыпуска железа

## Проблемные места

Показаны находки с риском выше информационного: файл, строка, фрагмент кода и замена. Дальше по убыванию риска.

### app.py

**код · строка 20 · RSA-1024 · критично**

Причина: Квантово-уязвимый и ослабленный уже сегодня: ключ RSA на 1024 бит факторизуем современными средствами. После появления квантового компьютера подделать подпись станет практично: Шор восстанавливает закрытый ключ, а уже выданные подписи и доверенные установки придётся перевыпускать.

Замена: Hybrid first: X25519MLKEM768 for key exchange, ML-DSA-65 alongside RSA for signatures

Первоисточник: «Weak algorithms such as 3DES, CBC mode, RC4, SHA-1, MD5, P-192, and RSA-1024 have not been registered for use in TLS 1.3.» — RFC 9190, § Security Claims — https://www.rfc-editor.org/rfc/rfc9190.txt

```
return rsa.generate_private_key(public_exponent=65537, key_size=1024)
```

**код · строка 8 · MD5 · критично**

Причина: Устаревший: практические атаки известны, современные стандарты его запрещают или он снят с поддержки.

Замена: SHA-256 or SHA-3

Первоисточник: «In 1996, [DOB1995] demonstrated a collision pair for the MD5 compression function with a chosen initial value.» — RFC 6151, § 2.1 Collision Resistance — https://www.rfc-editor.org/rfc/rfc6151.txt

```
return hashlib.md5(data).hexdigest()
```

**код · строка 12 · SHA-1 · высокий**

Причина: Устаревший: практические атаки известны, современные стандарты его запрещают или он снят с поддержки.

Замена: SHA-256 or SHA-3

Первоисточник: «SHA-1 provides less collision resistance than was originally expected, and collision resistance has been shown to affect some (but not all) applications that use digital signatures.» — RFC 6194, § 4 Conclusions — https://www.rfc-editor.org/rfc/rfc6194.txt

```
return hashlib.sha1(data).hexdigest()
```

**код · строка 16 · TLS 1.0 · высокий**

Причина: Устаревший: практические атаки известны, современные стандарты его запрещают или он снят с поддержки.

Замена: TLS 1.3 (1.2 minimum)

Первоисточник: «Negotiation of TLS 1.0 from any version of TLS MUST NOT be permitted.» — RFC 8996, § Do Not Use TLS 1.0 — https://www.rfc-editor.org/rfc/rfc8996.txt

```
return ssl.SSLContext(ssl.PROTOCOL_TLSv1)
```

## Полный список активов

| Поверхность | Расположение | Строка | Алгоритм | Риск |
|---|---|---|---|---|
| код | app.py | 8 | MD5 | критично |
| код | app.py | 12 | SHA-1 | высокий |
| код | app.py | 16 | TLS 1.0 | высокий |
| код | app.py | 20 | RSA-1024 | критично |
## Версии зависимостей

Здесь связь не по словам, а по продукту и версии: версия из манифеста попадает в диапазон, указанный в CVE или в записи OSV. Записи без явного диапазона не в счёт. Пакетные экосистемы (crates.io, PyPI, npm, Go и другие) сверяются по офлайн-срезу базы OSV, который поставляется вместе со сканером. Dev- и build-зависимости тоже проверяются и остаются в списке, но помечены: решает читатель, попадают они в поставку или нет.

### cryptography 3.3.2

Манифест: `requirements.txt`. Совпадений по версии: 11.

- `CVE-2026-26007` · OSV · CVSS 8 — cryptography Vulnerable to a Subgroup Attack Due to Missing Subgroup Validation for SECT Curves. Исправлено в 46.0.5 (https://osv.dev/vulnerability/CVE-2026-26007)
- `CVE-2023-50782` · OSV · CVSS 7.5 — Python Cryptography package vulnerable to Bleichenbacher timing oracle attack. Исправлено в 42.0.0 (https://osv.dev/vulnerability/CVE-2023-50782)
- `GHSA-537c-gmf6-5ccf` · OSV · CVSS 7.5 — Vulnerable OpenSSL included in cryptography wheels. Исправлено в 48.0.1 (https://osv.dev/vulnerability/GHSA-537c-gmf6-5ccf)

### requests 2.25.1

Манифест: `requirements.txt`. Совпадений по версии: 4.

- `CVE-2023-32681` · OSV · CVSS 6.1 — Unintended leak of Proxy-Authorization header in requests. Исправлено в 2.31.0 (https://osv.dev/vulnerability/CVE-2023-32681)
- `CVE-2024-35195` · OSV · CVSS 5.6 — Requests `Session` object does not verify requests after making first request with verify=False. Исправлено в 2.32.0 (https://osv.dev/vulnerability/CVE-2024-35195)
- `CVE-2024-47081` · OSV · CVSS 5.3 — Requests vulnerable to .netrc credentials leak via malicious URLs. Исправлено в 2.32.4 (https://osv.dev/vulnerability/CVE-2024-47081)

### pyOpenSSL 20.0.1

Манифест: `requirements.txt`. Совпадений по версии: 1.

- `CVE-2026-27448` · OSV · CVSS 3 — pyOpenSSL allows TLS connection bypass via unhandled callback exception in set_tlsext_servername_callback. Исправлено в 26.0.0 (https://osv.dev/vulnerability/CVE-2026-27448)


## Методика и ограничения

- Оценка считается детерминированно по правилам реестра алгоритмов, без участия языковой модели.
- Оценок две. «Риск сегодня» считает сломанное и устаревшее: MD5, SHA-1, DES, RC4, TLS 1.0. «PQ-готовность» считает квантово-уязвимое, что пока работает штатно: RSA, ECDH, ECDSA, DH.
- Штраф за повторные находки одного алгоритма затухает (100%, 50%, 25%, дальше 10%), поэтому десять адресов с ECDH не стоят столько же, сколько десять разных дефектов.
- Буква может быть ниже балла: критичная находка ограничивает оценку буквой D, высокая — буквой B, критичный CVE в зависимости — тоже буквой D. Причина ограничения печатается под оценкой, чтобы D при 76 баллах не читалась как ошибка.
- Источники: статический анализ кода, конфигураций и живая TLS-проба эндпоинтов.
- Не проверяются: ключевой материал, HSM, прошивки устройств, трафик внутри шифрованных каналов.
- Отсутствие находки не доказывает отсутствие проблемы: правила покрывают известные API и шаблоны.
- Код в каталогах vendor/ и third_party/ помечен как вендорный: он есть в инвентаре, но не снижает оценку — его чинят обновлением зависимости, а не правкой у себя.
