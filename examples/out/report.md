# Отчёт о готовности к постквантовой миграции: examples/demo-app

Дата: 2026-12-04 14:58 UTC. Инструмент: pqreadiness.

## Сводка

- Риск сегодня: D (45.0 из 100) — сломанная и устаревшая криптография
- Готовность к постквантовой миграции: B (78.0 из 100) — квантово-уязвимые, но рабочие сегодня алгоритмы
- Найдено активов: 4 (критично 2, высоких 2, средних 0, низких 0)
- Квантово-уязвимых: 1; устаревших: 3
- Просканировано файлов: 1; эндпоинтов: 0
- Уязвимых версий в манифестах: 2 (−9 к оценке)

## Что делать в первую очередь

| Актив | Где | Риск | Замена |
|---|---|---|---|
| MD5 | app.py:8 | критично | SHA-256 or SHA-3 |
| RSA-1024 | app.py:20 | критично | Hybrid first: X25519MLKEM768 for key exchange, ML-DSA-65 alongside RSA for signatures |
| TLS 1.0 | app.py:16 | высокий | TLS 1.3 (1.2 minimum) |
| SHA-1 | app.py:12 | высокий | SHA-256 or SHA-3 |

## План миграции

### Волна 2 — код и конфигурация, 1–6 месяцев

Замены локальные и проверяются обычными тестами.

- MD5 и SHA-1 в коде заменить на SHA-256 или SHA-3
- 3DES, DES и RC4 заменить на AES-GCM или ChaCha20-Poly1305
- Слабые наборы шифров убрать из конфигураций балансировщиков и sshd

### Волна 3 — подписи и корни доверия, 6–18 месяцев

Самая долгая часть: требует поддержки на стороне всех верификаторов.

- Перевести подписи артефактов и сертификаты на ML-DSA после того, как гибридный обмен ключами заработал
- Инвентаризировать прошивки и корни доверия — их нельзя обновить после поставки
- Зафиксировать криптоагильность: смена алгоритма не должна требовать перевыпуска железа

## Проблемные места

Показаны находки с риском выше информационного: файл, строка, фрагмент кода и замена. Дальше по убыванию риска.

### app.py

**код · строка 20 · RSA-1024 · критично**

Причина: Квантово-уязвимый и ослабленный уже сегодня: ключ RSA на 1024 бит факторизуем современными средствами. После появления квантового компьютера ломается полностью.

Замена: Hybrid first: X25519MLKEM768 for key exchange, ML-DSA-65 alongside RSA for signatures

```
return rsa.generate_private_key(public_exponent=65537, key_size=1024)
```

**код · строка 8 · MD5 · критично**

Причина: Устаревший: практические атаки известны, современные стандарты его запрещают или он снят с поддержки.

Замена: SHA-256 or SHA-3

```
return hashlib.md5(data).hexdigest()
```

**код · строка 12 · SHA-1 · высокий**

Причина: Устаревший: практические атаки известны, современные стандарты его запрещают или он снят с поддержки.

Замена: SHA-256 or SHA-3

```
return hashlib.sha1(data).hexdigest()
```

**код · строка 16 · TLS 1.0 · высокий**

Причина: Устаревший: практические атаки известны, современные стандарты его запрещают или он снят с поддержки.

Замена: TLS 1.3 (1.2 minimum)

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
## Внешний контекст: банковский датасет

Что известно банковскому сектору об этих слабостях. Записи связаны по ключевым словам алгоритма и классу CWE, а не по версии конкретной библиотеки: это фон, а не вердикт по вашему коду.

### слабый размер ключа

7 записей с этой темой, из них 4 в каталоге CISA KEV.

Место: `app.py:20`

- `CVE-2018-15811` · CISA KEV · 2021-11-03 · DotNetNuke (DNN) — Inadequate Encryption Strength Vulnerability (https://nvd.nist.gov/vuln/detail/CVE-2018-15811)
- `CVE-2018-18325` · CISA KEV · 2021-11-03 · DotNetNuke (DNN) — Inadequate Encryption Strength Vulnerability (https://nvd.nist.gov/vuln/detail/CVE-2018-18325)
- `CVE-2017-1000486` · CISA KEV · 2022-01-10 · Primetek — Primefaces Remote Code Execution Vulnerability (https://nvd.nist.gov/vuln/detail/CVE-2017-1000486)

### MD5

41 записей с этой темой.

Место: `app.py:8`

- `CVE-2025-15618` · CVSS 9.1 · 2026-03-31 · mock — Business::OnlinePayment::StoredTransaction versions through 0.01 for Perl uses an insecure secret key. Business::OnlinePayment::StoredTransaction generates a s… (https://nvd.nist.gov/vuln/detail/CVE-2025-15618)
- `CVE-2024-3596` · CVSS 9 · 2024-07-09 · freeradius — RADIUS Protocol under RFC 2865 is susceptible to forgery attacks by a local attacker who can modify any valid Response (Access-Accept, Access-Reject, or Access… (https://nvd.nist.gov/vuln/detail/CVE-2024-3596)
- `CVE-2016-6340` · CVSS 8.4 · 2016-09-22 · redhat — The kickstart file in Red Hat QuickStart Cloud Installer (QCI) forces use of MD5 passwords on deployed systems, which makes it easier for attackers to determin… (https://nvd.nist.gov/vuln/detail/CVE-2016-6340)

### SHA-1

17 записей с этой темой.

Место: `app.py:12`

- `CVE-2024-4282` · CVSS 9.8 · 2025-02-15 · broadcom — Brocade SANnav OVA before SANnav 2.3.1b enables SHA1 deprecated setting for SSH for port 22. (https://nvd.nist.gov/vuln/detail/CVE-2024-4282)
- `CVE-2020-37168` · CVSS 9.3 · 2026-05-13 — Ecommerce Systempay 1.0 contains a weak cryptographic implementation vulnerability that allows attackers to brute force the 16-character production secret key… (https://nvd.nist.gov/vuln/detail/CVE-2020-37168)
- `CVE-2016-8741` · CVSS 7.5 · 2017-05-15 · apache — The Apache Qpid Broker for Java can be configured to use different so called AuthenticationProviders to handle user authentication. Among the choices are the S… (https://nvd.nist.gov/vuln/detail/CVE-2016-8741)

### TLS 1.0/1.1, SSL

49 записей с этой темой.

Место: `app.py:16`

- `CVE-2019-8849` · CVSS 9.8 · 2019-12-18 · apple — The issue was addressed by signaling that an executable stack is not required. This issue is fixed in SwiftNIO SSL 2.4.1. A SwiftNIO application using TLS may… (https://nvd.nist.gov/vuln/detail/CVE-2019-8849)
- `CVE-2018-0231` · CVSS 8.6 · 2018-04-19 · cisco — A vulnerability in the Transport Layer Security (TLS) library of Cisco Adaptive Security Appliance (ASA) Software and Cisco Firepower Threat Defense (FTD) Soft… (https://nvd.nist.gov/vuln/detail/CVE-2018-0231)
- `CVE-2019-3818` · CVSS 7.5 · 2019-02-05 · kube-rbac-proxy project — The kube-rbac-proxy container before version 0.4.1 as used in Red Hat OpenShift Container Platform does not honor TLS configurations, allowing for use of insec… (https://nvd.nist.gov/vuln/detail/CVE-2019-3818)

## Версии зависимостей

Здесь связь не по словам, а по продукту и версии: версия из манифеста попадает в диапазон, указанный в описании CVE. Записи без явного диапазона не в счёт.

### cryptography 3.3.2

Манифест: `requirements.txt`. Совпадений по версии: 2.

- `CVE-2026-26007` · CVSS 8.2 · 2026-02-10 · cryptography.io — cryptography is a package designed to expose cryptographic primitives and recipes to Python developers. Prior to 46.0.5, the public_key_from_numbers (or EllipticCurvePublicNumbers.public_key()), EllipticCurvePublicNumbers.public_key(), load_der_public_key() and load_pem_public_key() functions do not verify that the point belongs to the expected prime-order subgroup of the curve. This missing vali… (https://nvd.nist.gov/vuln/detail/CVE-2026-26007)
- `CVE-2023-38325` · CVSS 7.5 · 2023-07-14 · cryptography.io — The cryptography package before 41.0.2 for Python mishandles SSH certificates that have critical options. (https://nvd.nist.gov/vuln/detail/CVE-2023-38325)

## Соответствие требованиям

Какие пункты стандартов затрагивают найденные места. Это указание на требование, а не вердикт о соответствии: решение принимает аудитор по вашей области охвата.

### PCI DSS 12.3.3 — Инвентарь шифров и протоколов

«Cryptographic cipher suites and protocols in use are documented and reviewed at least once every 12 months, including at least the following: an up-to-date inventory of all cryptographic cipher suites and protocols in use, including purpose and where used; active monitoring of industry trends regarding continued viability; documentation of a plan to respond to anticipated changes in cryptographic vulnerabilities.»

Требуется актуальный перечень всех шифров и протоколов с указанием назначения и места применения, его ежегодный пересмотр и план реакции на будущие криптографические изменения.

- `app.py:20` RSA-1024 — нужно решение (область охвата не объявлена)
- `app.py:8` MD5 — нужно решение (область охвата не объявлена)
- `app.py:12` SHA-1 — нужно решение (область охвата не объявлена)
- `app.py:16` TLS 1.0 — нужно решение (область охвата не объявлена)

Источник: https://www.pcisecuritystandards.org/document_library/

Текст пункта: https://www.pcicompliancehub.com/docs/pci-dss/requirements/12-security-policy/12-3-3

### PCI DSS 4.2.1 — Стойкая криптография при передаче данных карт

«Strong cryptography and security protocols are implemented as follows to safeguard PAN during transmission over open, public networks: only trusted keys and certificates are accepted; certificates are confirmed as valid and are not expired or revoked; the protocol in use supports only secure versions or configurations and does not support fallback to, or use of insecure versions, algorithms, key sizes, or implementations; the encryption strength is appropriate for the encryption methodology in use.»

Для номеров карт в открытых сетях запрещены устаревшие версии протоколов, слабые алгоритмы и размеры ключей, недоверенные и просроченные сертификаты.

- `app.py:16` TLS 1.0 — нужно решение (область охвата не объявлена)

Источник: https://www.pcisecuritystandards.org/document_library/

Текст пункта: https://www.pcicompliancehub.com/docs/pci-dss/requirements/4-encryption/4-2-1

### DORA Art. 9(4)(d) — Стойкая аутентификация и защита криптографических ключей

«implement policies and protocols for strong authentication mechanisms, based on relevant standards and dedicated control systems, and protection measures of cryptographic keys whereby data is encrypted based on results of approved data classification and ICT risk assessment processes»

Шифрование и защита ключей должны опираться на классификацию данных и оценку ИКТ-рисков, а не быть разовым техническим решением.

- `app.py:20` RSA-1024 — нужно решение (область охвата не объявлена)
- `app.py:8` MD5 — нужно решение (область охвата не объявлена)
- `app.py:12` SHA-1 — нужно решение (область охвата не объявлена)
- `app.py:16` TLS 1.0 — нужно решение (область охвата не объявлена)

Источник: https://eur-lex.europa.eu/legal-content/EN/TXT/HTML/?uri=CELEX:32022R2554

Текст пункта: https://www.cryptagion.io/resources/dora-article-9-cryptographic-inventory

### DORA RTS Art. 6(4) — Обновление криптотехнологий вслед за криптоанализом

«updating or changing, where necessary, the cryptographic technology on the basis of developments in cryptanalysis»

Политика шифрования обязана предусматривать замену криптотехнологий, когда криптоанализ делает их небезопасными — это прямо относится к устаревшим и квантово-уязвимым алгоритмам.

- `app.py:20` RSA-1024 — нужно решение (область охвата не объявлена)
- `app.py:8` MD5 — нужно решение (область охвата не объявлена)
- `app.py:12` SHA-1 — нужно решение (область охвата не объявлена)
- `app.py:16` TLS 1.0 — нужно решение (область охвата не объявлена)

Источник: https://eur-lex.europa.eu/eli/reg_del/2024/1774/

Текст пункта: https://www.cryptagion.io/resources/dora-article-9-cryptographic-inventory


## Методика и ограничения

- Оценка считается детерминированно по правилам реестра алгоритмов, без участия языковой модели.
- Оценок две. «Риск сегодня» считает сломанное и устаревшее: MD5, SHA-1, DES, RC4, TLS 1.0. «PQ-готовность» считает квантово-уязвимое, что пока работает штатно: RSA, ECDH, ECDSA, DH.
- Штраф за повторные находки одного алгоритма затухает (100%, 50%, 25%, дальше 10%), поэтому десять адресов с ECDH не стоят столько же, сколько десять разных дефектов.
- Источники: статический анализ кода, конфигураций и живая TLS-проба эндпоинтов.
- Не проверяются: ключевой материал, HSM, прошивки устройств, трафик внутри шифрованных каналов.
- Отсутствие находки не доказывает отсутствие проблемы: правила покрывают известные API и шаблоны.
