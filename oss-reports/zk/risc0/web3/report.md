# Отчёт о готовности к постквантовой миграции: /tmp/repos/risc0

Дата: 2026-12-15 12:06 UTC. Инструмент: pqreadiness.

Источник: https://github.com/risc0/risc0

## Сводка

- Риск сегодня: D (76.0 из 100) — много устаревших алгоритмов или слабая подпись/сертификаты
- Готовность к постквантовой миграции: F (25.0 из 100) — квантово-уязвимые, но рабочие сегодня алгоритмы
- Найдено активов: 189 (критично 0, высоких 76, средних 0, низких 0)
- Квантово-уязвимых: 76; устаревших: 0
- Просканировано файлов: 508; эндпоинтов: 0
- Буква D ниже балла: критичные CVE в зависимостях (9): снимаются обновлением пакетов, а не правкой своего кода. Балл 76 сам по себе соответствует букве B.
- По категориям: pq_risk 76, weak_primitive 113
- По контексту использования: хеширование 107, MAC 4, подпись 24, не определён 54
- PQ-готовность ZK-примитивов (отдельная метрика): F (25.0 из 100) — кривых BN254/BLS12-381: 54, из PQ-оценки выше исключены: это математическая основа доказательств, готовой замены нет
- Готовность к миграции: 28.9% квантово-уязвимых находок закрываются заменой на месте (swap 22); требуют переработки схемы (redesign 54): BLS12-381, BN254
- Уязвимых версий в манифестах: 88, из них dev-зависимостей 3 (−24 к оценке)
- Сверено по: снимок CVE: 468268 записей; OSV, срез 2026-12-11: 8 экосистем, 293329 записей
- Git-зависимости: 1 — форк закреплён на коммите, его версия с базой уязвимостей не сравнивается (источник не проверен)
- Пропущено тестовых файлов (юнит-тесты, по умолчанию): 42
- Исключено по умолчанию: 310 файлов (тестовые корпуса, примеры и бенчмарки по умолчанию)

## Что делать в первую очередь

| Актив | Где | Риск | Контекст | Замена |
|---|---|---|---|---|
| BN254 | groth16_proof/circom-compat/pkg/circom/json/proof.go:72 | высокий | не определён | No drop-in PQ replacement: a pairing curve lives inside the proof system, so the proof system is what changes (hash-based or lattice commitments). ML-DSA is a signature scheme and does not replace a pairing curve |
| BN254 | groth16_proof/circom-compat/pkg/circom/json/proof.go:73 | высокий | не определён | No drop-in PQ replacement: a pairing curve lives inside the proof system, so the proof system is what changes (hash-based or lattice commitments). ML-DSA is a signature scheme and does not replace a pairing curve |
| BN254 | groth16_proof/circom-compat/pkg/circom/json/proof.go:78 | высокий | не определён | No drop-in PQ replacement: a pairing curve lives inside the proof system, so the proof system is what changes (hash-based or lattice commitments). ML-DSA is a signature scheme and does not replace a pairing curve |
| BN254 | groth16_proof/circom-compat/pkg/circom/json/proof.go:79 | высокий | не определён | No drop-in PQ replacement: a pairing curve lives inside the proof system, so the proof system is what changes (hash-based or lattice commitments). ML-DSA is a signature scheme and does not replace a pairing curve |
| BN254 | groth16_proof/circom-compat/pkg/circom/json/proof.go:80 | высокий | не определён | No drop-in PQ replacement: a pairing curve lives inside the proof system, so the proof system is what changes (hash-based or lattice commitments). ML-DSA is a signature scheme and does not replace a pairing curve |
| BN254 | groth16_proof/circom-compat/pkg/circom/json/proof.go:88 | высокий | не определён | No drop-in PQ replacement: a pairing curve lives inside the proof system, so the proof system is what changes (hash-based or lattice commitments). ML-DSA is a signature scheme and does not replace a pairing curve |
| BN254 | groth16_proof/circom-compat/pkg/circom/json/proof.go:89 | высокий | не определён | No drop-in PQ replacement: a pairing curve lives inside the proof system, so the proof system is what changes (hash-based or lattice commitments). ML-DSA is a signature scheme and does not replace a pairing curve |
| BN254 | groth16_proof/circom-compat/pkg/circom/json/proof.go:98 | высокий | не определён | No drop-in PQ replacement: a pairing curve lives inside the proof system, so the proof system is what changes (hash-based or lattice commitments). ML-DSA is a signature scheme and does not replace a pairing curve |
| BN254 | groth16_proof/circom-compat/pkg/circom/json/proof.go:99 | высокий | не определён | No drop-in PQ replacement: a pairing curve lives inside the proof system, so the proof system is what changes (hash-based or lattice commitments). ML-DSA is a signature scheme and does not replace a pairing curve |
| BN254 | groth16_proof/circom-compat/pkg/circom/zkey.go:62 | высокий | не определён | No drop-in PQ replacement: a pairing curve lives inside the proof system, so the proof system is what changes (hash-based or lattice commitments). ML-DSA is a signature scheme and does not replace a pairing curve |

## Модель угроз

- Защищаемые активы: криптографические материалы, видимые статическому анализу, — 189 актив(ов) на поверхностях: код (код, конфигурации, TLS-пробы эндпоинтов).
- Нарушитель не персонифицирован; рассматриваются три класса возможностей: пассивный перехват записанного трафика, подделка подписи или MAC через баг реализации, внедрение уязвимой зависимости в цепочке поставки.
- «Собери сейчас, расшифруй потом» (HNDL): 76 квантово-уязвимых актив(ов) — трафик, записанный сегодня, может быть расшифрован после появления квантового компьютера.
- Цепочка поставки: 89 запис(ей) об уязвимых версиях зависимостей — эксплуатируется обновлением пакета, без правки своего кода.
- Ограничения: вне области анализа остаются ключевой материал, HSM, прошивки и содержимое шифрованных каналов; отсутствие находки не доказывает отсутствие проблемы.
- Это структурное описание угроз по данным сканирования, а не полноценный аудит безопасности системы.

## План миграции

### Волна 2 — код и конфигурация, 1–6 месяцев

Замены локальные и проверяются обычными тестами: RSA и ECDSA.

- Подписи на RSA и ECDSA перевести на гибрид ECDSA/ML-DSA, не дожидаясь квантового компьютера

### Волна 3 — переработка схемы и корни доверия, 6–18 месяцев

Самая долгая часть: требует поддержки на стороне всех верификаторов.

- Спланировать переработку схемы для BN254 и BLS12-381: PQ-замена требует другого протокола доказательств или подписи, а не смены вызова
- Инвентаризировать прошивки и корни доверия — их нельзя обновить после поставки
- Зафиксировать криптоагильность: смена алгоритма не должна требовать перевыпуска железа


Как проверить, что проблема устранена: после исправлений перезапустите скан по тому же пути — `pqreadiness scan <путь> --out <каталог> --pdf`; в CI ставьте гейт `--fail-on C --fail-on-new high`, чтобы сборка падала при появлении новых находок уровня critical/high. Совпадение находок до и после видно по стабильным ID в `scan.json`.

## Проблемные места

Показаны находки с риском выше информационного: файл, строка, фрагмент кода и замена. Дальше по убыванию риска.

### groth16_proof/circom-compat/pkg/circom/json/proof.go

**код · строки 72–99 (9 вхождений) · BN254 · высокий**

Причина: Квантово-уязвимый: сегодня работает штатно, но после появления квантового компьютера предположения, на которых держатся доказательства и обязательства, перестают выполняться: Шор решает задачу дискретного логарифма, поэтому поддельные доказательства и вскрытые обязательства становятся практичными, а доверенную установку и проверяющие контракты придётся перевыпускать.

Замена: No drop-in PQ replacement: a pairing curve lives inside the proof system, so the proof system is what changes (hash-based or lattice commitments). ML-DSA is a signature scheme and does not replace a pairing curve

```
func (g *G1) FromG1Affine(p *bn254.G1Affine) {
```

### groth16_proof/circom-compat/pkg/circom/zkey.go

**код · строки 62–218 (6 вхождений) · BN254 · высокий**

Причина: Квантово-уязвимый: сегодня работает штатно, но после появления квантового компьютера предположения, на которых держатся доказательства и обязательства, перестают выполняться: Шор решает задачу дискретного логарифма, поэтому поддельные доказательства и вскрытые обязательства становятся практичными, а доверенную установку и проверяющие контракты придётся перевыпускать.

Замена: No drop-in PQ replacement: a pairing curve lives inside the proof system, so the proof system is what changes (hash-based or lattice commitments). ML-DSA is a signature scheme and does not replace a pairing curve

```
func readG1Affine(r io.Reader, p *bn254.G1Affine) error {
```

### groth16_proof/groth16/verifier.sol

**код · строки 65–189 (30 вхождений) · BN254 · высокий**

Причина: Квантово-уязвимый: сегодня работает штатно, но после появления квантового компьютера предположения, на которых держатся доказательства и обязательства, перестают выполняться: Шор решает задачу дискретного логарифма, поэтому поддельные доказательства и вскрытые обязательства становятся практичными, а доверенную установку и проверяющие контракты придётся перевыпускать.

Замена: No drop-in PQ replacement: a pairing curve lives inside the proof system, so the proof system is what changes (hash-based or lattice commitments). ML-DSA is a signature scheme and does not replace a pairing curve

```
uint16 constant pPairing = 128;
```

### risc0/bigint2/methods/guest/build.rs

**код · строка 17 · ECDSA · высокий**

Причина: Квантово-уязвимый: сегодня работает штатно, но после появления квантового компьютера подделать подпись станет практично: Шор восстанавливает закрытый ключ, а уже выданные подписи и доверенные установки придётся перевыпускать.

Замена: Hybrid ML-DSA-65 + ECDSA during migration

Первоисточник: «If Cryptographically Relevant Quantum Computers (CRQCs) are ever built, they will be able to break many of the public key cryptosystems currently in use, including RSA, DSA, Elliptic Curve Digital Signature Algorithm (ECDSA), and Edwards-curve Digital Signature Algorithm (EdDSA).» — RFC 9814, § Motivation — https://www.rfc-editor.org/rfc/rfc9814.txt

```
use k256::ecdsa::{signature::Signer as _, Signature, SigningKey, VerifyingKey};
```

### risc0/bigint2/methods/guest/src/bin/ecdsa.rs

**код · строка 18 · ECDSA · высокий**

Причина: Квантово-уязвимый: сегодня работает штатно, но после появления квантового компьютера подделать подпись станет практично: Шор восстанавливает закрытый ключ, а уже выданные подписи и доверенные установки придётся перевыпускать.

Замена: Hybrid ML-DSA-65 + ECDSA during migration

Первоисточник: «If Cryptographically Relevant Quantum Computers (CRQCs) are ever built, they will be able to break many of the public key cryptosystems currently in use, including RSA, DSA, Elliptic Curve Digital Signature Algorithm (ECDSA), and Edwards-curve Digital Signature Algorithm (EdDSA).» — RFC 9814, § Motivation — https://www.rfc-editor.org/rfc/rfc9814.txt

```
use k256::ecdsa::{signature::Verifier as _, Signature, VerifyingKey};
```

### risc0/bigint2/methods/guest/src/bin/rsa.rs

**код · строка 31 · RSA · высокий**

Причина: Квантово-уязвимый: сегодня работает штатно, но после появления квантового компьютера подделать подпись станет практично: Шор восстанавливает закрытый ключ, а уже выданные подписи и доверенные установки придётся перевыпускать.

Замена: Hybrid first: X25519MLKEM768 for key exchange, ML-DSA-65 alongside RSA for signatures

Первоисточник: «The advent of quantum computing poses a significant threat to cryptographic systems because traditional cryptographic key establishment algorithms -- namely the Rivest–Shamir–Adleman (RSA) cryptosystem in the Optimal Asymmetric Encryption Padding mode (RSA- OAEP), and elliptic curve Diffie-Hellman (ECDH) -- will become vulnerable to quantum attacks (Section 3 of [RFC9958]).» — IETF-PQ-COMPOSITE-KEM, § 1 Introduction — https://www.ietf.org/archive/id/draft-ietf-lamps-pq-composite-kem-24.txt

```
risc0_bigint2::rsa::modpow_65537(&base, &modulus, &mut result);
```

### risc0/bigint2/src/ec/mod.rs

**код · строка 24 · ECDSA · высокий**

Причина: Квантово-уязвимый: сегодня работает штатно, но после появления квантового компьютера подделать подпись станет практично: Шор восстанавливает закрытый ключ, а уже выданные подписи и доверенные установки придётся перевыпускать.

Замена: Hybrid ML-DSA-65 + ECDSA during migration

Первоисточник: «If Cryptographically Relevant Quantum Computers (CRQCs) are ever built, they will be able to break many of the public key cryptosystems currently in use, including RSA, DSA, Elliptic Curve Digital Signature Algorithm (ECDSA), and Edwards-curve Digital Signature Algorithm (EdDSA).» — RFC 9814, § Motivation — https://www.rfc-editor.org/rfc/rfc9814.txt

```
pub use secp256k1::Secp256k1Curve;
```

### risc0/groth16/src/lib.rs

**код · строка 95 · BN254 · высокий**

Причина: Квантово-уязвимый: сегодня работает штатно, но после появления квантового компьютера предположения, на которых держатся доказательства и обязательства, перестают выполняться: Шор решает задачу дискретного логарифма, поэтому поддельные доказательства и вскрытые обязательства становятся практичными, а доверенную установку и проверяющие контракты придётся перевыпускать.

Замена: No drop-in PQ replacement: a pairing curve lives inside the proof system, so the proof system is what changes (hash-based or lattice commitments). ML-DSA is a signature scheme and does not replace a pairing curve

```
use ark_bn254::{G1Affine, G2Affine};
```

### risc0/groth16/src/types.rs

**код · строки 21–257 (3 вхождения) · BN254 · высокий**

Причина: Квантово-уязвимый: сегодня работает штатно, но после появления квантового компьютера предположения, на которых держатся доказательства и обязательства, перестают выполняться: Шор решает задачу дискретного логарифма, поэтому поддельные доказательства и вскрытые обязательства становятся практичными, а доверенную установку и проверяющие контракты придётся перевыпускать.

Замена: No drop-in PQ replacement: a pairing curve lives inside the proof system, so the proof system is what changes (hash-based or lattice commitments). ML-DSA is a signature scheme and does not replace a pairing curve

```
use ark_bn254::Bn254;
```

### risc0/groth16/src/verifier.rs

**код · строки 20–320 (3 вхождения) · BN254 · высокий**

Причина: Квантово-уязвимый: сегодня работает штатно, но после появления квантового компьютера предположения, на которых держатся доказательства и обязательства, перестают выполняться: Шор решает задачу дискретного логарифма, поэтому поддельные доказательства и вскрытые обязательства становятся практичными, а доверенную установку и проверяющие контракты придётся перевыпускать.

Замена: No drop-in PQ replacement: a pairing curve lives inside the proof system, so the proof system is what changes (hash-based or lattice commitments). ML-DSA is a signature scheme and does not replace a pairing curve

```
use ark_bn254::{Bn254, G1Projective};
```

### risc0/zkvm/methods/cpp-crates/src/bin/blst.rs

**код · строки 15–32 (2 вхождения) · BLS12-381 · высокий**

Причина: Квантово-уязвимый: сегодня работает штатно, но после появления квантового компьютера предположения, на которых держатся доказательства и обязательства, перестают выполняться: Шор решает задачу дискретного логарифма, поэтому поддельные доказательства и вскрытые обязательства становятся практичными, а доверенную установку и проверяющие контракты придётся перевыпускать.

Замена: No drop-in PQ replacement: a pairing curve lives inside the scheme, so the scheme is what changes (hash-based or lattice commitments, PQ signatures for BLS-signature uses). ML-DSA is a signature scheme and does not replace a pairing curve

```
use blst::min_pk::SecretKey;
```

### rzup/src/distribution/signature.rs

**код · строки 20–99 (17 вхождений) · RSA · высокий**

Причина: Квантово-уязвимый: сегодня работает штатно, но после появления квантового компьютера подделать подпись станет практично: Шор восстанавливает закрытый ключ, а уже выданные подписи и доверенные установки придётся перевыпускать.

Замена: Hybrid first: X25519MLKEM768 for key exchange, ML-DSA-65 alongside RSA for signatures

Первоисточник: «The advent of quantum computing poses a significant threat to cryptographic systems because traditional cryptographic key establishment algorithms -- namely the Rivest–Shamir–Adleman (RSA) cryptosystem in the Optimal Asymmetric Encryption Padding mode (RSA- OAEP), and elliptic curve Diffie-Hellman (ECDH) -- will become vulnerable to quantum attacks (Section 3 of [RFC9958]).» — IETF-PQ-COMPOSITE-KEM, § 1 Introduction — https://www.ietf.org/archive/id/draft-ietf-lamps-pq-composite-kem-24.txt

```
pub struct Signature(rsa::pss::Signature);
```

### rzup/src/lib.rs

**код · строка 865 · RSA · высокий**

Причина: Квантово-уязвимый: сегодня работает штатно, но после появления квантового компьютера подделать подпись станет практично: Шор восстанавливает закрытый ключ, а уже выданные подписи и доверенные установки придётся перевыпускать.

Замена: Hybrid first: X25519MLKEM768 for key exchange, ML-DSA-65 alongside RSA for signatures

Первоисточник: «The advent of quantum computing poses a significant threat to cryptographic systems because traditional cryptographic key establishment algorithms -- namely the Rivest–Shamir–Adleman (RSA) cryptosystem in the Optimal Asymmetric Encryption Padding mode (RSA- OAEP), and elliptic curve Diffie-Hellman (ECDH) -- will become vulnerable to quantum attacks (Section 3 of [RFC9958]).» — IETF-PQ-COMPOSITE-KEM, § 1 Introduction — https://www.ietf.org/archive/id/draft-ietf-lamps-pq-composite-kem-24.txt

```
rsa::RsaPrivateKey::new(&mut rng, 2048).unwrap().into()
```

## Полный список активов

| Поверхность | Расположение | Строка | Алгоритм | Риск |
|---|---|---|---|---|
| код | groth16_proof/circom-compat/pkg/circom/json/proof.go | 72 | BN254 | высокий |
| код | groth16_proof/circom-compat/pkg/circom/json/proof.go | 73 | BN254 | высокий |
| код | groth16_proof/circom-compat/pkg/circom/json/proof.go | 78 | BN254 | высокий |
| код | groth16_proof/circom-compat/pkg/circom/json/proof.go | 79 | BN254 | высокий |
| код | groth16_proof/circom-compat/pkg/circom/json/proof.go | 80 | BN254 | высокий |
| код | groth16_proof/circom-compat/pkg/circom/json/proof.go | 88 | BN254 | высокий |
| код | groth16_proof/circom-compat/pkg/circom/json/proof.go | 89 | BN254 | высокий |
| код | groth16_proof/circom-compat/pkg/circom/json/proof.go | 98 | BN254 | высокий |
| код | groth16_proof/circom-compat/pkg/circom/json/proof.go | 99 | BN254 | высокий |
| код | groth16_proof/circom-compat/pkg/circom/zkey.go | 62 | BN254 | высокий |
| код | groth16_proof/circom-compat/pkg/circom/zkey.go | 73 | BN254 | высокий |
| код | groth16_proof/circom-compat/pkg/circom/zkey.go | 200 | BN254 | высокий |
| код | groth16_proof/circom-compat/pkg/circom/zkey.go | 201 | BN254 | высокий |
| код | groth16_proof/circom-compat/pkg/circom/zkey.go | 217 | BN254 | высокий |
| код | groth16_proof/circom-compat/pkg/circom/zkey.go | 218 | BN254 | высокий |
| код | groth16_proof/groth16/verifier.sol | 65 | BN254 | высокий |
| код | groth16_proof/groth16/verifier.sol | 109 | BN254 | высокий |
| код | groth16_proof/groth16/verifier.sol | 110 | BN254 | высокий |
| код | groth16_proof/groth16/verifier.sol | 129 | BN254 | высокий |
| код | groth16_proof/groth16/verifier.sol | 130 | BN254 | высокий |
| код | groth16_proof/groth16/verifier.sol | 133 | BN254 | высокий |
| код | groth16_proof/groth16/verifier.sol | 134 | BN254 | высокий |
| код | groth16_proof/groth16/verifier.sol | 135 | BN254 | высокий |
| код | groth16_proof/groth16/verifier.sol | 136 | BN254 | высокий |
| код | groth16_proof/groth16/verifier.sol | 139 | BN254 | высокий |
| код | groth16_proof/groth16/verifier.sol | 140 | BN254 | высокий |
| код | groth16_proof/groth16/verifier.sol | 143 | BN254 | высокий |
| код | groth16_proof/groth16/verifier.sol | 144 | BN254 | высокий |
| код | groth16_proof/groth16/verifier.sol | 145 | BN254 | высокий |
| код | groth16_proof/groth16/verifier.sol | 146 | BN254 | высокий |
| код | groth16_proof/groth16/verifier.sol | 149 | BN254 | высокий |
| код | groth16_proof/groth16/verifier.sol | 150 | BN254 | высокий |
| код | groth16_proof/groth16/verifier.sol | 153 | BN254 | высокий |
| код | groth16_proof/groth16/verifier.sol | 154 | BN254 | высокий |
| код | groth16_proof/groth16/verifier.sol | 155 | BN254 | высокий |
| код | groth16_proof/groth16/verifier.sol | 156 | BN254 | высокий |
| код | groth16_proof/groth16/verifier.sol | 159 | BN254 | высокий |
| код | groth16_proof/groth16/verifier.sol | 160 | BN254 | высокий |
| код | groth16_proof/groth16/verifier.sol | 163 | BN254 | высокий |
| код | groth16_proof/groth16/verifier.sol | 164 | BN254 | высокий |
| код | groth16_proof/groth16/verifier.sol | 165 | BN254 | высокий |
| код | groth16_proof/groth16/verifier.sol | 166 | BN254 | высокий |
| код | groth16_proof/groth16/verifier.sol | 168 | BN254 | высокий |
| код | groth16_proof/groth16/verifier.sol | 170 | BN254 | высокий |
| код | groth16_proof/groth16/verifier.sol | 189 | BN254 | высокий |
| код | risc0/bigint2/methods/guest/build.rs | 17 | ECDSA | высокий |
| код | risc0/bigint2/methods/guest/src/bin/ecdsa.rs | 18 | ECDSA | высокий |
| код | risc0/bigint2/methods/guest/src/bin/rsa.rs | 31 | RSA | высокий |
| код | risc0/bigint2/src/ec/mod.rs | 24 | ECDSA | высокий |
| код | risc0/binfmt/src/hash.rs | 22 | SHA-256 | информационно |
| код | risc0/binfmt/src/hash.rs | 28 | SHA-256 | информационно |
| код | risc0/binfmt/src/hash.rs | 32 | SHA-256 | информационно |
| код | risc0/binfmt/src/hash.rs | 38 | SHA-256 | информационно |
| код | risc0/binfmt/src/hash.rs | 50 | SHA-256 | информационно |
| код | risc0/binfmt/src/hash.rs | 58 | SHA-256 | информационно |
| код | risc0/binfmt/src/hash.rs | 69 | SHA-256 | информационно |
| код | risc0/binfmt/src/hash.rs | 94 | SHA-256 | информационно |
| код | risc0/binfmt/src/hash.rs | 107 | SHA-256 | информационно |
| код | risc0/binfmt/src/hash.rs | 131 | SHA-256 | информационно |
| код | risc0/binfmt/src/sys_state.rs | 21 | SHA-256 | информационно |
| код | risc0/binfmt/src/sys_state.rs | 71 | SHA-256 | информационно |
| код | risc0/build_kernel/src/lib.rs | 22 | SHA-256 | информационно |
| код | risc0/build_kernel/src/lib.rs | 350 | SHA-256 | информационно |
| код | risc0/build_kernel/src/lib.rs | 355 | SHA-256 | информационно |
| код | risc0/circuit/keccak/src/lib.rs | 53 | SHA-256 | информационно |
| код | risc0/circuit/recursion/src/prove/mod.rs | 107 | SHA-256 | информационно |
| код | risc0/circuit/recursion/src/prove/mod.rs | 131 | SHA-256 | информационно |
| код | risc0/groth16/src/lib.rs | 95 | BN254 | высокий |
| код | risc0/groth16/src/types.rs | 21 | BN254 | высокий |
| код | risc0/groth16/src/types.rs | 253 | BN254 | высокий |
| код | risc0/groth16/src/types.rs | 257 | BN254 | высокий |
| код | risc0/groth16/src/verifier.rs | 20 | BN254 | высокий |
| код | risc0/groth16/src/verifier.rs | 25 | SHA-256 | информационно |
| код | risc0/groth16/src/verifier.rs | 181 | BN254 | высокий |
| код | risc0/groth16/src/verifier.rs | 185 | SHA-256 | информационно |
| код | risc0/groth16/src/verifier.rs | 204 | SHA-256 | информационно |
| код | risc0/groth16/src/verifier.rs | 216 | SHA-256 | информационно |
| код | risc0/groth16/src/verifier.rs | 320 | BN254 | высокий |
| код | risc0/povw/src/tree.rs | 26 | SHA-256 | информационно |
| код | risc0/r0vm/src/lib.rs | 138 | SHA-256 | информационно |
| код | risc0/r0vm/src/lib.rs | 258 | SHA-256 | информационно |
| код | risc0/zkp/src/core/hash/blake2b.rs | 33 | BLAKE2 | информационно |
| код | risc0/zkp/src/core/hash/blake2b.rs | 44 | BLAKE2 | информационно |
| код | risc0/zkp/src/core/hash/blake2b.rs | 57 | BLAKE2 | информационно |
| код | risc0/zkp/src/core/hash/blake2b.rs | 61 | BLAKE2 | информационно |
| код | risc0/zkp/src/core/hash/blake2b.rs | 69 | BLAKE2 | информационно |
| код | risc0/zkp/src/core/hash/blake2b.rs | 78 | BLAKE2 | информационно |
| код | risc0/zkp/src/core/hash/blake2b.rs | 82 | BLAKE2 | информационно |
| код | risc0/zkp/src/core/hash/blake2b.rs | 94 | BLAKE2 | информационно |
| код | risc0/zkp/src/core/hash/blake2b.rs | 98 | BLAKE2 | информационно |
| код | risc0/zkp/src/core/hash/blake2b.rs | 106 | BLAKE2 | информационно |
| код | risc0/zkp/src/core/hash/blake2b.rs | 132 | BLAKE2 | информационно |
| код | risc0/zkp/src/core/hash/blake2b.rs | 137 | BLAKE2 | информационно |
| код | risc0/zkp/src/core/hash/blake2b.rs | 146 | BLAKE2 | информационно |
| код | risc0/zkp/src/core/hash/blake2b.rs | 165 | BLAKE2 | информационно |
| код | risc0/zkp/src/core/hash/sha/cpu.rs | 25 | SHA-256 | информационно |
| код | risc0/zkp/src/core/hash/sha/cpu.rs | 36 | SHA-256 | информационно |
| код | risc0/zkp/src/core/hash/sha/cpu.rs | 40 | SHA-256 | информационно |
| код | risc0/zkp/src/core/hash/sha/guest.rs | 228 | SHA-256 | информационно |
| код | risc0/zkp/src/core/hash/sha/mod.rs | 73 | SHA-256 | информационно |
| код | risc0/zkp/src/core/hash/sha/mod.rs | 363 | SHA-256 | информационно |
| код | risc0/zkp/src/core/hash/sha/mod.rs | 369 | SHA-256 | информационно |
| код | risc0/zkp/src/core/hash/sha/mod.rs | 378 | SHA-256 | информационно |
| код | risc0/zkp/src/core/hash/sha/mod.rs | 410 | SHA-256 | информационно |
| код | risc0/zkp/src/core/hash/sha/mod.rs | 413 | SHA-256 | информационно |
| код | risc0/zkp/src/core/hash/sha/mod.rs | 417 | SHA-256 | информационно |
| код | risc0/zkp/src/core/hash/sha/mod.rs | 421 | SHA-256 | информационно |
| код | risc0/zkp/src/core/hash/sha/mod.rs | 426 | SHA-256 | информационно |
| код | risc0/zkp/src/core/hash/sha/mod.rs | 434 | SHA-256 | информационно |
| код | risc0/zkp/src/core/hash/sha/mod.rs | 439 | SHA-256 | информационно |
| код | risc0/zkp/src/core/hash/sha/mod.rs | 444 | SHA-256 | информационно |
| код | risc0/zkp/src/core/hash/sha/mod.rs | 458 | SHA-256 | информационно |
| код | risc0/zkp/src/core/hash/sha/mod.rs | 477 | SHA-256 | информационно |
| код | risc0/zkp/src/core/hash/sha/mod.rs | 496 | SHA-256 | информационно |
| код | risc0/zkp/src/core/hash/sha/mod.rs | 529 | SHA-256 | информационно |
| код | risc0/zkp/src/core/hash/sha/rng.rs | 22 | SHA-256 | информационно |
| код | risc0/zkp/src/core/hash/sha/rng.rs | 109 | SHA-256 | информационно |
| код | risc0/zkp/src/core/hash/sha/rust_crypto.rs | 64 | SHA-256 | информационно |
| код | risc0/zkp/src/core/hash/sha/rust_crypto.rs | 72 | SHA-256 | информационно |
| код | risc0/zkp/src/core/hash/sha/rust_crypto.rs | 74 | SHA-256 | информационно |
| код | risc0/zkp/src/core/hash/sha/rust_crypto.rs | 78 | SHA-256 | информационно |
| код | risc0/zkp/src/core/hash/sha/rust_crypto.rs | 82 | SHA-256 | информационно |
| код | risc0/zkp/src/core/hash/sha/rust_crypto.rs | 110 | SHA-256 | информационно |
| код | risc0/zkp/src/core/hash/sha/rust_crypto.rs | 114 | SHA-256 | информационно |
| код | risc0/zkp/src/core/hash/sha/rust_crypto.rs | 154 | SHA-256 | информационно |
| код | risc0/zkp/src/core/hash/sha/rust_crypto.rs | 161 | SHA-256 | информационно |
| код | risc0/zkp/src/core/hash/sha/rust_crypto.rs | 180 | SHA-256 | информационно |
| код | risc0/zkvm/methods/cpp-crates/src/bin/blst.rs | 15 | BLS12-381 | высокий |
| код | risc0/zkvm/methods/cpp-crates/src/bin/blst.rs | 32 | BLS12-381 | высокий |
| код | risc0/zkvm/methods/src/bench.rs | 21 | SHA-256 | информационно |
| код | risc0/zkvm/src/claim/maybe_pruned.rs | 25 | SHA-256 | информационно |
| код | risc0/zkvm/src/claim/maybe_pruned.rs | 80 | SHA-256 | информационно |
| код | risc0/zkvm/src/claim/mod.rs | 22 | SHA-256 | информационно |
| код | risc0/zkvm/src/claim/mod.rs | 43 | SHA-256 | информационно |
| код | risc0/zkvm/src/claim/receipt.rs | 45 | SHA-256 | информационно |
| код | risc0/zkvm/src/claim/receipt.rs | 328 | SHA-256 | информационно |
| код | risc0/zkvm/src/claim/receipt.rs | 389 | SHA-256 | информационно |
| код | risc0/zkvm/src/claim/receipt.rs | 409 | SHA-256 | информационно |
| код | risc0/zkvm/src/claim/receipt.rs | 443 | SHA-256 | информационно |
| код | risc0/zkvm/src/claim/receipt.rs | 484 | SHA-256 | информационно |
| код | risc0/zkvm/src/claim/receipt.rs | 532 | SHA-256 | информационно |
| код | risc0/zkvm/src/claim/work.rs | 26 | SHA-256 | информационно |
| код | risc0/zkvm/src/claim/work.rs | 61 | SHA-256 | информационно |
| код | risc0/zkvm/src/claim/work.rs | 234 | SHA-256 | информационно |
| код | risc0/zkvm/src/guest/env/mod.rs | 97 | SHA-256 | информационно |
| код | risc0/zkvm/src/guest/env/mod.rs | 127 | SHA-256 | информационно |
| код | risc0/zkvm/src/guest/env/mod.rs | 146 | SHA-256 | информационно |
| код | risc0/zkvm/src/host/recursion/prove/mod.rs | 791 | SHA-256 | информационно |
| код | risc0/zkvm/src/host/recursion/prove/mod.rs | 792 | SHA-256 | информационно |
| код | risc0/zkvm/src/host/recursion/prove/mod.rs | 844 | SHA-256 | информационно |
| код | risc0/zkvm/src/host/recursion/prove/mod.rs | 845 | SHA-256 | информационно |
| код | risc0/zkvm/src/receipt.rs | 45 | SHA-256 | информационно |
| код | risc0/zkvm/src/receipt.rs | 305 | SHA-256 | информационно |
| код | risc0/zkvm/src/receipt/composite.rs | 24 | SHA-256 | информационно |
| код | risc0/zkvm/src/receipt/composite.rs | 283 | SHA-256 | информационно |
| код | risc0/zkvm/src/receipt/groth16.rs | 23 | SHA-256 | информационно |
| код | risc0/zkvm/src/receipt/groth16.rs | 164 | SHA-256 | информационно |
| код | risc0/zkvm/src/receipt/segment.rs | 23 | SHA-256 | информационно |
| код | risc0/zkvm/src/receipt/segment.rs | 160 | SHA-256 | информационно |
| код | risc0/zkvm/src/receipt/succinct.rs | 35 | SHA-256 | информационно |
| код | risc0/zkvm/src/receipt/succinct.rs | 363 | SHA-256 | информационно |
| код | risc0/zkvm/src/sha.rs | 51 | SHA-256 | информационно |
| код | risc0/zkvm/src/sha.rs | 111 | SHA-256 | информационно |
| код | rzup/src/distribution/sha2.rs | 26 | SHA-256 | информационно |
| код | rzup/src/distribution/sha2.rs | 33 | SHA-256 | информационно |
| код | rzup/src/distribution/sha2.rs | 58 | SHA-256 | информационно |
| код | rzup/src/distribution/sha2.rs | 93 | SHA-256 | информационно |
| код | rzup/src/distribution/sha2.rs | 109 | SHA-256 | информационно |
| код | rzup/src/distribution/signature.rs | 20 | RSA | высокий |
| код | rzup/src/distribution/signature.rs | 24 | RSA | высокий |
| код | rzup/src/distribution/signature.rs | 36 | RSA | высокий |
| код | rzup/src/distribution/signature.rs | 45 | RSA | высокий |
| код | rzup/src/distribution/signature.rs | 54 | SHA-256 | информационно |
| код | rzup/src/distribution/signature.rs | 54 | RSA | высокий |
| код | rzup/src/distribution/signature.rs | 58 | RSA | высокий |
| код | rzup/src/distribution/signature.rs | 60 | RSA | высокий |
| код | rzup/src/distribution/signature.rs | 67 | RSA | высокий |
| код | rzup/src/distribution/signature.rs | 75 | RSA | высокий |
| код | rzup/src/distribution/signature.rs | 81 | RSA | высокий |
| код | rzup/src/distribution/signature.rs | 82 | RSA | высокий |
| код | rzup/src/distribution/signature.rs | 83 | RSA | высокий |
| код | rzup/src/distribution/signature.rs | 87 | SHA-256 | информационно |
| код | rzup/src/distribution/signature.rs | 87 | RSA | высокий |
| код | rzup/src/distribution/signature.rs | 91 | RSA | высокий |
| код | rzup/src/distribution/signature.rs | 94 | RSA | высокий |
| код | rzup/src/distribution/signature.rs | 95 | RSA | высокий |
| код | rzup/src/distribution/signature.rs | 99 | RSA | высокий |
| код | rzup/src/lib.rs | 865 | RSA | высокий |
| код | rzup/src/lib.rs | 3588 | SHA-256 | информационно |
## Версии зависимостей

Здесь связь не по словам, а по продукту и версии: версия из манифеста попадает в диапазон, указанный в CVE или в записи OSV. Записи без явного диапазона не в счёт. Пакетные экосистемы (crates.io, PyPI, npm, Go и другие) сверяются по офлайн-срезу базы OSV, который поставляется вместе со сканером. Dev- и build-зависимости тоже проверяются и остаются в списке, но помечены: решает читатель, попадают они в поставку или нет.

Совпадение по версии — это не подтверждённая уязвимость. Применимость CVE к проекту (достижимость уязвимого кода из внешнего ввода, включённость функции в сборку, наличие смягчающих настроек) остаётся неизвестной и помечена `применимость: неизвестна (unknown)`. Каталог CISA KEV говорит, что уязвимость эксплуатируют в реальных атаках; он повышает вес находки, но не заменяет оценку применимости. Дата публикации CVE — дата записи в базе, а не дата сканирования проекта.

### zip 2.4.2

Манифест: `Cargo.lock`. Совпадений по версии: 6.

- `CVE-2026-115905` · OSV · CVSS 9.5 · применимость: неизвестна (unknown) — zip: Critical Parser Differential & Security Control Bypass via Dual-Header Inconsistencies (Zip Cloaking) Leading to Arbitrary File Overwrite & RCE. Исправлено в 9.0.5 (https://osv.dev/vulnerability/CVE-2026-115905)
- `RUSTSEC-2026-0369` · OSV · CVSS 9.1 · применимость: неизвестна (unknown) — ZipStreamReader::extract() and ZipArchive::extract() apply Unix permissions through symlinks without confining the target. Исправлено в 9.0.0 (https://osv.dev/vulnerability/RUSTSEC-2026-0369)
- `CVE-2026-115909` · OSV · CVSS 7.5 · применимость: неизвестна (unknown) — zip: Unbounded Symlink-Target Handling Can Abort Or Exhaust Memory During Extraction. Исправлено в 9.0.0 (https://osv.dev/vulnerability/CVE-2026-115909)

### tar 0.4.44

Манифест: `Cargo.lock` (build-зависимость, нужна только для сборки). Совпадений по версии: 3.

- `CVE-2026-33055` · OSV · CVSS 8.1 · применимость: неизвестна (unknown) — tar-rs incorrectly ignores PAX size headers if header size is nonzero. Исправлено в 0.4.45 (https://osv.dev/vulnerability/CVE-2026-33055)
- `CVE-2026-33056` · OSV · CVSS 6.5 · применимость: неизвестна (unknown) — tar-rs `unpack_in` can chmod arbitrary directories by following symlinks. Исправлено в 0.4.45 (https://osv.dev/vulnerability/CVE-2026-33056)
- `GHSA-3pv8-6f4r-ffg2` · OSV · CVSS 5.5 · применимость: неизвестна (unknown) — tar has a PAX header desynchronization issue. Исправлено в 0.4.46 (https://osv.dev/vulnerability/GHSA-3pv8-6f4r-ffg2)

### quinn-proto 0.11.13

Манифест: `Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Совпадений по версии: 8.

- `CVE-2026-31812` · OSV · CVSS 8 · применимость: неизвестна (unknown) — Quinn affected by unauthenticated remote DoS via panic in QUIC transport parameter parsing. Исправлено в 0.11.14 (https://osv.dev/vulnerability/CVE-2026-31812)
- `CVE-2026-145176` · OSV · CVSS 7.5 · применимость: неизвестна (unknown) — Peer minimum ACK delay can panic quinn-proto when ACK_FREQUENCY transmission is enabled. Исправлено в 0.11.18 (https://osv.dev/vulnerability/CVE-2026-145176)
- `CVE-2026-25800` · OSV · CVSS 7.5 · применимость: неизвестна (unknown) — Quinn: Remote memory exhaustion in quinn-proto from unbounded out-of-order stream reassembly. Исправлено в 0.11.15 (https://osv.dev/vulnerability/CVE-2026-25800)

### lz4_flex 0.11.5

Манифест: `Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Совпадений по версии: 1.

- `CVE-2026-32829` · OSV · CVSS 8 · применимость: неизвестна (unknown) — lz4_flex's decompression can leak information from uninitialized memory or reused output buffer. Исправлено в 0.11.6 (https://osv.dev/vulnerability/CVE-2026-32829)

### openssl 0.10.73

Манифест: `Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Совпадений по версии: 8.

- `CVE-2026-41676` · OSV · CVSS 8 · применимость: неизвестна (unknown) — rust-openssl: Deriver::derive and PkeyCtxRef::derive can overflow short buffers on OpenSSL 1.1.1. Исправлено в 0.10.78 (https://osv.dev/vulnerability/CVE-2026-41676)
- `CVE-2026-41678` · OSV · CVSS 8 · применимость: неизвестна (unknown) — rust-openssl has incorrect bounds assertion in aes key wrap. Исправлено в 0.10.78 (https://osv.dev/vulnerability/CVE-2026-41678)
- `CVE-2026-41681` · OSV · CVSS 8 · применимость: неизвестна (unknown) — rust-openssl: rustMdCtxRef::digest_final() writes past caller buffer with no length check. Исправлено в 0.10.78 (https://osv.dev/vulnerability/CVE-2026-41681)

### gix 0.78.0

Манифест: `Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Совпадений по версии: 4.

- `CVE-2026-82251` · OSV · CVSS 8 · применимость: неизвестна (unknown) — gix and gitoxide: unvalidated submodule name traverses out of .git/modules and redirects state() / open() to another repository. Исправлено в 0.83.0 (https://osv.dev/vulnerability/CVE-2026-82251)
- `CVE-2026-82252` · OSV · CVSS 8 · применимость: неизвестна (unknown) — gix and gitoxide's symlinked .gitmodules are followed and parsed from outside of the repository. Исправлено в 0.83.0 (https://osv.dev/vulnerability/CVE-2026-82252)
- `CVE-2026-82253` · OSV · CVSS 8 · применимость: неизвестна (unknown) — gix's submodule name validation bypass + trust inheritance flaw enables path traversal and credential disclosure. Исправлено в 0.83.0 (https://osv.dev/vulnerability/CVE-2026-82253)

### gix-pack 0.65.0

Манифест: `Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Совпадений по версии: 1.

- `CVE-2026-82254` · OSV · CVSS 8 · применимость: неизвестна (unknown) — gix-pack has multiple DoS vectors: unchecked indexing panics and uncapped OOM allocations from crafted pack data. Исправлено в 0.69.0 (https://osv.dev/vulnerability/CVE-2026-82254)

### gix-fs 0.19.2

Манифест: `Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Совпадений по версии: 1.

- `CVE-2026-44471` · OSV · CVSS 7.8 · применимость: неизвестна (unknown) — gix-fs: Symlink prefix-reuse allows worktree escape during checkout. Исправлено в 0.21.1 (https://osv.dev/vulnerability/CVE-2026-44471)

### quick-xml 0.38.3

Манифест: `Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Совпадений по версии: 2.

- `RUSTSEC-2026-0194` · OSV · CVSS 7.5 · применимость: неизвестна (unknown) — Quadratic run time when checking a start tag for duplicate attribute names. Исправлено в 0.41.0 (https://osv.dev/vulnerability/RUSTSEC-2026-0194)
- `RUSTSEC-2026-0195` · OSV · CVSS 7.5 · применимость: неизвестна (unknown) — Unbounded namespace-declaration allocation in `NsReader` enables memory-exhaustion denial of service. Исправлено в 0.41.0 (https://osv.dev/vulnerability/RUSTSEC-2026-0195)

### ruzstd 0.7.3

Манифест: `Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Совпадений по версии: 1.

- `RUSTSEC-2026-0344` · OSV · CVSS 7.5 · применимость: неизвестна (unknown) — Decompression bomb in `ruzstd`: a tiny input can exhaust memory (OOM). Исправлено в 0.9.1 (https://osv.dev/vulnerability/RUSTSEC-2026-0344)

### ark-crypto-primitives 0.5.0

Манифест: `Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Совпадений по версии: 1.

- `RUSTSEC-2026-0664` · OSV · CVSS 7.5 · применимость: неизвестна (unknown) — `MultiPath::verify` accepts Merkle multi-proofs in which only the first opening is valid. Исправлено в 0.5.1 (https://osv.dev/vulnerability/RUSTSEC-2026-0664)

### gix-transport 0.53.0

Манифест: `Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Совпадений по версии: 1.

- `CVE-2026-82255` · OSV · CVSS 6.8 · применимость: неизвестна (unknown) — gix-transport: HTTP credentials leaked to redirected host in curl backend. Исправлено в 0.56.0 (https://osv.dev/vulnerability/CVE-2026-82255)

### rsa 0.9.8

Манифест: `Cargo.lock`. Совпадений по версии: 2.

- `CVE-2023-49092` · OSV · CVSS 5.9 · применимость: неизвестна (unknown) — Marvin Attack: potential key recovery through timing sidechannels. Исправлено в 0.10.0 (https://osv.dev/vulnerability/CVE-2023-49092)
- `CVE-2026-21895` · OSV · CVSS 3 · применимость: неизвестна (unknown) — rsa crate has potential panic on a prime being equal to 1. Исправлено в 0.9.10 (https://osv.dev/vulnerability/CVE-2026-21895)

### bytes 1.10.1

Манифест: `Cargo.lock`. Совпадений по версии: 1.

- `CVE-2026-25541` · OSV · CVSS 5.5 · применимость: неизвестна (unknown) — bytes has integer overflow in BytesMut::reserve. Исправлено в 1.11.1 (https://osv.dev/vulnerability/CVE-2026-25541)

### time 0.3.41

Манифест: `Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Совпадений по версии: 1.

- `CVE-2026-25727` · OSV · CVSS 5.5 · применимость: неизвестна (unknown) — time vulnerable to stack exhaustion Denial of Service attack. Исправлено в 0.3.47 (https://osv.dev/vulnerability/CVE-2026-25727)

### serde_with 3.14.0

Манифест: `Cargo.lock` (dev-зависимость, в поставку не входит). Совпадений по версии: 1.

- `GHSA-7gcf-g7xr-8hxj` · OSV · CVSS 5.5 · применимость: неизвестна (unknown) — serde_with: KeyValueMap serialization panics on empty sequence or map entries. Исправлено в 3.21.0 (https://osv.dev/vulnerability/GHSA-7gcf-g7xr-8hxj)

### ruint 1.16.0

Манифест: `Cargo.lock`. Совпадений по версии: 2.

- `GHSA-9fjq-45qv-pcm7` · OSV · CVSS 5.5 · применимость: неизвестна (unknown) — ruint affected by unsoundness of safe `reciprocal_mg10` (https://osv.dev/vulnerability/GHSA-9fjq-45qv-pcm7)
- `RUSTSEC-2026-0220` · OSV · применимость: неизвестна (unknown) — Uint shift operations: incorrect overflow flags and truncated shift amounts. Исправлено в 1.20.0 (https://osv.dev/vulnerability/RUSTSEC-2026-0220)

### rustls 0.23.42

Манифест: `Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Совпадений по версии: 4.

- `CVE-2026-123613` · OSV · CVSS 5.3 · применимость: неизвестна (unknown) — Rustls: TLS 1.3 handshake messages incorrectly accepted across encryption level boundaries. Исправлено в 0.23.45 (https://osv.dev/vulnerability/CVE-2026-123613)
- `CVE-2026-123609` · OSV · CVSS 4 · применимость: неизвестна (unknown) — Rustls: Session Debug formatting exposes TLS master secrets and resumption PSKs. Исправлено в 0.23.46 (https://osv.dev/vulnerability/CVE-2026-123609)
- `CVE-2026-123610` · OSV · CVSS 3.7 · применимость: неизвестна (unknown) — Rustls: Brotli certificate decompression can allocate an attacker-controlled amount of memory up to 1 GiB before authentication.. Исправлено в 0.23.46 (https://osv.dev/vulnerability/CVE-2026-123610)

### opentelemetry_sdk 0.30.0

Манифест: `Cargo.lock`. Совпадений по версии: 1.

- `CVE-2026-48504` · OSV · CVSS 5.3 · применимость: неизвестна (unknown) — opentelemetry_sdk has unbounded memory allocation in W3C Baggage propagation. Исправлено в 0.32.1 (https://osv.dev/vulnerability/CVE-2026-48504)

### tracing-subscriber 0.2.25

Манифест: `Cargo.lock` (dev-зависимость, в поставку не входит). Совпадений по версии: 1.

- `CVE-2025-58160` · OSV · CVSS 3 · применимость: неизвестна (unknown) —  Tracing logging user input may result in poisoning logs with ANSI escape sequences. Исправлено в 0.3.20 (https://osv.dev/vulnerability/CVE-2025-58160)

### keccak 0.1.5

Манифест: `Cargo.lock`. Совпадений по версии: 1.

- `GHSA-3288-p39f-rqpv` · OSV · CVSS 3 · применимость: неизвестна (unknown) — Unsoundness in opt-in ARMv8 assembly backend for `keccak`. Исправлено в 0.1.6 (https://osv.dev/vulnerability/GHSA-3288-p39f-rqpv)

### atty 0.2.14

Манифест: `Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Совпадений по версии: 1.

- `GHSA-g98v-hv3f-hcfr` · OSV · CVSS 3 · применимость: неизвестна (unknown) — atty potential unaligned read (https://osv.dev/vulnerability/GHSA-g98v-hv3f-hcfr)

### rustls-webpki 0.103.13

Манифест: `Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Совпадений по версии: 1.

- `CVE-2026-111943` · OSV · применимость: неизвестна (unknown) — Certificate verification may accept distrusted intermediates. Исправлено в 0.103.16 (https://osv.dev/vulnerability/CVE-2026-111943)

### webpki-root-certs 1.0.8

Манифест: `Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Совпадений по версии: 1.

- `CVE-2026-111943` · OSV · применимость: неизвестна (unknown) — Bundled root certificates allow trust in distrusted emSign intermediates. Исправлено в 1.0.10 (https://osv.dev/vulnerability/CVE-2026-111943)

### webpki-roots 1.0.2

Манифест: `Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Совпадений по версии: 1.

- `CVE-2026-111943` · OSV · применимость: неизвестна (unknown) — Bundled root certificates allow trust in distrusted emSign intermediates. Исправлено в 1.0.10 (https://osv.dev/vulnerability/CVE-2026-111943)

### quinn-udp 0.5.14

Манифест: `Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Совпадений по версии: 1.

- `CVE-2026-145181` · OSV · применимость: неизвестна (unknown) — Receive loop can spin after a truncated datagram. Исправлено в 0.5.16 (https://osv.dev/vulnerability/CVE-2026-145181)

### crossbeam-epoch 0.9.18

Манифест: `Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Совпадений по версии: 1.

- `RUSTSEC-2026-0204` · OSV · применимость: неизвестна (unknown) — Invalid pointer dereference in `fmt::Pointer` impl for `Atomic` and `Shared` when the underlying pointer is invalid. Исправлено в 0.9.20 (https://osv.dev/vulnerability/RUSTSEC-2026-0204)

### h2 0.4.12

Манифест: `Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Совпадений по версии: 1.

- `RUSTSEC-2026-0258` · OSV · применимость: неизвестна (unknown) — h2 unbounded empty DATA frames. Исправлено в 0.4.16 (https://osv.dev/vulnerability/RUSTSEC-2026-0258)

### crypto-bigint 0.5.5

Манифест: `Cargo.lock` (dev-зависимость, в поставку не входит). Совпадений по версии: 1.

- `RUSTSEC-2026-0387` · OSV · применимость: неизвестна (unknown) — Multiple timing variability issues in operations intended to be constant-time. Исправлено в 0.7.6 (https://osv.dev/vulnerability/RUSTSEC-2026-0387)

### url 2.5.7

Манифест: `Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Совпадений по версии: 1.

- `RUSTSEC-2026-0592` · OSV · применимость: неизвестна (unknown) — Stack overflow in `Url::origin()` on nested `blob:` URLs. Исправлено в 2.5.9 (https://osv.dev/vulnerability/RUSTSEC-2026-0592)

### serde_json 1.0.143

Манифест: `Cargo.lock`. Совпадений по версии: 3.

- `RUSTSEC-2026-0649` · OSV · применимость: неизвестна (unknown) — Deserializing RawValue from Map skips JSON validation. Исправлено в 1.0.157 (https://osv.dev/vulnerability/RUSTSEC-2026-0649)
- `RUSTSEC-2026-0650` · OSV · применимость: неизвестна (unknown) — Parsing Value from untrusted input can overflow stack. Исправлено в 1.0.157 (https://osv.dev/vulnerability/RUSTSEC-2026-0650)
- `RUSTSEC-2026-0659` · OSV · применимость: неизвестна (unknown) — Deserialization of `bool` in a map key can produce non-UTF-8 error message. Исправлено в 1.0.156 (https://osv.dev/vulnerability/RUSTSEC-2026-0659)

### golang.org/x/crypto 0.32.0

Манифест: `groth16_proof/circom-compat/go.mod`. Совпадений по версии: 21.

- `CVE-2026-46595` · OSV · CVSS 10 · применимость: неизвестна (unknown) — golang.org/x/crypto: Invoking VerifiedPublicKeyCallback permissions skip enforcement. Исправлено в 0.52.0 (https://osv.dev/vulnerability/CVE-2026-46595)
- `CVE-2026-39830` · OSV · CVSS 9.1 · применимость: неизвестна (unknown) — golang.org/x/crypto: Invoking client can cause server deadlock on unexpected responses. Исправлено в 0.52.0 (https://osv.dev/vulnerability/CVE-2026-39830)
- `CVE-2026-39831` · OSV · CVSS 9.1 · применимость: неизвестна (unknown) — golang.org/x/crypto: FIDO/U2F security key physical presence check can be bypassed. Исправлено в 0.52.0 (https://osv.dev/vulnerability/CVE-2026-39831)

### github.com/consensys/gnark 0.12.0

Манифест: `groth16_proof/circom-compat/go.mod`. Совпадений по версии: 2.

- `CVE-2025-57801` · OSV · CVSS 9.1 · применимость: неизвестна (unknown) — gnark is vulnerable to signature malleability in EdDSA and ECDSA due to missing scalar checks. Исправлено в 0.14.0 (https://osv.dev/vulnerability/CVE-2025-57801)
- `CVE-2025-58157` · OSV · CVSS 7.5 · применимость: неизвестна (unknown) — gnark affected by denial of service when computing scalar multiplication using fake-GLV algorithm. Исправлено в 0.13.0 (https://osv.dev/vulnerability/CVE-2025-58157)

### github.com/consensys/gnark-crypto 0.15.0

Манифест: `groth16_proof/circom-compat/go.mod`. Совпадений по версии: 1.

- `GHSA-fj2x-735w-74vq` · OSV · CVSS 7.5 · применимость: неизвестна (unknown) — gnark-crypto allows unchecked memory allocation during vector deserialization. Исправлено в 0.18.1 (https://osv.dev/vulnerability/GHSA-fj2x-735w-74vq)

### golang.org/x/sys 0.29.0

Манифест: `groth16_proof/circom-compat/go.mod`. Совпадений по версии: 1.

- `CVE-2026-39824` · OSV · применимость: неизвестна (unknown) — Invoking integer overflow in NewNTUnicodeString in golang.org/x/sys/windows. Исправлено в 0.44.0 (https://osv.dev/vulnerability/CVE-2026-39824)

### https://github.com/risc0/RustCrypto-elliptic-curves @ git@ff5d67b095cf

Манифест: `risc0/bigint2/methods/guest/Cargo.lock`. Git-зависимость закреплена на коммите: версия форка с базой уязвимостей не сверяется. Крейтов из этого форка: 1.

- k256 0.13.3

## Охват и свежесть

- Статус проверки: частичный. Файлов просмотрено 508, исключено 310, тестовых пропущено 42.
- База: снимок CVE: 468268 записей; OSV, срез 2026-12-11: 8 экосистем, 293329 записей, 2026-12-08 (свежая).
- Проблемы покрытия: rzup/src/distribution/public_key.pem: not an X.509 certificate (certificate is not a SEQUENCE); risc0/zkvm/methods/guest/src/bin/rsa2048-priv.pem: not an X.509 certificate (certificate is not a SEQUENCE)
- Учтено в оценке: 189 активов на поверхности source; TLS-эндпоинтов проверено 0.

## Паспорт прогона

- Сканер: pqreadiness 0.1.0; профиль: web3.
- Проект: `/tmp/repos/risc0`; версия: 6b4b78dca096 (2026-12-03).
- Набор правил: rule pack 2026.12.1, хеш правил `96ee5b66a063bd9a3c49c805739c6c45ef74eac05d5a6817be8a1883c11cb215`.
- Конфигурация: хеш `a6c6d1bb1e2d3cabb28f8ff501cd47766c1b6b54b26b9529d3362e458315ed80` (профиль, исключения, подавления, база данных).
- Свежесть данных: 2026-12-15.
- Что входит: исходники, конфигурации, манифесты зависимостей, TLS-проба живого эндпоинта, если она запускалась.
- Тестовые файлы по умолчанию пропускаются (`--include-tests` включает их обратно), поэтому баги реализации в тестах в баллы не входят.
- Вендорный код (`vendor/`, `third_party/`) виден в списке активов (0 шт.), но штраф за него не начисляется.
- Единица учёта — строка файла с одним алгоритмом; одинаковые (поверхность, файл, строка, алгоритм) считаются один раз.
- Повторы одного алгоритма в разных местах дают отдельные строки, а штраф за них затухает внутри одного компонента (папки), не по всему репозиторию.
- Количество активов между прогонами меняется вместе с набором файлов и этими правилами: сравнение по числу активов без учета коммита и профиля не показывает динамику риска.
- Достижимость: для C строится граф вызовов от внешнего ввода; для Go, Rust, Java/Kotlin/C#, JS/TS и Python — эвристика «вызов лежит в экспортируемой функции, и её параметры используются на строке вызова». Статус «неизвестна» значит, что доказать не удалось: это не доказательство недостижимости, и риск она не снижает.
- Крупные файлы (> 2 МБ) разобраны по фрагментам: 12 — `risc0/circuit/keccak/src/zirgen/poly_ext.rs`, `risc0/circuit/rv32im/src/zirgen/poly_ext.rs`, `risc0/circuit/keccak-sys/kernels/cxx/rust_poly_fp_2.cpp` и ещё 9. Файл прочитан целиком, номер строки настоящий; импорты шапки передаются фрагментам как контекст.


## Методика и ограничения

- Оценка считается детерминированно по правилам реестра алгоритмов, без участия языковой модели.
- Оценок две. «Риск сегодня» считает сломанное и устаревшее: MD5, SHA-1, DES, RC4, TLS 1.0. «PQ-готовность» считает квантово-уязвимое, что пока работает штатно: RSA, ECDH, ECDSA, DH.
- Штраф за повторные находки одного алгоритма затухает (100%, 50%, 25%, дальше 10%), поэтому десять адресов с ECDH не стоят столько же, сколько десять разных дефектов.
- Буква может быть ниже балла: критичная находка ограничивает оценку буквой D, высокая — буквой B, критичный CVE в зависимости — тоже буквой D. Причина ограничения печатается под оценкой, чтобы D при 76 баллах не читалась как ошибка.
- Источники: статический анализ кода, конфигураций и живая TLS-проба эндпоинтов.
- Не проверяются: ключевой материал, HSM, прошивки устройств, трафик внутри шифрованных каналов.
- Отсутствие находки не доказывает отсутствие проблемы: правила покрывают известные API и шаблоны.
- Код в каталогах vendor/ и third_party/ помечен как вендорный: он есть в инвентаре, но не снижает оценку — его чинят обновлением зависимости, а не правкой у себя.

## Ошибки и пропуски

- rzup/src/distribution/public_key.pem: not an X.509 certificate (certificate is not a SEQUENCE)
- risc0/zkvm/methods/guest/src/bin/rsa2048-priv.pem: not an X.509 certificate (certificate is not a SEQUENCE)
