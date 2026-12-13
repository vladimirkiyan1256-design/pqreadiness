# Отчёт о готовности к постквантовой миграции: /tmp/repos/sp1

Дата: 2026-12-13 16:15 UTC. Инструмент: pqreadiness.

Источник: https://github.com/succinctlabs/sp1

## Сводка

- Риск сегодня: D (76.0 из 100) — сломанная и устаревшая криптография
- Готовность к постквантовой миграции: F (25.0 из 100) — квантово-уязвимые, но рабочие сегодня алгоритмы
- Найдено активов: 100 (критично 0, высоких 68, средних 0, низких 0)
- Квантово-уязвимых: 68; устаревших: 0
- Просканировано файлов: 1099; эндпоинтов: 0
- Буква D ниже балла: критичные CVE в зависимостях (7): снимаются обновлением пакетов, а не правкой своего кода. Балл 76 сам по себе соответствует букве B.
- PQ-готовность ZK-примитивов (отдельная метрика): F (25.0 из 100) — кривых BN254/BLS12-381: 42, из PQ-оценки выше исключены: это математическая основа доказательств, готовой замены нет
- Готовность к миграции: 38.2% квантово-уязвимых находок закрываются заменой на месте (swap 26); требуют переработки схемы (redesign 42): BLS12-381, BN254
- Уязвимых версий в манифестах: 49 (−24 к оценке)
- Сверено по: снимок CVE: 468268 записей; OSV, срез 2026-12-11: 8 экосистем, 293329 записей
- Git-зависимости: 7 — форк закреплён на коммите, его версия с базой уязвимостей не сравнивается (источник не проверен)
- Пропущено тестовых файлов (юнит-тесты, по умолчанию): 304
- Исключено по умолчанию: 423 файлов (тестовые корпуса, примеры и бенчмарки по умолчанию)

## Что делать в первую очередь

| Актив | Где | Риск | Замена |
|---|---|---|---|
| ECDSA | crates/core/executor/src/hook.rs:148 | высокий | Hybrid ML-DSA-65 + ECDSA during migration |
| ECDSA | crates/core/executor/src/hook.rs:179 | высокий | Hybrid ML-DSA-65 + ECDSA during migration |
| BLS12-381 | crates/core/executor/src/hook.rs:516 | высокий | No drop-in PQ replacement: a pairing curve lives inside the scheme, so the scheme is what changes (hash-based or lattice commitments, PQ signatures for BLS-signature uses). ML-DSA is a signature scheme and does not replace a pairing curve |
| BLS12-381 | crates/core/executor/src/hook.rs:526 | высокий | No drop-in PQ replacement: a pairing curve lives inside the scheme, so the scheme is what changes (hash-based or lattice commitments, PQ signatures for BLS-signature uses). ML-DSA is a signature scheme and does not replace a pairing curve |
| BLS12-381 | crates/core/executor/src/hook.rs:546 | высокий | No drop-in PQ replacement: a pairing curve lives inside the scheme, so the scheme is what changes (hash-based or lattice commitments, PQ signatures for BLS-signature uses). ML-DSA is a signature scheme and does not replace a pairing curve |
| BLS12-381 | crates/core/executor/src/hook.rs:584 | высокий | No drop-in PQ replacement: a pairing curve lives inside the scheme, so the scheme is what changes (hash-based or lattice commitments, PQ signatures for BLS-signature uses). ML-DSA is a signature scheme and does not replace a pairing curve |
| ECDSA | crates/core/executor/src/minimal/ecall.rs:30 | высокий | Hybrid ML-DSA-65 + ECDSA during migration |
| BLS12-381 | crates/core/executor/src/minimal/ecall.rs:28 | высокий | No drop-in PQ replacement: a pairing curve lives inside the scheme, so the scheme is what changes (hash-based or lattice commitments, PQ signatures for BLS-signature uses). ML-DSA is a signature scheme and does not replace a pairing curve |
| BN254 | crates/core/executor/src/minimal/ecall.rs:29 | высокий | No drop-in PQ replacement: a pairing curve lives inside the proof system, so the proof system is what changes (hash-based or lattice commitments). ML-DSA is a signature scheme and does not replace a pairing curve |
| ECDSA | crates/core/executor/src/minimal/secp256k1_bench.rs:7 | высокий | Hybrid ML-DSA-65 + ECDSA during migration |

## План миграции

### Волна 2 — код и конфигурация, 1–6 месяцев

Замены локальные и проверяются обычными тестами: ECDSA и Ed25519.

- Подписи на ECDSA и Ed25519 перевести на гибрид ECDSA/ML-DSA, не дожидаясь квантового компьютера

### Волна 3 — переработка схемы и корни доверия, 6–18 месяцев

Самая долгая часть: требует поддержки на стороне всех верификаторов.

- Спланировать переработку схемы для BLS12-381 и BN254: PQ-замена требует другого протокола доказательств или подписи, а не смены вызова
- Инвентаризировать прошивки и корни доверия — их нельзя обновить после поставки
- Зафиксировать криптоагильность: смена алгоритма не должна требовать перевыпуска железа

## Проблемные места

Показаны находки с риском выше информационного: файл, строка, фрагмент кода и замена. Дальше по убыванию риска.

### crates/core/executor/src/hook.rs

**код · строки 148–179 (2 вхождения) · ECDSA · высокий**

Причина: Квантово-уязвимый: сегодня работает штатно, но после появления квантового компьютера подделать подпись станет практично: Шор восстанавливает закрытый ключ, а уже выданные подписи и доверенные установки придётся перевыпускать.

Замена: Hybrid ML-DSA-65 + ECDSA during migration

Первоисточник: «If Cryptographically Relevant Quantum Computers (CRQCs) are ever built, they will be able to break many of the public key cryptosystems currently in use, including RSA, DSA, Elliptic Curve Digital Signature Algorithm (ECDSA), and Edwards-curve Digital Signature Algorithm (EdDSA).» — RFC 9814, § Motivation — https://www.rfc-editor.org/rfc/rfc9814.txt

```
use k256::{
```

**код · строки 516–584 (4 вхождения) · BLS12-381 · высокий**

Причина: Квантово-уязвимый: сегодня работает штатно, но после появления квантового компьютера предположения, на которых держатся доказательства и обязательства, перестают выполняться: Шор решает задачу дискретного логарифма, поэтому поддельные доказательства и вскрытые обязательства становятся практичными, а доверенную установку и проверяющие контракты придётся перевыпускать.

Замена: No drop-in PQ replacement: a pairing curve lives inside the scheme, so the scheme is what changes (hash-based or lattice commitments, PQ signatures for BLS-signature uses). ML-DSA is a signature scheme and does not replace a pairing curve

```
use sp1_curves::{params::FieldParameters, weierstrass::bls12_381::Bls12381BaseField, Zero};
```

### crates/core/executor/src/minimal/ecall.rs

**код · строка 28 · BLS12-381 · высокий**

Причина: Квантово-уязвимый: сегодня работает штатно, но после появления квантового компьютера предположения, на которых держатся доказательства и обязательства, перестают выполняться: Шор решает задачу дискретного логарифма, поэтому поддельные доказательства и вскрытые обязательства становятся практичными, а доверенную установку и проверяющие контракты придётся перевыпускать.

Замена: No drop-in PQ replacement: a pairing curve lives inside the scheme, so the scheme is what changes (hash-based or lattice commitments, PQ signatures for BLS-signature uses). ML-DSA is a signature scheme and does not replace a pairing curve

```
bls12_381::{Bls12381, Bls12381BaseField},
```

**код · строка 29 · BN254 · высокий**

Причина: Квантово-уязвимый: сегодня работает штатно, но после появления квантового компьютера предположения, на которых держатся доказательства и обязательства, перестают выполняться: Шор решает задачу дискретного логарифма, поэтому поддельные доказательства и вскрытые обязательства становятся практичными, а доверенную установку и проверяющие контракты придётся перевыпускать.

Замена: No drop-in PQ replacement: a pairing curve lives inside the proof system, so the proof system is what changes (hash-based or lattice commitments). ML-DSA is a signature scheme and does not replace a pairing curve

```
bn254::{Bn254, Bn254BaseField},
```

**код · строка 30 · ECDSA · высокий**

Причина: Квантово-уязвимый: сегодня работает штатно, но после появления квантового компьютера подделать подпись станет практично: Шор восстанавливает закрытый ключ, а уже выданные подписи и доверенные установки придётся перевыпускать.

Замена: Hybrid ML-DSA-65 + ECDSA during migration

Первоисточник: «If Cryptographically Relevant Quantum Computers (CRQCs) are ever built, they will be able to break many of the public key cryptosystems currently in use, including RSA, DSA, Elliptic Curve Digital Signature Algorithm (ECDSA), and Edwards-curve Digital Signature Algorithm (EdDSA).» — RFC 9814, § Motivation — https://www.rfc-editor.org/rfc/rfc9814.txt

```
secp256k1::Secp256k1,
```

### crates/core/executor/src/minimal/secp256k1_bench.rs

**код · строки 7–8 (2 вхождения) · ECDSA · высокий**

Причина: Квантово-уязвимый: сегодня работает штатно, но после появления квантового компьютера подделать подпись станет практично: Шор восстанавливает закрытый ключ, а уже выданные подписи и доверенные установки придётся перевыпускать.

Замена: Hybrid ML-DSA-65 + ECDSA during migration

Первоисточник: «If Cryptographically Relevant Quantum Computers (CRQCs) are ever built, they will be able to break many of the public key cryptosystems currently in use, including RSA, DSA, Elliptic Curve Digital Signature Algorithm (ECDSA), and Edwards-curve Digital Signature Algorithm (EdDSA).» — RFC 9814, § Motivation — https://www.rfc-editor.org/rfc/rfc9814.txt

```
k256::{elliptic_curve::sec1::ToEncodedPoint, ProjectivePoint, Scalar},
```

### crates/core/executor/src/vm/syscall.rs

**код · строка 11 · BLS12-381 · высокий**

Причина: Квантово-уязвимый: сегодня работает штатно, но после появления квантового компьютера предположения, на которых держатся доказательства и обязательства, перестают выполняться: Шор решает задачу дискретного логарифма, поэтому поддельные доказательства и вскрытые обязательства становятся практичными, а доверенную установку и проверяющие контракты придётся перевыпускать.

Замена: No drop-in PQ replacement: a pairing curve lives inside the scheme, so the scheme is what changes (hash-based or lattice commitments, PQ signatures for BLS-signature uses). ML-DSA is a signature scheme and does not replace a pairing curve

```
bls12_381::{Bls12381, Bls12381BaseField},
```

**код · строка 12 · BN254 · высокий**

Причина: Квантово-уязвимый: сегодня работает штатно, но после появления квантового компьютера предположения, на которых держатся доказательства и обязательства, перестают выполняться: Шор решает задачу дискретного логарифма, поэтому поддельные доказательства и вскрытые обязательства становятся практичными, а доверенную установку и проверяющие контракты придётся перевыпускать.

Замена: No drop-in PQ replacement: a pairing curve lives inside the proof system, so the proof system is what changes (hash-based or lattice commitments). ML-DSA is a signature scheme and does not replace a pairing curve

```
bn254::{Bn254, Bn254BaseField},
```

**код · строка 13 · ECDSA · высокий**

Причина: Квантово-уязвимый: сегодня работает штатно, но после появления квантового компьютера подделать подпись станет практично: Шор восстанавливает закрытый ключ, а уже выданные подписи и доверенные установки придётся перевыпускать.

Замена: Hybrid ML-DSA-65 + ECDSA during migration

Первоисточник: «If Cryptographically Relevant Quantum Computers (CRQCs) are ever built, they will be able to break many of the public key cryptosystems currently in use, including RSA, DSA, Elliptic Curve Digital Signature Algorithm (ECDSA), and Edwards-curve Digital Signature Algorithm (EdDSA).» — RFC 9814, § Motivation — https://www.rfc-editor.org/rfc/rfc9814.txt

```
secp256k1::Secp256k1,
```

### crates/core/machine/src/riscv/mod.rs

**код · строки 41–79 (2 вхождения) · BLS12-381 · высокий**

Причина: Квантово-уязвимый: сегодня работает штатно, но после появления квантового компьютера предположения, на которых держатся доказательства и обязательства, перестают выполняться: Шор решает задачу дискретного логарифма, поэтому поддельные доказательства и вскрытые обязательства становятся практичными, а доверенную установку и проверяющие контракты придётся перевыпускать.

Замена: No drop-in PQ replacement: a pairing curve lives inside the scheme, so the scheme is what changes (hash-based or lattice commitments, PQ signatures for BLS-signature uses). ML-DSA is a signature scheme and does not replace a pairing curve

```
use sp1_curves::weierstrass::{bls12_381::Bls12381BaseField, bn254::Bn254BaseField};
```

**код · строки 41–79 (2 вхождения) · BN254 · высокий**

Причина: Квантово-уязвимый: сегодня работает штатно, но после появления квантового компьютера предположения, на которых держатся доказательства и обязательства, перестают выполняться: Шор решает задачу дискретного логарифма, поэтому поддельные доказательства и вскрытые обязательства становятся практичными, а доверенную установку и проверяющие контракты придётся перевыпускать.

Замена: No drop-in PQ replacement: a pairing curve lives inside the proof system, so the proof system is what changes (hash-based or lattice commitments). ML-DSA is a signature scheme and does not replace a pairing curve

```
use sp1_curves::weierstrass::{bls12_381::Bls12381BaseField, bn254::Bn254BaseField};
```

**код · строка 79 · ECDSA · высокий**

Причина: Квантово-уязвимый: сегодня работает штатно, но после появления квантового компьютера подделать подпись станет практично: Шор восстанавливает закрытый ключ, а уже выданные подписи и доверенные установки придётся перевыпускать.

Замена: Hybrid ML-DSA-65 + ECDSA during migration

Первоисточник: «If Cryptographically Relevant Quantum Computers (CRQCs) are ever built, they will be able to break many of the public key cryptosystems currently in use, including RSA, DSA, Elliptic Curve Digital Signature Algorithm (ECDSA), and Edwards-curve Digital Signature Algorithm (EdDSA).» — RFC 9814, § Motivation — https://www.rfc-editor.org/rfc/rfc9814.txt

```
bls12_381::Bls12381Parameters, bn254::Bn254Parameters, secp256k1::Secp256k1Parameters,
```

### crates/core/machine/src/syscall/precompiles/weierstrass/weierstrass_decompress.rs

**код · строка 31 · ECDSA · высокий**

Причина: Квантово-уязвимый: сегодня работает штатно, но после появления квантового компьютера подделать подпись станет практично: Шор восстанавливает закрытый ключ, а уже выданные подписи и доверенные установки придётся перевыпускать.

Замена: Hybrid ML-DSA-65 + ECDSA during migration

Первоисточник: «If Cryptographically Relevant Quantum Computers (CRQCs) are ever built, they will be able to break many of the public key cryptosystems currently in use, including RSA, DSA, Elliptic Curve Digital Signature Algorithm (ECDSA), and Edwards-curve Digital Signature Algorithm (EdDSA).» — RFC 9814, § Motivation — https://www.rfc-editor.org/rfc/rfc9814.txt

```
bls12_381::bls12381_sqrt, secp256k1::secp256k1_sqrt, secp256r1::secp256r1_sqrt,
```

**код · строка 31 · BLS12-381 · высокий**

Причина: Квантово-уязвимый: сегодня работает штатно, но после появления квантового компьютера предположения, на которых держатся доказательства и обязательства, перестают выполняться: Шор решает задачу дискретного логарифма, поэтому поддельные доказательства и вскрытые обязательства становятся практичными, а доверенную установку и проверяющие контракты придётся перевыпускать.

Замена: No drop-in PQ replacement: a pairing curve lives inside the scheme, so the scheme is what changes (hash-based or lattice commitments, PQ signatures for BLS-signature uses). ML-DSA is a signature scheme and does not replace a pairing curve

```
bls12_381::bls12381_sqrt, secp256k1::secp256k1_sqrt, secp256r1::secp256r1_sqrt,
```

### crates/curves/src/edwards/mod.rs

**код · строка 8 · Ed25519 · высокий**

Причина: Квантово-уязвимый: сегодня работает штатно, но после появления квантового компьютера подделать подпись станет практично: Шор восстанавливает закрытый ключ, а уже выданные подписи и доверенные установки придётся перевыпускать.

Замена: ML-DSA-65 or SLH-DSA (hybrid during migration)

Первоисточник: «If Cryptographically Relevant Quantum Computers (CRQCs) are ever built, they will be able to break many of the public key cryptosystems currently in use, including RSA, DSA, Elliptic Curve Digital Signature Algorithm (ECDSA), and Edwards-curve Digital Signature Algorithm (EdDSA).» — RFC 9814, § Motivation — https://www.rfc-editor.org/rfc/rfc9814.txt

```
use ::curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
```

### crates/curves/src/weierstrass/bls12_381.rs

**код · строки 70–96 (2 вхождения) · BLS12-381 · высокий**

Причина: Квантово-уязвимый: сегодня работает штатно, но после появления квантового компьютера предположения, на которых держатся доказательства и обязательства, перестают выполняться: Шор решает задачу дискретного логарифма, поэтому поддельные доказательства и вскрытые обязательства становятся практичными, а доверенную установку и проверяющие контракты придётся перевыпускать.

Замена: No drop-in PQ replacement: a pairing curve lives inside the scheme, so the scheme is what changes (hash-based or lattice commitments, PQ signatures for BLS-signature uses). ML-DSA is a signature scheme and does not replace a pairing curve

```
// https://github.com/ethereum/py_ecc/blob/7b9e1b3/py_ecc/bls12_381/bls12_381_curve.py#L31
```

### crates/curves/src/weierstrass/bn254.rs

**код · строки 32–59 (2 вхождения) · BN254 · высокий**

Причина: Квантово-уязвимый: сегодня работает штатно, но после появления квантового компьютера предположения, на которых держатся доказательства и обязательства, перестают выполняться: Шор решает задачу дискретного логарифма, поэтому поддельные доказательства и вскрытые обязательства становятся практичными, а доверенную установку и проверяющие контракты придётся перевыпускать.

Замена: No drop-in PQ replacement: a pairing curve lives inside the proof system, so the proof system is what changes (hash-based or lattice commitments). ML-DSA is a signature scheme and does not replace a pairing curve

```
// https://github.com/ethereum/py_pairing/blob/5f609da/py_ecc/bn128/bn128_field_elements.py#L10-L11
```

### crates/curves/src/weierstrass/mod.rs

**код · строки 4–275 (3 вхождения) · ECDSA · высокий**

Причина: Квантово-уязвимый: сегодня работает штатно, но после появления квантового компьютера подделать подпись станет практично: Шор восстанавливает закрытый ключ, а уже выданные подписи и доверенные установки придётся перевыпускать.

Замена: Hybrid ML-DSA-65 + ECDSA during migration

Первоисточник: «If Cryptographically Relevant Quantum Computers (CRQCs) are ever built, they will be able to break many of the public key cryptosystems currently in use, including RSA, DSA, Elliptic Curve Digital Signature Algorithm (ECDSA), and Edwards-curve Digital Signature Algorithm (EdDSA).» — RFC 9814, § Motivation — https://www.rfc-editor.org/rfc/rfc9814.txt

```
use secp256k1::Secp256k1Parameters;
```

**код · строки 122–408 (2 вхождения) · BN254 · высокий**

Причина: Квантово-уязвимый: сегодня работает штатно, но после появления квантового компьютера предположения, на которых держатся доказательства и обязательства, перестают выполняться: Шор решает задачу дискретного логарифма, поэтому поддельные доказательства и вскрытые обязательства становятся практичными, а доверенную установку и проверяющие контракты придётся перевыпускать.

Замена: No drop-in PQ replacement: a pairing curve lives inside the proof system, so the proof system is what changes (hash-based or lattice commitments). ML-DSA is a signature scheme and does not replace a pairing curve

```
impl_generic_ec_ops!(bn254::Bn254Parameters);
```

**код · строка 124 · BLS12-381 · высокий**

Причина: Квантово-уязвимый: сегодня работает штатно, но после появления квантового компьютера предположения, на которых держатся доказательства и обязательства, перестают выполняться: Шор решает задачу дискретного логарифма, поэтому поддельные доказательства и вскрытые обязательства становятся практичными, а доверенную установку и проверяющие контракты придётся перевыпускать.

Замена: No drop-in PQ replacement: a pairing curve lives inside the scheme, so the scheme is what changes (hash-based or lattice commitments, PQ signatures for BLS-signature uses). ML-DSA is a signature scheme and does not replace a pairing curve

```
impl_generic_ec_ops!(bls12_381::Bls12381Parameters);
```

### crates/curves/src/weierstrass/secp256k1.rs

**код · строки 8–97 (2 вхождения) · ECDSA · высокий**

Причина: Квантово-уязвимый: сегодня работает штатно, но после появления квантового компьютера подделать подпись станет практично: Шор восстанавливает закрытый ключ, а уже выданные подписи и доверенные установки придётся перевыпускать.

Замена: Hybrid ML-DSA-65 + ECDSA during migration

Первоисточник: «If Cryptographically Relevant Quantum Computers (CRQCs) are ever built, they will be able to break many of the public key cryptosystems currently in use, including RSA, DSA, Elliptic Curve Digital Signature Algorithm (ECDSA), and Edwards-curve Digital Signature Algorithm (EdDSA).» — RFC 9814, § Motivation — https://www.rfc-editor.org/rfc/rfc9814.txt

```
use k256::{elliptic_curve::point::DecompressPoint, FieldElement};
```

### crates/curves/src/weierstrass/secp256k1_tests.rs

**код · строка 3 · ECDSA · высокий**

Причина: Квантово-уязвимый: сегодня работает штатно, но после появления квантового компьютера подделать подпись станет практично: Шор восстанавливает закрытый ключ, а уже выданные подписи и доверенные установки придётся перевыпускать.

Замена: Hybrid ML-DSA-65 + ECDSA during migration

Первоисточник: «If Cryptographically Relevant Quantum Computers (CRQCs) are ever built, they will be able to break many of the public key cryptosystems currently in use, including RSA, DSA, Elliptic Curve Digital Signature Algorithm (ECDSA), and Edwards-curve Digital Signature Algorithm (EdDSA).» — RFC 9814, § Motivation — https://www.rfc-editor.org/rfc/rfc9814.txt

```
use k256::{elliptic_curve::sec1::ToEncodedPoint, ProjectivePoint as K256ProjectivePoint, Scalar};
```

### crates/curves/src/weierstrass/secp256r1.rs

**код · строки 12–103 (2 вхождения) · ECDSA · высокий**

Причина: Квантово-уязвимый: сегодня работает штатно, но после появления квантового компьютера подделать подпись станет практично: Шор восстанавливает закрытый ключ, а уже выданные подписи и доверенные установки придётся перевыпускать.

Замена: Hybrid ML-DSA-65 + ECDSA during migration

Первоисточник: «If Cryptographically Relevant Quantum Computers (CRQCs) are ever built, they will be able to break many of the public key cryptosystems currently in use, including RSA, DSA, Elliptic Curve Digital Signature Algorithm (ECDSA), and Edwards-curve Digital Signature Algorithm (EdDSA).» — RFC 9814, § Motivation — https://www.rfc-editor.org/rfc/rfc9814.txt

```
use p256::{elliptic_curve::point::DecompressPoint, FieldElement};
```

### crates/prover/src/verify.rs

**код · строки 41–55 (3 вхождения) · BN254 · высокий**

Причина: Квантово-уязвимый: сегодня работает штатно, но после появления квантового компьютера предположения, на которых держатся доказательства и обязательства, перестают выполняться: Шор решает задачу дискретного логарифма, поэтому поддельные доказательства и вскрытые обязательства становятся практичными, а доверенную установку и проверяющие контракты придётся перевыпускать.

Замена: No drop-in PQ replacement: a pairing curve lives inside the proof system, so the proof system is what changes (hash-based or lattice commitments). ML-DSA is a signature scheme and does not replace a pairing curve

```
bn254 proof"
```

### crates/recursion/gnark-ffi/go/sp1/trusted_setup/trusted_setup.go

**код · строки 118–126 (2 вхождения) · BN254 · высокий**

Причина: Квантово-уязвимый: сегодня работает штатно, но после появления квантового компьютера предположения, на которых держатся доказательства и обязательства, перестают выполняться: Шор решает задачу дискретного логарифма, поэтому поддельные доказательства и вскрытые обязательства становятся практичными, а доверенную установку и проверяющие контракты придётся перевыпускать.

Замена: No drop-in PQ replacement: a pairing curve lives inside the proof system, so the proof system is what changes (hash-based or lattice commitments). ML-DSA is a signature scheme and does not replace a pairing curve

```
_, _, _, g2gen := bn254.Generators()
```

### crates/sdk/src/network/tee/api.rs

**код · строка 8 · ECDSA · высокий**

Причина: Квантово-уязвимый: сегодня работает штатно, но после появления квантового компьютера подделать подпись станет практично: Шор восстанавливает закрытый ключ, а уже выданные подписи и доверенные установки придётся перевыпускать.

Замена: Hybrid ML-DSA-65 + ECDSA during migration

Первоисточник: «If Cryptographically Relevant Quantum Computers (CRQCs) are ever built, they will be able to break many of the public key cryptosystems currently in use, including RSA, DSA, Elliptic Curve Digital Signature Algorithm (ECDSA), and Edwards-curve Digital Signature Algorithm (EdDSA).» — RFC 9814, § Motivation — https://www.rfc-editor.org/rfc/rfc9814.txt

```
use k256::ecdsa::Signature;
```

### crates/sdk/src/network/tee/mod.rs

**код · строки 81–87 (3 вхождения) · ECDSA · высокий**

Причина: Квантово-уязвимый: сегодня работает штатно, но после появления квантового компьютера подделать подпись станет практично: Шор восстанавливает закрытый ключ, а уже выданные подписи и доверенные установки придётся перевыпускать.

Замена: Hybrid ML-DSA-65 + ECDSA during migration

Первоисточник: «If Cryptographically Relevant Quantum Computers (CRQCs) are ever built, they will be able to break many of the public key cryptosystems currently in use, including RSA, DSA, Elliptic Curve Digital Signature Algorithm (ECDSA), and Edwards-curve Digital Signature Algorithm (EdDSA).» — RFC 9814, § Motivation — https://www.rfc-editor.org/rfc/rfc9814.txt

```
k256::ecdsa::Signature::from_bytes(tee_proof[5..69].into()).expect("Invalid signature");
```

### crates/verifier/src/constants.rs

**код · строка 3 · BN254 · высокий**

Причина: Квантово-уязвимый: сегодня работает штатно, но после появления квантового компьютера предположения, на которых держатся доказательства и обязательства, перестают выполняться: Шор решает задачу дискретного логарифма, поэтому поддельные доказательства и вскрытые обязательства становятся практичными, а доверенную установку и проверяющие контракты придётся перевыпускать.

Замена: No drop-in PQ replacement: a pairing curve lives inside the proof system, so the proof system is what changes (hash-based or lattice commitments). ML-DSA is a signature scheme and does not replace a pairing curve

```
/// https://github.com/Consensys/gnark-crypto/blob/a7d721497f2a98b1f292886bb685fd3c5a90f930/ecc/bn254/marshal.go#L32-L42
```

### crates/verifier/src/groth16/ark_converter.rs

**код · строки 1–67 (4 вхождения) · BN254 · высокий**

Причина: Квантово-уязвимый: сегодня работает штатно, но после появления квантового компьютера предположения, на которых держатся доказательства и обязательства, перестают выполняться: Шор решает задачу дискретного логарифма, поэтому поддельные доказательства и вскрытые обязательства становятся практичными, а доверенную установку и проверяющие контракты придётся перевыпускать.

Замена: No drop-in PQ replacement: a pairing curve lives inside the proof system, so the proof system is what changes (hash-based or lattice commitments). ML-DSA is a signature scheme and does not replace a pairing curve

```
use ark_bn254::{Bn254, Fr, G1Affine, G2Affine};
```

### crates/verifier/src/plonk/converter.rs

**код · строка 131 · BN254 · высокий**

Причина: Квантово-уязвимый: сегодня работает штатно, но после появления квантового компьютера предположения, на которых держатся доказательства и обязательства, перестают выполняться: Шор решает задачу дискретного логарифма, поэтому поддельные доказательства и вскрытые обязательства становятся практичными, а доверенную установку и проверяющие контракты придётся перевыпускать.

Замена: No drop-in PQ replacement: a pairing curve lives inside the proof system, so the proof system is what changes (hash-based or lattice commitments). ML-DSA is a signature scheme and does not replace a pairing curve

```
/// See https://github.com/jtguibas/gnark/blob/26e3df73fc223292be8b7fc0b7451caa4059a649/backend/plonk/bn254/solidity.go
```

### crates/zkvm/entrypoint/src/syscalls/mod.rs

**код · строка 27 · BLS12-381 · высокий**

Причина: Квантово-уязвимый: сегодня работает штатно, но после появления квантового компьютера предположения, на которых держатся доказательства и обязательства, перестают выполняться: Шор решает задачу дискретного логарифма, поэтому поддельные доказательства и вскрытые обязательства становятся практичными, а доверенную установку и проверяющие контракты придётся перевыпускать.

Замена: No drop-in PQ replacement: a pairing curve lives inside the scheme, so the scheme is what changes (hash-based or lattice commitments, PQ signatures for BLS-signature uses). ML-DSA is a signature scheme and does not replace a pairing curve

```
pub use bls12381::*;
```

**код · строка 28 · BN254 · высокий**

Причина: Квантово-уязвимый: сегодня работает штатно, но после появления квантового компьютера предположения, на которых держатся доказательства и обязательства, перестают выполняться: Шор решает задачу дискретного логарифма, поэтому поддельные доказательства и вскрытые обязательства становятся практичными, а доверенную установку и проверяющие контракты придётся перевыпускать.

Замена: No drop-in PQ replacement: a pairing curve lives inside the proof system, so the proof system is what changes (hash-based or lattice commitments). ML-DSA is a signature scheme and does not replace a pairing curve

```
pub use bn254::*;
```

**код · строка 42 · ECDSA · высокий**

Причина: Квантово-уязвимый: сегодня работает штатно, но после появления квантового компьютера подделать подпись станет практично: Шор восстанавливает закрытый ключ, а уже выданные подписи и доверенные установки придётся перевыпускать.

Замена: Hybrid ML-DSA-65 + ECDSA during migration

Первоисточник: «If Cryptographically Relevant Quantum Computers (CRQCs) are ever built, they will be able to break many of the public key cryptosystems currently in use, including RSA, DSA, Elliptic Curve Digital Signature Algorithm (ECDSA), and Edwards-curve Digital Signature Algorithm (EdDSA).» — RFC 9814, § Motivation — https://www.rfc-editor.org/rfc/rfc9814.txt

```
pub use secp256k1::*;
```

### crates/zkvm/lib/src/bls12381.rs

**код · строка 44 · BLS12-381 · высокий**

Причина: Квантово-уязвимый: сегодня работает штатно, но после появления квантового компьютера предположения, на которых держатся доказательства и обязательства, перестают выполняться: Шор решает задачу дискретного логарифма, поэтому поддельные доказательства и вскрытые обязательства становятся практичными, а доверенную установку и проверяющие контракты придётся перевыпускать.

Замена: No drop-in PQ replacement: a pairing curve lives inside the scheme, so the scheme is what changes (hash-based or lattice commitments, PQ signatures for BLS-signature uses). ML-DSA is a signature scheme and does not replace a pairing curve

```
/// https://github.com/ethereum/py_ecc/blob/7b9e1b3/py_ecc/bls12_381/bls12_381_curve.py#L38-L45
```

### crates/zkvm/lib/src/bn254.rs

**код · строка 30 · BN254 · высокий**

Причина: Квантово-уязвимый: сегодня работает штатно, но после появления квантового компьютера предположения, на которых держатся доказательства и обязательства, перестают выполняться: Шор решает задачу дискретного логарифма, поэтому поддельные доказательства и вскрытые обязательства становятся практичными, а доверенную установку и проверяющие контракты придётся перевыпускать.

Замена: No drop-in PQ replacement: a pairing curve lives inside the proof system, so the proof system is what changes (hash-based or lattice commitments). ML-DSA is a signature scheme and does not replace a pairing curve

```
/// https://github.com/ethereum/py_pairing/blob/5f609da/py_ecc/bn128/bn128_field_elements.py
```

### zkevm/libzkevm/src/precompile/bls12_381.rs

**код · строки 12–336 (7 вхождений) · BLS12-381 · высокий**

Причина: Квантово-уязвимый: сегодня работает штатно, но после появления квантового компьютера предположения, на которых держатся доказательства и обязательства, перестают выполняться: Шор решает задачу дискретного логарифма, поэтому поддельные доказательства и вскрытые обязательства становятся практичными, а доверенную установку и проверяющие контракты придётся перевыпускать.

Замена: No drop-in PQ replacement: a pairing curve lives inside the scheme, so the scheme is what changes (hash-based or lattice commitments, PQ signatures for BLS-signature uses). ML-DSA is a signature scheme and does not replace a pairing curve

```
use bls12_381::hash_to_curve::MapToCurve;
```

### zkevm/libzkevm/src/precompile/secp256k1.rs

**код · строки 5–6 (2 вхождения) · ECDSA · высокий**

Причина: Квантово-уязвимый: сегодня работает штатно, но после появления квантового компьютера подделать подпись станет практично: Шор восстанавливает закрытый ключ, а уже выданные подписи и доверенные установки придётся перевыпускать.

Замена: Hybrid ML-DSA-65 + ECDSA during migration

Первоисточник: «If Cryptographically Relevant Quantum Computers (CRQCs) are ever built, they will be able to break many of the public key cryptosystems currently in use, including RSA, DSA, Elliptic Curve Digital Signature Algorithm (ECDSA), and Edwards-curve Digital Signature Algorithm (EdDSA).» — RFC 9814, § Motivation — https://www.rfc-editor.org/rfc/rfc9814.txt

```
use k256::ecdsa::signature::hazmat::PrehashVerifier;
```

### zkevm/libzkevm/src/precompile/secp256r1.rs

**код · строки 5–6 (2 вхождения) · ECDSA · высокий**

Причина: Квантово-уязвимый: сегодня работает штатно, но после появления квантового компьютера подделать подпись станет практично: Шор восстанавливает закрытый ключ, а уже выданные подписи и доверенные установки придётся перевыпускать.

Замена: Hybrid ML-DSA-65 + ECDSA during migration

Первоисточник: «If Cryptographically Relevant Quantum Computers (CRQCs) are ever built, they will be able to break many of the public key cryptosystems currently in use, including RSA, DSA, Elliptic Curve Digital Signature Algorithm (ECDSA), and Edwards-curve Digital Signature Algorithm (EdDSA).» — RFC 9814, § Motivation — https://www.rfc-editor.org/rfc/rfc9814.txt

```
use p256::ecdsa::signature::hazmat::PrehashVerifier;
```

## Полный список активов

| Поверхность | Расположение | Строка | Алгоритм | Риск |
|---|---|---|---|---|
| код | crates/core/executor/src/hook.rs | 148 | ECDSA | высокий |
| код | crates/core/executor/src/hook.rs | 179 | ECDSA | высокий |
| код | crates/core/executor/src/hook.rs | 516 | BLS12-381 | высокий |
| код | crates/core/executor/src/hook.rs | 526 | BLS12-381 | высокий |
| код | crates/core/executor/src/hook.rs | 546 | BLS12-381 | высокий |
| код | crates/core/executor/src/hook.rs | 584 | BLS12-381 | высокий |
| код | crates/core/executor/src/minimal/ecall.rs | 28 | BLS12-381 | высокий |
| код | crates/core/executor/src/minimal/ecall.rs | 29 | BN254 | высокий |
| код | crates/core/executor/src/minimal/ecall.rs | 30 | ECDSA | высокий |
| код | crates/core/executor/src/minimal/secp256k1_bench.rs | 7 | ECDSA | высокий |
| код | crates/core/executor/src/minimal/secp256k1_bench.rs | 8 | ECDSA | высокий |
| код | crates/core/executor/src/opts.rs | 145 | SHA-256 | информационно |
| код | crates/core/executor/src/retain.rs | 14 | SHA-256 | информационно |
| код | crates/core/executor/src/retain.rs | 34 | SHA-256 | информационно |
| код | crates/core/executor/src/vm/syscall.rs | 11 | BLS12-381 | высокий |
| код | crates/core/executor/src/vm/syscall.rs | 12 | BN254 | высокий |
| код | crates/core/executor/src/vm/syscall.rs | 13 | ECDSA | высокий |
| код | crates/core/machine/src/riscv/mod.rs | 41 | BLS12-381 | высокий |
| код | crates/core/machine/src/riscv/mod.rs | 41 | BN254 | высокий |
| код | crates/core/machine/src/riscv/mod.rs | 79 | ECDSA | высокий |
| код | crates/core/machine/src/riscv/mod.rs | 79 | BLS12-381 | высокий |
| код | crates/core/machine/src/riscv/mod.rs | 79 | BN254 | высокий |
| код | crates/core/machine/src/syscall/precompiles/weierstrass/weierstrass_decompress.rs | 31 | ECDSA | высокий |
| код | crates/core/machine/src/syscall/precompiles/weierstrass/weierstrass_decompress.rs | 31 | BLS12-381 | высокий |
| код | crates/core/runner/build.rs | 7 | SHA-256 | информационно |
| код | crates/core/runner/build.rs | 128 | SHA-256 | информационно |
| код | crates/curves/src/edwards/mod.rs | 8 | Ed25519 | высокий |
| код | crates/curves/src/weierstrass/bls12_381.rs | 70 | BLS12-381 | высокий |
| код | crates/curves/src/weierstrass/bls12_381.rs | 96 | BLS12-381 | высокий |
| код | crates/curves/src/weierstrass/bn254.rs | 32 | BN254 | высокий |
| код | crates/curves/src/weierstrass/bn254.rs | 59 | BN254 | высокий |
| код | crates/curves/src/weierstrass/mod.rs | 4 | ECDSA | высокий |
| код | crates/curves/src/weierstrass/mod.rs | 22 | ECDSA | высокий |
| код | crates/curves/src/weierstrass/mod.rs | 122 | BN254 | высокий |
| код | crates/curves/src/weierstrass/mod.rs | 124 | BLS12-381 | высокий |
| код | crates/curves/src/weierstrass/mod.rs | 275 | ECDSA | высокий |
| код | crates/curves/src/weierstrass/mod.rs | 408 | BN254 | высокий |
| код | crates/curves/src/weierstrass/secp256k1.rs | 8 | ECDSA | высокий |
| код | crates/curves/src/weierstrass/secp256k1.rs | 97 | ECDSA | высокий |
| код | crates/curves/src/weierstrass/secp256k1_tests.rs | 3 | ECDSA | высокий |
| код | crates/curves/src/weierstrass/secp256r1.rs | 12 | ECDSA | высокий |
| код | crates/curves/src/weierstrass/secp256r1.rs | 103 | ECDSA | высокий |
| код | crates/primitives/src/io.rs | 5 | SHA-256 | информационно |
| код | crates/primitives/src/io.rs | 101 | SHA-256 | информационно |
| код | crates/prover/src/build.rs | 5 | SHA-256 | информационно |
| код | crates/prover/src/build.rs | 307 | SHA-256 | информационно |
| код | crates/prover/src/build.rs | 314 | SHA-256 | информационно |
| код | crates/prover/src/verify.rs | 41 | BN254 | высокий |
| код | crates/prover/src/verify.rs | 49 | BN254 | высокий |
| код | crates/prover/src/verify.rs | 55 | BN254 | высокий |
| код | crates/prover/src/worker/prover/core.rs | 12 | SHA-256 | информационно |
| код | crates/prover/src/worker/prover/core.rs | 816 | SHA-256 | информационно |
| код | crates/recursion/gnark-ffi/go/sp1/trusted_setup/trusted_setup.go | 118 | BN254 | высокий |
| код | crates/recursion/gnark-ffi/go/sp1/trusted_setup/trusted_setup.go | 126 | BN254 | высокий |
| код | crates/recursion/gnark-ffi/src/groth16_bn254.rs | 11 | SHA-256 | информационно |
| код | crates/recursion/gnark-ffi/src/groth16_bn254.rs | 30 | SHA-256 | информационно |
| код | crates/recursion/gnark-ffi/src/plonk_bn254.rs | 11 | SHA-256 | информационно |
| код | crates/recursion/gnark-ffi/src/plonk_bn254.rs | 30 | SHA-256 | информационно |
| код | crates/sdk/src/network/tee/api.rs | 8 | ECDSA | высокий |
| код | crates/sdk/src/network/tee/mod.rs | 81 | ECDSA | высокий |
| код | crates/sdk/src/network/tee/mod.rs | 84 | ECDSA | высокий |
| код | crates/sdk/src/network/tee/mod.rs | 87 | ECDSA | высокий |
| код | crates/verifier/src/constants.rs | 3 | BN254 | высокий |
| код | crates/verifier/src/groth16/ark_converter.rs | 1 | BN254 | высокий |
| код | crates/verifier/src/groth16/ark_converter.rs | 33 | BN254 | высокий |
| код | crates/verifier/src/groth16/ark_converter.rs | 52 | BN254 | высокий |
| код | crates/verifier/src/groth16/ark_converter.rs | 67 | BN254 | высокий |
| код | crates/verifier/src/groth16/mod.rs | 17 | SHA-256 | информационно |
| код | crates/verifier/src/groth16/mod.rs | 94 | SHA-256 | информационно |
| код | crates/verifier/src/plonk/converter.rs | 131 | BN254 | высокий |
| код | crates/verifier/src/plonk/hash_to_field.rs | 48 | SHA-256 | информационно |
| код | crates/verifier/src/plonk/mod.rs | 23 | SHA-256 | информационно |
| код | crates/verifier/src/plonk/mod.rs | 100 | SHA-256 | информационно |
| код | crates/verifier/src/plonk/transcript.rs | 2 | SHA-256 | информационно |
| код | crates/verifier/src/plonk/transcript.rs | 19 | SHA-256 | информационно |
| код | crates/verifier/src/plonk/transcript.rs | 28 | SHA-256 | информационно |
| код | crates/verifier/src/utils.rs | 1 | SHA-256 | информационно |
| код | crates/verifier/src/utils.rs | 28 | SHA-256 | информационно |
| код | crates/zkvm/entrypoint/src/lib.rs | 151 | SHA-256 | информационно |
| код | crates/zkvm/entrypoint/src/lib.rs | 171 | SHA-256 | информационно |
| код | crates/zkvm/entrypoint/src/lib.rs | 233 | SHA-256 | информационно |
| код | crates/zkvm/entrypoint/src/syscalls/mod.rs | 27 | BLS12-381 | высокий |
| код | crates/zkvm/entrypoint/src/syscalls/mod.rs | 28 | BN254 | высокий |
| код | crates/zkvm/entrypoint/src/syscalls/mod.rs | 42 | ECDSA | высокий |
| код | crates/zkvm/lib/src/bls12381.rs | 44 | BLS12-381 | высокий |
| код | crates/zkvm/lib/src/bn254.rs | 30 | BN254 | высокий |
| код | sp1-gpu/crates/server/src/server.rs | 190 | SHA-256 | информационно |
| код | sp1-gpu/crates/server/src/server.rs | 191 | SHA-256 | информационно |
| код | zkevm/libzkevm/src/precompile/bls12_381.rs | 12 | BLS12-381 | высокий |
| код | zkevm/libzkevm/src/precompile/bls12_381.rs | 13 | BLS12-381 | высокий |
| код | zkevm/libzkevm/src/precompile/bls12_381.rs | 255 | BLS12-381 | высокий |
| код | zkevm/libzkevm/src/precompile/bls12_381.rs | 256 | BLS12-381 | высокий |
| код | zkevm/libzkevm/src/precompile/bls12_381.rs | 305 | BLS12-381 | высокий |
| код | zkevm/libzkevm/src/precompile/bls12_381.rs | 335 | BLS12-381 | высокий |
| код | zkevm/libzkevm/src/precompile/bls12_381.rs | 336 | BLS12-381 | высокий |
| код | zkevm/libzkevm/src/precompile/hash.rs | 58 | SHA-256 | информационно |
| код | zkevm/libzkevm/src/precompile/secp256k1.rs | 5 | ECDSA | высокий |
| код | zkevm/libzkevm/src/precompile/secp256k1.rs | 6 | ECDSA | высокий |
| код | zkevm/libzkevm/src/precompile/secp256r1.rs | 5 | ECDSA | высокий |
| код | zkevm/libzkevm/src/precompile/secp256r1.rs | 6 | ECDSA | высокий |
## Версии зависимостей

Здесь связь не по словам, а по продукту и версии: версия из манифеста попадает в диапазон, указанный в CVE или в записи OSV. Записи без явного диапазона не в счёт. Пакетные экосистемы (crates.io, PyPI, npm, Go и другие) сверяются по офлайн-срезу базы OSV, который поставляется вместе со сканером. Dev- и build-зависимости тоже проверяются и остаются в списке, но помечены: решает читатель, попадают они в поставку или нет.

### p3-challenger 0.4.3-succinct

Манифест: `Cargo.lock`. Совпадений по версии: 1.

- `CVE-2026-46654` · OSV · CVSS 8 — Plonky3 MultiField32Challenger: transcript malleability and challenge entropy loss. Исправлено в 0.4.3 (https://osv.dev/vulnerability/CVE-2026-46654)

### quinn-proto 0.11.14

Манифест: `Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Совпадений по версии: 7.

- `CVE-2026-145176` · OSV · CVSS 7.5 — Peer minimum ACK delay can panic quinn-proto when ACK_FREQUENCY transmission is enabled. Исправлено в 0.11.18 (https://osv.dev/vulnerability/CVE-2026-145176)
- `CVE-2026-25800` · OSV · CVSS 7.5 — Quinn: Remote memory exhaustion in quinn-proto from unbounded out-of-order stream reassembly. Исправлено в 0.11.15 (https://osv.dev/vulnerability/CVE-2026-25800)
- `RUSTSEC-2026-0338` · OSV — Remote peer can panic quinn-proto with zero-length STREAM frames during unordered reads. Исправлено в 0.11.18 (https://osv.dev/vulnerability/RUSTSEC-2026-0338)

### aws-smithy-json 0.62.5

Манифест: `Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Совпадений по версии: 1.

- `CVE-2026-18140` · OSV · CVSS 7.5 — aws-smithy-json: Uncontrolled recursion in the aws-smithy-json unknown-key skip path allows unauthenticated remote denial of service in smithy-rs generated servers. Исправлено в 0.62.7 (https://osv.dev/vulnerability/CVE-2026-18140)

### ark-crypto-primitives 0.5.0

Манифест: `Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Совпадений по версии: 1.

- `RUSTSEC-2026-0664` · OSV · CVSS 7.5 — `MultiPath::verify` accepts Merkle multi-proofs in which only the first opening is valid. Исправлено в 0.5.1 (https://osv.dev/vulnerability/RUSTSEC-2026-0664)

### cmov 0.5.3

Манифест: `Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Совпадений по версии: 1.

- `CVE-2026-50185` · OSV · CVSS 5.5 — Cmov/CmovEq on aarch64 can produce wrong results if high-bits of registers are set . Исправлено в 0.5.4 (https://osv.dev/vulnerability/CVE-2026-50185)

### serde_with 3.18.0

Манифест: `Cargo.lock`. Совпадений по версии: 1.

- `GHSA-7gcf-g7xr-8hxj` · OSV · CVSS 5.5 — serde_with: KeyValueMap serialization panics on empty sequence or map entries. Исправлено в 3.21.0 (https://osv.dev/vulnerability/GHSA-7gcf-g7xr-8hxj)

### opentelemetry_sdk 0.23.0

Манифест: `Cargo.lock`. Совпадений по версии: 1.

- `CVE-2026-48504` · OSV · CVSS 5.3 — opentelemetry_sdk has unbounded memory allocation in W3C Baggage propagation. Исправлено в 0.32.1 (https://osv.dev/vulnerability/CVE-2026-48504)

### tracing-subscriber 0.2.25

Манифест: `Cargo.lock`. Совпадений по версии: 1.

- `CVE-2025-58160` · OSV · CVSS 3 —  Tracing logging user input may result in poisoning logs with ANSI escape sequences. Исправлено в 0.3.20 (https://osv.dev/vulnerability/CVE-2025-58160)

### p3-symmetric 0.4.3-succinct

Манифест: `Cargo.lock`. Совпадений по версии: 1.

- `GHSA-3g92-f9ch-qjcm` · OSV · CVSS 3 — Plonky3: The sponge construction used to get a hash function from a cryptographic permutation is not collision resistant for inputs of different lengths (https://osv.dev/vulnerability/GHSA-3g92-f9ch-qjcm)

### git2 0.19.0

Манифест: `Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Совпадений по версии: 1.

- `GHSA-j39j-6gw9-jw6h` · OSV · CVSS 3 — git2 has potential undefined behavior when dereferencing Buf struct . Исправлено в 0.20.4 (https://osv.dev/vulnerability/GHSA-j39j-6gw9-jw6h)

### quinn-udp 0.5.14

Манифест: `Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Совпадений по версии: 1.

- `CVE-2026-145181` · OSV — Receive loop can spin after a truncated datagram. Исправлено в 0.5.16 (https://osv.dev/vulnerability/CVE-2026-145181)

### h2 0.3.27

Манифест: `Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Совпадений по версии: 1.

- `RUSTSEC-2026-0258` · OSV — h2 unbounded empty DATA frames. Исправлено в 0.4.16 (https://osv.dev/vulnerability/RUSTSEC-2026-0258)

### crypto-bigint 0.5.5

Манифест: `Cargo.lock`. Совпадений по версии: 1.

- `RUSTSEC-2026-0387` · OSV — Multiple timing variability issues in operations intended to be constant-time. Исправлено в 0.7.6 (https://osv.dev/vulnerability/RUSTSEC-2026-0387)

### serde_json 1.0.149

Манифест: `Cargo.lock`. Совпадений по версии: 3.

- `RUSTSEC-2026-0649` · OSV — Deserializing RawValue from Map skips JSON validation. Исправлено в 1.0.157 (https://osv.dev/vulnerability/RUSTSEC-2026-0649)
- `RUSTSEC-2026-0650` · OSV — Parsing Value from untrusted input can overflow stack. Исправлено в 1.0.157 (https://osv.dev/vulnerability/RUSTSEC-2026-0650)
- `RUSTSEC-2026-0659` · OSV — Deserialization of `bool` in a map key can produce non-UTF-8 error message. Исправлено в 1.0.156 (https://osv.dev/vulnerability/RUSTSEC-2026-0659)

### https://github.com/sp1-patches/bn @ git@2bc7d524f4e7

Манифест: `Cargo.lock`. Git-зависимость закреплена на коммите: версия форка с базой уязвимостей не сверяется. Крейтов из этого форка: 1.

- substrate-bn 0.6.0

### https://github.com/sp1-patches/bls12_381 @ git@5e6c06846425

Манифест: `Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Git-зависимость закреплена на коммите: версия форка с базой уязвимостей не сверяется. Крейтов из этого форка: 1.

- bls12_381 0.8.0

### https://github.com/sp1-patches/elliptic-curves @ git@f074fbff1b10

Манифест: `Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Git-зависимость закреплена на коммите: версия форка с базой уязвимостей не сверяется. Крейтов из этого форка: 1.

- primeorder 0.13.1

### golang.org/x/crypto 0.45.0

Манифест: `crates/recursion/gnark-ffi/go/go.mod`. Совпадений по версии: 17.

- `CVE-2026-46595` · OSV · CVSS 10 — golang.org/x/crypto: Invoking VerifiedPublicKeyCallback permissions skip enforcement. Исправлено в 0.52.0 (https://osv.dev/vulnerability/CVE-2026-46595)
- `CVE-2026-39830` · OSV · CVSS 9.1 — golang.org/x/crypto: Invoking client can cause server deadlock on unexpected responses. Исправлено в 0.52.0 (https://osv.dev/vulnerability/CVE-2026-39830)
- `CVE-2026-39831` · OSV · CVSS 9.1 — golang.org/x/crypto: FIDO/U2F security key physical presence check can be bypassed. Исправлено в 0.52.0 (https://osv.dev/vulnerability/CVE-2026-39831)

### golang.org/x/sys 0.38.0

Манифест: `crates/recursion/gnark-ffi/go/go.mod`. Совпадений по версии: 1.

- `CVE-2026-39824` · OSV — Invoking integer overflow in NewNTUnicodeString in golang.org/x/sys/windows. Исправлено в 0.44.0 (https://osv.dev/vulnerability/CVE-2026-39824)

### tendermint-light-client-verifier 0.34.1

Манифест: `crates/test-artifacts/programs/Cargo.lock`. Совпадений по версии: 1.

- `GHSA-6jrf-4jv4-r9mw` · OSV · CVSS 8 — tendermint-rs's Light Client Verifier allows malicious validators to spoof votes from other validators . Исправлено в 0.40.3 (https://osv.dev/vulnerability/GHSA-6jrf-4jv4-r9mw)

### https://github.com/sp1-patches/curve25519-dalek @ git@9fad72890942

Манифест: `crates/test-artifacts/programs/Cargo.lock`. Git-зависимость закреплена на коммите: версия форка с базой уязвимостей не сверяется. Крейтов из этого форка: 1.

- ed25519-dalek 2.1.1

### https://github.com/sp1-patches/ed25519-consensus @ git@a0d1b818e40a

Манифест: `crates/test-artifacts/programs/Cargo.lock`. Git-зависимость закреплена на коммите: версия форка с базой уязвимостей не сверяется. Крейтов из этого форка: 1.

- ed25519-consensus 2.1.0

### https://github.com/sp1-patches/curve25519-dalek-ng.git @ git@bfe4a61a64de

Манифест: `crates/test-artifacts/programs/Cargo.lock`. Git-зависимость закреплена на коммите: версия форка с базой уязвимостей не сверяется. Крейтов из этого форка: 1.

- curve25519-dalek-ng 4.1.1

### openssl 0.10.75

Манифест: `patch-testing/Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Совпадений по версии: 8.

- `CVE-2026-41676` · OSV · CVSS 8 — rust-openssl: Deriver::derive and PkeyCtxRef::derive can overflow short buffers on OpenSSL 1.1.1. Исправлено в 0.10.78 (https://osv.dev/vulnerability/CVE-2026-41676)
- `CVE-2026-41678` · OSV · CVSS 8 — rust-openssl has incorrect bounds assertion in aes key wrap. Исправлено в 0.10.78 (https://osv.dev/vulnerability/CVE-2026-41678)
- `CVE-2026-41681` · OSV · CVSS 8 — rust-openssl: rustMdCtxRef::digest_final() writes past caller buffer with no length check. Исправлено в 0.10.78 (https://osv.dev/vulnerability/CVE-2026-41681)

### https://github.com/sp1-patches/RustCrypto-RSA/ @ git@42f7ff51ff69

Манифест: `patch-testing/Cargo.lock`. Git-зависимость закреплена на коммите: версия форка с базой уязвимостей не сверяется. Крейтов из этого форка: 1.

- rsa 0.9.6


## Методика и ограничения

- Оценка считается детерминированно по правилам реестра алгоритмов, без участия языковой модели.
- Оценок две. «Риск сегодня» считает сломанное и устаревшее: MD5, SHA-1, DES, RC4, TLS 1.0. «PQ-готовность» считает квантово-уязвимое, что пока работает штатно: RSA, ECDH, ECDSA, DH.
- Штраф за повторные находки одного алгоритма затухает (100%, 50%, 25%, дальше 10%), поэтому десять адресов с ECDH не стоят столько же, сколько десять разных дефектов.
- Буква может быть ниже балла: критичная находка ограничивает оценку буквой D, высокая — буквой B, критичный CVE в зависимости — тоже буквой D. Причина ограничения печатается под оценкой, чтобы D при 76 баллах не читалась как ошибка.
- Источники: статический анализ кода, конфигураций и живая TLS-проба эндпоинтов.
- Не проверяются: ключевой материал, HSM, прошивки устройств, трафик внутри шифрованных каналов.
- Отсутствие находки не доказывает отсутствие проблемы: правила покрывают известные API и шаблоны.
- Код в каталогах vendor/ и third_party/ помечен как вендорный: он есть в инвентаре, но не снижает оценку — его чинят обновлением зависимости, а не правкой у себя.
