# Отчёт о готовности к постквантовой миграции: /tmp/repos/zksync-era

Дата: 2026-12-15 12:07 UTC. Инструмент: pqreadiness.

Источник: https://github.com/matter-labs/zksync-era

## Сводка

- Риск сегодня: D (70.0 из 100) — много устаревших алгоритмов или слабая подпись/сертификаты
- Готовность к постквантовой миграции: F (25.0 из 100) — квантово-уязвимые, но рабочие сегодня алгоритмы
- Найдено активов: 78 (критично 0, высоких 39, средних 1, низких 0)
- Квантово-уязвимых: 39; устаревших: 0
- Просканировано файлов: 2053; эндпоинтов: 0
- Буква D ниже балла: критичные CVE в зависимостях (4): снимаются обновлением пакетов, а не правкой своего кода. Балл 70 сам по себе соответствует букве B.
- По категориям: pq_risk 39, weak_primitive 39
- По контексту использования: хеширование 39, подпись 13, не определён 26
- PQ-готовность ZK-примитивов (отдельная метрика): F (36.8 из 100) — кривых BN254/BLS12-381: 26, из PQ-оценки выше исключены: это математическая основа доказательств, готовой замены нет
- Готовность к миграции: 33.3% квантово-уязвимых находок закрываются заменой на месте (swap 13); требуют переработки схемы (redesign 26): BLS12-381, BN254
- Уязвимых версий в манифестах: 92, из них dev-зависимостей 31 (−24 к оценке)
- Сверено по: снимок CVE: 468268 записей; OSV, срез 2026-12-11: 8 экосистем, 293329 записей
- Git-зависимости: 100 — форк закреплён на коммите, его версия с базой уязвимостей не сравнивается (источник не проверен)
- Пропущено тестовых файлов (юнит-тесты, по умолчанию): 589
- Исключено по умолчанию: 24 файлов (тестовые корпуса, примеры и бенчмарки по умолчанию)

## Что делать в первую очередь

| Актив | Где | Риск | Контекст | Замена |
|---|---|---|---|---|
| ECDSA | core/lib/crypto_primitives/src/ecdsa_signature.rs:30 | высокий | подпись | Hybrid ML-DSA-65 + ECDSA during migration |
| ECDSA | core/lib/crypto_primitives/src/ecdsa_signature.rs:31 | высокий | подпись | Hybrid ML-DSA-65 + ECDSA during migration |
| ECDSA | core/lib/crypto_primitives/src/ecdsa_signature.rs:115 | высокий | подпись | Hybrid ML-DSA-65 + ECDSA during migration |
| ECDSA | core/lib/crypto_primitives/src/ecdsa_signature.rs:135 | высокий | подпись | Hybrid ML-DSA-65 + ECDSA during migration |
| ECDSA | core/lib/crypto_primitives/src/ecdsa_signature.rs:161 | высокий | подпись | Hybrid ML-DSA-65 + ECDSA during migration |
| BN254 | core/lib/l1_contract_interface/src/i_executor/methods/prove_batches.rs:5 | высокий | не определён | No drop-in PQ replacement: a pairing curve lives inside the proof system, so the proof system is what changes (hash-based or lattice commitments). ML-DSA is a signature scheme and does not replace a pairing curve |
| BN254 | core/lib/l1_contract_interface/src/i_executor/methods/prove_batches.rs:6 | высокий | не определён | No drop-in PQ replacement: a pairing curve lives inside the proof system, so the proof system is what changes (hash-based or lattice commitments). ML-DSA is a signature scheme and does not replace a pairing curve |
| BN254 | core/lib/l1_contract_interface/src/i_executor/methods/prove_batches.rs:190 | высокий | не определён | No drop-in PQ replacement: a pairing curve lives inside the proof system, so the proof system is what changes (hash-based or lattice commitments). ML-DSA is a signature scheme and does not replace a pairing curve |
| BN254 | core/lib/l1_contract_interface/src/i_executor/methods/prove_batches.rs:191 | высокий | не определён | No drop-in PQ replacement: a pairing curve lives inside the proof system, so the proof system is what changes (hash-based or lattice commitments). ML-DSA is a signature scheme and does not replace a pairing curve |
| BN254 | core/lib/l1_contract_interface/src/i_executor/methods/prove_batches.rs:194 | высокий | не определён | No drop-in PQ replacement: a pairing curve lives inside the proof system, so the proof system is what changes (hash-based or lattice commitments). ML-DSA is a signature scheme and does not replace a pairing curve |

## Модель угроз

- Защищаемые активы: криптографические материалы, видимые статическому анализу, — 78 актив(ов) на поверхностях: код (код, конфигурации, TLS-пробы эндпоинтов).
- Нарушитель не персонифицирован; рассматриваются три класса возможностей: пассивный перехват записанного трафика, подделка подписи или MAC через баг реализации, внедрение уязвимой зависимости в цепочке поставки.
- «Собери сейчас, расшифруй потом» (HNDL): 39 квантово-уязвимых актив(ов) — трафик, записанный сегодня, может быть расшифрован после появления квантового компьютера.
- Подделка данных: 1 баг(ов) реализации криптографии — на уязвимом пути возможны обход проверки подписи или MAC и утечка секрета.
- Цепочка поставки: 192 запис(ей) об уязвимых версиях зависимостей — эксплуатируется обновлением пакета, без правки своего кода.
- Ограничения: вне области анализа остаются ключевой материал, HSM, прошивки и содержимое шифрованных каналов; отсутствие находки не доказывает отсутствие проблемы.
- Это структурное описание угроз по данным сканирования, а не полноценный аудит безопасности системы.

## Сильные стороны

Современные алгоритмы, которые можно не трогать при миграции.

- **SHA-3** — «The four SHA-3 hash functions are alternatives to the SHA-2 functions, and they are designed to provide resistance against collision, preimage, and second preimage attacks that equals or exceeds the resistance that the corresponding SHA-2 functions provide.» — FIPS 202, § A.1 Summary — https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.202.pdf


## План миграции

### Волна 2 — код и конфигурация, 1–6 месяцев

Замены локальные и проверяются обычными тестами: ECDSA и ecrecover without the EIP-2 low-s bound.

- Подписи на ECDSA перевести на гибрид ECDSA/ML-DSA, не дожидаясь квантового компьютера

### Волна 3 — переработка схемы и корни доверия, 6–18 месяцев

Самая долгая часть: требует поддержки на стороне всех верификаторов.

- Спланировать переработку схемы для BN254 и BLS12-381: PQ-замена требует другого протокола доказательств или подписи, а не смены вызова
- Инвентаризировать прошивки и корни доверия — их нельзя обновить после поставки
- Зафиксировать криптоагильность: смена алгоритма не должна требовать перевыпуска железа


Как проверить, что проблема устранена: после исправлений перезапустите скан по тому же пути — `pqreadiness scan <путь> --out <каталог> --pdf`; в CI ставьте гейт `--fail-on C --fail-on-new high`, чтобы сборка падала при появлении новых находок уровня critical/high. Совпадение находок до и после видно по стабильным ID в `scan.json`.

## Проблемные места

Показаны находки с риском выше информационного: файл, строка, фрагмент кода и замена. Дальше по убыванию риска.

### core/lib/crypto_primitives/src/ecdsa_signature.rs

**код · строки 30–161 (5 вхождений) · ECDSA · высокий**

Причина: Квантово-уязвимый: сегодня работает штатно, но после появления квантового компьютера подделать подпись станет практично: Шор восстанавливает закрытый ключ, а уже выданные подписи и доверенные установки придётся перевыпускать.

Замена: Hybrid ML-DSA-65 + ECDSA during migration

Первоисточник: «If Cryptographically Relevant Quantum Computers (CRQCs) are ever built, they will be able to break many of the public key cryptosystems currently in use, including RSA, DSA, Elliptic Curve Digital Signature Algorithm (ECDSA), and Edwards-curve Digital Signature Algorithm (EdDSA).» — RFC 9814, § Motivation — https://www.rfc-editor.org/rfc/rfc9814.txt

```
use secp256k1::{
```

### core/lib/l1_contract_interface/src/i_executor/methods/prove_batches.rs

**код · строки 5–195 (6 вхождений) · BN254 · высокий**

Причина: Квантово-уязвимый: сегодня работает штатно, но после появления квантового компьютера предположения, на которых держатся доказательства и обязательства, перестают выполняться: Шор решает задачу дискретного логарифма, поэтому поддельные доказательства и вскрытые обязательства становятся практичными, а доверенную установку и проверяющие контракты придётся перевыпускать.

Замена: No drop-in PQ replacement: a pairing curve lives inside the proof system, so the proof system is what changes (hash-based or lattice commitments). ML-DSA is a signature scheme and does not replace a pairing curve

```
bn256,
```

### core/lib/multivm/src/versions/testonly/secp256r1.rs

**код · строки 20–24 (2 вхождения) · ECDSA · высокий**

Причина: Квантово-уязвимый: сегодня работает штатно, но после появления квантового компьютера подделать подпись станет практично: Шор восстанавливает закрытый ключ, а уже выданные подписи и доверенные установки придётся перевыпускать.

Замена: Hybrid ML-DSA-65 + ECDSA during migration

Первоисточник: «If Cryptographically Relevant Quantum Computers (CRQCs) are ever built, they will be able to break many of the public key cryptosystems currently in use, including RSA, DSA, Elliptic Curve Digital Signature Algorithm (ECDSA), and Edwards-curve Digital Signature Algorithm (EdDSA).» — RFC 9814, § Motivation — https://www.rfc-editor.org/rfc/rfc9814.txt

```
let sk = p256::SecretKey::from_slice(
```

### core/lib/prover_interface/src/outputs.rs

**код · строка 5 · BN254 · высокий**

Причина: Квантово-уязвимый: сегодня работает штатно, но после появления квантового компьютера предположения, на которых держатся доказательства и обязательства, перестают выполняться: Шор решает задачу дискретного логарифма, поэтому поддельные доказательства и вскрытые обязательства становятся практичными, а доверенную установку и проверяющие контракты придётся перевыпускать.

Замена: No drop-in PQ replacement: a pairing curve lives inside the proof system, so the proof system is what changes (hash-based or lattice commitments). ML-DSA is a signature scheme and does not replace a pairing curve

```
boojum::pairing::bn256::Bn256,
```

### core/lib/test_contracts/contracts/custom-account/many-owners-custom-account.sol

**код · строка 78 · ECDSA · высокий**

Причина: Квантово-уязвимый: сегодня работает штатно, но после появления квантового компьютера подделать подпись станет практично: Шор восстанавливает закрытый ключ, а уже выданные подписи и доверенные установки придётся перевыпускать.

Замена: Hybrid ML-DSA-65 + ECDSA during migration

Первоисточник: «If Cryptographically Relevant Quantum Computers (CRQCs) are ever built, they will be able to break many of the public key cryptosystems currently in use, including RSA, DSA, Elliptic Curve Digital Signature Algorithm (ECDSA), and Edwards-curve Digital Signature Algorithm (EdDSA).» — RFC 9814, § Motivation — https://www.rfc-editor.org/rfc/rfc9814.txt

```
address recoveredAddress = ecrecover(_suggestedSignedTxHash, v, r, s);
```

### core/lib/test_contracts/evm-contracts/evm.sol

**код · строка 403 · ECDSA · высокий**

Причина: Квантово-уязвимый: сегодня работает штатно, но после появления квантового компьютера подделать подпись станет практично: Шор восстанавливает закрытый ключ, а уже выданные подписи и доверенные установки придётся перевыпускать.

Замена: Hybrid ML-DSA-65 + ECDSA during migration

Первоисточник: «If Cryptographically Relevant Quantum Computers (CRQCs) are ever built, they will be able to break many of the public key cryptosystems currently in use, including RSA, DSA, Elliptic Curve Digital Signature Algorithm (ECDSA), and Edwards-curve Digital Signature Algorithm (EdDSA).» — RFC 9814, § Motivation — https://www.rfc-editor.org/rfc/rfc9814.txt

```
address actualAddress = ecrecover(_messageDigest, _v, _r, _s);
```

**код · строка 403 · ecrecover without the EIP-2 low-s bound · средний**

Причина: Ошибка реализации: алгоритм может быть верным, но код ослабляет его.

Почему это баг: secp256k1 gives two valid signatures for one message, (r, s) and (r, n - s). A contract that accepts both lets the same signed authorisation be replayed under a different signature hash, which defeats a used-signature mapping or a permit nonce (SWC-117). The fix checks s <= n/2, or recovers through OpenZeppelin ECDSA, which does it.

Замена: OpenZeppelin ECDSA.recover, which rejects s in the upper half of the curve order

Первоисточник: «If Option 1 or Option 2 is chosen for the implementation of H, then the upper bound on max_H_inputBits shall not exceed the message limit imposed by the hash function, hash (see Section 4.2 for details); max_H_inputBits values smaller than a specification-imposed upper bound may be dictated by the particular use case.» — SP 800-56c Rev.2, § Implementation-Dependent Parameters: — https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-56Cr2.pdf

```
address actualAddress = ecrecover(_messageDigest, _v, _r, _s);
```

### core/node/consensus/src/registry/abi.rs

**код · строки 70–283 (10 вхождений) · BLS12-381 · высокий**

Причина: Квантово-уязвимый: сегодня работает штатно, но после появления квантового компьютера предположения, на которых держатся доказательства и обязательства, перестают выполняться: Шор решает задачу дискретного логарифма, поэтому поддельные доказательства и вскрытые обязательства становятся практичными, а доверенную установку и проверяющие контракты придётся перевыпускать.

Замена: No drop-in PQ replacement: a pairing curve lives inside the scheme, so the scheme is what changes (hash-based or lattice commitments, PQ signatures for BLS-signature uses). ML-DSA is a signature scheme and does not replace a pairing curve

```
pub(crate) validator_pub_key: BLS12_381PublicKey,
```

### core/node/consensus/src/registry/mod.rs

**код · строки 167–176 (2 вхождения) · BLS12-381 · высокий**

Причина: Квантово-уязвимый: сегодня работает штатно, но после появления квантового компьютера предположения, на которых держатся доказательства и обязательства, перестают выполняться: Шор решает задачу дискретного логарифма, поэтому поддельные доказательства и вскрытые обязательства становятся практичными, а доверенную установку и проверяющие контракты придётся перевыпускать.

Замена: No drop-in PQ replacement: a pairing curve lives inside the scheme, so the scheme is what changes (hash-based or lattice commitments, PQ signatures for BLS-signature uses). ML-DSA is a signature scheme and does not replace a pairing curve

```
fn decode_validator_key(k: &abi::BLS12_381PublicKey) -> anyhow::Result<validator::PublicKey> {
```

### core/node/consensus/src/registry/testonly.rs

**код · строки 33–44 (4 вхождения) · BLS12-381 · высокий**

Причина: Квантово-уязвимый: сегодня работает штатно, но после появления квантового компьютера предположения, на которых держатся доказательства и обязательства, перестают выполняться: Шор решает задачу дискретного логарифма, поэтому поддельные доказательства и вскрытые обязательства становятся практичными, а доверенную установку и проверяющие контракты придётся перевыпускать.

Замена: No drop-in PQ replacement: a pairing curve lives inside the scheme, so the scheme is what changes (hash-based or lattice commitments, PQ signatures for BLS-signature uses). ML-DSA is a signature scheme and does not replace a pairing curve

```
fn encode_validator_key(k: &validator::PublicKey) -> abi::BLS12_381PublicKey {
```

### core/node/da_clients/src/celestia/sdk.rs

**код · строки 9–494 (3 вхождения) · ECDSA · высокий**

Причина: Квантово-уязвимый: сегодня работает штатно, но после появления квантового компьютера подделать подпись станет практично: Шор восстанавливает закрытый ключ, а уже выданные подписи и доверенные установки придётся перевыпускать.

Замена: Hybrid ML-DSA-65 + ECDSA during migration

Первоисточник: «If Cryptographically Relevant Quantum Computers (CRQCs) are ever built, they will be able to break many of the public key cryptosystems currently in use, including RSA, DSA, Elliptic Curve Digital Signature Algorithm (ECDSA), and Edwards-curve Digital Signature Algorithm (EdDSA).» — RFC 9814, § Motivation — https://www.rfc-editor.org/rfc/rfc9814.txt

```
use secp256k1::{PublicKey, Secp256k1, SecretKey};
```

### core/node/eth_proof_manager/src/types.rs

**код · строка 1 · BN254 · высокий**

Причина: Квантово-уязвимый: сегодня работает штатно, но после появления квантового компьютера предположения, на которых держатся доказательства и обязательства, перестают выполняться: Шор решает задачу дискретного логарифма, поэтому поддельные доказательства и вскрытые обязательства становятся практичными, а доверенную установку и проверяющие контракты придётся перевыпускать.

Замена: No drop-in PQ replacement: a pairing curve lives inside the proof system, so the proof system is what changes (hash-based or lattice commitments). ML-DSA is a signature scheme and does not replace a pairing curve

```
use bellman::bn256::Bn256;
```

### core/node/eth_proof_manager/src/watcher/events/proof_request_proven.rs

**код · строка 6 · BN254 · высокий**

Причина: Квантово-уязвимый: сегодня работает штатно, но после появления квантового компьютера предположения, на которых держатся доказательства и обязательства, перестают выполняться: Шор решает задачу дискретного логарифма, поэтому поддельные доказательства и вскрытые обязательства становятся практичными, а доверенную установку и проверяющие контракты придётся перевыпускать.

Замена: No drop-in PQ replacement: a pairing curve lives inside the proof system, so the proof system is what changes (hash-based or lattice commitments). ML-DSA is a signature scheme and does not replace a pairing curve

```
bn256::Fr, plonk::commitments::transcript::keccak_transcript::RollingKeccakTranscript,
```

### prover/crates/lib/keystore/src/utils.rs

**код · строка 7 · BN254 · высокий**

Причина: Квантово-уязвимый: сегодня работает штатно, но после появления квантового компьютера предположения, на которых держатся доказательства и обязательства, перестают выполняться: Шор решает задачу дискретного логарифма, поэтому поддельные доказательства и вскрытые обязательства становятся практичными, а доверенную установку и проверяющие контракты придётся перевыпускать.

Замена: No drop-in PQ replacement: a pairing curve lives inside the proof system, so the proof system is what changes (hash-based or lattice commitments). ML-DSA is a signature scheme and does not replace a pairing curve

```
compact_bn256::Fq, pairing::bn256::Bn256,
```

### zkstack_cli/crates/common/src/ethereum.rs

**код · строка 6 · ECDSA · высокий**

Причина: Квантово-уязвимый: сегодня работает штатно, но после появления квантового компьютера подделать подпись станет практично: Шор восстанавливает закрытый ключ, а уже выданные подписи и доверенные установки придётся перевыпускать.

Замена: Hybrid ML-DSA-65 + ECDSA during migration

Первоисточник: «If Cryptographically Relevant Quantum Computers (CRQCs) are ever built, they will be able to break many of the public key cryptosystems currently in use, including RSA, DSA, Elliptic Curve Digital Signature Algorithm (ECDSA), and Edwards-curve Digital Signature Algorithm (EdDSA).» — RFC 9814, § Motivation — https://www.rfc-editor.org/rfc/rfc9814.txt

```
core::k256::ecdsa::SigningKey,
```

## Полный список активов

| Поверхность | Расположение | Строка | Алгоритм | Риск |
|---|---|---|---|---|
| код | core/lib/basic_types/src/bytecode.rs | 16 | SHA-256 | информационно |
| код | core/lib/basic_types/src/bytecode.rs | 97 | SHA-256 | информационно |
| код | core/lib/crypto_primitives/src/ecdsa_signature.rs | 30 | ECDSA | высокий |
| код | core/lib/crypto_primitives/src/ecdsa_signature.rs | 31 | ECDSA | высокий |
| код | core/lib/crypto_primitives/src/ecdsa_signature.rs | 115 | ECDSA | высокий |
| код | core/lib/crypto_primitives/src/ecdsa_signature.rs | 135 | ECDSA | высокий |
| код | core/lib/crypto_primitives/src/ecdsa_signature.rs | 161 | ECDSA | высокий |
| код | core/lib/crypto_primitives/src/hasher/sha256.rs | 1 | SHA-256 | информационно |
| код | core/lib/crypto_primitives/src/hasher/sha256.rs | 13 | SHA-256 | информационно |
| код | core/lib/crypto_primitives/src/hasher/sha256.rs | 19 | SHA-256 | информационно |
| код | core/lib/l1_contract_interface/src/i_executor/methods/prove_batches.rs | 5 | BN254 | высокий |
| код | core/lib/l1_contract_interface/src/i_executor/methods/prove_batches.rs | 6 | BN254 | высокий |
| код | core/lib/l1_contract_interface/src/i_executor/methods/prove_batches.rs | 190 | BN254 | высокий |
| код | core/lib/l1_contract_interface/src/i_executor/methods/prove_batches.rs | 191 | BN254 | высокий |
| код | core/lib/l1_contract_interface/src/i_executor/methods/prove_batches.rs | 194 | BN254 | высокий |
| код | core/lib/l1_contract_interface/src/i_executor/methods/prove_batches.rs | 195 | BN254 | высокий |
| код | core/lib/multivm/src/tracers/cycle_estimator/vm_latest/mod.rs | 218 | SHA-3 | информационно |
| код | core/lib/multivm/src/versions/testonly/evm.rs | 846 | SHA-256 | информационно |
| код | core/lib/multivm/src/versions/testonly/evm.rs | 853 | SHA-256 | информационно |
| код | core/lib/multivm/src/versions/testonly/secp256r1.rs | 20 | ECDSA | высокий |
| код | core/lib/multivm/src/versions/testonly/secp256r1.rs | 24 | ECDSA | высокий |
| код | core/lib/multivm/src/versions/vm_1_4_1/old_vm/oracles/precompile.rs | 73 | SHA-3 | информационно |
| код | core/lib/multivm/src/versions/vm_1_4_1/tracers/circuits_tracer.rs | 229 | SHA-3 | информационно |
| код | core/lib/multivm/src/versions/vm_1_4_2/old_vm/oracles/precompile.rs | 73 | SHA-3 | информационно |
| код | core/lib/multivm/src/versions/vm_1_4_2/tracers/circuits_tracer.rs | 230 | SHA-3 | информационно |
| код | core/lib/multivm/src/versions/vm_boojum_integration/old_vm/oracles/precompile.rs | 75 | SHA-3 | информационно |
| код | core/lib/multivm/src/versions/vm_boojum_integration/tracers/circuits_tracer.rs | 229 | SHA-3 | информационно |
| код | core/lib/multivm/src/versions/vm_fast/tracers/circuits.rs | 131 | SHA-3 | информационно |
| код | core/lib/multivm/src/versions/vm_fast/tracers/circuits.rs | 132 | SHA-256 | информационно |
| код | core/lib/multivm/src/versions/vm_fast/tracers/cycle_features.rs | 179 | SHA-3 | информационно |
| код | core/lib/multivm/src/versions/vm_fast/tracers/cycle_features.rs | 180 | SHA-256 | информационно |
| код | core/lib/multivm/src/versions/vm_latest/old_vm/oracles/precompile.rs | 101 | SHA-3 | информационно |
| код | core/lib/multivm/src/versions/vm_latest/tracers/circuits_tracer.rs | 255 | SHA-3 | информационно |
| код | core/lib/prover_interface/src/outputs.rs | 5 | BN254 | высокий |
| код | core/lib/test_contracts/contracts/custom-account/many-owners-custom-account.sol | 78 | ECDSA | высокий |
| код | core/lib/test_contracts/evm-contracts/evm.sol | 403 | ECDSA | высокий |
| код | core/lib/test_contracts/evm-contracts/evm.sol | 403 | ecrecover without the EIP-2 low-s bound | средний |
| код | core/lib/types/src/contract_verification/contract_identifier.rs | 53 | SHA-3 | информационно |
| код | core/lib/types/src/contract_verification/contract_identifier.rs | 66 | SHA-3 | информационно |
| код | core/lib/types/src/contract_verification/contract_identifier.rs | 231 | SHA-3 | информационно |
| код | core/lib/types/src/contract_verification/contract_identifier.rs | 397 | SHA-3 | информационно |
| код | core/lib/types/src/contract_verification/contract_identifier.rs | 401 | SHA-3 | информационно |
| код | core/lib/types/src/contract_verification/contract_identifier.rs | 436 | SHA-3 | информационно |
| код | core/lib/types/src/contract_verification/contract_identifier.rs | 610 | SHA-3 | информационно |
| код | core/lib/types/src/contract_verification/contract_identifier.rs | 635 | SHA-3 | информационно |
| код | core/lib/types/src/contract_verification/contract_identifier.rs | 869 | SHA-3 | информационно |
| код | core/node/consensus/src/registry/abi.rs | 70 | BLS12-381 | высокий |
| код | core/node/consensus/src/registry/abi.rs | 71 | BLS12-381 | высокий |
| код | core/node/consensus/src/registry/abi.rs | 216 | BLS12-381 | высокий |
| код | core/node/consensus/src/registry/abi.rs | 217 | BLS12-381 | высокий |
| код | core/node/consensus/src/registry/abi.rs | 226 | BLS12-381 | высокий |
| код | core/node/consensus/src/registry/abi.rs | 227 | BLS12-381 | высокий |
| код | core/node/consensus/src/registry/abi.rs | 252 | BLS12-381 | высокий |
| код | core/node/consensus/src/registry/abi.rs | 258 | BLS12-381 | высокий |
| код | core/node/consensus/src/registry/abi.rs | 278 | BLS12-381 | высокий |
| код | core/node/consensus/src/registry/abi.rs | 283 | BLS12-381 | высокий |
| код | core/node/consensus/src/registry/mod.rs | 167 | BLS12-381 | высокий |
| код | core/node/consensus/src/registry/mod.rs | 176 | BLS12-381 | высокий |
| код | core/node/consensus/src/registry/testonly.rs | 33 | BLS12-381 | высокий |
| код | core/node/consensus/src/registry/testonly.rs | 35 | BLS12-381 | высокий |
| код | core/node/consensus/src/registry/testonly.rs | 42 | BLS12-381 | высокий |
| код | core/node/consensus/src/registry/testonly.rs | 44 | BLS12-381 | высокий |
| код | core/node/da_clients/src/avail/sdk.rs | 442 | BLAKE2 | информационно |
| код | core/node/da_clients/src/avail/sdk.rs | 444 | BLAKE2 | информационно |
| код | core/node/da_clients/src/celestia/sdk.rs | 9 | ECDSA | высокий |
| код | core/node/da_clients/src/celestia/sdk.rs | 492 | SHA-256 | информационно |
| код | core/node/da_clients/src/celestia/sdk.rs | 493 | ECDSA | высокий |
| код | core/node/da_clients/src/celestia/sdk.rs | 494 | ECDSA | высокий |
| код | core/node/da_clients/src/celestia/sdk.rs | 606 | SHA-256 | информационно |
| код | core/node/da_clients/src/celestia/sdk.rs | 622 | SHA-256 | информационно |
| код | core/node/eth_proof_manager/src/types.rs | 1 | BN254 | высокий |
| код | core/node/eth_proof_manager/src/watcher/events/proof_request_proven.rs | 6 | BN254 | высокий |
| код | prover/crates/lib/keystore/src/utils.rs | 7 | BN254 | высокий |
| код | prover/crates/lib/keystore/src/utils.rs | 111 | SHA-3 | информационно |
| код | prover/crates/lib/keystore/src/utils.rs | 150 | SHA-3 | информационно |
| код | zkstack_cli/crates/common/src/ethereum.rs | 6 | ECDSA | высокий |
| код | zkstack_cli/crates/zkstack/src/commands/dev/commands/sql_fmt.rs | 9 | SHA-256 | информационно |
| код | zkstack_cli/crates/zkstack/src/commands/dev/commands/sql_fmt.rs | 155 | SHA-256 | информационно |
## Версии зависимостей

Здесь связь не по словам, а по продукту и версии: версия из манифеста попадает в диапазон, указанный в CVE или в записи OSV. Записи без явного диапазона не в счёт. Пакетные экосистемы (crates.io, PyPI, npm, Go и другие) сверяются по офлайн-срезу базы OSV, который поставляется вместе со сканером. Dev- и build-зависимости тоже проверяются и остаются в списке, но помечены: решает читатель, попадают они в поставку или нет.

Совпадение по версии — это не подтверждённая уязвимость. Применимость CVE к проекту (достижимость уязвимого кода из внешнего ввода, включённость функции в сборку, наличие смягчающих настроек) остаётся неизвестной и помечена `применимость: неизвестна (unknown)`. Каталог CISA KEV говорит, что уязвимость эксплуатируют в реальных атаках; он повышает вес находки, но не заменяет оценку применимости. Дата публикации CVE — дата записи в базе, а не дата сканирования проекта.

### quinn-proto 0.11.14

Манифест: `airbender_prover_server/Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Совпадений по версии: 7.

- `CVE-2026-145176` · OSV · CVSS 7.5 · применимость: неизвестна (unknown) — Peer minimum ACK delay can panic quinn-proto when ACK_FREQUENCY transmission is enabled. Исправлено в 0.11.18 (https://osv.dev/vulnerability/CVE-2026-145176)
- `CVE-2026-25800` · OSV · CVSS 7.5 · применимость: неизвестна (unknown) — Quinn: Remote memory exhaustion in quinn-proto from unbounded out-of-order stream reassembly. Исправлено в 0.11.15 (https://osv.dev/vulnerability/CVE-2026-25800)
- `RUSTSEC-2026-0338` · OSV · применимость: неизвестна (unknown) — Remote peer can panic quinn-proto with zero-length STREAM frames during unordered reads. Исправлено в 0.11.18 (https://osv.dev/vulnerability/RUSTSEC-2026-0338)

### quick-xml 0.39.4

Манифест: `airbender_prover_server/Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Совпадений по версии: 2.

- `RUSTSEC-2026-0194` · OSV · CVSS 7.5 · применимость: неизвестна (unknown) — Quadratic run time when checking a start tag for duplicate attribute names. Исправлено в 0.41.0 (https://osv.dev/vulnerability/RUSTSEC-2026-0194)
- `RUSTSEC-2026-0195` · OSV · CVSS 7.5 · применимость: неизвестна (unknown) — Unbounded namespace-declaration allocation in `NsReader` enables memory-exhaustion denial of service. Исправлено в 0.41.0 (https://osv.dev/vulnerability/RUSTSEC-2026-0195)

### ruzstd 0.8.3

Манифест: `airbender_prover_server/Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Совпадений по версии: 1.

- `RUSTSEC-2026-0344` · OSV · CVSS 7.5 · применимость: неизвестна (unknown) — Decompression bomb in `ruzstd`: a tiny input can exhaust memory (OOM). Исправлено в 0.9.1 (https://osv.dev/vulnerability/RUSTSEC-2026-0344)

### rustls 0.23.40

Манифест: `airbender_prover_server/Cargo.lock`. Совпадений по версии: 4.

- `CVE-2026-123613` · OSV · CVSS 5.3 · применимость: неизвестна (unknown) — Rustls: TLS 1.3 handshake messages incorrectly accepted across encryption level boundaries. Исправлено в 0.23.45 (https://osv.dev/vulnerability/CVE-2026-123613)
- `CVE-2026-123609` · OSV · CVSS 4 · применимость: неизвестна (unknown) — Rustls: Session Debug formatting exposes TLS master secrets and resumption PSKs. Исправлено в 0.23.46 (https://osv.dev/vulnerability/CVE-2026-123609)
- `CVE-2026-123610` · OSV · CVSS 3.7 · применимость: неизвестна (unknown) — Rustls: Brotli certificate decompression can allocate an attacker-controlled amount of memory up to 1 GiB before authentication.. Исправлено в 0.23.46 (https://osv.dev/vulnerability/CVE-2026-123610)

### rustls-webpki 0.103.13

Манифест: `airbender_prover_server/Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Совпадений по версии: 1.

- `CVE-2026-111943` · OSV · применимость: неизвестна (unknown) — Certificate verification may accept distrusted intermediates. Исправлено в 0.103.16 (https://osv.dev/vulnerability/CVE-2026-111943)

### quinn-udp 0.5.14

Манифест: `airbender_prover_server/Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Совпадений по версии: 1.

- `CVE-2026-145181` · OSV · применимость: неизвестна (unknown) — Receive loop can spin after a truncated datagram. Исправлено в 0.5.16 (https://osv.dev/vulnerability/CVE-2026-145181)

### crossbeam-epoch 0.9.18

Манифест: `airbender_prover_server/Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Совпадений по версии: 1.

- `RUSTSEC-2026-0204` · OSV · применимость: неизвестна (unknown) — Invalid pointer dereference in `fmt::Pointer` impl for `Atomic` and `Shared` when the underlying pointer is invalid. Исправлено в 0.9.20 (https://osv.dev/vulnerability/RUSTSEC-2026-0204)

### ruint 1.18.0

Манифест: `airbender_prover_server/Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Совпадений по версии: 1.

- `RUSTSEC-2026-0220` · OSV · применимость: неизвестна (unknown) — Uint shift operations: incorrect overflow flags and truncated shift amounts. Исправлено в 1.20.0 (https://osv.dev/vulnerability/RUSTSEC-2026-0220)

### crypto-bigint 0.5.5

Манифест: `airbender_prover_server/Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Совпадений по версии: 1.

- `RUSTSEC-2026-0387` · OSV · применимость: неизвестна (unknown) — Multiple timing variability issues in operations intended to be constant-time. Исправлено в 0.7.6 (https://osv.dev/vulnerability/RUSTSEC-2026-0387)

### url 2.5.8

Манифест: `airbender_prover_server/Cargo.lock`. Совпадений по версии: 1.

- `RUSTSEC-2026-0592` · OSV · применимость: неизвестна (unknown) — Stack overflow in `Url::origin()` on nested `blob:` URLs. Исправлено в 2.5.9 (https://osv.dev/vulnerability/RUSTSEC-2026-0592)

### serde_json 1.0.150

Манифест: `airbender_prover_server/Cargo.lock`. Совпадений по версии: 3.

- `RUSTSEC-2026-0649` · OSV · применимость: неизвестна (unknown) — Deserializing RawValue from Map skips JSON validation. Исправлено в 1.0.157 (https://osv.dev/vulnerability/RUSTSEC-2026-0649)
- `RUSTSEC-2026-0650` · OSV · применимость: неизвестна (unknown) — Parsing Value from untrusted input can overflow stack. Исправлено в 1.0.157 (https://osv.dev/vulnerability/RUSTSEC-2026-0650)
- `RUSTSEC-2026-0659` · OSV · применимость: неизвестна (unknown) — Deserialization of `bool` in a map key can produce non-UTF-8 error message. Исправлено в 1.0.156 (https://osv.dev/vulnerability/RUSTSEC-2026-0659)

### https://github.com/matter-labs/zksync-airbender @ git@0decdcdb515e

Манифест: `airbender_prover_server/Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Git-зависимость закреплена на коммите: версия форка с базой уязвимостей не сверяется. Крейтов из этого форка: 46.

- add_sub_lui_auipc_mop 0.1.0
- add_sub_lui_auipc_mop_verifier 0.1.0
- bigint_with_control 0.1.0
- и ещё 43

### https://github.com/matter-labs/zksync-protocol @ git@2a2ecb3bfccc

Манифест: `airbender_prover_server/Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Git-зависимость закреплена на коммите: версия форка с базой уязвимостей не сверяется. Крейтов из этого форка: 43.

- boojum 0.32.13
- boojum-cuda 0.156.7
- circuit_definitions 0.153.17
- и ещё 40

### https://github.com/matter-labs/airbender-platform @ git@b6ce3dd1252b

Манифест: `airbender_prover_server/Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Git-зависимость закреплена на коммите: версия форка с базой уязвимостей не сверяется. Крейтов из этого форка: 4.

- airbender-codec 0.3.0
- airbender-core 0.3.0
- airbender-crypto 0.3.0
- и ещё 1

### zip 2.4.2

Манифест: `core/Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Совпадений по версии: 6.

- `CVE-2026-115905` · OSV · CVSS 9.5 · применимость: неизвестна (unknown) — zip: Critical Parser Differential & Security Control Bypass via Dual-Header Inconsistencies (Zip Cloaking) Leading to Arbitrary File Overwrite & RCE. Исправлено в 9.0.5 (https://osv.dev/vulnerability/CVE-2026-115905)
- `RUSTSEC-2026-0369` · OSV · CVSS 9.1 · применимость: неизвестна (unknown) — ZipStreamReader::extract() and ZipArchive::extract() apply Unix permissions through symlinks without confining the target. Исправлено в 9.0.0 (https://osv.dev/vulnerability/RUSTSEC-2026-0369)
- `CVE-2026-115909` · OSV · CVSS 7.5 · применимость: неизвестна (unknown) — zip: Unbounded Symlink-Target Handling Can Abort Or Exhaust Memory During Extraction. Исправлено в 9.0.0 (https://osv.dev/vulnerability/CVE-2026-115909)

### aws-smithy-json 0.61.4

Манифест: `core/Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Совпадений по версии: 1.

- `CVE-2026-18140` · OSV · CVSS 7.5 · применимость: неизвестна (unknown) — aws-smithy-json: Uncontrolled recursion in the aws-smithy-json unknown-key skip path allows unauthenticated remote denial of service in smithy-rs generated servers. Исправлено в 0.62.7 (https://osv.dev/vulnerability/CVE-2026-18140)

### rsa 0.9.8

Манифест: `core/Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Совпадений по версии: 2.

- `CVE-2023-49092` · OSV · CVSS 5.9 · применимость: неизвестна (unknown) — Marvin Attack: potential key recovery through timing sidechannels. Исправлено в 0.10.0 (https://osv.dev/vulnerability/CVE-2023-49092)
- `CVE-2026-21895` · OSV · CVSS 3 · применимость: неизвестна (unknown) — rsa crate has potential panic on a prime being equal to 1. Исправлено в 0.9.10 (https://osv.dev/vulnerability/CVE-2026-21895)

### jsonwebtoken 9.3.1

Манифест: `core/Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Совпадений по версии: 1.

- `CVE-2026-25537` · OSV · CVSS 5.5 · применимость: неизвестна (unknown) — jsonwebtoken has Type Confusion that leads to potential authorization bypass. Исправлено в 10.3.0 (https://osv.dev/vulnerability/CVE-2026-25537)

### opentelemetry_sdk 0.30.0

Манифест: `core/Cargo.lock`. Совпадений по версии: 1.

- `CVE-2026-48504` · OSV · CVSS 5.3 · применимость: неизвестна (unknown) — opentelemetry_sdk has unbounded memory allocation in W3C Baggage propagation. Исправлено в 0.32.1 (https://osv.dev/vulnerability/CVE-2026-48504)

### snow 0.9.6

Манифест: `core/Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Совпадений по версии: 1.

- `RUSTSEC-2026-0626` · OSV · CVSS 4.8 · применимость: неизвестна (unknown) — `HandshakeState` error rollback does not restore the `CipherState`, leading to unauthenticated DoS and potential encrypted public key leak. Исправлено в 0.9.7 (https://osv.dev/vulnerability/RUSTSEC-2026-0626)

### aws-sdk-kms 1.77.0

Манифест: `core/Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Совпадений по версии: 1.

- `GHSA-g59m-gf8j-gjf5` · OSV · CVSS 3.7 · применимость: неизвестна (unknown) — AWS SDK for Rust v1 adopted defense in depth enhancement for region parameter value. Исправлено в 1.93.0 (https://osv.dev/vulnerability/GHSA-g59m-gf8j-gjf5)

### aws-sdk-s3 1.96.0

Манифест: `core/Cargo.lock`. Совпадений по версии: 1.

- `GHSA-g59m-gf8j-gjf5` · OSV · CVSS 3.7 · применимость: неизвестна (unknown) — AWS SDK for Rust v1 adopted defense in depth enhancement for region parameter value. Исправлено в 1.112.0 (https://osv.dev/vulnerability/GHSA-g59m-gf8j-gjf5)

### aws-sdk-sts 1.76.0

Манифест: `core/Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Совпадений по версии: 1.

- `GHSA-g59m-gf8j-gjf5` · OSV · CVSS 3.7 · применимость: неизвестна (unknown) — AWS SDK for Rust v1 adopted defense in depth enhancement for region parameter value. Исправлено в 1.91.0 (https://osv.dev/vulnerability/GHSA-g59m-gf8j-gjf5)

### atty 0.2.14

Манифест: `core/Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Совпадений по версии: 1.

- `GHSA-g98v-hv3f-hcfr` · OSV · CVSS 3 · применимость: неизвестна (unknown) — atty potential unaligned read (https://osv.dev/vulnerability/GHSA-g98v-hv3f-hcfr)

### lru 0.12.5

Манифест: `core/Cargo.lock`. Совпадений по версии: 1.

- `GHSA-rhfx-m35p-ff5j` · OSV · CVSS 3 · применимость: неизвестна (unknown) — `IterMut` violates Stacked Borrows by invalidating internal pointer. Исправлено в 0.16.3 (https://osv.dev/vulnerability/GHSA-rhfx-m35p-ff5j)

### libsqlite3-sys 0.30.1

Манифест: `core/Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Совпадений по версии: 1.

- `CVE-2026-119375` · OSV · применимость: неизвестна (unknown) — `libsqlite3-sys` via C SQLite CVE-2026-119375. Исправлено в 0.39.0 (https://osv.dev/vulnerability/CVE-2026-119375)

### libz-sys 1.1.31

Манифест: `core/Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Совпадений по версии: 1.

- `CVE-2026-85091` · OSV · применимость: неизвестна (unknown) — libz-sys: heap buffer overflow. Исправлено в 1.1.33 (https://osv.dev/vulnerability/CVE-2026-85091)

### rkyv 0.7.45

Манифест: `core/Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Совпадений по версии: 2.

- `RUSTSEC-2026-0001` · OSV · применимость: неизвестна (unknown) — Potential Undefined Behaviors in `Arc<T>`/`Rc<T>` impls of `from_value` on OOM. Исправлено в 0.7.46 (https://osv.dev/vulnerability/RUSTSEC-2026-0001)
- `RUSTSEC-2026-0235` · OSV · применимость: неизвестна (unknown) — Insufficient archive validation can cause out-of-bounds reads in archives containing Rc/Arc. Исправлено в 0.8.17 (https://osv.dev/vulnerability/RUSTSEC-2026-0235)

### curve25519-dalek 4.1.3

Манифест: `core/Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Совпадений по версии: 1.

- `RUSTSEC-2026-0620` · OSV · применимость: неизвестна (unknown) — Scalar Multiplication Arithmetic Bug in AVX-512 Backend. Исправлено в 5.1.0 (https://osv.dev/vulnerability/RUSTSEC-2026-0620)

### https://github.com/Moonsong-Labs/compilers.git @ git@7c69695e5c75

Манифест: `core/Cargo.lock`. Git-зависимость закреплена на коммите: версия форка с базой уязвимостей не сверяется. Крейтов из этого форка: 6.

- foundry-compilers 0.11.6
- foundry-compilers-artifacts 0.11.6
- foundry-compilers-artifacts-solc 0.11.6
- и ещё 3

### https://github.com/matter-labs/sqlx-postgres.git @ git@f4bf3674ecc2

Манифест: `core/Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Git-зависимость закреплена на коммите: версия форка с базой уязвимостей не сверяется. Крейтов из этого форка: 1.

- sqlx-postgres 0.8.6

### vitest ≥ 1.0.0

Манифест: `core/tests/highlevel-test-tools/package.json` (dev-зависимость, в поставку не входит). Совпадений по версии: 1.

- `CVE-2025-24964` · OSV · CVSS 9.6 · применимость: неизвестна (unknown) — Vitest allows Remote Code Execution when accessing a malicious website while Vitest API server is listening. Исправлено в 1.6.1 (https://osv.dev/vulnerability/CVE-2025-24964)

### uuid ≥ 9.0.0

Манифест: `core/tests/highlevel-test-tools/package.json`. Совпадений по версии: 1.

- `CVE-2026-41907` · OSV · CVSS 7.5 · применимость: неизвестна (unknown) — uuid: Missing buffer bounds check in v3/v5/v6 when buf is provided. Исправлено в 11.1.1 (https://osv.dev/vulnerability/CVE-2026-41907)

### yaml ≥ 2.4.2

Манифест: `core/tests/highlevel-test-tools/package.json`. Совпадений по версии: 1.

- `CVE-2026-33532` · OSV · CVSS 4.3 · применимость: неизвестна (unknown) — yaml is vulnerable to Stack Overflow via deeply nested YAML collections. Исправлено в 2.8.3 (https://osv.dev/vulnerability/CVE-2026-33532)

### protobufjs ≥ 7.2.5

Манифест: `core/tests/recovery-test/package.json` (dev-зависимость, в поставку не входит). Совпадений по версии: 10.

- `CVE-2026-44291` · OSV · CVSS 8.1 · применимость: неизвестна (unknown) — protobuf.js: Code generation gadget after prototype pollution. Исправлено в 7.5.6 (https://osv.dev/vulnerability/CVE-2026-44291)
- `CVE-2026-44293` · OSV · CVSS 8 · применимость: неизвестна (unknown) — protobuf.js: Code injection through bytes field defaults in generated toObject code. Исправлено в 7.5.6 (https://osv.dev/vulnerability/CVE-2026-44293)
- `CVE-2026-44289` · OSV · CVSS 7.5 · применимость: неизвестна (unknown) — protobuf.js: Denial of service through unbounded protobuf recursion. Исправлено в 7.5.6 (https://osv.dev/vulnerability/CVE-2026-44289)

### elliptic ≥ 6.5.5

Манифест: `core/tests/ts-integration/package.json` (dev-зависимость, в поставку не входит). Совпадений по версии: 7.

- `GHSA-vjh7-7g9h-fjfh` · OSV · CVSS 9.5 · применимость: неизвестна (unknown) — Elliptic's private key extraction in ECDSA upon signing a malformed input (e.g. a string). Исправлено в 6.6.1 (https://osv.dev/vulnerability/GHSA-vjh7-7g9h-fjfh)
- `CVE-2025-14505` · OSV · CVSS 5.6 · применимость: неизвестна (unknown) — Elliptic Uses a Cryptographic Primitive with a Risky Implementation (https://osv.dev/vulnerability/CVE-2025-14505)
- `CVE-2024-42459` · OSV · CVSS 5.3 · применимость: неизвестна (unknown) — Elliptic's EDDSA missing signature length check. Исправлено в 6.5.7 (https://osv.dev/vulnerability/CVE-2024-42459)

### @openzeppelin/contracts ≥ 4.8.0

Манифест: `core/tests/ts-integration/package.json` (dev-зависимость, в поставку не входит). Совпадений по версии: 7.

- `CVE-2023-30542` · OSV · CVSS 8.8 · применимость: неизвестна (unknown) — GovernorCompatibilityBravo may trim proposal calldata. Исправлено в 4.8.3 (https://osv.dev/vulnerability/CVE-2023-30542)
- `CVE-2023-26488` · OSV · CVSS 6.5 · применимость: неизвестна (unknown) — OpenZeppelin Contracts contains Incorrect Calculation. Исправлено в 4.8.2 (https://osv.dev/vulnerability/CVE-2023-26488)
- `CVE-2024-27094` · OSV · CVSS 6.5 · применимость: неизвестна (unknown) — OpenZeppelin Contracts base64 encoding may read from potentially dirty memory. Исправлено в 4.9.6 (https://osv.dev/vulnerability/CVE-2024-27094)

### js-yaml ≥ 4.0.9

Манифест: `core/tests/ts-integration/package.json` (dev-зависимость, в поставку не входит). Совпадений по версии: 4.

- `CVE-2026-84375` · OSV · CVSS 7.5 · применимость: неизвестна (unknown) — js-yaml: maxTotalMergeKeys does not limit CPU use for empty merge sources. Исправлено в 4.3.2 (https://osv.dev/vulnerability/CVE-2026-84375)
- `GHSA-5p4m-2wfm-xmqj` · OSV · CVSS 7.5 · применимость: неизвестна (unknown) — JS-YAML: Quadratic CPU consumption in !!omap resolution (3.x and 4.x) — CVE-2026-59870 fix not backported. Исправлено в 4.3.1 (https://osv.dev/vulnerability/GHSA-5p4m-2wfm-xmqj)
- `CVE-2025-64718` · OSV · CVSS 5.3 · применимость: неизвестна (unknown) — js-yaml has prototype pollution in merge (<<). Исправлено в 4.1.1 (https://osv.dev/vulnerability/CVE-2025-64718)

### fastify ≥ 5.0.0

Манифест: `private-rpc/package.json`. Совпадений по версии: 9.

- `CVE-2026-84504` · OSV · CVSS 8.1 · применимость: неизвестна (unknown) — fastify vulnerable to request body replacement via an async validation result collision. Исправлено в 5.12.2 (https://osv.dev/vulnerability/CVE-2026-84504)
- `CVE-2026-25223` · OSV · CVSS 7.5 · применимость: неизвестна (unknown) — Fastify's Content-Type header tab character allows body validation bypass. Исправлено в 5.7.2 (https://osv.dev/vulnerability/CVE-2026-25223)
- `CVE-2026-76169` · OSV · CVSS 7.5 · применимость: неизвестна (unknown) — fastify vulnerable to authentication bypass via malformed URLs reaching encapsulated not-found handlers. Исправлено в 5.12.2 (https://osv.dev/vulnerability/CVE-2026-76169)

### zod ≥ 3.23.8

Манифест: `private-rpc/package.json`. Совпадений по версии: 1.

- `CVE-2023-54404` · OSV · CVSS 7.5 · применимость: неизвестна (unknown) — Zod can exhaust memory while validating oversized constrained collections. Исправлено в 4.6.6 (https://osv.dev/vulnerability/CVE-2023-54404)

### drizzle-orm ≥ 0.36.0

Манифест: `private-rpc/package.json`. Совпадений по версии: 1.

- `CVE-2026-39356` · OSV · CVSS 7.5 · применимость: неизвестна (unknown) — Drizzle ORM has SQL injection via improperly escaped SQL identifiers. Исправлено в 0.45.2 (https://osv.dev/vulnerability/CVE-2026-39356)

### vitest ≥ 2.1.4

Манифест: `private-rpc/package.json` (dev-зависимость, в поставку не входит). Совпадений по версии: 1.

- `CVE-2026-84373` · OSV · CVSS 5.9 · применимость: неизвестна (unknown) — Vitest: Path Traversal / Arbitrary File Read via @vitest/mocker Redirect Mock. Исправлено в 4.1.11 (https://osv.dev/vulnerability/CVE-2026-84373)

### esbuild ≥ 0.24.0

Манифест: `private-rpc/package.json` (dev-зависимость, в поставку не входит). Совпадений по версии: 1.

- `GHSA-67mh-4wv8-2f99` · OSV · CVSS 5.3 · применимость: неизвестна (unknown) — esbuild enables any website to send any requests to the development server and read the response. Исправлено в 0.25.0 (https://osv.dev/vulnerability/GHSA-67mh-4wv8-2f99)

### nanoid ≥ 5.0.8

Манифест: `private-rpc/package.json`. Совпадений по версии: 1.

- `CVE-2024-55565` · OSV · CVSS 4.3 · применимость: неизвестна (unknown) — Predictable results in nanoid generation when given non-integer values. Исправлено в 5.0.9 (https://osv.dev/vulnerability/CVE-2024-55565)

### yaml ≥ 2.6.0

Манифест: `private-rpc/package.json`. Совпадений по версии: 1.

- `CVE-2026-33532` · OSV · CVSS 4.3 · применимость: неизвестна (unknown) — yaml is vulnerable to Stack Overflow via deeply nested YAML collections. Исправлено в 2.8.3 (https://osv.dev/vulnerability/CVE-2026-33532)

### kube-client 0.99.0

Манифест: `prover/Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Совпадений по версии: 1.

- `RUSTSEC-2026-0600` · OSV · CVSS 6.8 · применимость: неизвестна (unknown) — `openssl-tls` trusts OpenSSL's default CA store in addition to the configured cluster CA. Исправлено в 4.2.1 (https://osv.dev/vulnerability/RUSTSEC-2026-0600)

## Охват и свежесть

- Статус проверки: полный. Файлов просмотрено 2053, исключено 24, тестовых пропущено 589.
- База: снимок CVE: 468268 записей; OSV, срез 2026-12-11: 8 экосистем, 293329 записей, 2026-12-08 (свежая).
- Учтено в оценке: 78 активов на поверхности source; TLS-эндпоинтов проверено 0.

## Паспорт прогона

- Сканер: pqreadiness 0.1.0; профиль: web3.
- Проект: `/tmp/repos/zksync-era`; версия: 438a5e2fda4e (2026-11-10).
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


## Методика и ограничения

- Оценка считается детерминированно по правилам реестра алгоритмов, без участия языковой модели.
- Оценок две. «Риск сегодня» считает сломанное и устаревшее: MD5, SHA-1, DES, RC4, TLS 1.0. «PQ-готовность» считает квантово-уязвимое, что пока работает штатно: RSA, ECDH, ECDSA, DH.
- Штраф за повторные находки одного алгоритма затухает (100%, 50%, 25%, дальше 10%), поэтому десять адресов с ECDH не стоят столько же, сколько десять разных дефектов.
- Буква может быть ниже балла: критичная находка ограничивает оценку буквой D, высокая — буквой B, критичный CVE в зависимости — тоже буквой D. Причина ограничения печатается под оценкой, чтобы D при 76 баллах не читалась как ошибка.
- Источники: статический анализ кода, конфигураций и живая TLS-проба эндпоинтов.
- Не проверяются: ключевой материал, HSM, прошивки устройств, трафик внутри шифрованных каналов.
- Отсутствие находки не доказывает отсутствие проблемы: правила покрывают известные API и шаблоны.
- Код в каталогах vendor/ и third_party/ помечен как вендорный: он есть в инвентаре, но не снижает оценку — его чинят обновлением зависимости, а не правкой у себя.
