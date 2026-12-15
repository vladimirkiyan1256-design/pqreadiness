# Баги криптографии: bug-bounty — /tmp/repos/zkevm-circuits

Дата: 2026-12-15 09:12 UTC. Инструмент: pqreadiness.

Источник: https://github.com/scroll-tech/zkevm-circuits

## Сводка

- Баги криптографии (bounty): A (100.0 из 100) — критично 0, высоких 0, всего 0
- Найдено активов: 185 (критично 0, высоких 152, средних 0, низких 0)
- Просканировано файлов: 450; эндпоинтов: 0
- По категориям: pq_risk 152, weak_primitive 33
- По контексту использования: хеширование 33, подпись 27, не определён 125
- Уязвимых версий в манифестах: 95 (в ось багов не входят)
- Сверено по: снимок CVE: 468268 записей; OSV, срез 2026-12-11: 8 экосистем, 293329 записей
- Git-зависимости: 32 — форк закреплён на коммите, его версия с базой уязвимостей не сравнивается (источник не проверен)
- Пропущено тестовых файлов (юнит-тесты, по умолчанию): 88
- Исключено по умолчанию: 4 файлов (тестовые корпуса, примеры и бенчмарки по умолчанию)

## Что делать в первую очередь

Багов реализации криптографии не найдено.


## Сильные стороны

Современные алгоритмы, в которых нет багов реализации.

- **SHA-3** — «The four SHA-3 hash functions are alternatives to the SHA-2 functions, and they are designed to provide resistance against collision, preimage, and second preimage attacks that equals or exceeds the resistance that the corresponding SHA-2 functions provide.» — FIPS 202, § A.1 Summary — https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.202.pdf

## Проблемные места

Проблемных мест выше информационного уровня не найдено.

## Полный список активов

| Поверхность | Расположение | Строка | Алгоритм | Риск |
|---|---|---|---|---|
| код | aggregator/src/aggregation.rs | 22 | BN254 | высокий |
| код | aggregator/src/aggregation/batch_data.rs | 10 | BN254 | высокий |
| код | aggregator/src/aggregation/circuit.rs | 5 | BN254 | высокий |
| код | aggregator/src/aggregation/circuit.rs | 199 | BN254 | высокий |
| код | aggregator/src/aggregation/config.rs | 2 | BN254 | высокий |
| код | aggregator/src/aggregation/decoder.rs | 15 | BN254 | высокий |
| код | aggregator/src/aggregation/decoder.rs | 5497 | BN254 | высокий |
| код | aggregator/src/aggregation/decoder/seq_exec.rs | 1046 | BN254 | высокий |
| код | aggregator/src/aggregation/decoder/tables/bitstring.rs | 4 | BN254 | высокий |
| код | aggregator/src/aggregation/decoder/tables/fixed.rs | 5 | BN254 | высокий |
| код | aggregator/src/aggregation/decoder/tables/fixed/fse_table_transition.rs | 1 | BN254 | высокий |
| код | aggregator/src/aggregation/decoder/tables/fixed/predefined_fse.rs | 1 | BN254 | высокий |
| код | aggregator/src/aggregation/decoder/tables/fixed/seq_code_to_value.rs | 1 | BN254 | высокий |
| код | aggregator/src/aggregation/decoder/tables/fixed/seq_data_interleaved_order.rs | 1 | BN254 | высокий |
| код | aggregator/src/aggregation/decoder/tables/fixed/seq_tag_order.rs | 1 | BN254 | высокий |
| код | aggregator/src/aggregation/decoder/tables/fixed/tag_transition.rs | 1 | BN254 | высокий |
| код | aggregator/src/aggregation/decoder/tables/fixed/variable_bit_packing.rs | 1 | BN254 | высокий |
| код | aggregator/src/aggregation/decoder/tables/fse.rs | 7 | BN254 | высокий |
| код | aggregator/src/aggregation/decoder/tables/literals_header.rs | 5 | BN254 | высокий |
| код | aggregator/src/aggregation/decoder/tables/seqinst_table.rs | 997 | BN254 | высокий |
| код | aggregator/src/aggregation/decoder/witgen.rs | 1854 | BN254 | высокий |
| код | aggregator/src/aggregation/rlc/config.rs | 2 | BN254 | высокий |
| код | aggregator/src/aggregation/rlc/gates.rs | 4 | BN254 | высокий |
| код | aggregator/src/blob_consistency/avail.rs | 6 | BLS12-381 | высокий |
| код | aggregator/src/blob_consistency/avail.rs | 9 | BN254 | высокий |
| код | aggregator/src/blob_consistency/blob_data.rs | 12 | BN254 | высокий |
| код | aggregator/src/blob_consistency/eip4844.rs | 20 | SHA-256 | информационно |
| код | aggregator/src/blob_consistency/eip4844.rs | 23 | BLS12-381 | высокий |
| код | aggregator/src/blob_consistency/eip4844.rs | 26 | BN254 | высокий |
| код | aggregator/src/blob_consistency/eip4844.rs | 82 | SHA-256 | информационно |
| код | aggregator/src/blob_consistency/eip4844/barycentric.rs | 16 | BLS12-381 | высокий |
| код | aggregator/src/blob_consistency/eip4844/barycentric.rs | 16 | BN254 | высокий |
| код | aggregator/src/blob_consistency/eip4844/blob.rs | 4 | BLS12-381 | высокий |
| код | aggregator/src/compression/circuit.rs | 8 | BN254 | высокий |
| код | aggregator/src/compression/circuit.rs | 18 | BN254 | высокий |
| код | aggregator/src/compression/circuit_ext.rs | 3 | BN254 | высокий |
| код | aggregator/src/compression/config.rs | 2 | BN254 | высокий |
| код | aggregator/src/core.rs | 8 | BN254 | высокий |
| код | aggregator/src/recursion.rs | 24 | BN254 | высокий |
| код | aggregator/src/util.rs | 2 | BN254 | высокий |
| код | bus-mapping/src/circuit_input_builder/execution.rs | 22 | BN254 | высокий |
| код | bus-mapping/src/circuit_input_builder/execution.rs | 31 | ECDSA | высокий |
| код | bus-mapping/src/evm/opcodes/precompiles/ecrecover.rs | 7 | ECDSA | высокий |
| код | bus-mapping/src/evm/opcodes/precompiles/mod.rs | 77 | SHA-256 | информационно |
| код | bus-mapping/src/precompile.rs | 50 | SHA-256 | информационно |
| код | bus-mapping/src/precompile.rs | 97 | SHA-256 | информационно |
| код | bus-mapping/src/precompile.rs | 115 | SHA-256 | информационно |
| код | circuit-benchmarks/src/bytecode_circuit.rs | 9 | BN254 | высокий |
| код | circuit-benchmarks/src/copy_circuit.rs | 9 | BN254 | высокий |
| код | circuit-benchmarks/src/evm_circuit.rs | 9 | BN254 | высокий |
| код | circuit-benchmarks/src/exp_circuit.rs | 10 | BN254 | высокий |
| код | circuit-benchmarks/src/packed_multi_keccak.rs | 7 | BN254 | высокий |
| код | circuit-benchmarks/src/pi_circuit.rs | 10 | BN254 | высокий |
| код | circuit-benchmarks/src/state_circuit.rs | 7 | BN254 | высокий |
| код | circuit-benchmarks/src/super_circuit.rs | 10 | BN254 | высокий |
| код | circuit-benchmarks/src/tx_circuit.rs | 9 | BN254 | высокий |
| код | eth-types/src/geth_types.rs | 16 | ECDSA | высокий |
| код | eth-types/src/geth_types.rs | 22 | SHA-3 | информационно |
| код | eth-types/src/geth_types.rs | 371 | SHA-3 | информационно |
| код | eth-types/src/sign_types.rs | 9 | ECDSA | высокий |
| код | eth-types/src/sign_types.rs | 10 | ECDSA | высокий |
| код | eth-types/src/sign_types.rs | 23 | ECDSA | высокий |
| код | eth-types/src/utils/codehash.rs | 34 | BN254 | высокий |
| код | gadgets/src/batched_is_zero.rs | 138 | BN254 | высокий |
| код | gadgets/src/evm_word.rs | 16 | SHA-3 | информационно |
| код | gadgets/src/evm_word.rs | 24 | SHA-3 | информационно |
| код | gadgets/src/evm_word.rs | 159 | BN254 | высокий |
| код | gadgets/src/is_equal.rs | 134 | BN254 | высокий |
| код | gadgets/src/is_zero.rs | 163 | BN254 | высокий |
| код | gadgets/src/less_than.rs | 195 | BN254 | высокий |
| код | gadgets/src/lib.rs | 32 | BN254 | высокий |
| код | gadgets/src/monotone.rs | 118 | BN254 | высокий |
| код | gadgets/src/mul_add.rs | 447 | BN254 | высокий |
| код | gadgets/src/util.rs | 268 | BN254 | высокий |
| код | prover/src/aggregator/prover.rs | 5 | SHA-256 | информационно |
| код | prover/src/aggregator/prover.rs | 389 | SHA-256 | информационно |
| код | prover/src/aggregator/prover.rs | 390 | SHA-256 | информационно |
| код | prover/src/aggregator/recursion.rs | 2 | BN254 | высокий |
| код | prover/src/aggregator/verifier.rs | 5 | BN254 | высокий |
| код | prover/src/common/prover/aggregation.rs | 5 | BN254 | высокий |
| код | prover/src/common/prover/evm.rs | 3 | BN254 | высокий |
| код | prover/src/common/prover/mock.rs | 3 | BN254 | высокий |
| код | prover/src/common/prover/mod.rs | 4 | BN254 | высокий |
| код | prover/src/common/prover/utils.rs | 3 | BN254 | высокий |
| код | prover/src/common/verifier/evm.rs | 1 | BN254 | высокий |
| код | prover/src/common/verifier/mod.rs | 2 | BN254 | высокий |
| код | prover/src/common/verifier/utils.rs | 2 | BN254 | высокий |
| код | prover/src/lib.rs | 86 | BN254 | высокий |
| код | prover/src/proof/batch.rs | 5 | BN254 | высокий |
| код | prover/src/proof/chunk.rs | 5 | BN254 | высокий |
| код | prover/src/proof/evm.rs | 5 | BN254 | высокий |
| код | prover/src/proof/mod.rs | 6 | BN254 | высокий |
| код | prover/src/proof/proof_v2.rs | 6 | BN254 | высокий |
| код | prover/src/utils/evm.rs | 4 | BN254 | высокий |
| код | prover/src/utils/io.rs | 8 | BN254 | высокий |
| код | prover/src/utils/mod.rs | 13 | BN254 | высокий |
| код | prover/src/zkevm/capacity_checker.rs | 7 | BN254 | высокий |
| код | prover/src/zkevm/circuit/mod.rs | 1 | BN254 | высокий |
| код | prover/src/zkevm/prover.rs | 4 | BN254 | высокий |
| код | prover/src/zkevm/verifier.rs | 5 | BN254 | высокий |
| код | zkevm-circuits/src/bytecode_circuit/circuit/to_poseidon_hash.rs | 685 | BN254 | высокий |
| код | zkevm-circuits/src/ecc_circuit.rs | 20 | BN254 | высокий |
| код | zkevm-circuits/src/ecc_circuit.rs | 32 | BN254 | высокий |
| код | zkevm-circuits/src/evm_circuit.rs | 393 | BN254 | высокий |
| код | zkevm-circuits/src/evm_circuit.rs | 611 | BN254 | высокий |
| код | zkevm-circuits/src/evm_circuit/execution.rs | 992 | SHA-256 | информационно |
| код | zkevm-circuits/src/evm_circuit/execution/callop.rs | 1178 | BN254 | высокий |
| код | zkevm-circuits/src/evm_circuit/execution/error_oog_memory_copy.rs | 350 | BN254 | высокий |
| код | zkevm-circuits/src/evm_circuit/execution/error_oog_precompile.rs | 79 | SHA-256 | информационно |
| код | zkevm-circuits/src/evm_circuit/execution/error_oog_precompile.rs | 207 | SHA-256 | информационно |
| код | zkevm-circuits/src/evm_circuit/execution/precompiles/ec_pairing.rs | 476 | BN254 | высокий |
| код | zkevm-circuits/src/evm_circuit/execution/precompiles/modexp.rs | 1051 | BN254 | высокий |
| код | zkevm-circuits/src/evm_circuit/execution/precompiles/sha256.rs | 237 | SHA-256 | информационно |
| код | zkevm-circuits/src/evm_circuit/execution/precompiles/sha256.rs | 247 | SHA-256 | информационно |
| код | zkevm-circuits/src/evm_circuit/execution/precompiles/sha256.rs | 265 | SHA-256 | информационно |
| код | zkevm-circuits/src/evm_circuit/execution/precompiles/sha256.rs | 280 | SHA-256 | информационно |
| код | zkevm-circuits/src/evm_circuit/execution/precompiles/sha256.rs | 295 | SHA-256 | информационно |
| код | zkevm-circuits/src/evm_circuit/execution/precompiles/sha256.rs | 316 | SHA-256 | информационно |
| код | zkevm-circuits/src/evm_circuit/param.rs | 4 | BN254 | высокий |
| код | zkevm-circuits/src/evm_circuit/param.rs | 62 | SHA-256 | информационно |
| код | zkevm-circuits/src/evm_circuit/step.rs | 25 | SHA-256 | информационно |
| код | zkevm-circuits/src/evm_circuit/step.rs | 186 | SHA-256 | информационно |
| код | zkevm-circuits/src/evm_circuit/table.rs | 177 | SHA-256 | информационно |
| код | zkevm-circuits/src/evm_circuit/table.rs | 413 | SHA-256 | информационно |
| код | zkevm-circuits/src/evm_circuit/util/common_gadget/tx_l1_fee.rs | 306 | BN254 | высокий |
| код | zkevm-circuits/src/evm_circuit/util/instrumentation.rs | 109 | SHA-256 | информационно |
| код | zkevm-circuits/src/evm_circuit/util/math_gadget/abs_word.rs | 109 | BN254 | высокий |
| код | zkevm-circuits/src/evm_circuit/util/math_gadget/add_words.rs | 154 | BN254 | высокий |
| код | zkevm-circuits/src/evm_circuit/util/math_gadget/batched_is_zero.rs | 92 | BN254 | высокий |
| код | zkevm-circuits/src/evm_circuit/util/math_gadget/byte_size.rs | 190 | BN254 | высокий |
| код | zkevm-circuits/src/evm_circuit/util/math_gadget/cmp_words.rs | 91 | BN254 | высокий |
| код | zkevm-circuits/src/evm_circuit/util/math_gadget/comparison.rs | 62 | BN254 | высокий |
| код | zkevm-circuits/src/evm_circuit/util/math_gadget/constant_division.rs | 108 | BN254 | высокий |
| код | zkevm-circuits/src/evm_circuit/util/math_gadget/is_equal.rs | 66 | BN254 | высокий |
| код | zkevm-circuits/src/evm_circuit/util/math_gadget/is_zero.rs | 80 | BN254 | высокий |
| код | zkevm-circuits/src/evm_circuit/util/math_gadget/lt.rs | 110 | BN254 | высокий |
| код | zkevm-circuits/src/evm_circuit/util/math_gadget/lt_word.rs | 78 | BN254 | высокий |
| код | zkevm-circuits/src/evm_circuit/util/math_gadget/min_max.rs | 78 | BN254 | высокий |
| код | zkevm-circuits/src/evm_circuit/util/math_gadget/modulo.rs | 105 | BN254 | высокий |
| код | zkevm-circuits/src/evm_circuit/util/math_gadget/mul_add_words.rs | 156 | BN254 | высокий |
| код | zkevm-circuits/src/evm_circuit/util/math_gadget/mul_add_words512.rs | 200 | BN254 | высокий |
| код | zkevm-circuits/src/evm_circuit/util/math_gadget/mul_word_u64.rs | 98 | BN254 | высокий |
| код | zkevm-circuits/src/evm_circuit/util/math_gadget/pair_select.rs | 70 | BN254 | высокий |
| код | zkevm-circuits/src/evm_circuit/util/math_gadget/range_check.rs | 60 | BN254 | высокий |
| код | zkevm-circuits/src/evm_circuit/util/math_gadget/rlp.rs | 431 | BN254 | высокий |
| код | zkevm-circuits/src/evm_circuit/util/precompile_gadget.rs | 44 | SHA-256 | информационно |
| код | zkevm-circuits/src/keccak_circuit/table.rs | 147 | BN254 | высокий |
| код | zkevm-circuits/src/keccak_circuit/util.rs | 312 | BN254 | высокий |
| код | zkevm-circuits/src/modexp_circuit/dev.rs | 5 | BN254 | высокий |
| код | zkevm-circuits/src/mpt_circuit.rs | 12 | BN254 | высокий |
| код | zkevm-circuits/src/sha256_circuit.rs | 5 | BN254 | высокий |
| код | zkevm-circuits/src/sha256_circuit/circuit.rs | 4 | BN254 | высокий |
| код | zkevm-circuits/src/sig_circuit.rs | 23 | ECDSA | высокий |
| код | zkevm-circuits/src/sig_circuit.rs | 53 | ECDSA | высокий |
| код | zkevm-circuits/src/sig_circuit/utils.rs | 10 | ECDSA | высокий |
| код | zkevm-circuits/src/super_circuit.rs | 105 | BN254 | высокий |
| код | zkevm-circuits/src/super_circuit/params.rs | 4 | BN254 | высокий |
| код | zkevm-circuits/src/super_circuit/precompile_block_trace.rs | 963 | SHA-256 | информационно |
| код | zkevm-circuits/src/table.rs | 34 | BN254 | высокий |
| код | zkevm-circuits/src/table.rs | 36 | ECDSA | высокий |
| код | zkevm-circuits/src/table.rs | 1496 | SHA-3 | информационно |
| код | zkevm-circuits/src/table.rs | 2643 | ECDSA | высокий |
| код | zkevm-circuits/src/tx_circuit.rs | 66 | ECDSA | высокий |
| код | zkevm-circuits/src/tx_circuit.rs | 3016 | ECDSA | высокий |
| код | zkevm-circuits/src/tx_circuit.rs | 4050 | ECDSA | высокий |
| код | zkevm-circuits/src/tx_circuit.rs | 4169 | ECDSA | высокий |
| код | zkevm-circuits/src/tx_circuit.rs | 4477 | ECDSA | высокий |
| код | zkevm-circuits/src/tx_circuit.rs | 4525 | ECDSA | высокий |
| код | zkevm-circuits/src/tx_circuit.rs | 4548 | ECDSA | высокий |
| код | zkevm-circuits/src/util.rs | 300 | SHA-3 | информационно |
| код | zkevm-circuits/src/witness/block.rs | 28 | ECDSA | высокий |
| код | zkevm-circuits/src/witness/block.rs | 31 | BN254 | высокий |
| код | zkevm-circuits/src/witness/block.rs | 160 | ECDSA | высокий |
| код | zkevm-circuits/src/witness/block.rs | 168 | ECDSA | высокий |
| код | zkevm-circuits/src/witness/keccak.rs | 11 | ECDSA | высокий |
| код | zkevm-circuits/src/witness/keccak.rs | 210 | ECDSA | высокий |
| код | zkevm-circuits/src/witness/mpt/witness.rs | 403 | BN254 | высокий |
| код | zkevm-circuits/src/witness/rw.rs | 12 | BN254 | высокий |
| код | zkevm-circuits/src/witness/step.rs | 230 | SHA-256 | информационно |
| код | zkevm-circuits/src/witness/tx.rs | 139 | ECDSA | высокий |
| код | zkevm-circuits/src/witness/tx.rs | 145 | ECDSA | высокий |
| код | zkevm-circuits/src/witness/tx.rs | 146 | ECDSA | высокий |
| код | zkevm-circuits/src/witness/tx.rs | 155 | ECDSA | высокий |
| код | zkevm-circuits/src/witness/tx.rs | 1329 | BN254 | высокий |
| код | zktrie/src/state/builder.rs | 13 | BN254 | высокий |
## Версии зависимостей

Здесь связь не по словам, а по продукту и версии: версия из манифеста попадает в диапазон, указанный в CVE или в записи OSV. Записи без явного диапазона не в счёт. Пакетные экосистемы (crates.io, PyPI, npm, Go и другие) сверяются по офлайн-срезу базы OSV, который поставляется вместе со сканером. Dev- и build-зависимости тоже проверяются и остаются в списке, но помечены: решает читатель, попадают они в поставку или нет.

Совпадение по версии — это не подтверждённая уязвимость. Применимость CVE к проекту (достижимость уязвимого кода из внешнего ввода, включённость функции в сборку, наличие смягчающих настроек) остаётся неизвестной и помечена `применимость: неизвестна (unknown)`. Каталог CISA KEV говорит, что уязвимость эксплуатируют в реальных атаках; он повышает вес находки, но не заменяет оценку применимости. Дата публикации CVE — дата записи в базе, а не дата сканирования проекта.

### zip 0.6.6

Манифест: `Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Совпадений по версии: 5.

- `CVE-2026-115905` · OSV · CVSS 9.5 · применимость: неизвестна (unknown) — zip: Critical Parser Differential & Security Control Bypass via Dual-Header Inconsistencies (Zip Cloaking) Leading to Arbitrary File Overwrite & RCE. Исправлено в 9.0.5 (https://osv.dev/vulnerability/CVE-2026-115905)
- `RUSTSEC-2026-0369` · OSV · CVSS 9.1 · применимость: неизвестна (unknown) — ZipStreamReader::extract() and ZipArchive::extract() apply Unix permissions through symlinks without confining the target. Исправлено в 9.0.0 (https://osv.dev/vulnerability/RUSTSEC-2026-0369)
- `RUSTSEC-2026-0367` · OSV · CVSS 7.3 · применимость: неизвестна (unknown) —  Insecure Preservation of SUID/SGID Bits during ZIP Extraction Leading to Potential Privilege Escalation. Исправлено в 9.0.0 (https://osv.dev/vulnerability/RUSTSEC-2026-0367)

### tungstenite 0.19.0

Манифест: `Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Совпадений по версии: 1.

- `CVE-2023-43669` · OSV · CVSS 7.5 · применимость: неизвестна (unknown) — Tungstenite allows remote attackers to cause a denial of service. Исправлено в 0.20.1 (https://osv.dev/vulnerability/CVE-2023-43669)

### rustls-webpki 0.100.3

Манифест: `Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Совпадений по версии: 2.

- `CVE-2026-93599` · OSV · CVSS 7.5 · применимость: неизвестна (unknown) — rustls-webpki: Denial of service via panic on malformed CRL BIT STRING. Исправлено в 0.103.13 (https://osv.dev/vulnerability/CVE-2026-93599)
- `CVE-2026-111943` · OSV · применимость: неизвестна (unknown) — Certificate verification may accept distrusted intermediates. Исправлено в 0.103.16 (https://osv.dev/vulnerability/CVE-2026-111943)

### idna 0.5.0

Манифест: `Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Совпадений по версии: 1.

- `CVE-2024-12224` · OSV · CVSS 5.5 · применимость: неизвестна (unknown) — `idna` accepts Punycode labels that do not produce any non-ASCII when decoded. Исправлено в 1.0.0 (https://osv.dev/vulnerability/CVE-2024-12224)

### ring 0.16.20

Манифест: `Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Совпадений по версии: 1.

- `CVE-2025-4432` · OSV · CVSS 5.5 · применимость: неизвестна (unknown) — Some AES functions may panic when overflow checking is enabled in ring. Исправлено в 0.17.12 (https://osv.dev/vulnerability/CVE-2025-4432)

### crossbeam-channel 0.5.13

Манифест: `Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Совпадений по версии: 1.

- `CVE-2025-4574` · OSV · CVSS 5.5 · применимость: неизвестна (unknown) — crossbeam-channel Vulnerable to Double Free on Drop. Исправлено в 0.5.15 (https://osv.dev/vulnerability/CVE-2025-4574)

### bytes 1.7.1

Манифест: `Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Совпадений по версии: 1.

- `CVE-2026-25541` · OSV · CVSS 5.5 · применимость: неизвестна (unknown) — bytes has integer overflow in BytesMut::reserve. Исправлено в 1.11.1 (https://osv.dev/vulnerability/CVE-2026-25541)

### time 0.3.36

Манифест: `Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Совпадений по версии: 1.

- `CVE-2026-25727` · OSV · CVSS 5.5 · применимость: неизвестна (unknown) — time vulnerable to stack exhaustion Denial of Service attack. Исправлено в 0.3.47 (https://osv.dev/vulnerability/CVE-2026-25727)

### ruint 1.12.3

Манифест: `Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Совпадений по версии: 2.

- `GHSA-9fjq-45qv-pcm7` · OSV · CVSS 5.5 · применимость: неизвестна (unknown) — ruint affected by unsoundness of safe `reciprocal_mg10` (https://osv.dev/vulnerability/GHSA-9fjq-45qv-pcm7)
- `RUSTSEC-2026-0220` · OSV · применимость: неизвестна (unknown) — Uint shift operations: incorrect overflow flags and truncated shift amounts. Исправлено в 1.20.0 (https://osv.dev/vulnerability/RUSTSEC-2026-0220)

### rustls 0.21.12

Манифест: `Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Совпадений по версии: 3.

- `CVE-2026-123609` · OSV · CVSS 4 · применимость: неизвестна (unknown) — Rustls: Session Debug formatting exposes TLS master secrets and resumption PSKs. Исправлено в 0.23.46 (https://osv.dev/vulnerability/CVE-2026-123609)
- `CVE-2026-123610` · OSV · CVSS 3.7 · применимость: неизвестна (unknown) — Rustls: Brotli certificate decompression can allocate an attacker-controlled amount of memory up to 1 GiB before authentication.. Исправлено в 0.23.46 (https://osv.dev/vulnerability/CVE-2026-123610)
- `CVE-2026-123611` · OSV · CVSS 3.7 · применимость: неизвестна (unknown) — rustls: An unauthenticated ServerHello poisons the per-name key-exchange record, so later ClientHellos carry only a classical X25519 share. Исправлено в 0.23.46 (https://osv.dev/vulnerability/CVE-2026-123611)

### keccak 0.1.5

Манифест: `Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Совпадений по версии: 1.

- `GHSA-3288-p39f-rqpv` · OSV · CVSS 3 · применимость: неизвестна (unknown) — Unsoundness in opt-in ARMv8 assembly backend for `keccak`. Исправлено в 0.1.6 (https://osv.dev/vulnerability/GHSA-3288-p39f-rqpv)

### remove_dir_all 0.5.3

Манифест: `Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Совпадений по версии: 1.

- `GHSA-mc8h-8q98-g5hr` · OSV · CVSS 3 · применимость: неизвестна (unknown) — Race Condition Enabling Link Following and Time-of-check Time-of-use (TOCTOU) Race Condition in remove_dir_all. Исправлено в 0.8.0 (https://osv.dev/vulnerability/GHSA-mc8h-8q98-g5hr)

### webpki-roots 0.23.1

Манифест: `Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Совпадений по версии: 1.

- `CVE-2026-111943` · OSV · применимость: неизвестна (unknown) — Bundled root certificates allow trust in distrusted emSign intermediates. Исправлено в 0.26.11 (https://osv.dev/vulnerability/CVE-2026-111943)

### crossbeam-epoch 0.9.18

Манифест: `Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Совпадений по версии: 1.

- `RUSTSEC-2026-0204` · OSV · применимость: неизвестна (unknown) — Invalid pointer dereference in `fmt::Pointer` impl for `Atomic` and `Shared` when the underlying pointer is invalid. Исправлено в 0.9.20 (https://osv.dev/vulnerability/RUSTSEC-2026-0204)

### h2 0.3.26

Манифест: `Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Совпадений по версии: 1.

- `RUSTSEC-2026-0258` · OSV · применимость: неизвестна (unknown) — h2 unbounded empty DATA frames. Исправлено в 0.4.16 (https://osv.dev/vulnerability/RUSTSEC-2026-0258)

### crypto-bigint 0.5.5

Манифест: `Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Совпадений по версии: 1.

- `RUSTSEC-2026-0387` · OSV · применимость: неизвестна (unknown) — Multiple timing variability issues in operations intended to be constant-time. Исправлено в 0.7.6 (https://osv.dev/vulnerability/RUSTSEC-2026-0387)

### zstd-safe 5.0.2+zstd.1.5.2

Манифест: `Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Совпадений по версии: 1.

- `RUSTSEC-2026-0403` · OSV · применимость: неизвестна (unknown) — Uninitialized memory exposed when streaming decompression of a legacy frame fails. Исправлено в 7.4.0 (https://osv.dev/vulnerability/RUSTSEC-2026-0403)

### url 2.5.2

Манифест: `Cargo.lock`. Совпадений по версии: 1.

- `RUSTSEC-2026-0592` · OSV · применимость: неизвестна (unknown) — Stack overflow in `Url::origin()` on nested `blob:` URLs. Исправлено в 2.5.9 (https://osv.dev/vulnerability/RUSTSEC-2026-0592)

### serde_json 1.0.128

Манифест: `Cargo.lock`. Совпадений по версии: 2.

- `RUSTSEC-2026-0650` · OSV · применимость: неизвестна (unknown) — Parsing Value from untrusted input can overflow stack. Исправлено в 1.0.157 (https://osv.dev/vulnerability/RUSTSEC-2026-0650)
- `RUSTSEC-2026-0659` · OSV · применимость: неизвестна (unknown) — Deserialization of `bool` in a map key can produce non-UTF-8 error message. Исправлено в 1.0.156 (https://osv.dev/vulnerability/RUSTSEC-2026-0659)

### https://github.com/scroll-tech/gobuild.git @ git@24935c2b8f67

Манифест: `Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Git-зависимость закреплена на коммите: версия форка с базой уязвимостей не сверяется. Крейтов из этого форка: 1.

- gobuild 0.1.0-alpha.2

### https://github.com/scroll-tech/bls12_381 @ git@2c515f73a246

Манифест: `Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Git-зависимость закреплена на коммите: версия форка с базой уязвимостей не сверяется. Крейтов из этого форка: 1.

- bls12_381 0.8.0

### https://github.com/scroll-tech/halo2gategen @ git@2fa5c39aa67d

Манифест: `Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Git-зависимость закреплена на коммите: версия форка с базой уязвимостей не сверяется. Крейтов из этого форка: 1.

- halo2-gate-generator 0.1.0

### https://github.com/scroll-tech/zktrie.git @ git@460b8c22af65

Манифест: `Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Git-зависимость закреплена на коммите: версия форка с базой уязвимостей не сверяется. Крейтов из этого форка: 2.

- zktrie 0.3.0
- zktrie_rust 0.3.0

### https://github.com/scroll-tech/poseidon.git @ git@5787dd3d2ce7

Манифест: `Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Git-зависимость закреплена на коммите: версия форка с базой уязвимостей не сверяется. Крейтов из этого форка: 1.

- poseidon 0.2.0

### https://github.com/scroll-tech/zstd-rs @ git@5c0892b6567d

Манифест: `Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Git-зависимость закреплена на коммите: версия форка с базой уязвимостей не сверяется. Крейтов из этого форка: 1.

- zstd-sys 2.0.9+zstd.1.5.5

### https://github.com/scroll-tech/revm @ git@5e215742c4d9

Манифест: `Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Git-зависимость закреплена на коммите: версия форка с базой уязвимостей не сверяется. Крейтов из этого форка: 2.

- revm-precompile 9.2.0
- revm-primitives 7.1.0

### https://github.com/scroll-tech/da-codec.git @ git@8c5d2f0cd707

Манифест: `Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Git-зависимость закреплена на коммите: версия форка с базой уязвимостей не сверяется. Крейтов из этого форка: 1.

- encoder 0.1.0

### https://github.com/scroll-tech/snark-verifier @ git@948671cac73f

Манифест: `Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Git-зависимость закреплена на коммите: версия форка с базой уязвимостей не сверяется. Крейтов из этого форка: 2.

- snark-verifier 0.1.0
- snark-verifier-sdk 0.0.1

### https://github.com/scroll-tech/halo2curves @ git@a495a7b11ad1

Манифест: `Cargo.lock`. Git-зависимость закреплена на коммите: версия форка с базой уязвимостей не сверяется. Крейтов из этого форка: 1.

- halo2curves 0.1.0

### https://github.com/scroll-tech/halo2-lib @ git@b236b88f2baa

Манифест: `Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Git-зависимость закреплена на коммите: версия форка с базой уязвимостей не сверяется. Крейтов из этого форка: 2.

- halo2-base 0.2.2
- halo2-ecc 0.2.2

### https://github.com/scroll-tech/poseidon-circuit.git @ git@b978cee00aae

Манифест: `Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Git-зависимость закреплена на коммите: версия форка с базой уязвимостей не сверяется. Крейтов из этого форка: 2.

- poseidon-base 0.1.0
- poseidon-circuit 0.1.0

### https://github.com/scroll-tech/mpt-circuit.git @ git@daa3a06e2e96

Манифест: `Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Git-зависимость закреплена на коммите: версия форка с базой уязвимостей не сверяется. Крейтов из этого форка: 1.

- halo2-mpt-circuits 0.1.0

### https://github.com/scroll-tech/misc-precompiled-circuit.git @ git@dcb5018d84e8

Манифест: `Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Git-зависимость закреплена на коммите: версия форка с базой уязвимостей не сверяется. Крейтов из этого форка: 1.

- misc-precompiled-circuit 0.1.0

### https://github.com/scroll-tech/ethers-rs.git @ git@e32dfd62e7cd

Манифест: `Cargo.lock`. Git-зависимость закреплена на коммите: версия форка с базой уязвимостей не сверяется. Крейтов из этого форка: 11.

- ethers 2.0.7
- ethers-addressbook 2.0.7
- ethers-contract 2.0.7
- и ещё 8

### https://github.com/scroll-tech/halo2.git @ git@e5ddf67e5ae1

Манифест: `Cargo.lock` (Cargo.lock не указывает область: уточнить по Cargo.toml). Git-зависимость закреплена на коммите: версия форка с базой уязвимостей не сверяется. Крейтов из этого форка: 2.

- halo2_gadgets 1.1.0
- halo2_proofs 1.1.0

### golang.org/x/crypto 0.21.0

Манифест: `geth-utils/l1geth/go.mod`. Совпадений по версии: 22.

- `CVE-2026-46595` · OSV · CVSS 10 · применимость: неизвестна (unknown) — golang.org/x/crypto: Invoking VerifiedPublicKeyCallback permissions skip enforcement. Исправлено в 0.52.0 (https://osv.dev/vulnerability/CVE-2026-46595)
- `CVE-2024-45337` · OSV · CVSS 9.1 · применимость: неизвестна (unknown) — Misuse of ServerConfig.PublicKeyCallback may cause authorization bypass in golang.org/x/crypto. Исправлено в 0.31.0 (https://osv.dev/vulnerability/CVE-2024-45337)
- `CVE-2026-39830` · OSV · CVSS 9.1 · применимость: неизвестна (unknown) — golang.org/x/crypto: Invoking client can cause server deadlock on unexpected responses. Исправлено в 0.52.0 (https://osv.dev/vulnerability/CVE-2026-39830)

### github.com/klauspost/compress 1.15.15

Манифест: `geth-utils/l1geth/go.mod`. Совпадений по версии: 2.

- `CVE-2026-116591` · OSV · CVSS 8 · применимость: неизвестна (unknown) — compress zstd: Panic on two-block frames. Исправлено в 1.20.2 (https://osv.dev/vulnerability/CVE-2026-116591)
- `CVE-2026-63209` · OSV · CVSS 7.5 · применимость: неизвестна (unknown) — Compress/s2: Integer Overflow or Wraparound and Out-of-bounds Write in compress. Исправлено в 1.18.7 (https://osv.dev/vulnerability/CVE-2026-63209)

### github.com/ethereum/go-ethereum 1.13.5-0.20240402092557-0bd03dbc5597

Манифест: `geth-utils/l1geth/go.mod`. Совпадений по версии: 6.

- `CVE-2026-22862` · OSV · CVSS 8 · применимость: неизвестна (unknown) — go-ethereum is vulnerable to DoS via malicious p2p message affecting a vulnerable node. Исправлено в 1.16.8 (https://osv.dev/vulnerability/CVE-2026-22862)
- `CVE-2026-22868` · OSV · CVSS 8 · применимость: неизвестна (unknown) — go-ethereum is vulnerable to high CPU usage leading to DoS via malicious p2p message. Исправлено в 1.16.8 (https://osv.dev/vulnerability/CVE-2026-22868)
- `CVE-2026-26314` · OSV · CVSS 8 · применимость: неизвестна (unknown) — Go Ethereum affected by DoS via malicious p2p message. Исправлено в 1.16.9 (https://osv.dev/vulnerability/CVE-2026-26314)

### github.com/consensys/gnark-crypto 0.12.1

Манифест: `geth-utils/l1geth/go.mod`. Совпадений по версии: 1.

- `GHSA-fj2x-735w-74vq` · OSV · CVSS 7.5 · применимость: неизвестна (unknown) — gnark-crypto allows unchecked memory allocation during vector deserialization. Исправлено в 0.18.1 (https://osv.dev/vulnerability/GHSA-fj2x-735w-74vq)

### github.com/gorilla/websocket 1.4.2

Манифест: `geth-utils/l1geth/go.mod`. Совпадений по версии: 1.

- `GHSA-w67g-5rqw-f597` · OSV · CVSS 5.5 · применимость: неизвестна (unknown) — Gorilla WebSocket Uses Cryptographically Weak PRNG for WebSocket Mask Key. Исправлено в 1.5.3 (https://osv.dev/vulnerability/GHSA-w67g-5rqw-f597)

### golang.org/x/sys 0.18.0

Манифест: `geth-utils/l1geth/go.mod`. Совпадений по версии: 1.

- `CVE-2026-39824` · OSV · применимость: неизвестна (unknown) — Invoking integer overflow in NewNTUnicodeString in golang.org/x/sys/windows. Исправлено в 0.44.0 (https://osv.dev/vulnerability/CVE-2026-39824)

### golang.org/x/text 0.14.0

Манифест: `geth-utils/l1geth/go.mod`. Совпадений по версии: 2.

- `CVE-2026-56851` · OSV · применимость: неизвестна (unknown) — Panic parsing crafted input in x/text/secure/precis in golang.org/x/text. Исправлено в 0.41.0 (https://osv.dev/vulnerability/CVE-2026-56851)
- `CVE-2026-56852` · OSV · применимость: неизвестна (unknown) — Infinite loop on invalid input in golang.org/x/text. Исправлено в 0.39.0 (https://osv.dev/vulnerability/CVE-2026-56852)

### golang.org/x/mod 0.14.0

Манифест: `geth-utils/l1geth/go.mod`. Совпадений по версии: 2.

- `CVE-2026-56864` · OSV · применимость: неизвестна (unknown) — Ignore unrelated, unauthenticated hashes in Lookup in golang.org/x/mod/sumdb. Исправлено в 0.40.0 (https://osv.dev/vulnerability/CVE-2026-56864)
- `CVE-2026-56865` · OSV · применимость: неизвестна (unknown) — Fix transparency log tile verification bypass in golang.org/x/mod/sumdb/tlog. Исправлено в 0.40.0 (https://osv.dev/vulnerability/CVE-2026-56865)

### golang.org/x/crypto 0.28.0

Манифест: `geth-utils/l2geth/go.mod`. Совпадений по версии: 22.

- `CVE-2026-46595` · OSV · CVSS 10 · применимость: неизвестна (unknown) — golang.org/x/crypto: Invoking VerifiedPublicKeyCallback permissions skip enforcement. Исправлено в 0.52.0 (https://osv.dev/vulnerability/CVE-2026-46595)
- `CVE-2024-45337` · OSV · CVSS 9.1 · применимость: неизвестна (unknown) — Misuse of ServerConfig.PublicKeyCallback may cause authorization bypass in golang.org/x/crypto. Исправлено в 0.31.0 (https://osv.dev/vulnerability/CVE-2024-45337)
- `CVE-2026-39830` · OSV · CVSS 9.1 · применимость: неизвестна (unknown) — golang.org/x/crypto: Invoking client can cause server deadlock on unexpected responses. Исправлено в 0.52.0 (https://osv.dev/vulnerability/CVE-2026-39830)

### github.com/btcsuite/btcd 0.20.1-beta

Манифест: `geth-utils/l2geth/go.mod`. Совпадений по версии: 3.

- `CVE-2022-44797` · OSV · CVSS 9.8 · применимость: неизвестна (unknown) — btcd mishandles witness size checking. Исправлено в 0.23.2 (https://osv.dev/vulnerability/CVE-2022-44797)
- `CVE-2024-38365` · OSV · CVSS 7.4 · применимость: неизвестна (unknown) — btcd did not correctly re-implement Bitcoin Core's "FindAndDelete()" functionality. Исправлено в 0.24.2-beta.rc1 (https://osv.dev/vulnerability/CVE-2024-38365)
- `CVE-2024-34478` · OSV · CVSS 5.5 · применимость: неизвестна (unknown) — btcd susceptible to consensus failures. Исправлено в 0.24.0 (https://osv.dev/vulnerability/CVE-2024-34478)

### github.com/consensys/gnark-crypto 0.14.0

Манифест: `geth-utils/l2geth/go.mod`. Совпадений по версии: 1.

- `GHSA-fj2x-735w-74vq` · OSV · CVSS 7.5 · применимость: неизвестна (unknown) — gnark-crypto allows unchecked memory allocation during vector deserialization. Исправлено в 0.18.1 (https://osv.dev/vulnerability/GHSA-fj2x-735w-74vq)

### github.com/gorilla/websocket 1.5.0

Манифест: `geth-utils/l2geth/go.mod`. Совпадений по версии: 1.

- `GHSA-w67g-5rqw-f597` · OSV · CVSS 5.5 · применимость: неизвестна (unknown) — Gorilla WebSocket Uses Cryptographically Weak PRNG for WebSocket Mask Key. Исправлено в 1.5.3 (https://osv.dev/vulnerability/GHSA-w67g-5rqw-f597)

### golang.org/x/sys 0.26.0

Манифест: `geth-utils/l2geth/go.mod`. Совпадений по версии: 1.

- `CVE-2026-39824` · OSV · применимость: неизвестна (unknown) — Invoking integer overflow in NewNTUnicodeString in golang.org/x/sys/windows. Исправлено в 0.44.0 (https://osv.dev/vulnerability/CVE-2026-39824)

### golang.org/x/text 0.19.0

Манифест: `geth-utils/l2geth/go.mod`. Совпадений по версии: 2.

- `CVE-2026-56851` · OSV · применимость: неизвестна (unknown) — Panic parsing crafted input in x/text/secure/precis in golang.org/x/text. Исправлено в 0.41.0 (https://osv.dev/vulnerability/CVE-2026-56851)
- `CVE-2026-56852` · OSV · применимость: неизвестна (unknown) — Infinite loop on invalid input in golang.org/x/text. Исправлено в 0.39.0 (https://osv.dev/vulnerability/CVE-2026-56852)

## Охват и свежесть

- Статус проверки: полный. Файлов просмотрено 450, исключено 4, тестовых пропущено 88.
- База: снимок CVE: 468268 записей; OSV, срез 2026-12-11: 8 экосистем, 293329 записей, 2026-12-08 (свежая).
- Учтено в оценке: 185 активов на поверхности source; TLS-эндпоинтов проверено 0.

## Паспорт прогона

- Сканер: pqreadiness 0.1.0; профиль: bounty.
- Проект: `/tmp/repos/zkevm-circuits`; версия: 18f5bc268ca1 (2025-04-18).
- Набор правил: rule pack 2026.12.1, хеш правил `96ee5b66a063bd9a3c49c805739c6c45ef74eac05d5a6817be8a1883c11cb215`.
- Конфигурация: хеш `3966824639e618e7e6b66ccb6603dc23b1010c2ab7f57525b899ea99557fd56b` (профиль, исключения, подавления, база данных).
- Свежесть данных: 2026-12-15.
- Что входит: исходники, конфигурации, манифесты зависимостей, TLS-проба живого эндпоинта, если она запускалась.
- Тестовые файлы по умолчанию пропускаются (`--include-tests` включает их обратно), поэтому баги реализации в тестах в баллы не входят.
- Вендорный код (`vendor/`, `third_party/`) виден в списке активов (0 шт.), но штраф за него не начисляется.
- Единица учёта — строка файла с одним алгоритмом; одинаковые (поверхность, файл, строка, алгоритм) считаются один раз.
- Повторы одного алгоритма в разных местах дают отдельные строки, а штраф за них затухает внутри одного компонента (папки), не по всему репозиторию.
- Количество активов между прогонами меняется вместе с набором файлов и этими правилами: сравнение по числу активов без учета коммита и профиля не показывает динамику риска.
- Достижимость: для C строится граф вызовов от внешнего ввода; для Go, Rust, Java/Kotlin/C#, JS/TS и Python — эвристика «вызов лежит в экспортируемой функции, и её параметры используются на строке вызова». Статус «неизвестна» значит, что доказать не удалось: это не доказательство недостижимости, и риск она не снижает.

## Область bounty-оценки

- В bounty score входят только баги реализации криптографии: неверный режим, фиксированный IV или nonce, отсутствие проверки точки или скаляра, непостоянное сравнение MAC, слабый RNG для ключа.
- Не входят: постквантовая готовность и миграционный план, устаревшие алгоритмы без ошибки реализации, уязвимости зависимостей из CVE/OSV (своя ось баллов), вендорный и сгенерированный код, тесты.
- Не входят языки и форматы, для которых у сканера нет правил: находка там не доказательство отсутствия проблемы.
- Отсутствие находки в bounty-отчёте не означает, что эксплуатируемых багов нет: достижимость кода из внешнего ввода не проверяется.


## Методика и ограничения

- Оценка считается детерминированно по правилам реестра алгоритмов, без участия языковой модели.
- Ось отчёта — баги реализации криптографии: непроверенная подгруппа точки, неканонический скаляр, сравнение секрета непостоянное по времени, доверенный вход батч-проверки. Устаревшие алгоритмы и постквантовая устойчивость в эту оценку не входят: это отдельная шкала другого продукта.
- Штраф за повторные находки одного алгоритма затухает (100%, 50%, 25%, дальше 10%), поэтому десять адресов с ECDH не стоят столько же, сколько десять разных дефектов.
- Источники: статический анализ кода, конфигураций и живая TLS-проба эндпоинтов.
- Не проверяются: ключевой материал, HSM, прошивки устройств, трафик внутри шифрованных каналов.
- Отсутствие находки не доказывает отсутствие проблемы: правила покрывают известные API и шаблоны.
- Код в каталогах vendor/ и third_party/ помечен как вендорный: он есть в инвентаре, но не снижает оценку — его чинят обновлением зависимости, а не правкой у себя.
