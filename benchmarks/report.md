# Benchmark report

- Dataset: golden-corpus-and-llm-replay-v1
- Methodology: Expected static findings are the committed labels in tests/corpus/golden/expected.json and tests/corpus/benchmark-expected.json (regenerated only with a rule-pack version bump). The clean fixture tests/fixtures/llm_eval/project/safe.py and every safe file in tests/corpus/benchmark must produce no findings. Each static case is one expected finding, one unexpected finding (FP), or one clean file (TN), tagged with its language and library for the TP/FP matrix; time_s is the measured wall time of scan_path on that case's file on the recording host. Unsupported language/library pairs (supported=false in the target files map) are excluded from TP/FP/FN/TN and listed as detector coverage gaps, never counted as true negatives. The LLM block is the deterministic replay run of tests/fixtures/llm_eval/cases.json (recorded replies): it measures the validation and scoring path, not live model quality or network latency.
- Dataset version: pqreadiness-3
- Corpus version: golden-corpus-and-cross-ecosystem-2026-12-21
- Rule pack version: 2026.12.1
- Limitations: Synthetic per-library fixtures only: the benchmark measures agreement with committed labels on small hand-written files, not recall on real-world code. Safe files currently pass only when the scanner emits no crypto asset at all, so inventory-level info findings on a safe fixture would count as FP; unsupported pairs are excluded from metrics and reported as coverage gaps.
- Excluded unsupported cases: 1

Static detector cases: 40

## Static detector metrics

| Metric | Value |
| --- | --- |
| precision | 1 |
| recall | 1 |
| f1 | 1 |
| coverage | 0.6923 |
| verification_rate | n/a |
| avg_time_s | 0.0025 |

| TP | FP | FN | TN |
| --- | --- | --- | --- |
| 27 | 0 | 0 | 12 |

## By detector

| Detector | Precision | Recall | Avg time (s) |
| --- | --- | --- | --- |
| aes | 1 | 1 | 0.0053 |
| des | 1 | 1 | 0.0026 |
| ecb-mode | 1 | 1 | 0.0039 |
| md5 | 1 | 1 | 0.002 |
| rsa | 1 | 1 | 0.0024 |
| sha1 | 1 | 1 | 0.0008 |
| static | n/a | n/a | 0.0019 |

## TP/FP matrix by language and library

| Language | Library | Cases | TP | FP | FN | TN | Precision | Recall |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| c | OpenSSL | 7 | 6 | 0 | 0 | 1 | 1 | 1 |
| c++ | OpenSSL | 2 | 1 | 0 | 0 | 1 | 1 | 1 |
| c++ | mbedTLS | 3 | 2 | 0 | 0 | 1 | 1 | 1 |
| go | crypto | 3 | 2 | 0 | 0 | 1 | 1 | 1 |
| java | JCA | 7 | 6 | 0 | 0 | 1 | 1 | 1 |
| javascript | node | 2 | 1 | 0 | 0 | 1 | 1 | 1 |
| python | cryptography | 1 | 0 | 0 | 0 | 1 | n/a | n/a |
| python | hashlib | 4 | 2 | 0 | 0 | 2 | 1 | 1 |
| python | pycryptodome | 3 | 2 | 0 | 0 | 1 | 1 | 1 |
| rust | RustCrypto | 5 | 4 | 0 | 0 | 1 | 1 | 1 |
| typescript | node | 2 | 1 | 0 | 0 | 1 | 1 | 1 |

## Detector coverage gaps (excluded from metrics)

| File | Language | Library | Expected | Reason |
| --- | --- | --- | --- | --- |
| python/cryptography_weak.py | python | cryptography | weak finding | python_ast does not map cryptography.hazmat hashes.MD5/SHA1 and valid Python never reaches the regex fallback; excluded from metrics as a detector coverage gap |

## LLM metrics (4 cases, not combined with static detector counts)

| Metric | Value |
| --- | --- |
| accuracy | 1 |
| precision | 1 |
| recall | 1 |
| f1 | 1 |
| valid_hypothesis_rate | 0.6667 |
| evidence_accuracy | 1 |
| unsupported_claim_rate | 0.3333 |
| avg_tokens | 878.25 |
| cost_per_case | 0 |
| avg_time_s | 0 |
| avg_latency_ms | 0 |
| replay | True |
| status | ok |

| TP | FP | FN |
| --- | --- | --- |
| 2 | 0 | 0 |
