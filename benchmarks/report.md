# Benchmark report

- Dataset: golden-corpus-and-llm-replay-v1
- Methodology: Expected static findings are the committed labels in tests/corpus/golden/expected.json (regenerated only with a rule-pack version bump). The clean fixture tests/fixtures/llm_eval/project/safe.py must produce no findings. Each static case is one expected finding or one target false-positive check, tagged with its language and library for the TP/FP matrix; time_s is the measured wall time of scan_path on that case's file on the recording host. The LLM block is the deterministic replay run of tests/fixtures/llm_eval/cases.json (recorded replies): it measures the validation and scoring path, not live model quality or network latency.
- Dataset version: pqreadiness-2
- Corpus version: golden-corpus-2026-12-19
- Rule pack version: 2026.12.1

Static detector cases: 9

## Static detector metrics

| Metric | Value |
| --- | --- |
| precision | 1 |
| recall | 1 |
| f1 | 1 |
| coverage | 0.7778 |
| verification_rate | n/a |
| avg_time_s | 0.0037 |

| TP | FP | FN | TN |
| --- | --- | --- | --- |
| 7 | 0 | 0 | 2 |

## By detector

| Detector | Precision | Recall | Avg time (s) |
| --- | --- | --- | --- |
| aes | 1 | 1 | 0.0053 |
| des | 1 | 1 | 0.0014 |
| ecb-mode | 1 | 1 | 0.0053 |
| md5 | 1 | 1 | 0.0011 |
| static | n/a | n/a | 0.0063 |

## TP/FP matrix by language and library

| Language | Library | TP | FP | FN | TN | Precision | Recall |
| --- | --- | --- | --- | --- | --- | --- | --- |
| c | OpenSSL | 3 | 0 | 0 | 0 | 1 | 1 |
| java | JCA | 3 | 0 | 0 | 0 | 1 | 1 |
| python | hashlib | 1 | 0 | 0 | 1 | 1 | 1 |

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
