# Benchmark report

- Dataset: golden-corpus-and-llm-replay-v1
- Methodology: Expected static findings are the committed labels in tests/corpus/golden/expected.json (regenerated only with a rule-pack version bump). The clean fixture tests/fixtures/llm_eval/project/safe.py must produce no findings. Each static case is one expected finding or one target false-positive check; time_s is the measured wall time of scan_path on that case's file on the recording host. The LLM block is the deterministic replay run of tests/fixtures/llm_eval/cases.json (recorded replies): it measures the validation and scoring path, not live model quality or network latency.
- Corpus version: golden-corpus-2026-12-19
- Rule pack version: pqreadiness-1

Cases: 13

## Detection quality

| Metric | Value |
| --- | --- |
| precision | 1 |
| recall | 1 |
| f1 | 1 |
| coverage | 0.6923 |
| verification_rate | 1 |
| avg_time_s | 0.005 |

| TP | FP | FN | TN |
| --- | --- | --- | --- |
| 9 | 0 | 0 | 4 |

## By detector

| Detector | Precision | Recall | Avg time (s) |
| --- | --- | --- | --- |
| aes | 1 | 1 | 0.0071 |
| des | 1 | 1 | 0.002 |
| ecb-mode | 1 | 1 | 0.0071 |
| llm | 1 | 1 | n/a |
| md5 | 1 | 1 | 0.0017 |
| static | n/a | n/a | 0.008 |

## LLM metrics

| Metric | Value |
| --- | --- |
| valid_hypothesis_rate | 0.6667 |
| evidence_accuracy | 1 |
| unsupported_claim_rate | 0.3333 |
| verification_success_rate | 1 |
| avg_tokens | 3513 |
| cost_per_repo | 0 |
| avg_time_s | 0 |
| avg_latency_ms | 0 |
| precision | 1 |
| recall | 1 |
| replay | True |
| status | ok |
