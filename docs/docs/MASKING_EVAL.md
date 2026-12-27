# Masking SDK evaluation report

- Sample set: `data/masking_samples_200.json` (328 samples, synthetic only)
- Recall = detected labeled entities / total labeled entities per type
- False discovery rate (FDR) = unlabeled detections / all detections
- False positive sample rate = negative samples with any detection / negative samples

| Type | Labeled | Detected correctly | Recall | Target |
|---|---:|---:|---:|---:|
| phone | 94 | 94 | 1.0000 | 1.0 |
| id_card | 55 | 55 | 1.0000 | 1.0 |
| name | 115 | 115 | 1.0000 | 0.95 |
| address | 72 | 72 | 1.0000 | 0.95 |
| bank_card | 56 | 56 | 1.0000 | n/a |

- Total detections: 392
- False positives (unlabeled detections): 0
- False discovery rate: 0.0000
- Negative samples: 56 (with any detection: 0)
- False positive sample rate: 0.0000
- Targets passed: **True**
