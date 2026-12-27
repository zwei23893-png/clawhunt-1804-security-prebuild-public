# Adversarial masking evaluation

Self-authored synthetic fixtures only. These results do not estimate production accuracy.

Run `python -B tools/eval_adversarial.py` on `data/masking_adversarial_samples.json`.

172 samples, 161 labeled entities, 161 detections

| Type | Labeled | Hits | Recall |
|---|---:|---:|---:|
| phone | 57 | 57 | 1.0000 |
| id_card | 10 | 10 | 1.0000 |
| bank_card | 10 | 10 | 1.0000 |
| address | 45 | 45 | 1.0000 |
| name | 39 | 39 | 1.0000 |

- FDR (unlabeled / detected) = 0.0000 (0/161)
- Negative samples with detections = 0.0000 (0/58)
- Samples with mismatched entities = 0

The gate requires at least 80 samples, 20 negatives and all five types. Phone and ID recall must reach 100%, name and address recall at least 95%, and both error rates at most 5%. Each sample must also match all labeled (type, value) pairs exactly, including multiplicity.

**RESULT: PASS**
