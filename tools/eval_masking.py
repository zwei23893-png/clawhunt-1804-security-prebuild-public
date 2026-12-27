#!/usr/bin/env python3
"""Evaluate the masking SDK against data/masking_samples_200.json."""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "api"))

from app.masking import evaluate_samples  # noqa: E402

SAMPLES = ROOT / "data" / "masking_samples_200.json"
OUT_JSON = ROOT / "docs" / "masking_eval.json"
OUT_MD = ROOT / "docs" / "MASKING_EVAL.md"


def main():
    samples = json.loads(SAMPLES.read_text(encoding="utf-8"))
    report = evaluate_samples(samples)
    OUT_JSON.parent.mkdir(parents=True, exist_ok=True)
    OUT_JSON.write_text(json.dumps(report, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    lines = [
        "# Masking SDK evaluation report",
        "",
        f"- Sample set: `data/masking_samples_200.json` ({report['samples']} samples, synthetic only)",
        "- Recall = detected labeled entities / total labeled entities per type",
        "- False discovery rate (FDR) = unlabeled detections / all detections",
        "- False positive sample rate = negative samples with any detection / negative samples",
        "",
        "| Type | Labeled | Detected correctly | Recall | Target |",
        "|---|---:|---:|---:|---:|",
    ]
    for kind in ("phone", "id_card", "name", "address", "bank_card"):
        target = report["targets"].get(kind, "n/a")
        lines.append(
            f"| {kind} | {report['totals'][kind]} | {report['hits'][kind]} | "
            f"{report['recall'][kind]:.4f} | {target} |"
        )
    lines += [
        "",
        f"- Total detections: {report['total_detections']}",
        f"- False positives (unlabeled detections): {report['false_positives']}",
        f"- False discovery rate: {report['false_discovery_rate']:.4f}",
        f"- Negative samples: {report['negative_samples']} (with any detection: {report['negative_samples_with_detections']})",
        f"- False positive sample rate: {report['false_positive_sample_rate']:.4f}",
        f"- Targets passed: **{report['passed']}**",
    ]
    if report["false_positive_examples"]:
        lines += ["", "## False positive examples", ""]
        for ex in report["false_positive_examples"]:
            lines.append(f"- sample {ex['sample_id']}: {ex['entity']['type']} = {ex['entity']['value']}")
    OUT_MD.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("samples:", report["samples"])
    for kind in ("phone", "id_card", "bank_card", "name", "address"):
        print(f"{kind:10s} recall={report['recall'][kind]:.4f} ({report['hits'][kind]}/{report['totals'][kind]})")
    print("false_discovery_rate:", report["false_discovery_rate"],
          "false_positive_sample_rate:", report["false_positive_sample_rate"],
          f"({report['negative_samples_with_detections']}/{report['negative_samples']} negative samples)",
          "unlabeled_detections:", report["false_positives"])
    for ex in report["false_positive_examples"][:15]:
        print("  FP sample", ex["sample_id"], ex["entity"])
    # show misses for tuning
    if not report["passed"]:
        from app.masking import mask_text
        for s in samples:
            expected = {(e["type"], e["value"]) for e in s["entities"]}
            got = {(e["type"], e["value"]) for e in mask_text(s["text"])["entities"]}
            missing = expected - got
            if missing:
                print("MISS sample", s["id"], missing, "|", s["text"])
    print("RESULT:", "PASS" if report["passed"] else "FAIL")
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
