#!/usr/bin/env python3
"""Evaluate synthetic adversarial fixtures using only the standard library."""
import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "api"))

from app.masking import detect_entities, evaluate_samples  # noqa: E402

SAMPLES = ROOT / "data" / "masking_adversarial_samples.json"
DOCS = ROOT / "docs"


def pairs(entities):
    return Counter((e["type"], e["value"]) for e in entities)


def evaluate_adversarial(samples):
    report = evaluate_samples(samples)
    # The SDK recall gate alone does not check extras, duplicates or card misses.
    mismatches = [
        s["id"] for s in samples
        if pairs(s["entities"]) != pairs(detect_entities(s["text"]))
    ]
    report["mismatch_sample_ids"] = mismatches
    report["passed"] = (
        report["passed"]
        and len(samples) >= 80
        and report["negative_samples"] >= 20
        and all(report["totals"].values())
        and report["false_discovery_rate"] <= 0.05
        and report["false_positive_sample_rate"] <= 0.05
        and not mismatches
    )
    return report


def main():
    samples = json.loads(SAMPLES.read_text(encoding="utf-8"))
    report = evaluate_adversarial(samples)
    status = "PASS" if report["passed"] else "FAIL"
    summary = (f"{len(samples)} samples, {sum(report['totals'].values())} labeled entities, "
               f"{report['total_detections']} detections")
    print(summary)
    lines = [
        "# Adversarial masking evaluation", "",
        "Self-authored synthetic fixtures only. These results do not estimate production accuracy.",
        "", "Run `python -B tools/eval_adversarial.py` on "
        "`data/masking_adversarial_samples.json`.", "", summary, "",
        "| Type | Labeled | Hits | Recall |",
        "|---|---:|---:|---:|",
    ]
    for kind, total in report["totals"].items():
        hits = report["hits"][kind]
        recall = report["recall"][kind]
        print(f"{kind:10s} recall={recall:.4f} ({hits}/{total})")
        lines.append(f"| {kind} | {total} | {hits} | {recall:.4f} |")
    metrics = [
        f"FDR (unlabeled / detected) = {report['false_discovery_rate']:.4f} "
        f"({report['false_positives']}/{report['total_detections']})",
        f"Negative samples with detections = {report['false_positive_sample_rate']:.4f} "
        f"({report['negative_samples_with_detections']}/{report['negative_samples']})",
        f"Samples with mismatched entities = {len(report['mismatch_sample_ids'])}",
    ]
    lines.append("")
    for metric in metrics:
        print(metric)
        lines.append("- " + metric)
    if report["mismatch_sample_ids"]:
        print("Mismatch IDs:", report["mismatch_sample_ids"])
        lines.append(f"- Mismatch IDs: {report['mismatch_sample_ids']}")
    lines += [
        "", "The gate requires at least 80 samples, 20 negatives and all five types. "
        "Phone and ID recall must reach 100%, name and address recall at least 95%, "
        "and both error rates at most 5%. Each sample must also match all labeled "
        "(type, value) pairs exactly, including multiplicity.", "",
        f"**RESULT: {status}**", "",
    ]
    DOCS.mkdir(parents=True, exist_ok=True)
    (DOCS / "MASKING_ADVERSARIAL_EVAL.md").write_bytes("\n".join(lines).encode("utf-8"))
    (DOCS / "masking_adversarial_eval.json").write_bytes(
        (json.dumps(report, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    )
    print("RESULT:", status)
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
