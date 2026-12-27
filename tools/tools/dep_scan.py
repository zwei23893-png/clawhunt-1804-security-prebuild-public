#!/usr/bin/env python3
"""Dependency inventory + OSV vulnerability lookup (no extra packages needed).

Writes docs/DEPENDENCY_SCAN.json and docs/DEPENDENCY_SCAN.md.
"""
import json
import sys
import time
import urllib.request
from datetime import datetime, timezone
from importlib import metadata
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT_JSON = ROOT / "docs" / "DEPENDENCY_SCAN.json"
OUT_MD = ROOT / "docs" / "DEPENDENCY_SCAN.md"
OSV_URL = "https://api.osv.dev/v1/query"
EXCLUDED = {"pip", "setuptools", "wheel"}  # packaging tooling, not application dependencies


def get_distributions():
    rows = []
    for dist in sorted(metadata.distributions(), key=lambda d: (d.metadata.get("Name") or "").lower()):
        name = dist.metadata.get("Name")
        if not name or name.lower() in EXCLUDED:
            continue
        version = dist.version
        license_expr = dist.metadata.get("License-Expression") or dist.metadata.get("License") or ""
        classifiers = [c for c in (dist.metadata.get_all("Classifier") or []) if c.startswith("License ::")]
        rows.append({"name": name, "version": version, "license": license_expr, "classifiers": classifiers})
    return rows


def query_osv(name: str, version: str):
    body = json.dumps({"package": {"name": name, "ecosystem": "PyPI"}, "version": version}).encode("utf-8")
    last_exc = None
    for attempt in range(4):
        try:
            req = urllib.request.Request(OSV_URL, data=body, headers={"Content-Type": "application/json", "User-Agent": "Mozilla/5.0"})
            with urllib.request.urlopen(req, timeout=20) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            last_exc = None
            break
        except Exception as exc:
            last_exc = exc
            time.sleep(1.5 * (attempt + 1))
    if last_exc is not None:
        raise last_exc
    vulns = data.get("vulns") or []
    return [
        {
            "id": v.get("id"),
            "summary": v.get("summary"),
            "severity": [s.get("type") + ":" + str(s.get("score")) for s in v.get("severity", [])],
            "aliases": v.get("aliases", []),
        }
        for v in vulns
    ]


def main():
    dists = get_distributions()
    findings = []
    failed = []
    for dist in dists:
        try:
            vulns = query_osv(dist["name"], dist["version"])
        except Exception as exc:  # network hiccup
            vulns = []
            failed.append({"name": dist["name"], "version": dist["version"], "error": str(exc)})
        dist["vulnerabilities"] = vulns
        for v in vulns:
            findings.append({"package": dist["name"], "version": dist["version"], **v})

    report = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "source": "PyPI installed distributions in the API container; vulnerability lookup via https://api.osv.dev/v1/query",
        "python": sys.version,
        "distributions": dists,
        "vulnerability_count": len(findings),
        "vulnerabilities": findings,
        "query_failures": failed,
    }
    OUT_JSON.write_text(json.dumps(report, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")

    lines = [
        "# Dependency scan report (prebuild)",
        "",
        f"- Generated (UTC): {report['generated_at_utc']}",
        f"- Python: {sys.version.split()[0]}",
        "- Inventory: installed distributions in the API container (see `docs/DEPENDENCY_SCAN.json`)",
        "- Vulnerability lookup: OSV API (`https://api.osv.dev/v1/query`, PyPI ecosystem)",
        f"- Packages scanned: {len(dists)}",
        f"- Excluded packaging tooling (not application deps): {', '.join(sorted(EXCLUDED))}",
        f"- Known vulnerabilities found: **{len(findings)}**",
        f"- OSV query failures: {len(failed)}",
        "",
        "## Direct dependencies and licenses",
        "",
        "| Package | Version | License (metadata) | OSV findings |",
        "|---|---:|---|---:|",
    ]
    direct = {"fastapi", "uvicorn", "pydantic", "sqlalchemy", "pg8000", "cryptography", "pyjwt", "httpx"}
    by_name = {d["name"].lower().replace("_", "-"): d for d in dists}
    for name in sorted(direct):
        d = by_name.get(name)
        if d:
            lic = (d["license"] or "; ".join(d["classifiers"]) or "see metadata").replace("|", "/")[:80]
            lines.append(f"| {d['name']} | {d['version']} | {lic} | {len(d['vulnerabilities'])} |")
    lines += ["", "## Full inventory", "", "| Package | Version | License | OSV findings |", "|---|---:|---|---:|"]
    for d in dists:
        lic = (d["license"] or "; ".join(d["classifiers"]) or "see metadata").replace("|", "/")[:60]
        lines.append(f"| {d['name']} | {d['version']} | {lic} | {len(d['vulnerabilities'])} |")
    if findings:
        lines += ["", "## Vulnerabilities", ""]
        for f in findings:
            lines.append(f"- **{f['package']} {f['version']}**: {f['id']} — {f.get('summary')}")
    if failed:
        lines += ["", "## Query failures (network)", ""]
        for f in failed:
            lines.append(f"- {f['name']} {f['version']}: {f['error']}")
    lines += [
        "",
        "Notes: the OSV lookup requires outbound network access; if a query failed it is listed above and should be re-run.",
        "License metadata comes from installed package metadata; transitive `typing_extensions` is PSF-2.0 and is disclosed in README.",
    ]
    OUT_MD.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"packages={len(dists)} vulnerabilities={len(findings)} failures={len(failed)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
