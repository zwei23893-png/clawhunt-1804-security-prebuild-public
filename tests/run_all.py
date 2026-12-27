#!/usr/bin/env python3
"""Single-command test entry for the 1804 security prebuild.

Local (no Docker): requires Python deps from api/requirements.txt; uses a
throw-away SQLite database under data/_test_tmp/ when DATABASE_URL is unset.
Docker Compose: `docker compose exec api python tests/run_all.py` runs against
the container's PostgreSQL 16 DATABASE_URL.
"""
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main():
    env = os.environ.copy()
    api_dir = ROOT / "api"
    env["PYTHONPATH"] = str(api_dir) + os.pathsep + env.get("PYTHONPATH", "")
    if not env.get("DATABASE_URL"):
        tmp = ROOT / "data" / "_test_tmp"
        if tmp.exists():
            shutil.rmtree(tmp)
        tmp.mkdir(parents=True, exist_ok=True)
        env["APP_DATA_DIR"] = str(tmp)
        env["KMS_KEY_FILE"] = str(tmp / "kms_keys.json")
        env["DATABASE_URL"] = f"sqlite:///{tmp / 'test_vault.db'}"
        env["SEED_DEMO"] = "0"

    print("=== masking evaluation ===")
    for script in ("eval_masking.py", "eval_adversarial.py"):
        rc = subprocess.run([sys.executable, str(ROOT / "tools" / script)], cwd=ROOT, env=env).returncode
        if rc:
            return rc

    print("\n=== unit tests ===")
    rc = subprocess.run(
        [sys.executable, "-m", "unittest", "discover", "-s", str(ROOT / "tests"), "-p", "test_*.py", "-v"],
        cwd=ROOT, env=env,
    ).returncode
    if rc:
        return rc

    print("\nRESULT: PASS (masking evaluation targets + all unit tests green)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
