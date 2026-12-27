#!/usr/bin/env python3
"""Standalone audit-chain verification CLI (acceptance item 4).

Usage inside the api container:
    docker compose exec -T api python tools/verify_audit.py
Exit code 0 when the chain plus head anchor verify; 1 otherwise. Prints JSON result.
"""
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "api"))
if not os.environ.get("DATABASE_URL"):
    os.environ["DATABASE_URL"] = f"sqlite:///{ROOT / 'data' / 'vault_dev.db'}"

from app.audit import verify_audit_chain  # noqa: E402
from app.db import SessionLocal, init_models  # noqa: E402


def main():
    init_models()
    db = SessionLocal()
    try:
        result = verify_audit_chain(db)
    finally:
        db.close()
    print(json.dumps(result, ensure_ascii=False))
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
