#!/usr/bin/env python3
"""Quick end-to-end smoke demo against a running API (stdlib only).

Dev account passwords are generated at first start and written to
$APP_DATA_DIR/dev_credentials.json (never committed). Run inside the api container:
    docker compose exec -T api python tools/smoke_demo.py http://127.0.0.1:8000
Or on the host with a credentials path:
    python tools/smoke_demo.py http://127.0.0.1:1804 --creds path/to/dev_credentials.json
"""
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_CREDS = Path(os.environ.get("DEV_CREDENTIALS_FILE",
                                    str(Path(os.environ.get("APP_DATA_DIR", str(ROOT / "data"))) / "dev_credentials.json")))


def call(base, method, path, body=None, token=None):
    headers = {"Accept": "application/json", "User-Agent": "clawhunt-1804-smoke"}
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(base + path, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


def main():
    args = sys.argv[1:]
    creds_path = DEFAULT_CREDS
    if "--creds" in args:
        idx = args.index("--creds")
        creds_path = Path(args[idx + 1])
        args = args[:idx] + args[idx + 2:]
    base = (args[0] if args else "http://127.0.0.1:1804").rstrip("/")
    if not creds_path.exists():
        raise SystemExit(
            f"credentials file not found: {creds_path}. Run inside the api container "
            "(APP_DATA_DIR=/data) or pass --creds; the server generates random dev passwords at first start."
        )
    accounts = json.loads(creds_path.read_text(encoding="utf-8"))["accounts"]
    passwords = {a["username"]: a["password"] for a in accounts}

    st, body = call(base, "GET", "/api/v1/health")
    assert st == 200, (st, body)
    print("PASS health", st)

    st, body = call(base, "POST", "/api/v1/auth/login",
                    {"username": "admin", "password": passwords["admin"]})
    assert st == 200, (st, body)
    admin = body["access_token"]
    print("PASS login admin role=", body["user"]["role"])

    st, body = call(base, "POST", "/api/v1/auth/login",
                    {"username": "rec_cd", "password": passwords["rec_cd"]})
    assert st == 200, (st, body)
    recruiter = body["access_token"]
    print("PASS login rec_cd city=", body["user"]["city"])

    phone = "13812345678"
    st, body = call(base, "POST", "/api/v1/vault/tokenize",
                    {"type": "phone", "value": phone, "city": "成都市", "station_id": "st-001"}, admin)
    assert st == 200, (st, body)
    token = body["token"]
    assert body["masked"] == "138****5678", body
    assert phone not in json.dumps(body, ensure_ascii=False)
    print("PASS tokenize masked=", body["masked"], "key_id=", body["key_id"])

    st, body = call(base, "POST", "/api/v1/vault/detokenize",
                    {"token": token, "reason": "回访候选人"}, recruiter)
    assert st == 403 and body["code"] == "approval_required", (st, body)
    print("PASS detokenize requires second-person approval")

    st, body = call(base, "POST", "/api/v1/approvals",
                    {"action": "detokenize", "target": token, "reason": "回访候选人"}, recruiter)
    assert st == 200, (st, body)
    approval_id = body["id"]
    st, body = call(base, "POST", f"/api/v1/approvals/{approval_id}/decision",
                    {"approve": True}, admin)
    assert st == 200 and body["status"] == "approved", (st, body)
    print("PASS second-person approval granted id=", approval_id)

    st, body = call(base, "POST", "/api/v1/vault/detokenize",
                    {"token": token, "reason": "回访候选人", "approval_id": approval_id}, recruiter)
    assert st == 200 and body["value"] == phone, (st, body)
    print("PASS detokenize with permission+reason+approval")

    st, body = call(base, "POST", "/api/v1/vault/detokenize",
                    {"token": token, "reason": ""}, recruiter)
    assert st == 400 and body["code"] == "reason_required", (st, body)
    print("PASS detokenize rejected without reason:", body["code"])

    st, body = call(base, "GET", "/api/v1/candidates", token=admin)
    assert st == 200, (st, body)
    print("PASS admin candidate list count=", len(body))

    st, body = call(base, "GET", "/api/v1/audit/verify", token=admin)
    assert st == 200 and body["ok"] is True, (st, body)
    print("PASS audit chain verify ok entries=", body["entries"])

    st, body = call(base, "POST", "/api/v1/vault/rotate", {}, admin)
    assert st == 200, (st, body)
    print("PASS rotate active_key_id=", body["active_key_id"])
    # admin requester must use a different approver (admin2)
    accounts2 = json.loads(creds_path.read_text(encoding="utf-8"))["accounts"]
    pw_map = {a["username"]: a["password"] for a in accounts2}
    st, body = call(base, "POST", "/api/v1/auth/login",
                    {"username": "admin2", "password": pw_map["admin2"]})
    assert st == 200, (st, body)
    admin2 = body["access_token"]
    st, body = call(base, "POST", "/api/v1/approvals",
                    {"action": "detokenize", "target": token, "reason": "轮换后解密旧数据"}, admin)
    assert st == 200, (st, body)
    ap2 = body["id"]
    st, body = call(base, "POST", f"/api/v1/approvals/{ap2}/decision", {"approve": True}, admin2)
    assert st == 200, (st, body)
    st, body = call(base, "POST", "/api/v1/vault/detokenize",
                    {"token": token, "reason": "轮换后解密旧数据", "approval_id": ap2}, admin)
    assert st == 200 and body["value"] == phone, (st, body)
    print("PASS old token decrypts after key rotation")

    print("RESULT: PASS (smoke demo)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
