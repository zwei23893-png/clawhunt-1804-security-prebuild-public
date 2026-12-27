"""Test helpers. Uses only the Python standard library for HTTP calls (no httpx/certifi).

Dev account passwords are generated randomly at first server start and written to
APP_DATA_DIR/dev_credentials.json (outside git); tests read that file at login time.
"""
import json
import os
import socket
import threading
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[1]
APP_DATA_DIR = Path(os.environ.get("APP_DATA_DIR", str(ROOT / "data")))
CREDENTIALS_FILE = Path(os.environ.get("DEV_CREDENTIALS_FILE", str(APP_DATA_DIR / "dev_credentials.json")))


def load_passwords():
    data = json.loads(CREDENTIALS_FILE.read_text(encoding="utf-8"))
    return {a["username"]: a["password"] for a in data["accounts"]}


class Response:
    def __init__(self, status_code, body_bytes):
        self.status_code = status_code
        self._body = body_bytes
        self.text = body_bytes.decode("utf-8", "replace")

    def json(self):
        return json.loads(self.text)


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class LocalClient:
    """Starts the FastAPI app with uvicorn in a background thread and talks stdlib HTTP."""

    def __init__(self):
        import uvicorn
        from app.main import app

        self.port = _free_port()
        self.base = f"http://127.0.0.1:{self.port}"
        config = uvicorn.Config(app, host="127.0.0.1", port=self.port, log_level="warning")
        self.server = uvicorn.Server(config)
        self.thread = threading.Thread(target=self.server.run, daemon=True)
        self.thread.start()
        deadline = time.time() + 15
        while time.time() < deadline:
            try:
                with urllib.request.urlopen(self.base + "/api/v1/health", timeout=1) as resp:
                    if resp.status == 200:
                        return
            except Exception:
                time.sleep(0.1)
        raise RuntimeError("test server did not start in time")

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.server.should_exit = True
        self.thread.join(timeout=5)
        return False

    def request(self, method, path, json_body=None, headers=None):
        data = None
        hdrs = {"Accept": "application/json"}
        if headers:
            hdrs.update(headers)
        if json_body is not None:
            data = json.dumps(json_body).encode("utf-8")
            hdrs["Content-Type"] = "application/json"
        req = urllib.request.Request(self.base + path, data=data, method=method, headers=hdrs)
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                return Response(resp.status, resp.read())
        except urllib.error.HTTPError as exc:
            return Response(exc.code, exc.read())

    def get(self, path, headers=None):
        return self.request("GET", path, headers=headers)

    def post(self, path, json=None, headers=None):
        return self.request("POST", path, json_body=json, headers=headers)

    def patch(self, path, json=None, headers=None):
        return self.request("PATCH", path, json_body=json, headers=headers)


def make_client():
    return LocalClient()


def login(client, username):
    password = load_passwords()[username]
    resp = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, f"login failed for {username}: {resp.status_code} {resp.text}"
    return {"Authorization": "Bearer " + resp.json()["access_token"]}


def uid(prefix):
    return f"{prefix}-{uuid.uuid4().hex[:12]}"


def request_approval(client, headers, action, target, reason="合规核验"):
    resp = client.post("/api/v1/approvals", headers=headers,
                       json={"action": action, "target": target, "reason": reason})
    assert resp.status_code == 200, f"approval request failed: {resp.status_code} {resp.text}"
    return resp.json()


def approve(client, requester_headers, approval_id, approve_flag=True):
    requester = client.get("/api/v1/auth/me", headers=requester_headers).json()
    approver = "admin2" if requester["username"] == "admin" else "admin"
    approver_headers = login(client, approver)
    resp = client.post(f"/api/v1/approvals/{approval_id}/decision", headers=approver_headers,
                       json={"approve": approve_flag})
    assert resp.status_code == 200, f"approval decision failed: {resp.status_code} {resp.text}"
    return resp.json()


def approved_detokenize(client, headers, token, reason="合规核验"):
    ap = request_approval(client, headers, "detokenize", token, reason)
    approve(client, headers, ap["id"])
    return client.post("/api/v1/vault/detokenize", headers=headers,
                       json={"token": token, "reason": reason, "approval_id": ap["id"]})


def approved_copy(client, headers, candidate_id, reason="提供信息副本"):
    ap = request_approval(client, headers, "copy", candidate_id, reason)
    approve(client, headers, ap["id"])
    return client.get(
        f"/api/v1/candidates/{candidate_id}/copy?reason={quote(reason)}&approval_id={ap['id']}",
        headers=headers,
    )


def create_candidate(client, headers, city, station_id, name="张三", phone="13800000000",
                     area="成都市高新区天府三街218号", **extra):
    payload = {
        "candidate_id": uid("cand"),
        "name": name,
        "phone": phone,
        "area": area,
        "city": city,
        "station_id": station_id,
        "consent_version": "v1",
        "source_channel": "test",
    }
    payload.update(extra)
    resp = client.post("/api/v1/candidates", json=payload, headers=headers)
    assert resp.status_code == 200, f"create candidate failed: {resp.status_code} {resp.text}"
    return resp.json()
