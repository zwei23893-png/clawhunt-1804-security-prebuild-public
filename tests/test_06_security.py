import base64
import json
import unittest

from sqlalchemy import text

from helpers import create_candidate, login, make_client


class SecuritySelfTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = make_client()
        cls.client.__enter__()
        cls.admin = login(cls.client, "admin")
        cls.auditor = login(cls.client, "auditor")

    @classmethod
    def tearDownClass(cls):
        cls.client.__exit__(None, None, None)

    def test_sql_injection_payloads_do_not_crash_or_bypass(self):
        resp = self.client.post("/api/v1/auth/login", json={"username": "' OR 1=1 --", "password": "x"})
        self.assertEqual(resp.status_code, 401)
        self.assertEqual(resp.json()["code"], "invalid_credentials")

        resp = self.client.post("/api/v1/vault/tokenize", headers=self.admin,
                                json={"type": "phone", "value": "13866667777", "city": "成都市", "station_id": "st-001"})
        self.assertEqual(resp.status_code, 200)
        payload = "'; DROP TABLE vault_tokens; --"
        resp = self.client.post("/api/v1/vault/detokenize", headers=self.admin,
                                json={"token": payload, "reason": "x' OR '1'='1"})
        self.assertEqual(resp.status_code, 404)
        self.assertEqual(resp.json()["code"], "token_not_found")
        # table still intact and service healthy
        self.assertEqual(self.client.get("/api/v1/health").status_code, 200)
        resp = self.client.post("/api/v1/vault/tokenize", headers=self.admin,
                                json={"type": "phone", "value": "13866668888", "city": "成都市", "station_id": "st-001"})
        self.assertEqual(resp.status_code, 200)

    def test_alg_none_and_tampered_jwt_rejected(self):
        header = base64.urlsafe_b64encode(json.dumps({"alg": "none", "typ": "JWT"}).encode()).decode().rstrip("=")
        payload = base64.urlsafe_b64encode(json.dumps(
            {"sub": "admin", "role": "admin", "city": "成都市", "stations": ["st-001", "st-002"]}
        ).encode()).decode().rstrip("=")
        token = f"{header}.{payload}."
        resp = self.client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"})
        self.assertEqual(resp.status_code, 401)
        self.assertEqual(resp.json()["code"], "invalid_token")

        # flip one character in a valid token's signature
        valid = self.admin["Authorization"].split(" ", 1)[1]
        tampered = valid[:-2] + ("aa" if not valid.endswith("aa") else "bb")
        resp = self.client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {tampered}"})
        self.assertEqual(resp.status_code, 401)

    def test_missing_auth_detokenize_is_audited(self):
        resp = self.client.post("/api/v1/vault/detokenize", json={"token": "tok_x", "reason": "x"})
        self.assertEqual(resp.status_code, 401)
        entries = self.client.get("/api/v1/audit/entries?limit=500&order=desc", headers=self.auditor).json()
        self.assertTrue(any(e["action"] == "vault.detokenize" and e["outcome"] == "denied"
                            and e["actor"] == "anonymous" and e["detail"].get("denial") == "missing_auth"
                            for e in entries))

    def test_no_plaintext_in_tables_after_operations(self):
        from app.db import SessionLocal

        phone = "13899990001"
        name = "孙七"
        area = "成都市高新区天府三街218号"
        cand = create_candidate(self.client, self.admin, "成都市", "st-001",
                                name=name, phone=phone, area=area)
        cid = cand["candidate_id"]
        resp = self.client.post("/api/v1/raw-messages", headers=self.admin,
                                json={"candidate_id": cid, "text": f"我叫{name}，电话{phone}，地址{area}"})
        self.assertEqual(resp.status_code, 200, resp.text)
        self.assertNotIn(phone, resp.json()["text_masked"])
        self.assertNotIn(name, resp.json()["text_masked"])
        self.assertIn("[phone_1]", resp.json()["text_masked"])
        rr = self.client.post("/api/v1/rights/requests", headers=self.admin,
                              json={"candidate_id": cid, "request_type": "copy",
                                    "detail": f"联系{name}，电话{phone}"})
        self.assertEqual(rr.status_code, 200, rr.text)
        self.assertNotIn(phone, rr.json()["detail"])
        ar = self.client.post("/api/v1/approvals", headers=self.admin,
                              json={"action": "copy", "target": cid, "reason": f"核查{name} {phone}"})
        self.assertEqual(ar.status_code, 200, ar.text)

        db = SessionLocal()
        try:
            tables = ["candidates", "vault_tokens", "raw_messages", "audit_log", "consents",
                      "rights_requests", "approval_requests"]
            blob_parts = []
            for table in tables:
                rows = db.execute(text(f"SELECT * FROM {table}")).fetchall()
                blob_parts.append("\n".join(str(tuple(r)) for r in rows))
            blob = "\n".join(blob_parts)
        finally:
            db.close()
        for plain in (phone, name, area):
            self.assertNotIn(plain, blob, f"plaintext {plain!r} found in database tables")

    def test_openapi_contract_paths_present(self):
        resp = self.client.get("/openapi.json")
        self.assertEqual(resp.status_code, 200)
        spec = resp.json()
        paths = spec.get("paths", {})
        for required in (
            "/api/v1/vault/tokenize", "/api/v1/vault/detokenize", "/api/v1/vault/rotate",
            "/api/v1/consent", "/api/v1/consent/withdraw", "/api/v1/candidates",
            "/api/v1/candidates/{candidate_id}/copy", "/api/v1/approvals",
            "/api/v1/approvals/{approval_id}/decision", "/api/v1/audit/verify",
        ):
            self.assertIn(required, paths)


if __name__ == "__main__":
    unittest.main()
