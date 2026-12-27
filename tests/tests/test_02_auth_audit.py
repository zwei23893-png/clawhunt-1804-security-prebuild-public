import json
import unittest
from datetime import datetime, timedelta, timezone

import jwt
from sqlalchemy import text

from helpers import approved_detokenize, login, make_client


class AuthAuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = make_client()
        cls.client.__enter__()
        cls.admin = login(cls.client, "admin")
        cls.rec = login(cls.client, "rec_cd")
        cls.auditor = login(cls.client, "auditor")

    @classmethod
    def tearDownClass(cls):
        cls.client.__exit__(None, None, None)

    def _tokenize(self, value="13800007777", kind="phone", city="成都市", station="st-001"):
        resp = self.client.post("/api/v1/vault/tokenize", headers=self.admin,
                                json={"type": kind, "value": value, "city": city, "station_id": station})
        self.assertEqual(resp.status_code, 200, resp.text)
        return resp.json()

    def _audit_entries(self):
        resp = self.client.get("/api/v1/audit/entries?limit=500&order=desc", headers=self.auditor)
        self.assertEqual(resp.status_code, 200)
        return resp.json()

    def test_login_errors_and_missing_bearer(self):
        bad = self.client.post("/api/v1/auth/login", json={"username": "admin", "password": "wrong"})
        self.assertEqual(bad.status_code, 401)
        self.assertEqual(set(bad.json().keys()), {"code", "message"})
        self.assertEqual(bad.json()["code"], "invalid_credentials")

        no_auth = self.client.get("/api/v1/auth/me")
        self.assertEqual(no_auth.status_code, 401)
        self.assertEqual(no_auth.json()["code"], "unauthorized")

        bad_token = self.client.get("/api/v1/auth/me", headers={"Authorization": "Bearer not.a.jwt"})
        self.assertEqual(bad_token.status_code, 401)
        self.assertEqual(bad_token.json()["code"], "invalid_token")

        from app.config import get_jwt_secret

        expired = jwt.encode(
            {"sub": "admin", "role": "admin", "city": "成都市", "stations": ["st-001", "st-002"],
             "exp": int((datetime.now(timezone.utc) - timedelta(minutes=5)).timestamp())},
            get_jwt_secret(), algorithm="HS256",
        )
        resp = self.client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {expired}"})
        self.assertEqual(resp.status_code, 401)
        self.assertEqual(resp.json()["code"], "token_expired")

    def test_detokenize_without_permission_or_reason_is_audited(self):
        tok = self._tokenize("13800005555")["token"]

        # auditor has no detokenize permission
        resp = self.client.post("/api/v1/vault/detokenize", headers=self.auditor,
                                json={"token": tok, "reason": "想查看"})
        self.assertEqual(resp.status_code, 403)
        self.assertEqual(resp.json()["code"], "detokenize_forbidden")

        # recruiter has permission in scope, but sends no reason
        resp = self.client.post("/api/v1/vault/detokenize", headers=self.rec,
                                json={"token": tok, "reason": ""})
        self.assertEqual(resp.status_code, 400)
        self.assertEqual(resp.json()["code"], "reason_required")

        # missing reason field entirely
        resp = self.client.post("/api/v1/vault/detokenize", headers=self.rec, json={"token": tok})
        self.assertEqual(resp.status_code, 400)
        self.assertEqual(resp.json()["code"], "reason_required")

        entries = [e for e in self._audit_entries()
                   if e["action"] == "vault.detokenize" and e["outcome"] == "denied"
                   and e["detail"].get("denial") in ("no_permission", "reason_required")]
        denials = {e["detail"]["denial"] for e in entries}
        self.assertIn("no_permission", denials)
        self.assertIn("reason_required", denials)
        blob = json.dumps(entries, ensure_ascii=False)
        self.assertNotIn("13800005555", blob)

    def test_audit_chain_detects_tampered_line(self):
        from app.db import SessionLocal

        verify = self.client.get("/api/v1/audit/verify", headers=self.auditor)
        self.assertEqual(verify.status_code, 200)
        self.assertTrue(verify.json()["ok"], verify.json())

        entries = self._audit_entries()
        self.assertGreater(len(entries), 3)
        target = entries[len(entries) // 2]
        target_id = target["id"]

        db = SessionLocal()
        try:
            original = db.execute(text("SELECT detail FROM audit_log WHERE id = :i"), {"i": target_id}).scalar_one()
            db.execute(text("UPDATE audit_log SET detail = :d WHERE id = :i"),
                       {"d": '{"tampered":true}', "i": target_id})
            db.commit()
            tampered = self.client.get("/api/v1/audit/verify", headers=self.auditor).json()
            self.assertFalse(tampered["ok"])
            self.assertEqual(tampered["first_invalid_id"], target_id)
            self.assertIn(tampered["reason"], ("entry_hash_mismatch", "prev_hash_mismatch", "detail_not_json"))

            db.execute(text("UPDATE audit_log SET detail = :d WHERE id = :i"), {"d": original, "i": target_id})
            db.commit()
        finally:
            db.close()

        restored = self.client.get("/api/v1/audit/verify", headers=self.auditor).json()
        self.assertTrue(restored["ok"], restored)

    def test_anomaly_alert_for_burst_views(self):
        tok = self._tokenize("13800006666")["token"]
        for i in range(6):
            resp = approved_detokenize(self.client, self.rec, tok, f"批量核验 {i}")
            self.assertEqual(resp.status_code, 200, resp.text)
        alerts = self.client.get("/api/v1/audit/alerts", headers=self.auditor)
        self.assertEqual(alerts.status_code, 200)
        self.assertTrue(any(a["detail"].get("trigger") == "vault.detokenize" for a in alerts.json()))

    def test_audit_tail_deletion_detected_via_head_anchor(self):
        from app.db import SessionLocal

        entries = self._audit_entries()
        self.assertTrue(entries)
        last = entries[0]  # order=desc -> newest / highest id
        self.assertTrue(self.client.get("/api/v1/audit/verify", headers=self.auditor).json()["ok"])
        db = SessionLocal()
        try:
            db.execute(text("DELETE FROM audit_log WHERE id = :i"), {"i": last["id"]})
            db.commit()
            res = self.client.get("/api/v1/audit/verify", headers=self.auditor).json()
            self.assertFalse(res["ok"])
            self.assertEqual(res["reason"], "audit_head_mismatch")
            self.assertEqual(res["first_invalid_id"], last["id"])
            # restore the removed tail entry (explicit id) and confirm the chain verifies again
            db.execute(text(
                "INSERT INTO audit_log (id, prev_id, ts, actor, role, action, resource, outcome, detail, prev_hash, entry_hash) "
                "VALUES (:id, :prev_id, :ts, :actor, :role, :action, :resource, :outcome, :detail, :prev_hash, :entry_hash)"
            ), {
                "id": last["id"], "prev_id": last["prev_id"], "ts": last["ts"], "actor": last["actor"], "role": last["role"],
                "action": last["action"], "resource": last["resource"], "outcome": last["outcome"],
                "detail": json.dumps(last["detail"], sort_keys=True, ensure_ascii=False, separators=(",", ":")),
                "prev_hash": last["prev_hash"], "entry_hash": last["entry_hash"],
            })
            db.commit()
        finally:
            db.close()
        self.assertTrue(self.client.get("/api/v1/audit/verify", headers=self.auditor).json()["ok"])

    def test_audit_middle_deletion_and_prev_id_tamper_locid(self):
        from app.db import SessionLocal

        entries = self._audit_entries()
        # pick a middle entry with both predecessor and successor
        middle = entries[len(entries) // 2]
        target_id = middle["id"]
        self.assertGreater(target_id, 1)
        db = SessionLocal()
        try:
            row = db.execute(text(
                "SELECT id, prev_id, ts, actor, role, action, resource, outcome, detail, prev_hash, entry_hash "
                "FROM audit_log WHERE id = :i"), {"i": target_id}).mappings().one()
            db.execute(text("DELETE FROM audit_log WHERE id = :i"), {"i": target_id})
            db.commit()
            res = self.client.get("/api/v1/audit/verify", headers=self.auditor).json()
            self.assertFalse(res["ok"])
            self.assertEqual(res["reason"], "entry_missing")
            self.assertEqual(res["first_invalid_id"], target_id)
            # restore the deleted middle row exactly
            db.execute(text(
                "INSERT INTO audit_log (id, prev_id, ts, actor, role, action, resource, outcome, detail, prev_hash, entry_hash) "
                "VALUES (:id, :prev_id, :ts, :actor, :role, :action, :resource, :outcome, :detail, :prev_hash, :entry_hash)"
            ), dict(row))
            db.commit()
            self.assertTrue(self.client.get("/api/v1/audit/verify", headers=self.auditor).json()["ok"])
            # tamper prev_id on the middle row -> must locate that row, not a later one
            db.execute(text("UPDATE audit_log SET prev_id = prev_id + 5 WHERE id = :i"), {"i": target_id})
            db.commit()
            res2 = self.client.get("/api/v1/audit/verify", headers=self.auditor).json()
            self.assertFalse(res2["ok"])
            self.assertEqual(res2["first_invalid_id"], target_id)
            db.execute(text("UPDATE audit_log SET prev_id = :p WHERE id = :i"), {"p": row["prev_id"], "i": target_id})
            db.commit()
        finally:
            db.close()
        self.assertTrue(self.client.get("/api/v1/audit/verify", headers=self.auditor).json()["ok"])

    def test_only_admin_or_auditor_can_read_audit(self):
        resp = self.client.get("/api/v1/audit/entries", headers=self.rec)
        self.assertEqual(resp.status_code, 403)
        self.assertEqual(resp.json()["code"], "forbidden_role")
        resp = self.client.get("/api/v1/audit/verify", headers=self.rec)
        self.assertEqual(resp.status_code, 403)

    def test_audit_normal_sequence_gap_and_gap_middle_delete(self):
        """Sequence gaps (rolled-back inserts) must not false-positive; deleting the row after a gap must locate it."""
        from app.db import SessionLocal

        db = SessionLocal()
        if db.bind.dialect.name != "postgresql":
            db.close()
            self.assertTrue(self.client.get("/api/v1/audit/verify", headers=self.auditor).json()["ok"])
            return
        try:
            max_id = db.execute(text("SELECT COALESCE(MAX(id), 0) FROM audit_log")).scalar()
            db.execute(text("SELECT setval(pg_get_serial_sequence('audit_log','id'), :v)"), {"v": max_id + 3})
            db.commit()
        finally:
            db.close()
        # two real audit entries created after an intentional id gap (prev_id stays linked to the real prior row)
        login(self.client, "admin")
        login(self.client, "admin")
        entries = self._audit_entries()
        first_after_gap = next(e for e in reversed(entries) if e["id"] == max_id + 4)
        second_after_gap = next(e for e in entries if e["id"] == max_id + 5)
        self.assertEqual(first_after_gap["prev_id"], max_id)
        self.assertEqual(second_after_gap["prev_id"], first_after_gap["id"])
        ok = self.client.get("/api/v1/audit/verify", headers=self.auditor).json()
        self.assertTrue(ok["ok"], ok)

        gap_id = first_after_gap["id"]
        db = SessionLocal()
        try:
            row = db.execute(text(
                "SELECT id, prev_id, ts, actor, role, action, resource, outcome, detail, prev_hash, entry_hash "
                "FROM audit_log WHERE id = :i"), {"i": gap_id}).mappings().one()
            db.execute(text("DELETE FROM audit_log WHERE id = :i"), {"i": gap_id})
            db.commit()
            res = self.client.get("/api/v1/audit/verify", headers=self.auditor).json()
            self.assertFalse(res["ok"])
            self.assertEqual(res["reason"], "entry_missing")
            self.assertEqual(res["first_invalid_id"], gap_id)
            db.execute(text(
                "INSERT INTO audit_log (id, prev_id, ts, actor, role, action, resource, outcome, detail, prev_hash, entry_hash) "
                "VALUES (:id, :prev_id, :ts, :actor, :role, :action, :resource, :outcome, :detail, :prev_hash, :entry_hash)"
            ), dict(row))
            db.commit()
            self.assertTrue(self.client.get("/api/v1/audit/verify", headers=self.auditor).json()["ok"])
            # tamper the gap-adjacent row's own field -> must report that row id, not the gap id
            db.execute(text("UPDATE audit_log SET prev_id = prev_id + 7 WHERE id = :i"), {"i": gap_id})
            db.commit()
            res2 = self.client.get("/api/v1/audit/verify", headers=self.auditor).json()
            self.assertFalse(res2["ok"])
            self.assertEqual(res2["first_invalid_id"], gap_id)
            db.execute(text("UPDATE audit_log SET prev_id = :p WHERE id = :i"), {"p": row["prev_id"], "i": gap_id})
            db.commit()
        finally:
            db.close()
        self.assertTrue(self.client.get("/api/v1/audit/verify", headers=self.auditor).json()["ok"])

    def test_audit_never_stores_free_text_reason_plaintext(self):
        tok = self._tokenize("13812121212")["token"]
        reason = "回访张三，电话 13812121212"
        resp = approved_detokenize(self.client, self.rec, tok, reason)
        self.assertEqual(resp.status_code, 200, resp.text)
        entries = self.client.get("/api/v1/audit/entries?limit=50&order=desc", headers=self.auditor).json()
        blob = json.dumps(entries, ensure_ascii=False)
        self.assertNotIn("13812121212", blob)
        self.assertNotIn("张三", blob)
        latest = [e for e in entries if e["action"] == "vault.detokenize" and e["outcome"] == "success"][0]
        self.assertIn("reason_sha256", latest["detail"])
        self.assertNotIn("reason", latest["detail"])


if __name__ == "__main__":
    unittest.main()
