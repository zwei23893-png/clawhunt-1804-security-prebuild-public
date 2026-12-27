import unittest
from datetime import timedelta
from urllib.parse import quote

from sqlalchemy import select, text

from helpers import approved_copy, approved_detokenize, create_candidate, login, make_client


class RetentionConsentRightsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = make_client()
        cls.client.__enter__()
        cls.admin = login(cls.client, "admin")
        cls.auditor = login(cls.client, "auditor")

    @classmethod
    def tearDownClass(cls):
        cls.client.__exit__(None, None, None)

    def test_consent_withdrawal_deletes_immediately(self):
        cand = create_candidate(self.client, self.admin, "成都市", "st-001",
                                name="张三", phone="13822223333", consent_version="v1",
                                source_channel="poster")
        cid = cand["candidate_id"]
        token = cand["phone_token"]
        msg = self.client.post("/api/v1/raw-messages", headers=self.admin,
                               json={"candidate_id": cid, "text": "我叫张三，电话 13822223333"})
        self.assertEqual(msg.status_code, 200, msg.text)

        resp = self.client.post("/api/v1/consent/withdraw", headers=self.admin, json={"candidate_id": cid})
        self.assertEqual(resp.status_code, 200, resp.text)
        data = resp.json()
        self.assertTrue(data["deleted"])
        self.assertTrue(data["candidate_deleted"])
        self.assertGreaterEqual(data["tokens_deleted"], 2)
        self.assertGreaterEqual(data["raw_messages_deleted"], 1)
        self.assertTrue(data["consent_withdrawn_at"])

        # immediate: candidate & token & raw messages are gone
        self.assertEqual(self.client.get(f"/api/v1/candidates/{cid}", headers=self.admin).status_code, 404)
        detok = self.client.post("/api/v1/vault/detokenize", headers=self.admin,
                                 json={"token": token, "reason": "撤回后不应再解密"})
        self.assertEqual(detok.status_code, 404)
        self.assertEqual(detok.json()["code"], "token_not_found")

        from app.db import SessionLocal
        from app.models import Consent, RawMessage

        db = SessionLocal()
        try:
            rows = db.execute(select(RawMessage).where(RawMessage.candidate_id == cid)).scalars().all()
            self.assertEqual(rows, [])
            consent = db.execute(select(Consent).where(Consent.candidate_id == cid)).scalar_one_or_none()
            self.assertIsNotNone(consent)
            self.assertIsNotNone(consent.withdrawn_at)
        finally:
            db.close()

        records = self.client.get(f"/api/v1/deletion-records?candidate_id={cid}", headers=self.auditor)
        self.assertEqual(records.status_code, 200)
        reasons = {(r["reason"], r["source_table"]) for r in records.json()}
        self.assertIn(("consent_withdrawn", "candidates"), reasons)
        self.assertIn(("consent_withdrawn", "vault_tokens"), reasons)
        self.assertIn(("consent_withdrawn", "raw_messages"), reasons)

    def test_retention_cleanup_after_time_fast_forward(self):
        from app.db import SessionLocal
        from app.models import Candidate, RawMessage, utcnow

        cand = create_candidate(self.client, self.admin, "成都市", "st-001",
                                name="李四", phone="13833334444", status="new", birth_ym="1995-05")
        cid = cand["candidate_id"]
        msg = self.client.post("/api/v1/raw-messages", headers=self.admin,
                               json={"candidate_id": cid, "text": "对话原文样本"})
        self.assertEqual(msg.status_code, 200, msg.text)
        msg_id = msg.json()["id"]

        now = utcnow()
        db = SessionLocal()
        try:
            db.execute(text("UPDATE candidates SET created_at = :c, retention_until = :r WHERE candidate_id = :id"),
                       {"c": now - timedelta(days=100), "r": now - timedelta(days=1), "id": cid})
            db.execute(text("UPDATE raw_messages SET created_at = :c WHERE id = :i"),
                       {"c": now - timedelta(days=40), "i": msg_id})
            db.commit()
        finally:
            db.close()

        # also an unexpired candidate must survive the cleanup
        alive = create_candidate(self.client, self.admin, "成都市", "st-001",
                                 name="王五", phone="13833335555", status="new", birth_ym="1995-05")
        alive_id = alive["candidate_id"]
        alive_msg = self.client.post("/api/v1/raw-messages", headers=self.admin,
                                     json={"candidate_id": alive_id, "text": "已录用候选人的旧对话原文"})
        self.assertEqual(alive_msg.status_code, 200, alive_msg.text)
        alive_msg_id = alive_msg.json()["id"]
        db = SessionLocal()
        try:
            db.execute(text("UPDATE raw_messages SET created_at = :c WHERE id = :i"),
                       {"c": now - timedelta(days=40), "i": alive_msg_id})
            db.commit()
        finally:
            db.close()

        resp = self.client.post("/api/v1/retention/run", headers=self.admin,
                                json={"now": now.isoformat() + "Z"})
        self.assertEqual(resp.status_code, 200, resp.text)
        summary = resp.json()
        self.assertGreaterEqual(summary["retention_expired_deleted"], 1)
        self.assertGreaterEqual(summary["raw_messages_deleted"], 1)
        self.assertTrue(summary["deletion_record_ids"])

        db = SessionLocal()
        try:
            self.assertIsNone(db.execute(select(Candidate).where(Candidate.candidate_id == cid)).scalar_one_or_none())
            self.assertIsNone(db.execute(select(RawMessage).where(RawMessage.id == msg_id)).scalar_one_or_none())
            self.assertIsNone(db.execute(select(RawMessage).where(RawMessage.id == alive_msg_id)).scalar_one_or_none())
            self.assertIsNotNone(db.execute(select(Candidate).where(Candidate.candidate_id == alive_id)).scalar_one_or_none())
        finally:
            db.close()

        records = self.client.get(f"/api/v1/deletion-records?candidate_id={cid}", headers=self.auditor).json()
        reasons = {r["reason"] for r in records}
        self.assertIn("retention_expired", reasons)
        self.assertTrue(any(r["source_table"] == "raw_messages" and r["row_id"] == str(msg_id)
                            and r["reason"] == "retention_expired" for r in records))
        records_msg = self.client.get("/api/v1/deletion-records?limit=500&order=desc", headers=self.auditor).json()
        self.assertTrue(any(r["source_table"] == "raw_messages" and r["row_id"] == str(alive_msg_id)
                            and r["reason"] == "retention_expired_raw_conversation" for r in records_msg))

    def test_minor_deleted_within_24h_and_recent_minor_kept(self):
        from app.db import SessionLocal
        from app.models import Candidate, utcnow

        now = utcnow()
        old_birth = f"{now.year - 15:04d}-{now.month:02d}"
        old_minor = create_candidate(self.client, self.admin, "成都市", "st-001",
                                     name="小明", phone="13844440001", birth_ym=old_birth)
        self.assertTrue(old_minor["is_minor"])
        recent_minor = create_candidate(self.client, self.admin, "成都市", "st-001",
                                        name="小红", phone="13844440002", birth_ym=old_birth)
        self.assertTrue(recent_minor["is_minor"])

        db = SessionLocal()
        try:
            db.execute(text("UPDATE candidates SET created_at = :c WHERE candidate_id = :id"),
                       {"c": now - timedelta(hours=25), "id": old_minor["candidate_id"]})
            db.commit()
        finally:
            db.close()

        resp = self.client.post("/api/v1/retention/run", headers=self.admin, json={"now": now.isoformat() + "Z"})
        self.assertEqual(resp.status_code, 200, resp.text)
        self.assertGreaterEqual(resp.json()["minor_24h_deleted"], 1)

        db = SessionLocal()
        try:
            self.assertIsNone(db.execute(select(Candidate).where(Candidate.candidate_id == old_minor["candidate_id"])).scalar_one_or_none())
            self.assertIsNotNone(db.execute(select(Candidate).where(Candidate.candidate_id == recent_minor["candidate_id"])).scalar_one_or_none())
        finally:
            db.close()
        records = self.client.get(f"/api/v1/deletion-records?candidate_id={old_minor['candidate_id']}", headers=self.auditor).json()
        self.assertTrue(any(r["reason"] == "minor_24h" for r in records))

        # fail-closed: missing / invalid birth_ym is treated as minor and cleaned after 24h
        no_birth = create_candidate(self.client, self.admin, "成都市", "st-001",
                                    name="小刚", phone="13844440003")
        self.assertTrue(no_birth["is_minor"])
        invalid_birth = create_candidate(self.client, self.admin, "成都市", "st-001",
                                         name="小李", phone="13844440004", birth_ym="not-a-date")
        self.assertTrue(invalid_birth["is_minor"])
        for bad in ("1990-13", "1990-05junk", "1990-00", "900-01"):
            bad_cand = create_candidate(self.client, self.admin, "成都市", "st-001",
                                        name="小张", phone="13844440009", birth_ym=bad)
            self.assertTrue(bad_cand["is_minor"], f"invalid birth_ym {bad!r} must be fail-closed minor")
        db = SessionLocal()
        try:
            db.execute(text("UPDATE candidates SET created_at = :c WHERE candidate_id = :id"),
                       {"c": now - timedelta(hours=25), "id": no_birth["candidate_id"]})
            db.commit()
        finally:
            db.close()
        resp = self.client.post("/api/v1/retention/run", headers=self.admin, json={"now": now.isoformat() + "Z"})
        self.assertEqual(resp.status_code, 200, resp.text)
        db = SessionLocal()
        try:
            self.assertIsNone(db.execute(select(Candidate).where(Candidate.candidate_id == no_birth["candidate_id"])).scalar_one_or_none())
        finally:
            db.close()

    def test_hired_to_rejected_resets_retention_window(self):
        from datetime import datetime, timedelta, timezone

        cand = create_candidate(self.client, self.admin, "成都市", "st-001",
                                name="周七", phone="13844445555", status="hired", birth_ym="1992-05")
        cid = cand["candidate_id"]
        self.assertIsNone(cand["retention_until"])
        patched = self.client.patch(f"/api/v1/candidates/{cid}", headers=self.admin, json={"status": "rejected"})
        self.assertEqual(patched.status_code, 200, patched.text)
        self.assertIsNotNone(patched.json()["retention_until"])
        until = datetime.fromisoformat(patched.json()["retention_until"].replace("Z", "+00:00"))
        delta = until - datetime.now(timezone.utc)
        self.assertGreaterEqual(delta, timedelta(days=89))
        self.assertLessEqual(delta, timedelta(days=91))
        # switching back to hired clears the retention deadline again
        patched2 = self.client.patch(f"/api/v1/candidates/{cid}", headers=self.admin, json={"status": "hired"})
        self.assertIsNone(patched2.json()["retention_until"])

    def test_rights_requests_and_deadline_tracking(self):
        from app.db import SessionLocal
        from app.models import RightsRequest, utcnow

        cand = create_candidate(self.client, self.admin, "成都市", "st-001",
                                name="赵六", phone="13855556666")
        cid = cand["candidate_id"]

        resp = self.client.post("/api/v1/rights/requests", headers=self.admin,
                                json={"candidate_id": cid, "request_type": "copy",
                                      "detail": "请提供副本，联系方式 13855556666"})
        self.assertEqual(resp.status_code, 200, resp.text)
        req = resp.json()
        self.assertEqual(req["status"], "received")
        self.assertFalse(req["overdue"])
        self.assertNotIn("13855556666", req["detail"])  # detail is masked before storage
        rid = req["id"]

        # fast-forward due_at into the past directly in DB -> overdue True
        db = SessionLocal()
        try:
            db.execute(text("UPDATE rights_requests SET due_at = :d WHERE id = :i"),
                       {"d": utcnow() - timedelta(days=1), "i": rid})
            db.commit()
        finally:
            db.close()
        listed = self.client.get(f"/api/v1/rights/requests?candidate_id={cid}", headers=self.admin).json()
        found = [r for r in listed if r["id"] == rid][0]
        self.assertTrue(found["overdue"])

        patched = self.client.patch(f"/api/v1/rights/requests/{rid}", headers=self.admin,
                                    json={"status": "completed"})
        self.assertEqual(patched.status_code, 200, patched.text)
        self.assertEqual(patched.json()["status"], "completed")
        self.assertIsNotNone(patched.json()["completed_at"])
        self.assertFalse(patched.json()["overdue"])

        bad = self.client.post("/api/v1/rights/requests", headers=self.admin,
                               json={"candidate_id": cid, "request_type": "bogus"})
        self.assertEqual(bad.status_code, 422)
        self.assertEqual(bad.json()["code"], "validation_error")

        missing = self.client.post("/api/v1/rights/requests", headers=self.admin,
                                   json={"candidate_id": "cand-missing", "request_type": "view"})
        self.assertEqual(missing.status_code, 404)
        self.assertEqual(missing.json()["code"], "candidate_not_found")

    def test_rights_request_scope_survives_candidate_deletion(self):
        cq = create_candidate(self.client, self.admin, "重庆市", "st-101",
                              name="王五", phone="13866667777", birth_ym="1990-01")
        cq_id = cq["candidate_id"]
        req = self.client.post("/api/v1/rights/requests", headers=self.admin,
                               json={"candidate_id": cq_id, "request_type": "copy"})
        self.assertEqual(req.status_code, 200, req.text)
        req_id = req.json()["id"]
        withdraw = self.client.post("/api/v1/consent/withdraw", headers=self.admin, json={"candidate_id": cq_id})
        self.assertEqual(withdraw.status_code, 200, withdraw.text)
        rec = login(self.client, "rec_cd")
        listed = self.client.get(f"/api/v1/rights/requests?candidate_id={cq_id}", headers=rec).json()
        self.assertEqual(listed, [])
        denied = self.client.patch(f"/api/v1/rights/requests/{req_id}", headers=rec, json={"status": "completed"})
        self.assertEqual(denied.status_code, 403)
        self.assertEqual(denied.json()["code"], "scope_denied")

    def test_recruiter_requires_station_and_station_manager_can_tokenize_minimal_body(self):
        stationless = create_candidate(self.client, self.admin, "成都市", None,
                                       name="周八", phone="13888880001", birth_ym="1994-04")
        rec = login(self.client, "rec_cd")
        resp = self.client.get(f"/api/v1/candidates/{stationless['candidate_id']}", headers=rec)
        self.assertEqual(resp.status_code, 403)
        self.assertEqual(resp.json()["code"], "scope_denied")
        tok = self.client.post("/api/v1/vault/tokenize", headers=self.admin,
                               json={"type": "phone", "value": "13888880002", "city": "成都市"}).json()["token"]
        denied = self.client.post("/api/v1/vault/detokenize", headers=rec,
                                  json={"token": tok, "reason": "核验"})
        self.assertEqual(denied.status_code, 403)
        self.assertEqual(denied.json()["code"], "detokenize_forbidden")

        mgr = login(self.client, "mgr_cd")
        minimal = self.client.post("/api/v1/vault/tokenize", headers=mgr,
                                   json={"type": "phone", "value": "13888880003"})
        self.assertEqual(minimal.status_code, 200, minimal.text)
        self.assertEqual(minimal.json()["masked"], "138****0003")
        detok = approved_detokenize(self.client, mgr, minimal.json()["token"], "站长核验")
        self.assertEqual(detok.status_code, 200, detok.text)
        self.assertEqual(detok.json()["value"], "13888880003")
        other = create_candidate(self.client, self.admin, "成都市", "st-002",
                                 name="吴十", phone="13888880010", birth_ym="1995-05")
        denied_tokenize = self.client.post(
            "/api/v1/vault/tokenize", headers=rec,
            json={"type": "phone", "value": "13888880011", "candidate_id": other["candidate_id"]},
        )
        self.assertEqual(denied_tokenize.status_code, 403)
        self.assertEqual(denied_tokenize.json()["code"], "scope_denied")
        missing_cand = self.client.post(
            "/api/v1/vault/tokenize", headers=self.admin,
            json={"type": "phone", "value": "13888880012", "candidate_id": "cand-does-not-exist"},
        )
        self.assertEqual(missing_cand.status_code, 404)
        self.assertEqual(missing_cand.json()["code"], "candidate_not_found")

    def test_consent_cannot_overwrite_withdrawn_or_deleted_candidate(self):
        from app.db import SessionLocal
        from app.models import Consent

        cand = create_candidate(self.client, self.admin, "成都市", "st-001",
                                name="吴九", phone="13888880004", birth_ym="1993-03",
                                consent_version="v1")
        cid = cand["candidate_id"]
        withdraw = self.client.post("/api/v1/consent/withdraw", headers=self.admin, json={"candidate_id": cid})
        self.assertEqual(withdraw.status_code, 200, withdraw.text)
        rec = login(self.client, "rec_cd")
        overwrite = self.client.post("/api/v1/consent", headers=rec,
                                     json={"candidate_id": cid, "consent_version": "v2"})
        self.assertEqual(overwrite.status_code, 409)
        self.assertEqual(overwrite.json()["code"], "consent_withdrawn")
        reuse = self.client.post("/api/v1/candidates", headers=self.admin,
                                 json={"candidate_id": cid, "name": "新人", "phone": "13888880009",
                                       "city": "成都市", "station_id": "st-001"})
        self.assertEqual(reuse.status_code, 409)
        self.assertEqual(reuse.json()["code"], "candidate_id_reused")
        missing = self.client.post("/api/v1/consent", headers=rec,
                                   json={"candidate_id": "cand-does-not-exist", "consent_version": "v2"})
        self.assertEqual(missing.status_code, 404)
        db = SessionLocal()
        try:
            consent = db.execute(select(Consent).where(Consent.candidate_id == cid)).scalar_one()
            self.assertEqual(consent.consent_version, "v1")
            self.assertIsNotNone(consent.withdrawn_at)
        finally:
            db.close()

    def test_orphan_and_stale_tokens_are_cleaned(self):
        from app.db import SessionLocal
        from app.models import VaultToken, utcnow

        orphan = self.client.post("/api/v1/vault/tokenize", headers=self.admin,
                                  json={"type": "phone", "value": "13888880005", "city": "成都市",
                                        "station_id": "st-001"}).json()["token"]
        stale = self.client.post("/api/v1/vault/tokenize", headers=self.admin,
                                 json={"type": "phone", "value": "13888880006", "city": "成都市",
                                       "station_id": "st-001"}).json()["token"]
        now = utcnow()
        db = SessionLocal()
        try:
            db.execute(text("UPDATE vault_tokens SET candidate_id = :c WHERE token = :t"),
                       {"c": "cand-missing", "t": orphan})
            db.execute(text("UPDATE vault_tokens SET created_at = :c, revoked_at = :r WHERE token = :t"),
                       {"c": now - timedelta(days=100), "r": now - timedelta(days=1), "t": stale})
            db.commit()
        finally:
            db.close()
        resp = self.client.post("/api/v1/retention/run", headers=self.admin, json={"now": now.isoformat() + "Z"})
        self.assertEqual(resp.status_code, 200, resp.text)
        self.assertGreaterEqual(resp.json()["tokens_deleted"], 2)
        db = SessionLocal()
        try:
            self.assertIsNone(db.execute(select(VaultToken).where(VaultToken.token == orphan)).scalar_one_or_none())
            self.assertIsNone(db.execute(select(VaultToken).where(VaultToken.token == stale)).scalar_one_or_none())
        finally:
            db.close()
        records = self.client.get("/api/v1/deletion-records?limit=500&order=desc", headers=self.auditor).json()
        reasons = {r["reason"] for r in records}
        self.assertIn("orphan_token", reasons)
        self.assertIn("retention_expired_token", reasons)

    def test_rights_detail_is_encrypted_at_rest(self):
        from app.db import SessionLocal

        cand = create_candidate(self.client, self.admin, "成都市", "st-001",
                                name="郑十", phone="13888880007", birth_ym="1991-01")
        req = self.client.post("/api/v1/rights/requests", headers=self.admin,
                               json={"candidate_id": cand["candidate_id"], "request_type": "copy",
                                     "detail": "联系方式 13888880007，请提供副本"})
        self.assertEqual(req.status_code, 200, req.text)
        self.assertNotIn("13888880007", req.json()["detail"])
        db = SessionLocal()
        try:
            rows = db.execute(text("SELECT * FROM rights_requests")).fetchall()
            blob = "\n".join(str(tuple(r)) for r in rows)
        finally:
            db.close()
        self.assertNotIn("13888880007", blob)

    def test_correction_and_masked_copy_flow(self):
        cand = create_candidate(self.client, self.admin, "成都市", "st-001",
                                name="张三", phone="13877778888",
                                area="成都市高新区天府三街218号")
        cid = cand["candidate_id"]
        old_phone_token = cand["phone_token"]
        old_name_token = cand["name_token"]

        # copy requires a reason and returns masked values + watermark (no plaintext)
        no_reason = self.client.get(f"/api/v1/candidates/{cid}/copy", headers=self.admin)
        self.assertEqual(no_reason.status_code, 400)
        self.assertEqual(no_reason.json()["code"], "reason_required")
        no_approval = self.client.get(f"/api/v1/candidates/{cid}/copy?reason={quote('提供信息副本')}", headers=self.admin)
        self.assertEqual(no_approval.status_code, 403)
        self.assertEqual(no_approval.json()["code"], "approval_required")
        copy = approved_copy(self.client, self.admin, cid, "提供信息副本")
        self.assertEqual(copy.status_code, 200, copy.text)
        data = copy.json()
        self.assertEqual(data["phone_masked"], "138****8888")
        self.assertEqual(data["name_masked"], "张**")
        self.assertIn(cid, data["watermark"])
        self.assertNotIn("13877778888", copy.text)
        self.assertNotIn("张三", copy.text)

        # correction re-tokenizes and revokes the old token
        patched = self.client.patch(f"/api/v1/candidates/{cid}", headers=self.admin,
                                    json={"phone": "13900001111", "name": "李四"})
        self.assertEqual(patched.status_code, 200, patched.text)
        new_phone_token = patched.json()["phone_token"]
        self.assertNotEqual(new_phone_token, old_phone_token)
        self.assertNotEqual(patched.json()["name_token"], old_name_token)

        old_detok = self.client.post("/api/v1/vault/detokenize", headers=self.admin,
                                     json={"token": old_phone_token, "reason": "旧令牌应失效"})
        self.assertEqual(old_detok.status_code, 410)
        self.assertEqual(old_detok.json()["code"], "token_revoked")
        new_detok = approved_detokenize(self.client, self.admin, new_phone_token, "更正后核对")
        self.assertEqual(new_detok.status_code, 200)
        self.assertEqual(new_detok.json()["value"], "13900001111")

        entries = self.client.get("/api/v1/audit/entries?limit=500&order=desc", headers=self.auditor).json()
        actions = {(e["action"], e["outcome"]) for e in entries}
        self.assertIn(("candidate.correct", "success"), actions)
        self.assertIn(("candidate.copy", "success"), actions)
        self.assertIn(("candidate.copy", "denied"), actions)


if __name__ == "__main__":
    unittest.main()
