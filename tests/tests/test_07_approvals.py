import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta

from sqlalchemy import select, text

from helpers import (
    approve, approved_copy, approved_detokenize, create_candidate, login, make_client,
    request_approval,
)


class ApprovalFlowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = make_client()
        cls.client.__enter__()
        cls.admin = login(cls.client, "admin")
        cls.admin2 = login(cls.client, "admin2")
        cls.rec = login(cls.client, "rec_cd")
        cls.mgr = login(cls.client, "mgr_cd")
        cls.ops_cd = login(cls.client, "ops_cd")
        cls.ops_cq = login(cls.client, "ops_cq")
        cls.auditor = login(cls.client, "auditor")

    @classmethod
    def tearDownClass(cls):
        cls.client.__exit__(None, None, None)

    def _token(self, value="13855550001", city="成都市", station="st-001"):
        resp = self.client.post("/api/v1/vault/tokenize", headers=self.admin,
                                json={"type": "phone", "value": value, "city": city, "station_id": station})
        self.assertEqual(resp.status_code, 200, resp.text)
        return resp.json()["token"]

    def test_detokenize_requires_second_person_approval(self):
        tok = self._token("13855550002")
        # without approval
        resp = self.client.post("/api/v1/vault/detokenize", headers=self.rec,
                                json={"token": tok, "reason": "招聘回访"})
        self.assertEqual(resp.status_code, 403)
        self.assertEqual(resp.json()["code"], "approval_required")
        entries = self.client.get("/api/v1/audit/entries?limit=200&order=desc", headers=self.auditor).json()
        self.assertTrue(any(e["action"] == "vault.detokenize" and e["outcome"] == "denied"
                            and e["detail"].get("denial") == "approval_required" for e in entries))

        # requester cannot approve their own request (admin requester, admin self)
        ap_admin = request_approval(self.client, self.admin, "detokenize", tok, "管理员核验")
        self.assertEqual(ap_admin["status"], "pending")
        self.assertEqual(ap_admin["reason"], "管理员核验")
        self_denied = self.client.post(f"/api/v1/approvals/{ap_admin['id']}/decision", headers=self.admin,
                                       json={"approve": True})
        self.assertEqual(self_denied.status_code, 403)
        self.assertEqual(self_denied.json()["code"], "self_approval_forbidden")
        # second admin can approve; detokenize succeeds once
        ok = self.client.post(f"/api/v1/approvals/{ap_admin['id']}/decision", headers=self.admin2,
                              json={"approve": True})
        self.assertEqual(ok.status_code, 200, ok.text)
        self.assertTrue(ok.json()["expires_at"])
        resp = self.client.post("/api/v1/vault/detokenize", headers=self.admin,
                                json={"token": tok, "reason": "管理员核验", "approval_id": ap_admin["id"]})
        self.assertEqual(resp.status_code, 200, resp.text)
        self.assertEqual(resp.json()["value"], "13855550002")
        # a single-use approval cannot be replayed
        replay = self.client.post("/api/v1/vault/detokenize", headers=self.admin,
                                  json={"token": tok, "reason": "管理员核验", "approval_id": ap_admin["id"]})
        self.assertEqual(replay.status_code, 403)
        self.assertEqual(replay.json()["code"], "approval_already_used")

    def test_approval_mismatch_expiry_and_rejection(self):
        tok_a = self._token("13855550003")
        tok_b = self._token("13855550004")
        ap = request_approval(self.client, self.rec, "detokenize", tok_a, "回访")
        approve(self.client, self.rec, ap["id"])
        # wrong target
        wrong_target = self.client.post("/api/v1/vault/detokenize", headers=self.rec,
                                        json={"token": tok_b, "reason": "回访", "approval_id": ap["id"]})
        self.assertEqual(wrong_target.status_code, 403)
        self.assertEqual(wrong_target.json()["code"], "approval_target_mismatch")
        # wrong requester (station manager tries to use recruiter's approval)
        wrong_user = self.client.post("/api/v1/vault/detokenize", headers=self.mgr,
                                      json={"token": tok_a, "reason": "回访", "approval_id": ap["id"]})
        self.assertEqual(wrong_user.status_code, 403)
        self.assertEqual(wrong_user.json()["code"], "approval_requester_mismatch")
        # expired approval
        from app.db import SessionLocal
        from app.models import ApprovalRequest, utcnow

        db = SessionLocal()
        try:
            db.execute(text("UPDATE approval_requests SET expires_at = :e WHERE id = :i"),
                       {"e": utcnow() - timedelta(minutes=1), "i": ap["id"]})
            db.commit()
        finally:
            db.close()
        expired = self.client.post("/api/v1/vault/detokenize", headers=self.rec,
                                   json={"token": tok_a, "reason": "回访", "approval_id": ap["id"]})
        self.assertEqual(expired.status_code, 403)
        self.assertEqual(expired.json()["code"], "approval_expired")

        # rejected approval
        ap2 = request_approval(self.client, self.rec, "detokenize", tok_b, "回访")
        rej = self.client.post(f"/api/v1/approvals/{ap2['id']}/decision", headers=self.admin,
                               json={"approve": False})
        self.assertEqual(rej.status_code, 200)
        self.assertEqual(rej.json()["status"], "rejected")
        resp = self.client.post("/api/v1/vault/detokenize", headers=self.rec,
                                json={"token": tok_b, "reason": "回访", "approval_id": ap2["id"]})
        self.assertEqual(resp.status_code, 403)
        self.assertEqual(resp.json()["code"], "approval_not_approved")

        # only admin/operations may decide; auditor cannot request approvals
        ap3 = request_approval(self.client, self.rec, "detokenize", tok_a, "回访")
        rec_decide = self.client.post(f"/api/v1/approvals/{ap3['id']}/decision", headers=self.rec,
                                      json={"approve": True})
        self.assertEqual(rec_decide.status_code, 403)
        self.assertEqual(rec_decide.json()["code"], "forbidden_role")
        aud_req = self.client.post("/api/v1/approvals", headers=self.auditor,
                                   json={"action": "detokenize", "target": tok_a, "reason": "审计查看"})
        self.assertEqual(aud_req.status_code, 403)
        self.assertEqual(aud_req.json()["code"], "forbidden_role")

    def test_copy_requires_approval_and_scope_filters(self):
        cand = create_candidate(self.client, self.admin, "成都市", "st-001",
                                name="张三", phone="13855550005", birth_ym="1995-05")
        cid = cand["candidate_id"]
        no_approval = self.client.get(
            "/api/v1/candidates/%s/copy?reason=%s" % (cid, "%E6%8F%90%E4%BE%9B%E5%89%AF%E6%9C%AC"),
            headers=self.rec,
        )
        self.assertEqual(no_approval.status_code, 403)
        self.assertEqual(no_approval.json()["code"], "approval_required")
        copy = approved_copy(self.client, self.rec, cid, "提供副本")
        self.assertEqual(copy.status_code, 200, copy.text)
        self.assertEqual(copy.json()["phone_masked"], "138****0005")
        self.assertNotIn("13855550005", copy.text)

        # approval list: recruiter sees only own; ops_cq (重庆) cannot see 成都 target
        mine = self.client.get("/api/v1/approvals", headers=self.rec)
        self.assertEqual(mine.status_code, 200)
        self.assertTrue(all(a["requester"] == "rec_cd" for a in mine.json()))
        other_city = self.client.get("/api/v1/approvals", headers=self.ops_cq).json()
        self.assertFalse(any(a["target"] == cid for a in other_city))
        chengdu_ops = self.client.get("/api/v1/approvals", headers=self.ops_cd).json()
        self.assertTrue(any(a["target"] == cid for a in chengdu_ops))

    def test_approval_single_use_under_concurrency(self):
        tok = self._token("13855550009")
        ap = request_approval(self.client, self.rec, "detokenize", tok, "并发核验")
        approve(self.client, self.rec, ap["id"])

        def fire(_):
            resp = self.client.post("/api/v1/vault/detokenize", headers=self.rec,
                                    json={"token": tok, "reason": "并发核验", "approval_id": ap["id"]})
            return resp.status_code

        with ThreadPoolExecutor(max_workers=5) as pool:
            statuses = list(pool.map(fire, range(5)))
        self.assertEqual(statuses.count(200), 1, statuses)
        self.assertEqual(statuses.count(403), 4, statuses)

        # concurrent approve/reject decisions on one pending request: exactly one wins
        ap2 = request_approval(self.client, self.rec, "detokenize", tok, "并发决定")

        def decide(flag):
            resp = self.client.post(f"/api/v1/approvals/{ap2['id']}/decision", headers=self.admin,
                                    json={"approve": flag})
            return resp.status_code

        with ThreadPoolExecutor(max_workers=2) as pool:
            decision_statuses = list(pool.map(decide, [True, False]))
        self.assertEqual(sorted(decision_statuses), [200, 409], decision_statuses)


if __name__ == "__main__":
    unittest.main()
