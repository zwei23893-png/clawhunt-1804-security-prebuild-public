import json
import unittest

from helpers import approved_detokenize, create_candidate, login, make_client


class RbacScopeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = make_client()
        cls.client.__enter__()
        cls.admin = login(cls.client, "admin")
        cls.ops_cd = login(cls.client, "ops_cd")
        cls.ops_cq = login(cls.client, "ops_cq")
        cls.rec_cd = login(cls.client, "rec_cd")
        cls.mgr_cd = login(cls.client, "mgr_cd")
        cls.mgr_cq = login(cls.client, "mgr_cq")
        cls.auditor = login(cls.client, "auditor")

        cls.c_cd1 = create_candidate(cls.client, cls.admin, "成都市", "st-001", name="张三", phone="13811110001")
        cls.c_cd2 = create_candidate(cls.client, cls.admin, "成都市", "st-002", name="李四", phone="13811110002")
        cls.c_cq1 = create_candidate(cls.client, cls.admin, "重庆市", "st-101", name="王五", phone="13811110003")

        cls.t_cd1 = cls._token_for("成都市", "st-001", "13811120001")
        cls.t_cd2 = cls._token_for("成都市", "st-002", "13811120002")
        cls.t_cq1 = cls._token_for("重庆市", "st-101", "13811120003")

    @classmethod
    def _token_for(cls, city, station, value):
        resp = cls.client.post("/api/v1/vault/tokenize", headers=cls.admin,
                               json={"type": "phone", "value": value, "city": city, "station_id": station})
        assert resp.status_code == 200, resp.text
        return resp.json()["token"]

    @classmethod
    def tearDownClass(cls):
        cls.client.__exit__(None, None, None)

    def _get(self, cid, headers):
        return self.client.get(f"/api/v1/candidates/{cid}", headers=headers)

    def _detok(self, token, headers, reason="招聘核验"):
        return self.client.post("/api/v1/vault/detokenize", headers=headers,
                                json={"token": token, "reason": reason})

    def _assert_out_of_scope(self, resp):
        self.assertEqual(resp.status_code, 403, resp.text)
        self.assertEqual(resp.json()["code"], "scope_denied")
        self.assertEqual(set(resp.json().keys()), {"code", "message"})

    def _assert_detok_forbidden(self, resp):
        self.assertEqual(resp.status_code, 403, resp.text)
        self.assertEqual(resp.json()["code"], "detokenize_forbidden")

    def test_recruiter_city_and_station_scope(self):
        self.assertEqual(self._get(self.c_cd1["candidate_id"], self.rec_cd).status_code, 200)
        self._assert_out_of_scope(self._get(self.c_cd2["candidate_id"], self.rec_cd))
        self._assert_out_of_scope(self._get(self.c_cq1["candidate_id"], self.rec_cd))
        self.assertEqual(approved_detokenize(self.client, self.rec_cd, self.t_cd1, "招聘核验").status_code, 200)
        self._assert_detok_forbidden(self._detok(self.t_cd2, self.rec_cd))
        self._assert_detok_forbidden(self._detok(self.t_cq1, self.rec_cd))

        # create outside scope is rejected
        resp = self.client.post("/api/v1/candidates", headers=self.rec_cd, json={
            "name": "张三", "phone": "13811119999", "area": "重庆市渝中区解放碑1号",
            "city": "重庆市", "station_id": "st-101",
        })
        self._assert_out_of_scope(resp)

        listed = self.client.get("/api/v1/candidates", headers=self.rec_cd)
        self.assertEqual(listed.status_code, 200)
        ids = {c["candidate_id"] for c in listed.json()}
        self.assertIn(self.c_cd1["candidate_id"], ids)
        self.assertNotIn(self.c_cd2["candidate_id"], ids)
        self.assertNotIn(self.c_cq1["candidate_id"], ids)
        for c in listed.json():
            self.assertEqual(c["city"], "成都市")
            self.assertEqual(c["station_id"], "st-001")

    def test_station_manager_scope(self):
        self.assertEqual(self._get(self.c_cd1["candidate_id"], self.mgr_cd).status_code, 200)
        self._assert_out_of_scope(self._get(self.c_cd2["candidate_id"], self.mgr_cd))
        self._assert_out_of_scope(self._get(self.c_cq1["candidate_id"], self.mgr_cd))
        self.assertEqual(approved_detokenize(self.client, self.mgr_cd, self.t_cd1, "招聘核验").status_code, 200)
        self._assert_detok_forbidden(self._detok(self.t_cd2, self.mgr_cd))
        self._assert_detok_forbidden(self._detok(self.t_cq1, self.mgr_cd))

        self.assertEqual(self._get(self.c_cq1["candidate_id"], self.mgr_cq).status_code, 200)
        self._assert_out_of_scope(self._get(self.c_cd1["candidate_id"], self.mgr_cq))

    def test_operations_city_scope(self):
        self.assertEqual(self._get(self.c_cd1["candidate_id"], self.ops_cd).status_code, 200)
        self.assertEqual(self._get(self.c_cd2["candidate_id"], self.ops_cd).status_code, 200)
        self._assert_out_of_scope(self._get(self.c_cq1["candidate_id"], self.ops_cd))
        self.assertEqual(approved_detokenize(self.client, self.ops_cd, self.t_cd1, "招聘核验").status_code, 200)
        self.assertEqual(approved_detokenize(self.client, self.ops_cd, self.t_cd2, "招聘核验").status_code, 200)
        self._assert_detok_forbidden(self._detok(self.t_cq1, self.ops_cd))

        self.assertEqual(self._get(self.c_cq1["candidate_id"], self.ops_cq).status_code, 200)
        self._assert_out_of_scope(self._get(self.c_cd1["candidate_id"], self.ops_cq))

    def test_admin_has_global_scope(self):
        for c in (self.c_cd1, self.c_cd2, self.c_cq1):
            self.assertEqual(self._get(c["candidate_id"], self.admin).status_code, 200)
        for tok in (self.t_cd1, self.t_cd2, self.t_cq1):
            resp = approved_detokenize(self.client, self.admin, tok, "招聘核验")
            self.assertEqual(resp.status_code, 200, resp.text)

    def test_auditor_has_no_data_access(self):
        resp = self.client.get("/api/v1/candidates", headers=self.auditor)
        self.assertEqual(resp.status_code, 403)
        self.assertEqual(resp.json()["code"], "forbidden_role")
        resp = self._get(self.c_cd1["candidate_id"], self.auditor)
        self.assertEqual(resp.status_code, 403)
        self.assertEqual(resp.json()["code"], "forbidden_role")
        resp = self._detok(self.t_cd1, self.auditor)
        self._assert_detok_forbidden(resp)
        self.assertEqual(self.client.get("/api/v1/audit/entries", headers=self.auditor).status_code, 200)
        self.assertEqual(self.client.get("/api/v1/audit/verify", headers=self.auditor).status_code, 200)
        self.assertEqual(self.client.get("/api/v1/deletion-records", headers=self.auditor).status_code, 200)

        # the auditor's denied detokenize attempt is in the audit trail
        entries = self.client.get("/api/v1/audit/entries?limit=500&order=desc", headers=self.auditor).json()
        denied = [e for e in entries if e["action"] == "vault.detokenize" and e["outcome"] == "denied"
                  and e["actor"] == "auditor" and e["detail"].get("denial") == "no_permission"]
        self.assertTrue(denied)

    def test_response_bodies_do_not_leak_plaintext(self):
        resp = self._get(self.c_cd1["candidate_id"], self.admin)
        blob = json.dumps(resp.json(), ensure_ascii=False)
        self.assertNotIn("13811110001", blob)
        self.assertNotIn("张三", blob)
        self.assertIn("name_token", blob)


if __name__ == "__main__":
    unittest.main()
