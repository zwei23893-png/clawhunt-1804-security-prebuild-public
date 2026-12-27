import json
import unittest

from sqlalchemy import text

from helpers import approved_detokenize, create_candidate, login, make_client


class VaultTests(unittest.TestCase):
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

    def test_tokenize_detokenize_and_masking(self):
        cand = create_candidate(self.client, self.admin, "成都市", "st-001",
                                name="张三", phone="13812345678",
                                area="成都市高新区天府三街218号")
        name_tok = cand["name_token"]
        phone_tok = cand["phone_token"]
        area_tok = cand["area_token"]

        resp = self.client.post("/api/v1/vault/tokenize", headers=self.rec,
                                json={"type": "phone", "value": "138-0000-8000", "city": "成都市", "station_id": "st-001"})
        self.assertEqual(resp.status_code, 200, resp.text)
        data = resp.json()
        self.assertTrue(data["token"].startswith("tok_"))
        self.assertEqual(data["masked"], "138****8000")
        self.assertTrue(data["key_id"].startswith("k"))

        resp = self.client.post("/api/v1/vault/tokenize", headers=self.rec,
                                json={"type": "name", "value": "王小明", "city": "成都市", "station_id": "st-001"})
        self.assertEqual(resp.json()["masked"], "王**")

        resp = approved_detokenize(self.client, self.rec, phone_tok, "回访候选人")
        self.assertEqual(resp.status_code, 200, resp.text)
        self.assertEqual(resp.json()["value"], "13812345678")
        self.assertTrue(resp.json()["audit"])

        resp = approved_detokenize(self.client, self.rec, name_tok, "核对姓名")
        self.assertEqual(resp.json()["value"], "张三")
        resp = approved_detokenize(self.client, self.rec, area_tok, "安排到站")
        self.assertEqual(resp.json()["value"], "成都市高新区天府三街218号")

        entries = self.client.get("/api/v1/audit/entries?limit=500&order=desc", headers=self.auditor)
        self.assertEqual(entries.status_code, 200)
        actions = [(e["action"], e["outcome"]) for e in entries.json()]
        self.assertIn(("vault.detokenize", "success"), actions)
        blob = json.dumps(entries.json(), ensure_ascii=False)
        self.assertNotIn("13812345678", blob)
        self.assertNotIn("138-0000-8000", blob)

    def test_direct_db_query_has_no_plaintext(self):
        from app.db import SessionLocal

        phone = "13987654321"
        name = "李四"
        id_card = "510100199001011234"
        bank = "6222021234567890"
        addr = "成都市锦江区春熙路88号"
        tokens = {}
        for kind, value in (("phone", phone), ("name", name), ("id_card", id_card),
                            ("bank_card", bank), ("address", addr)):
            resp = self.client.post("/api/v1/vault/tokenize", headers=self.admin,
                                    json={"type": kind, "value": value, "city": "成都市", "station_id": "st-001"})
            self.assertEqual(resp.status_code, 200, resp.text)
            tokens[kind] = resp.json()["token"]

        db = SessionLocal()
        try:
            rows = db.execute(text("SELECT * FROM vault_tokens")).fetchall()
        finally:
            db.close()
        serialized = "\n".join(str(tuple(r)) for r in rows)
        for plain in (phone, name, id_card, bank, addr):
            self.assertNotIn(plain, serialized, f"plaintext {plain!r} found in vault_tokens table")
        for tok in tokens.values():
            self.assertIn(tok, serialized)

    def test_key_rotation_keeps_old_tokens_decryptable(self):
        resp = self.client.post("/api/v1/vault/tokenize", headers=self.admin,
                                json={"type": "phone", "value": "13700001111", "city": "成都市", "station_id": "st-001"})
        old = resp.json()

        rot = self.client.post("/api/v1/vault/rotate", headers=self.admin)
        self.assertEqual(rot.status_code, 200, rot.text)
        new_key = rot.json()["active_key_id"]
        self.assertNotEqual(new_key, old["key_id"])
        self.assertTrue(rot.json()["rotated_at"])

        resp2 = self.client.post("/api/v1/vault/tokenize", headers=self.admin,
                                 json={"type": "phone", "value": "13700002222", "city": "成都市", "station_id": "st-001"})
        new = resp2.json()
        self.assertEqual(new["key_id"], new_key)

        # old token (encrypted with previous key) still decrypts after rotation
        d_old = approved_detokenize(self.client, self.admin, old["token"], "密钥轮换后解密旧数据")
        self.assertEqual(d_old.status_code, 200, d_old.text)
        self.assertEqual(d_old.json()["value"], "13700001111")
        d_new = approved_detokenize(self.client, self.admin, new["token"], "轮换后新数据")
        self.assertEqual(d_new.json()["value"], "13700002222")

    def test_error_bodies_are_top_level_code_message(self):
        resp = self.client.post("/api/v1/vault/tokenize", headers=self.admin,
                                json={"type": "not-a-type", "value": "x"})
        self.assertEqual(resp.status_code, 422)
        self.assertEqual(set(resp.json().keys()), {"code", "message"})
        self.assertEqual(resp.json()["code"], "validation_error")

        resp = self.client.post("/api/v1/vault/detokenize", headers=self.admin,
                                json={"token": "tok_does_not_exist", "reason": "x"})
        self.assertEqual(resp.status_code, 404)
        self.assertEqual(set(resp.json().keys()), {"code", "message"})
        self.assertEqual(resp.json()["code"], "token_not_found")


if __name__ == "__main__":
    unittest.main()
