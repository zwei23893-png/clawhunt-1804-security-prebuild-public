import json
import unittest

from helpers import ROOT

import sys

sys.path.insert(0, str(ROOT / "api"))
from app.masking import evaluate_samples, mask_text, restore_text  # noqa: E402


class MaskingTests(unittest.TestCase):
    def test_labeled_sample_set_meets_targets(self):
        samples = json.loads((ROOT / "data" / "masking_samples_200.json").read_text(encoding="utf-8"))
        self.assertGreaterEqual(len(samples), 200)
        report = evaluate_samples(samples)
        self.assertTrue(report["passed"], report)
        self.assertGreaterEqual(report["recall"]["phone"], 1.0)
        self.assertGreaterEqual(report["recall"]["id_card"], 1.0)
        self.assertGreaterEqual(report["recall"]["name"], 0.95)
        self.assertGreaterEqual(report["recall"]["address"], 0.95)
        self.assertLessEqual(report["false_discovery_rate"], 0.05)
        self.assertLessEqual(report["false_positive_sample_rate"], 0.05)
        print(f"\nmasking samples={report['samples']} recalls={report['recall']} "
              f"fdr={report['false_discovery_rate']} "
              f"fp_sample_rate={report['false_positive_sample_rate']} "
              f"({report['negative_samples_with_detections']}/{report['negative_samples']})")

    def test_mask_restore_roundtrip_and_placeholders(self):
        text = ("我叫张三，电话 138-0000-1234，身份证号 510100199806121234，"
                "银行卡 6222 0212 3456 7890，住在成都市高新区天府三街218号。")
        result = mask_text(text)
        masked = result["masked"]
        for plain in ("张三", "138-0000-1234", "510100199806121234",
                      "6222 0212 3456 7890", "成都市高新区天府三街218号"):
            self.assertNotIn(plain, masked)
        for placeholder in ("[name_1]", "[phone_1]", "[id_card_1]", "[bank_card_1]", "[address_1]"):
            self.assertIn(placeholder, masked)
        self.assertEqual(restore_text(masked, result["mapping"]), text)

    def test_edge_case_formats(self):
        cases = [
            ("手机：138 0000 1111", "138 0000 1111", "phone"),
            ("备用 +86-139-0000-2222", "+86-139-0000-2222", "phone"),
            ("身份证 51010019900101123X 已核对", "51010019900101123X", "id_card"),
            ("卡号 6222-0212-3456-7890", "6222-0212-3456-7890", "bank_card"),
            ("外宾姓名：John Smith", "John Smith", "name"),
            ("地址：四川成都高新 区 天府三街 218号", "四川成都高新 区 天府三街 218号", "address"),
            ("回访张三，确认到岗时间", "张三", "name"),
            ("我老公叫张三", "张三", "name"),
            ("银行卡号 622202123456789012", "622202123456789012", "bank_card"),
            ("身份证号 510100199806121234", "510100199806121234", "id_card"),
        ]
        for text, value, kind in cases:
            result = mask_text(text)
            entities = {(e["type"], e["value"]) for e in result["entities"]}
            self.assertIn((kind, value), entities, f"{text!r} -> {entities}")
            self.assertNotIn(value, result["masked"])
        for text in ("安排面试请准时。", "联系客服处理。", "通知张先生明天到岗。"):
            self.assertEqual(mask_text(text)["entities"], [], f"unexpected detection in {text!r}")


if __name__ == "__main__":
    unittest.main()
