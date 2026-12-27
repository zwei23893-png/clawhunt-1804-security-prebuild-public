"""Offline regression tests for synthetic masking fixtures."""
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "api"))
sys.path.insert(0, str(ROOT / "tools"))

from app.masking import evaluate_samples, mask_text, restore_text  # noqa: E402
from eval_adversarial import SAMPLES, evaluate_adversarial  # noqa: E402
from make_adversarial_samples import build_samples  # noqa: E402


class AdversarialMaskingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.samples = json.loads(SAMPLES.read_text(encoding="utf-8"))

    def check_metrics(self, report):
        self.assertTrue(report["passed"], report)
        for kind in ("phone", "id_card"):
            self.assertEqual(report["recall"][kind], 1.0)
        for kind in ("name", "address"):
            self.assertGreaterEqual(report["recall"][kind], 0.95)
        self.assertLessEqual(report["false_discovery_rate"], 0.05)
        self.assertLessEqual(report["false_positive_sample_rate"], 0.05)
        self.assertEqual(report["false_positives"], 0)
        self.assertEqual(report["hits"], report["totals"])
        print(f"\nsamples={report['samples']} hits={report['hits']} "
              f"fdr={report['false_discovery_rate']} "
              f"negative triggers={report['negative_samples_with_detections']}/{report['negative_samples']}")

    def test_original_metrics(self):
        samples = json.loads((ROOT / "data/masking_samples_200.json").read_text(encoding="utf-8"))
        report = evaluate_samples(samples)
        self.assertEqual(report["samples"], 328)
        self.assertEqual(report["negative_samples"], 56)
        self.assertEqual(report["totals"], dict(phone=94, id_card=55, bank_card=56, name=115, address=72))
        self.check_metrics(report)

    def test_adversarial_metrics(self):
        self.assertEqual(self.samples, build_samples())
        self.assertGreaterEqual(len(self.samples), 80)
        self.assertEqual(len({s["id"] for s in self.samples}), len(self.samples))
        report = evaluate_adversarial(self.samples)
        self.assertGreaterEqual(report["negative_samples"], 20)
        self.assertEqual(report["mismatch_sample_ids"], [])
        self.check_metrics(report)

    def test_gate_rejects_unlabeled_and_missing_entities(self):
        # Neither an extra detection nor a missing bank card fails SDK recall targets alone.
        for text, labels in [("电话：13800000000", []),
                             ("卡号缺失", [{"type": "bank_card", "value": "6222000000000000"}])]:
            with self.subTest(text=text):
                report = evaluate_adversarial(self.samples + [{"id": -1, "text": text, "entities": labels}])
                self.assertFalse(report["passed"])
                self.assertEqual(report["mismatch_sample_ids"], [-1])

    def check_spans(self, text, expected):
        result = mask_text(text)
        entities = result["entities"]
        self.assertEqual([(e["type"], e["value"]) for e in entities], expected)
        cursor = 0
        parts = []
        for e in entities:
            self.assertGreaterEqual(e["start"], cursor)
            self.assertEqual(text[e["start"]:e["end"]], e["value"])
            parts.extend((text[cursor:e["start"]], e["placeholder"]))
            cursor = e["end"]
        self.assertEqual(result["masked"], "".join(parts) + text[cursor:])
        self.assertEqual(restore_text(result["masked"], result["mapping"]), text)
        return result["masked"]

    def test_exact_spans_and_roundtrip(self):
        for sample in self.samples:
            with self.subTest(sample_id=sample["id"]):
                self.check_spans(sample["text"], [(e["type"], e["value"]) for e in sample["entities"]])

    def test_required_phones_and_all_split_positions(self):
        numbers = [
            "1 3 8 0 0 0 0 0 0 0 0", "1-3-8-0-0-0-0-0-0-0-0", "1 38 0000 0000",
            "+86 1 38 0000 0000", "138.0000.0000", "(138) 0000-0000",
            "138\u200b0000\u200b0000", "１３８００００００００", "（ 138 0000 0000 ）",
        ]
        digits = "17600000000"
        for i in range(1, len(digits)):
            for sep in (" ", "-", ".", "\u200b", "\u200c", "\u200d", "\ufeff", "．", "－"):
                for prefix in ("", "+86 "):
                    numbers.append(prefix + digits[:i] + sep + digits[i:])
            numbers.append(digits[:i] + "(" + digits[i] + ")" + digits[i+1:])
        for number in numbers:
            with self.subTest(number=number):
                masked = self.check_spans("📞" + number + "。", [("phone", number)])
                self.assertEqual(masked, "📞[phone_1]。")

    def test_required_addresses_and_names(self):
        cases = [
            ("地址：", "四川省 成都市 武侯区 人民南路 四段 3 号"),
            ("", "成都 高新区 天府三街 218 号"),
            ("收件地址: ", "四川成都 高新区 天府三街218号"),
            ("", "成都市 高新区 天府三街 218 号 3 栋 2 单元 501 室"),
            ("", "四川省成都市高新 区天府三街218号"),
            ("请前往 ", "浙江 省 杭州 市 西湖 区 文三 路 90 号"),
        ]
        for cue, address in cases:
            with self.subTest(address=address):
                self.assertEqual(self.check_spans(cue + address, [("address", address)]), cue + "[address_1]")
        for cue, name in [
            ("联系人：", "John A. Smith"), ("姓名：", "José García"), ("Name: ", "O'Connor"),
            ("姓名：", "LI Ming"), ("Ms. ", "Anna van der Berg"), ("联系人：", "Michael O'Neil"),
        ]:
            with self.subTest(name=name):
                self.assertEqual(self.check_spans(cue + name, [("name", name)]), cue + "[name_1]")

    def test_adjacent_fields_and_overlap(self):
        self.check_spans("姓名：张三 成都 高新区 天府三街 218 号 13800000000", [
            ("name", "张三"), ("address", "成都 高新区 天府三街 218 号"), ("phone", "13800000000"),
        ])
        self.check_spans("Name: John Smith Phone: 1-5600000050", [
            ("name", "John Smith"), ("phone", "1-5600000050"),
        ])
        self.check_spans("姓名：John.Smith", [("name", "John.Smith")])
        self.check_spans("地址：成都 高新区 晴空街 2 号 手机号 1 38 0000 0000", [
            ("address", "成都 高新区 晴空街 2 号"), ("phone", "1 38 0000 0000"),
        ])
        self.check_spans("卡号 6222 0000 1380 0000 000", [("bank_card", "6222 0000 1380 0000 000")])

    def test_dotted_number_context_and_ipv4(self):
        for text in (
            "服务器内网 IP 为 192.168.100.10，端口 8080。", "网关地址 172.16.100.100 已连通。",
            "单价 138.00 (100000) 已确认。", "区间 13.5 - 18.50 - 2026 汇总。",
            "订单金额 138.0000.0000 元", "价格 1.3800000000 元", "价格 1.3800000000",
            "138.0000.0000 元", "会议时间：14:00-15:30", "138.00 (100000)",
            "138.00(100000)", "13.5-18.50-2026", "13.5 - 18.50 - 2026", "版本 1.38.0000.0000", "地址 １９２．１６８．１００．１０",
            "订单号 13020261227 已出库。", "资产编码 1380-0000-000-9 已入库。",
        ):
            with self.subTest(text=text):
                self.check_spans(text, [])
        for label in ("Release", "build", "version", "ver", "版本号", "v"):
            with self.subTest(label=label):
                self.check_spans(f"升级包 {label} 1.38.0000.0000 已签名。", [])
        for number in (
            "138.0000.0000", "17.70000.0013", "1.800.000.0014", "+86.18.8000.00019",
            "1(5)2.0000.0028", "+86 (136) 1111.2222", "+86 192.168.100.10",
            "192.168.010.10", "192.168.256.10",
        ):
            with self.subTest(number=number):
                self.check_spans("回拨 " + number, [("phone", number)])

    def test_rich_text_numbers(self):
        for number in ("138–0000–1234", "138—0000—1234", "138\u00ad0000\u00ad1234",
                       "028-8888-1234", "0755—8888—1234", "028–888–1234"):
            with self.subTest(number=number):
                self.assertEqual(self.check_spans(number, [("phone", number)]), "[phone_1]")

    def test_address_context_and_field_boundaries(self):
        destination = "成都 高新区 天府三街 218 号"
        for prefix, place, suffix in (
            ("请把合同寄到 ", destination, "，谢谢。"), ("今天面试地点 ", destination, "。"),
            ("明天上午去 ", "武侯区 人民南路 3 号", "。"),
            ("请送至 ", "高新区 晴空路 8 号", "。"),
            ("地址：", "四川 成都 高新区 天府三街 218 号", ""),
            ("地址：", "广州 天河区 体育西路 101 号", ""),
            ("地址：", "浙江 杭州 西湖区 文三路 90 号", ""),
        ):
            with self.subTest(prefix=prefix, place=place):
                masked = self.check_spans(prefix + place + suffix, [("address", place)])
                self.assertEqual(masked, prefix + "[address_1]" + suffix)
        for field in ("订单号", "工号", "编号"):
            self.check_spans(f"地址：{destination} {field} 9988", [("address", destination)])
        masked = self.check_spans("收货人王五 " + destination, [("name", "王五"), ("address", destination)])
        self.assertEqual(masked, "收货人[name_1] [address_1]")
        for newline in ("\n", "\r", "\r\n", "\u2028"):
            self.check_spans("意向区域：成都市高新区" + newline + "培训中心3楼面试", [])
            self.check_spans(destination + newline + "云杉公寓 C 座 1201 室",
                             [("address", destination), ("address", "云杉公寓 C 座 1201 室")])
        self.check_spans("请前往客服中心1号窗口办理入职。", [])
        self.check_spans("地址：培训中心3楼", [("address", "培训中心3楼")])

    def test_person_vs_platform_labels(self):
        for text in ("Name: Smith", "Dr. Smith", "Dr. Smith will review the case."):
            self.check_spans(text, [("name", "Smith")])
        self.check_spans("Name: Elena Morales Team Lead", [("name", "Elena Morales")])
        for text in ("Mr. Robot is a TV show.", "Station Name: Chengdu North",
                     "App Name: Rider Helper", "Service Name: City Helper", "City Name: New York",
                     "System Name: Rider Helper", "Model Name: GPT-4.2", "Product Name: Alpha Beta"):
            with self.subTest(text=text):
                self.check_spans(text, [])

    def test_duplicate_entity_counts(self):
        entity = {"type": "phone", "value": "13800001234"}
        text = "备用 13800001234，回拨 13800001234"
        for count, hits, extras in ((1, 1, 1), (2, 2, 0), (3, 2, 0)):
            with self.subTest(labels=count):
                report = evaluate_samples([{"id": 1, "text": text, "entities": [entity] * count}])
                self.assertEqual(report["totals"]["phone"], count)
                self.assertEqual(report["hits"]["phone"], hits)
                self.assertEqual(report["recall"]["phone"], hits / count)
                self.assertEqual(report["false_positives"], extras)
                self.assertEqual(report["false_discovery_rate"], extras / 2)

    def test_reserved_placeholders(self):
        text = "原日志含 [phone_1]，回拨 13800001234"
        masked = self.check_spans(text, [("phone", "13800001234")])
        self.assertEqual(masked, "原日志含 [phone_1]，回拨 [phone_2]")

    def test_required_negatives(self):
        for text in (
            "安排面试请准时。", "联系客服处理。", "通知张先生明天到岗。",
            "Mr. Robot is a TV show.", "地址在成都市高新区，请在二楼等候。",
            "会议时间：10:30-11:30，地点另行通知。", "订单号 20261227001 已发货。",
            "编号：AB12-34CD，请核对。", "价格是 ¥12,800，含税。",
            "我是来做技术支持，不是来面试的。", "Model Name: GPT-Pro",
            "Product Name: Alpha Beta", "版本号：1.38.0000.0000 已发布。",
        ):
            with self.subTest(text=text):
                self.check_spans(text, [])


if __name__ == "__main__":
    unittest.main()
