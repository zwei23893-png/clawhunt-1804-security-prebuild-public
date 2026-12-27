#!/usr/bin/env python3
"""Build deterministic, synthetic masking fixtures without consulting the SDK."""
import json
from pathlib import Path

OUTPUT = Path(__file__).resolve().parents[1] / "data" / "masking_adversarial_samples.json"

PHONES = [
    "1 3 8 0 0 0 0 0 0 0 0", "1-3-8-0-0-0-0-0-0-0-0", "1 38 0000 0000",
    "+86 1 38 0000 0000", "138.0000.0000", "(138) 0000-0000",
    "138\u200b0000\u200b0000", "１３８００００００００",
    "13 90000 0011", "15-60000-0012", "17.70000.0013", "1.800.000.0014",
    "(19) 9000 00015", "18(600)00-0016", "158 0000 (0017)",
    "+86-(133)-0000-0018", "+86.18.8000.00019", "86 1-5-0 0000 0020",
    "1\u200c31 0000-0021", "18\u200d20000.0022", "1\ufeff3300000023",
    "+8\u200b6 1\u200d8 9-0000-0024", "＋８６（１５９）００００－００２５",
    "１３．６００００．００２６", "1３７　００００　0027", "1(5)2.0000.0028",
    "028-00000029", "010 00000030", "(021) 00000031", "０７５５－００００００３２",
]

ADDRESSES = [
    "四川省 成都市 武侯区 人民南路 四段 3 号",
    "成都 高新区 天府三街 218 号",
    "四川成都 高新区 天府三街218号",
    "成都市 高新区 天府三街 218 号 3 栋 2 单元 501 室",
    "四川省成都市高新 区天府三街218号",
    "浙江 杭州 西湖区 测试路 18 号", "江苏南京 鼓楼区 星云巷 6 号",
    "湖北省 武汉 洪山区 云朵街 20 号 2 幢 703 室",
    "广东省深圳市 南山 区 晨光大道 26 号 A 座 9 层",
    "上海市　浦东新区　星光路　42 号", "重庆 渝中区 晴空街 3 号院",
    "星海社区 4 栋 2 单元 301 室", "晴空小区 7 号楼 2 单元 201 室",
    "明月花园 二期 11 栋 5 单元 801 室", "云杉公寓 C 座 1201 室",
    "杭州市 西湖区 蓝桥社区 6 幢 202 室", "西安 雁塔区 星河小区 9 栋 8 层",
    "北京市 朝阳区 晴空路 10 号 星云大厦 B 座 502 室",
    "福建省 厦门市 思明区 晨风路 5 号 1 栋 2 单元 302 室",
    "南京市\t鼓楼区\t云帆街 8 号", "苏州 工业园区 绿茵路 3 号 2 栋",
]

NAMES = [
    ("联系人：", "John A. Smith"), ("姓名：", "José García"),
    ("Name: ", "O'Connor"), ("姓名：", "LI Ming"),
    ("Ms. ", "Anna van der Berg"), ("联系人：", "Michael O'Neil"),
    ("申请人：", "Mary-Jane Watson"), ("收件人：", "JOHN SMITH"),
    ("候选人：", "Luis de la Cruz"), ("姓名：", "Müller"),
    ("Dr. ", "Zoë Müller"), ("Mr. ", "René D'Arcy"),
    ("我叫", "Ana María López"), ("姓名：", "Jörg A. Weiß"),
    ("客户：", "ÉLISE MARTIN"), ("name: ", "Sean O’Riley"),
    ("Prof. ", "Hanna von Stein"), ("姓名：", "Jean-Pierre Dupré"),
    ("Mrs. ", "Ana P. de la Rosa"), ("Name: ", "Nora K. J. Lane"),
    ("联系人：", "Léa da Silva"), ("Name: ", "CHEN Wei"),
]

NEGATIVES = [
    "安排面试请准时。", "联系客服处理。", "通知张先生明天到岗。",
    "Mr. Robot is a TV show.", "地址在成都市高新区，请在二楼等候。",
    "会议时间：10:30-11:30，地点另行通知。", "订单号 20261227001 已发货。",
    "编号：AB12-34CD，请核对。", "价格是 ¥12,800，含税。",
    "我是来做技术支持，不是来面试的。",
    "发货日期 2026-12-27，预计 2027.01.02 送达。", "今日时段 13:00 至 18:30。",
    "快递单号 SF202612270089，运输中。", "发票编号 Z13800000000X 已作废。",
    "报价 ￥１２，８００．００ 元，折扣另计。", "成都 高新区 招聘会下周开始。",
    "范围：四川省 成都市 武侯区。", "仅限上海市浦东新区，具体地点待定。",
    "武汉 洪山区有雨，出门带伞。", "新模型 Nova-Lite 版本 v1.3.8 已发布。",
    "软件版本 v1.38.0000.0000-beta 可更新。", "Model Name: GPT-4.2",
    "Open Data Forum opens today.", "请在下午三点前确认参会人数。",
    "联系人工客服请按零。", "系统编号 13.8000.0000，已归档。",
    "这是一个没有个人信息的合成示例。", "本周（１３８）份问卷已回收。",
]


def build_samples():
    rows = []

    def add(*parts):
        # Literal text and (type, value) segments share one source of truth.
        text = "".join(p if isinstance(p, str) else p[1] for p in parts)
        entities = [{"type": p[0], "value": p[1]} for p in parts if isinstance(p, tuple)]
        rows.append({"id": len(rows) + 1, "text": text, "entities": entities})

    for i, number in enumerate(PHONES):
        add(("电话：", "请回拨 ", "备用号码 ", "手机或座机：")[i % 4], ("phone", number), "，谢谢。")
    for i, address in enumerate(ADDRESSES):
        add(("地址：", "", "收件地址: ", "我住在")[i % 4], ("address", address), "。")
    for cue, name in NAMES:
        add(cue, ("name", name), " 已确认。")
    add("主号 ", ("phone", "13.80000.0041"), "，备用 ", ("phone", "028-00000042"), "。")
    add("联系人：", ("name", "Lara O'Bell"), "，请拨 ", ("phone", "1 85-0000-0043"), "。")
    add("我叫", ("name", "张三"), "，住在", ("address", "成都 金牛区 星海路 9 号"),
        "，电话 ", ("phone", "１３１－００００－００４４"), "。")
    for i, (cue, name) in enumerate(NAMES[:10]):
        # Synthetic serials only. No lookup or real account validation.
        add(cue, ("name", name), "，电话 ", ("phone", PHONES[2 * i + 1]),
            "，身份证 ", ("id_card", f"5101001990020{i % 9 + 1}00{i}X"),
            "，银行卡 ", ("bank_card", f"6222 0000 0000 {1000 + i}"),
            "，地址：", ("address", ADDRESSES[2 * i]), "。")
    for text in NEGATIVES:
        add(text)

    # Append review cases so the first 114 IDs and labels stay stable.
    for text in (
        "服务器内网 IP 为 192.168.100.10，端口 8080。", "网关地址 172.16.100.100 已连通。",
        "单价 138.00 (100000) 已确认。", "区间 13.5 - 18.50 - 2026 汇总。",
        "订单金额 138.0000.0000 元", "价格 1.3800000000 元", "138.0000.0000 元",
        "价格 1.3800000000", "138.00 (100000)", "13.5 - 18.50 - 2026",
        "订单号 13020261227 已出库。", "资产编码 1380-0000-000-9 已入库。",
        "会议时间：14:00-15:30，请准时参会。", "会议时间：14:00-15:30",
        "Station Name: Chengdu North", "App Name: Rider Helper", "City Name: New York",
        "System Name: Rider Helper", "Service Name: City Helper", "Product Name: Alpha Beta",
        "意向区域：成都市高新区\n培训中心3楼面试", "请前往客服中心1号窗口办理入职。",
        "Mr. Robot season 4 is great.", "网段 192.168.255.99 有更新。",
    ):
        add(text)
    for label in ("Release", "build", "version", "ver", "版本号", "v"):
        add(f"升级包 {label} 1.38.0000.0000 已签名。")
    for dash in ("–", "—"):
        add("致电 ", ("phone", f"138{dash}0000{dash}1234"), " 确认")
    for number in ("028-8888-1234", "0755—8888—1234", "028–888–1234"):
        add("座机 ", ("phone", number))
    add("电话 ", ("phone", "138\u00ad0000\u00ad1234"))
    add("回拨 ", ("phone", "+86 (136) 1111.2222"), " 即可")
    add("回拨 ", ("phone", "+86 192.168.100.10"))
    for number in ("192.168.010.10", "192.168.256.10"):
        add("号码 ", ("phone", number))
    add("备用 ", ("phone", "13800001234"), "，回拨 ", ("phone", "13800001234"))
    add("原日志含 [phone_1]，回拨 ", ("phone", "13800001234"))
    add("Name: ", ("name", "Smith"))
    add("Dr. ", ("name", "Smith"), " will review the case.")
    add("Dr. ", ("name", "Smith"))
    add("Name: ", ("name", "Elena Morales"), " Team Lead")
    destination = ("address", "成都 高新区 天府三街 218 号")
    add("请把合同寄到 ", destination, "，谢谢。")
    add("今天面试地点 ", destination, "。")
    add("明天上午去 ", ("address", "武侯区 人民南路 3 号"), "。")
    add("收货人", ("name", "王五"), " ", destination)
    for field in ("订单号", "工号", "编号"):
        add("地址：", destination, f" {field} 9988")
    for location in ("四川 成都 高新区 天府三街 218 号", "广东 广州 天河区 体育西路 101 号",
                     "广州 天河区 体育西路 101 号", "浙江 杭州 西湖区 文三路 90 号"):
        add("地址：", ("address", location))
    add("收件地址：", ("address", "杭州 西湖区 文三路 90 号"), "\r\n地址：", destination)
    return rows


if __name__ == "__main__":
    samples = build_samples()
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_bytes((json.dumps(samples, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
    print(f"synthetic samples={len(samples)}, labeled={sum(len(s['entities']) for s in samples)}, "
          f"negatives={sum(not s['entities'] for s in samples)} -> data/{OUTPUT.name}")
