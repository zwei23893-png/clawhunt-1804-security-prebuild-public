#!/usr/bin/env python3
"""Generate the labeled synthetic masking sample set (>=200 samples).

All values are synthetic/fake. Deterministic output: data/masking_samples_200.json
"""
import json
import random
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "data" / "masking_samples_200.json"

rng = random.Random(1804)

WEIGHTS = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2]
CHECK = "10X98765432"


def make_id(seq: int) -> str:
    body = f"510100{1990 + (seq % 10):04d}{1 + (seq % 12):02d}{1 + (seq % 28):02d}{seq % 1000:03d}"
    total = sum(int(c) * w for c, w in zip(body, WEIGHTS))
    return body + CHECK[total % 11]


def make_phone(seq: int) -> str:
    prefix = rng.choice(["138", "139", "150", "186", "177", "189", "158", "136"])
    tail = f"{(seq * 7919 + 12345678) % 100000000:08d}"
    return prefix + tail


def make_bank(seq: int) -> str:
    prefix = rng.choice(["622202", "621700", "622848", "436742", "622588", "621226"])
    tail = f"{(seq * 104729 + 7654321) % 10**10:010d}"
    if seq % 3 == 0:
        tail += f"{(seq * 131 + 7) % 1000:03d}"  # 19 digits total
    return prefix + tail


def format_phone(p: str, idx: int) -> str:
    return [
        p,
        p[:3] + "-" + p[3:7] + "-" + p[7:],
        p[:3] + " " + p[3:7] + " " + p[7:],
        "+86 " + p[:3] + " " + p[3:7] + " " + p[7:],
        "+86-" + p[:3] + "-" + p[3:7] + "-" + p[7:],
        "86" + p,
    ][idx % 6]


def format_bank(card: str, idx: int) -> str:
    if idx % 3 == 0:
        return card
    if idx % 3 == 1:
        return "-".join(card[i:i + 4] for i in range(0, len(card), 4))
    return " ".join(card[i:i + 4] for i in range(0, len(card), 4))


ADDRESSES = [
    ("地址：成都市高新区天府三街218号", "成都市高新区天府三街218号"),
    ("地址：成都市高新区天府大道北段1700号环球中心W6区3栋2单元501室", "成都市高新区天府大道北段1700号环球中心W6区3栋2单元501室"),
    ("收货地址：四川省成都市武侯区人民南路四段3号来福士广场T2座1801室", "四川省成都市武侯区人民南路四段3号来福士广场T2座1801室"),
    ("地址：北京市朝阳区建国路88号SOHO现代城A座1203室", "北京市朝阳区建国路88号SOHO现代城A座1203室"),
    ("地址：上海市浦东新区世纪大道100号", "上海市浦东新区世纪大道100号"),
    ("地址：广州市天河区体育西路103号", "广州市天河区体育西路103号"),
    ("地址：深圳市南山区科技园科苑路15号科兴科学园B栋", "深圳市南山区科技园科苑路15号科兴科学园B栋"),
    ("我现住在锦江区春熙路88号，工作日都在。", "锦江区春熙路88号"),
    ("我住在杭州市西湖区文三路90号东部软件园", "杭州市西湖区文三路90号东部软件园"),
    ("地址：浙江省杭州市余杭区文一西路969号阿里巴巴园区", "浙江省杭州市余杭区文一西路969号阿里巴巴园区"),
    ("地址：重庆市渝中区解放碑步行街1号", "重庆市渝中区解放碑步行街1号"),
    ("地址：西安市雁塔区科技路48号创业广场", "西安市雁塔区科技路48号创业广场"),
    ("地址：南京市鼓楼区中山北路200号", "南京市鼓楼区中山北路200号"),
    ("地址：武汉市洪山区珞喻路1037号华中科技大学", "武汉市洪山区珞喻路1037号华中科技大学"),
    ("地址：苏州市工业园区星湖街328号创意产业园", "苏州市工业园区星湖街328号创意产业园"),
    ("地址：天津市和平区南京路189号津汇广场", "天津市和平区南京路189号津汇广场"),
    ("地址：青岛市市南区香港中路76号", "青岛市市南区香港中路76号"),
    ("地址：长沙市岳麓区麓谷大道627号", "长沙市岳麓区麓谷大道627号"),
    ("地址：郑州市金水区花园路39号", "郑州市金水区花园路39号"),
    ("地址：合肥市蜀山区望江西路800号", "合肥市蜀山区望江西路800号"),
    ("地址：厦门市思明区软件园二期望海路10号", "厦门市思明区软件园二期望海路10号"),
    ("地址：福州市鼓楼区五四路158号环球广场", "福州市鼓楼区五四路158号环球广场"),
    ("地址：昆明市五华区东风西路11号", "昆明市五华区东风西路11号"),
    ("地址：贵阳市观山湖区林城东路8号", "贵阳市观山湖区林城东路8号"),
    ("地址：南昌市红谷滩区丰和中大道1290号", "南昌市红谷滩区丰和中大道1290号"),
    ("地址：济南市历下区泉城路180号", "济南市历下区泉城路180号"),
    ("地址：沈阳市和平区青年大街386号", "沈阳市和平区青年大街386号"),
    ("地址：大连市中山区人民路55号", "大连市中山区人民路55号"),
    ("地址：哈尔滨市南岗区红军街15号", "哈尔滨市南岗区红军街15号"),
    ("收货地址：四川成都高新区天府三街218号", "四川成都高新区天府三街218号"),
    ("地址：四川成都高新 区 天府三街 218号", "四川成都高新 区 天府三街 218号"),
    ("地址：上海市 浦东新区 世纪大道 100 号", "上海市 浦东新区 世纪大道 100 号"),
    ("地址：成都市高新区天府三街 218 号", "成都市高新区天府三街 218 号"),
    ("地址：阳光花园3栋2单元501室", "阳光花园3栋2单元501室"),
    ("地址：万科城市花园12栋1单元", "万科城市花园12栋1单元"),
    ("地址：东方广场B座1203室", "东方广场B座1203室"),
    ("地址：锦绣家园5号楼2单元802室", "锦绣家园5号楼2单元802室"),
    ("地址：金色海岸A栋1604室", "金色海岸A栋1604室"),
    ("地址：幸福里小区6栋3单元1102室", "幸福里小区6栋3单元1102室"),
    ("地址：翠竹苑9号楼401室", "翠竹苑9号楼401室"),
    ("地址：明珠花园二期8栋2单元201室", "明珠花园二期8栋2单元201室"),
    ("地址：云顶公寓C座905室", "云顶公寓C座905室"),
]

CN_NAMES = [
    "张三", "李四", "王五", "赵六", "陈晨", "刘洋", "杨帆", "黄磊", "周杰", "吴磊",
    "徐峥", "孙丽", "马超", "朱婷", "胡歌", "郭涛", "何洁", "高圆", "林峰", "罗晋",
    "郑爽", "梁静", "谢娜", "唐嫣", "许晴", "韩雪", "冯提", "邓超", "曹颖", "彭于",
    "曾黎", "萧敬", "田亮", "董洁", "袁泉", "潘玮", "于谦", "蒋欣", "蔡徐", "余文",
    "杜甫", "叶青", "程咬", "苏芒", "魏晨", "吕思", "丁真", "任重", "沈月", "姚明",
    "卢俊", "姜文", "崔健", "钟楚", "谭松", "陆毅", "汪峰", "范冰", "金晨", "石磊",
    "欧阳娜娜", "司马相如", "上官婉儿", "诸葛亮", "慕容雪", "公孙策",
]

FOREIGN_NAMES = [
    "John Smith", "Mary Jane Watson", "Anna Maria", "David Brown", "Emily Chen",
    "Michael Jordan", "Sarah Connor", "Jean-Luc Picard", "Peter Parker", "Tony Stark",
    "Bruce Wayne", "Diana Prince", "Jean-Claude Van Damme", "Maria Garcia", "James Wilson",
]


def build_samples():
    samples = []
    sid = 0

    def add(text, entities):
        nonlocal sid
        sid += 1
        samples.append({"id": sid, "text": text, "entities": entities})

    # 1) Phones (60 samples: 58 mobile formats + 2 landlines)
    for i in range(58):
        phone = make_phone(i + 1)
        value = format_phone(phone, i)
        text = [
            f"联系电话：{value}。",
            f"手机号是{value}，请核对。",
            f"如需改约请拨打{value}。",
            f"（备用号码：{value}）",
            f"电话号码 {value}，工作日接听。",
            f"请务必保存这个号码：{value}",
        ][i % 6]
        add(text, [{"type": "phone", "value": value}])
    for i, landline in enumerate(["028-88886666", "010-12345678"]):
        add(f"座机：{landline}，分机请拨 0。", [{"type": "phone", "value": landline}])
    add("备用号码：138 0000 0000（分段书写）", [{"type": "phone", "value": "138 0000 0000"}])
    add("请拨 +86-139-00000000 联系我。", [{"type": "phone", "value": "+86-139-00000000"}])
    add("备用号码：138 000 00001（3-3-5 分段）", [{"type": "phone", "value": "138 000 00001"}])
    add("备用号码：13 8000 00000（2-4-5 分段）", [{"type": "phone", "value": "13 8000 00000"}])

    # 2) ID cards (25 samples)
    for i in range(25):
        value = make_id(i + 1)
        text = [
            f"身份证号：{value}。",
            f"证件号码 {value}（已核验）。",
            f"身份证 {value}，请妥善保管。",
            f"报名时登记了身份证号{value}。",
            f"身份信息：{value}",
        ][i % 5]
        add(text, [{"type": "id_card", "value": value}])

    # 3) Bank cards (25 samples)
    for i in range(25):
        value = format_bank(make_bank(i + 1), i)
        text = [
            f"银行卡号：{value}。",
            f"收款卡 {value}（招商银行）。",
            f"卡号：{value}",
            f"工资卡信息已登记：{value}，请确认。",
            f"打款到这张卡 {value}",
        ][i % 5]
        add(text, [{"type": "bank_card", "value": value}])
    # 18-digit ungrouped bank card must be classified as bank_card (not id_card)
    add("银行卡号 622202123456789012。", [{"type": "bank_card", "value": "622202123456789012"}])

    # 4) Addresses (42 samples)
    for text, expected in ADDRESSES:
        add(text, [{"type": "address", "value": expected}])

    # 5) Chinese names (46 + 6 compound = 52 samples)
    cues = [
        "我叫{name}，请多关照。",
        "姓名：{name}",
        "联系人：{name}，请提前预约。",
        "申请人{name}的资料已提交。",
        "候选人：{name}",
        "求职者{name}已完成登记。",
        "收件人：{name}",
        "名字叫{name}的同事已到。",
        "我是{name}，想咨询报名政策。",
        "请通知{name}女士于明天到岗。",
        "请转告{name}先生调整时间。",
        "客户：{name}",
    ]
    for i, name in enumerate(CN_NAMES):
        template = cues[i % len(cues)]
        add(template.format(name=name), [{"type": "name", "value": name}])
    # context cues added after review: 回访 / 安排 / casual "叫"
    add("回访王五，确认到岗时间。", [{"type": "name", "value": "王五"}])
    add("我老公叫陈晨。", [{"type": "name", "value": "陈晨"}])
    add("请安排李四面试。", [{"type": "name", "value": "李四"}])
    add("联系赵六。", [{"type": "name", "value": "赵六"}])

    # 6) Foreign names (15 samples)
    foreign_cues = [
        "姓名：{name}", "联系人：{name}", "我叫 {name}。", "Mr. {name} 已确认。",
        "Ms. {name} 明天到。", "Dr. {name} 负责面试。", "申请人：{name}",
        "收件人：{name}", "客户：{name}", "Name: {name}",
    ]
    for i, name in enumerate(FOREIGN_NAMES):
        template = foreign_cues[i % len(foreign_cues)]
        add(template.format(name=name), [{"type": "name", "value": name}])

    # 7) Mixed multi-entity samples (30 samples)
    address_pairs = [a for a in ADDRESSES if len(a[1]) <= 30]
    for i in range(30):
        name = CN_NAMES[i % len(CN_NAMES)]
        phone = format_phone(make_phone(100 + i), i)
        idv = make_id(100 + i)
        card = format_bank(make_bank(100 + i), i)
        addr_text, addr_value = address_pairs[i % len(address_pairs)]
        addr = addr_value
        text = (
            f"我叫{name}，手机号{phone}，身份证号{idv}。"
            f"{addr_text}。银行卡号{card}。"
        )
        add(text, [
            {"type": "name", "value": name},
            {"type": "phone", "value": phone},
            {"type": "id_card", "value": idv},
            {"type": "address", "value": addr},
            {"type": "bank_card", "value": card},
        ])

    # 8) Hard negatives (50 samples, no PII expected)
    negatives = [
        "今天天气很好，我们去公园散步。",
        "今天是2026年12月27日，气温5摄氏度。",
        "订单号 20261227001 已发货。",
        "会议时间：10:30-11:30，地点另行通知。",
        "价格是 ¥12,800，含税。",
        "请拨打 110 或 120 求助。",
        "编号：AB12-34CD，请核对。",
        "地址在成都市高新区，请在二楼等候。",
        "我们公司在环球中心，欢迎考察。",
        "我喜欢去春熙路逛街，再去太古里吃饭。",
        "他住在阳光花园，环境不错。",
        "小区门口新开了一家便利店。",
        "银行账号密码不要泄露给任何人。",
        "OpenAI 与 DeepSeek 都是模型服务。",
        "Hello world, this is a test message.",
        "Mr. Robot is a TV show.",
        "名字这个词本身不含任何个人信息。",
        "联系人电话是空号，无法接通。",
        "客户服务质量需要持续提升。",
        "我是来做技术支持，不是来面试的。",
        "这个名字很好听，寓意也不错。",
        "张灯结彩迎新年，社区活动很多。",
        "请通知张先生明天到岗。",
        "李女士反馈的问题已经处理完了。",
        "未来三天内有强降雨，请注意出行。",
        "平台规则说明已更新到最新版本。",
        "本项目采用 FastAPI 与 PostgreSQL 16。",
        "接口前缀统一为 /api/v1，错误体为 {code, message}。",
        "测试命令为 python tests/run_all.py。",
        "数据全部为合成数据，不含真实个人信息。",
        "高新区招聘会将于明天上午举行。",
        "地铁2号线今天延长运营时间至23:00。",
        "请将文件保存到桌面，命名为 report-final.pdf。",
        "周报需要在周五下午五点前提交。",
        "这家店的招牌牛肉面味道不错。",
        "春天来了，柳树发芽了。",
        "年终总结要突出三个重点方向。",
        "请于明天上午九点参加部门例会。",
        "系统显示库存剩余 256 件。",
        "快递单号是 SF202612270001 请查收。",
        "会议室预订成功，时长两小时。",
        "该任务难度为 medium，预算 600 美元。",
        "脚本运行耗时 12 秒，输出退出码 0。",
        "文档版本号 v1.2.3 已发布。",
        "请在评价区留下你的建议和意见。",
        "这个城市的夜景非常漂亮。",
        "花园里的花开了，游客很多。",
        "小朋友们都喜欢在广场上放风筝。",
        "咖啡馆的拿铁和可颂很受欢迎。",
        "海边的风很大，记得带外套。",
        "图书馆三楼自习室座位充足。",
        "安排面试请准时。",
        "联系客服处理。",
        "通知张先生明天到岗。",
        "这个安排很好。",
        "叫外卖吧。",
    ]
    for text in negatives:
        add(text, [])

    return samples


def main():
    samples = build_samples()
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(samples, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    total_entities = sum(len(s["entities"]) for s in samples)
    print(f"wrote {OUT} samples={len(samples)} labeled_entities={total_entities}")


if __name__ == "__main__":
    main()
