"""PII anonymization SDK for Tasks 1 and 3 / Task 5.

Detects Chinese names (context aware), foreign names (context aware), phone
numbers (including spaced/hyphenated forms), 18-digit ID numbers, bank card
numbers and detailed Chinese addresses; replaces them with `[type_sequence]`
placeholders and can restore them in a controlled environment.

Usage:
    from app.masking import mask_text, restore_text
    result = mask_text("我叫张三，电话 138-0000-0000")
    # result["masked"] == "我叫[name_1]，电话 [phone_1]"
    restore_text(result["masked"], result["mapping"])
"""
import re
from collections import Counter
from ipaddress import AddressValueError, IPv4Address

SURNAMES = set(
    "王李张刘陈杨黄赵吴周徐孙马朱胡郭何高林罗郑梁谢宋唐许韩冯邓曹彭曾肖田董袁潘于蒋蔡余杜叶程苏魏吕丁任沈姚卢姜崔钟谭陆汪范金石廖贾夏韦付方白邹孟熊秦邱江尹薛闫段雷侯龙史陶黎贺顾毛郝龚邵万钱严覃武戴莫孔向汤"
    "柳裴葛范彭郎鲁韦昌苗凤花方俞任袁柳酆鲍史唐费廉岑薛雷贺倪汤滕殷罗毕郝邬安常乐于时傅皮卞齐康伍余元卜顾孟平黄和穆萧尹姚邵湛汪祁毛禹狄米贝明臧计伏成戴谈宋茅庞熊纪舒屈项祝董梁杜阮蓝闵席季麻强贾路娄危江童颜郭梅盛林刁钟徐邱骆高夏蔡田樊胡凌霍虞万支柯昝管卢莫经房裘缪干解应宗丁宣邓郁单杭洪包诸左石崔吉钮龚程嵇邢滑裴陆荣翁荀羊於惠甄曲家封芮羿储靳汲邴糜松井段富巫乌焦巴弓牧隗山谷车侯宓蓬全郗班仰秋仲伊宫宁仇栾暴甘钭厉戎祖武符刘景詹束龙叶幸司韶郜黎蓟薄印宿白怀蒲邰从鄂索咸籍赖卓蔺屠蒙池乔阴胥能苍双闻莘党翟谭贡劳逄姬申扶堵冉宰郦雍却璩桑桂濮牛寿通边扈燕冀郏浦尚农温别庄晏柴瞿阎充慕连茹习宦艾鱼容向古易慎戈廖庾终暨居衡步都耿满弘匡国文寇广禄阙东欧殳沃利蔚越夔隆师巩厍聂晁勾敖融冷訾辛阚那简饶空曾毋沙乜养鞠须丰巢关蒯相查后荆红游竺权逯盖益桓公"
)
COMPOUND_SURNAMES = [
    "欧阳", "太史", "端木", "上官", "司马", "东方", "独孤", "南宫", "万俟", "闻人", "夏侯", "诸葛",
    "尉迟", "公羊", "赫连", "澹台", "皇甫", "宗政", "濮阳", "公冶", "太叔", "申屠", "公孙", "慕容",
    "仲孙", "钟离", "长孙", "宇文", "司徒", "鲜于", "司空", "闾丘", "子车", "亓官", "司寇", "巫马",
    "公西", "颛孙", "壤驷", "公良", "漆雕", "乐正", "宰父", "谷梁", "拓跋", "夹谷", "轩辕", "令狐",
    "段干", "百里", "呼延", "东郭", "南门", "羊舌", "微生", "公户", "公玉", "公仪", "梁丘", "公仲",
    "公上", "公门", "公山", "公坚", "左丘", "公伯", "西门", "公祖", "第五", "公乘", "贯丘", "公皙",
    "南荣", "东里", "东宫", "仲长", "子书", "子桑", "即墨", "达奚", "褚师",
]

TYPE_LABELS = {
    "phone": "phone",
    "id_card": "id_card",
    "bank_card": "bank_card",
    "address": "address",
    "name": "name",
}

ID_RE = re.compile(r"(?<![0-9A-Za-z])\d{17}[\dXx](?![0-9A-Za-z])")
# One input character per output character. Match on this view only, and
# always take the returned value from the original text at the same offsets.
_PHONE_TRANSLATION = str.maketrans("０１２３４５６７８９＋－．（）–—\u00ad", "0123456789+-.()---")
_PHONE_SPACE = r"[^\S\r\n]|[\u200b\u200c\u200d\ufeff]"
_GAP = rf"(?:{_PHONE_SPACE}|[.()\-])*"
PHONE_RE = re.compile(
    rf"(?<![\dA-Za-z])(?:\((?:{_PHONE_SPACE})*)?"
    rf"(?:(?:\+{_GAP})?8{_GAP}6{_GAP})?1{_GAP}[3-9](?:{_GAP}[0-9]){{9}}(?![\dA-Za-z])"
)
_VERSION_LABEL = re.compile(
    r"(?i:版本号?|(?<![A-Za-z])(?:release|build|version|ver\.?|v))[：:\s#=-]*$"
)
_AMOUNT_LABEL = re.compile(r"(?:金额|价格|单价|总价|售价|报价|费用|[¥￥$])(?:为|是)?[：:\s¥￥$]*$")
_AMOUNT_UNIT = re.compile(r"\s*(?:元|圆|人民币|RMB|CNY|美元)", re.I)
_SERIAL_LABEL = re.compile(r"(?:订单号|资产编码|快递单号)[：:\s]*$")
# Also reject compact price(quantity) and decimal-decimal joins. A phone
# may still have a four-digit group followed by a different separator.
_DECIMAL_JOIN = re.compile(r"\s[-(]|-\s|\.\s|\s\.|\.[0-9]{1,2}(?:\(|-[0-9]+\.)")
_PHONE_CLOSE = re.compile(rf"(?:{_PHONE_SPACE})*\)")
LANDLINE_RE = re.compile(
    r"(?<![\dA-Za-z])(?:\(0\d{2,3}\)[ \t-]*|0\d{2,3}[- \t　])"
    r"\d{3,4}-?\d{4}(?![\dA-Za-z])"
)


BANK_RE = re.compile(
    r"(?<![0-9A-Za-z])(?:\d{16,19}|\d{4}(?:[-\s]\d{4}){3}(?:[-\s]\d{3})?)(?![0-9A-Za-z])"
)


def _non_phone_context(view, match):
    """Disambiguate a mobile-shaped span without altering its offsets."""
    value = match.group()
    before = view[max(0, match.start() - 32):match.start()]
    if _SERIAL_LABEL.search(before) and re.fullmatch(r"[0-9-]+", value):
        return True
    if "." not in value:
        return False
    if (_VERSION_LABEL.search(before) or _AMOUNT_LABEL.search(before)
            or _AMOUNT_UNIT.match(view, match.end())):
        return True
    # A decimal followed by a spaced range or quantity cannot be joined.
    # Keep prefix grouping before the first dot, e.g. +86 (136) 1111.2222.
    if _DECIMAL_JOIN.search(value, max(0, value.index(".") - 1)):
        return True
    if value.count(".") == 3:
        try:
            IPv4Address(value.strip("()"))
        except AddressValueError:
            return False
        return True
    return False


def _is_cn_id_number(value: str) -> bool:
    """Plausible 18-char Chinese ID: region code 11-65, valid birth date; avoids misclassifying 18-digit cards."""
    if len(value) != 18:
        return False
    try:
        region = int(value[:2])
        year = int(value[6:10])
        month = int(value[10:12])
        day = int(value[12:14])
    except ValueError:
        return False
    return 11 <= region <= 65 and 1900 <= year <= 2200 and 1 <= month <= 12 and 1 <= day <= 31

_SEP = r"\s*"
# Abbreviated administrative names are only accepted before a district.
# Explicit 省 / 市 forms still work without a gazetteer.
_PROVINCES = (
    "河北|山西|辽宁|吉林|黑龙江|江苏|浙江|安徽|福建|江西|山东|河南|湖北|湖南|广东|海南|"
    "四川|贵州|云南|陕西|甘肃|青海|台湾|内蒙古|广西|西藏|宁夏|新疆"
)
_CITIES = (
    "北京|天津|上海|重庆|香港|澳门|石家庄|太原|呼和浩特|沈阳|大连|长春|哈尔滨|南京|苏州|无锡|"
    "杭州|宁波|温州|合肥|福州|厦门|南昌|济南|青岛|郑州|武汉|长沙|广州|深圳|东莞|佛山|珠海|"
    "南宁|海口|成都|贵阳|昆明|拉萨|西安|兰州|西宁|银川|乌鲁木齐|台北"
)
_SHORT_REGION = rf"(?:(?:{_PROVINCES})\s*)?(?:{_CITIES})\s+"
_ADDR_PATTERNS = [
    # Full/mixed administrative address with street or community token + tail units
    re.compile(
        r"(?:(?:[\u4e00-\u9fa5]{2,4}\s*(?:省|自治区|特别行政区))" + _SEP + r")?"
        r"(?:(?:[\u4e00-\u9fa5]{2,4}\s*市)" + _SEP + r")?"
        rf"(?:(?:{_SHORT_REGION})?"
        r"[\u4e00-\u9fa5]{1,7}\s*(?:区|县|旗)" + _SEP + r")?"
        r"(?:[\u4e00-\u9fa5A-Za-z0-9#\-]{1,16}\s*"
        r"(?:大道|路|街|巷|弄|村|镇|街道|社区|小区|花园|公寓|大厦|广场|中心|院|里|坊|苑|阁|轩|庭))"
        r"(?:\s*(?:[\u4e00-\u9fa5A-Za-z0-9#\-]{0,16}\s*"
        r"(?:号|栋|幢|座|单元|层|楼|室|户|铺|期|区|段|弄|巷|园|中心|大厦|广场|小区|花园|公寓|院|大学|学院|学校|医院|公司|集团|市场|商城|酒店|宾馆|研究院|科技园|产业园|软件园)))+"
        r"(?:[\s\-]*\d{1,6}\s*(?:室|号|栋|单元)?)?"
    ),
    # Community/compound only (e.g. 阳光花园3栋2单元501室)
    re.compile(
        r"(?:[\u4e00-\u9fa5A-Za-z0-9]{1,12}"
        r"(?:小区|花园|公寓|大厦|广场|中心|苑|阁|轩|庭|社区|新村))"
        r"(?:\s*[\u4e00-\u9fa5A-Za-z0-9#\-]{0,16}\s*"
        r"(?:号|栋|幢|座|单元|层|楼|室|户|铺|期|区|段|弄|巷))"
        r"(?:\s*[\u4e00-\u9fa5A-Za-z0-9#\-]{0,16}\s*"
        r"(?:号|栋|幢|座|单元|层|楼|室|户|铺|期|区|段|弄|巷))*"
        r"(?:[\s\-]*\d{1,6}\s*(?:室|号|栋|单元)?)?"
    ),
    # Generic residential/compound name + building number (e.g. 锦绣家园5号楼2单元802室)
    re.compile(
        r"(?:[\u4e00-\u9fa5]{2,10}(?:\s*\d{1,4}\s*(?:号楼|号院)|[\s]*[A-Za-z0-9]{1,3}\s*(?:栋|幢|座|单元)))"
        r"(?:\s*[\u4e00-\u9fa5A-Za-z0-9#\-]{0,16}\s*"
        r"(?:号|栋|幢|座|单元|层|楼|室|户|铺|期|区|段|弄|巷))*"
        r"(?:[\s\-]*\d{1,6}\s*(?:室|号|栋|单元)?)?"
    ),
]
_ADDR_TRIM_PREFIX = re.compile(
    r"^(?:现居住地址|地址在|请前往|前往|请送到|收件地址|收货地址|联系地址|家庭住址|详细地址|地址|住址|居住地址|我现住在|本人现住在|我住在|"
    r"本人住在|现住在|目前住在|现居|居住在|住在|家住|我住|位于|送往|寄往|送到|寄到|在|到)[：:\s]*"
)

_ADDR_TRAILING_LABEL = re.compile(r"(?:手机|电话|座机|身份证|银行卡|账|证件|订单|工|编)号")
_VENUE_ONLY = re.compile(r"(?:客服|服务|培训|办事|接待)中心\s*\d+\s*(?:号|楼|层)")
_LINE_BREAK = re.compile(r"[\r\n\v\f\x1c-\x1e\x85\u2028\u2029]")

_NAME_STOPWORDS = [
    "今年", "电话", "手机", "联系", "的", "是", "在", "先生", "女士", "小姐", "同学", "师傅", "阿姨", "叔叔",
    "地址", "住址", "工作", "申请", "报名", "入住", "男", "女", "今年", "岁", "来自", "想", "要", "和", "与",
    "通知", "转告", "已", "完成", "登记", "到岗", "调整", "请", "拨打", "来电", "确认", "资料", "反馈",
    "面试", "入职", "培训", "体检", "签约", "上班", "前往", "过来", "办理", "参加", "进行", "咨询",
]
_CN_CUES = re.compile(
    r"(?:我叫|我是|名字叫|叫做|姓名|名字|联系人|申请人|候选人|求职者|收件人|收货人|患者|报名人|入住人|客户|"
    r"回访|联系|通知|转告|告知|询问|安排|接待|称呼|找|约见|预约|叫)"
    r"[：:\s]*([\u4e00-\u9fa5·]{2,10})"
)
_TITLE_AFTER = re.compile(r"([\u4e00-\u9fa5]{1,5})(?:先生|女士|小姐|同学|师傅|阿姨|叔叔)")
_FOREIGN_CUE = re.compile(
    r"(?:(?P<label>我叫|姓名|名字|联系人|申请人|候选人|收件人|收货人|客户|(?<![A-Za-z])(?i:name)(?=[：:\s]))"
    r"|(?<![A-Za-z])(?:Mr|Ms|Mrs|Dr|Prof)(?:\.|(?=\s)))[：: \t　]*"
)
_NON_PERSON_LABEL = re.compile(r"(?i:\b(?:model|product|file|company|project|package|station|app|service|city|system))\s+$")
_LATIN = r"A-Za-zÀ-ÖØ-öø-ÿĀ-ſƀ-ɏḀ-ỿ"
_FOREIGN_WORD = re.compile(
    rf"(?:[{_LATIN}]\.|[{_LATIN}]{{1,24}}(?:['’\-][{_LATIN}]{{1,24}}){{0,2}})"
    rf"(?![{_LATIN}0-9_'’\-])"
)
_PARTICLES = {"da", "das", "de", "del", "della", "der", "di", "do", "dos", "du", "la", "le", "van", "von"}
_ROLE_TITLE = re.compile(r"(?:Team Lead|Project Manager|Sales Manager|Shift Supervisor)\b", re.I)
_WORD_SPACE = re.compile(r"[ \t　]+|\.")


def _foreign_name_end(text, cue):
    """Keep the last complete surname, excluding trailing particles/initials."""
    if cue["label"] and cue["label"].lower() == "name":
        if _NON_PERSON_LABEL.search(text[max(0, cue.start() - 24):cue.start()]):
            return None
    # Explicit field syntax or professional titles allow a single surname.
    explicit = cue["label"] and (":" in cue.group() or "：" in cue.group())
    single = explicit or cue.group().startswith(("Dr.", "Prof."))
    pos = cue.end()
    end = None
    for index in range(5):
        if end and _ROLE_TITLE.match(text, pos):
            break
        match = _FOREIGN_WORD.match(text, pos)
        if not match:
            break
        word = match.group()
        if text.startswith((":", "："), match.end()):
            break  # the next field label, e.g. Phone:
        if word in _PARTICLES or word.endswith("."):
            if not index or (word.endswith(".") and not word[0].isupper()):
                break
        elif len(word) >= 2 and word[0].isupper():
            if index or single or (cue["label"] and (not word.isascii() or "'" in word or "-" in word)):
                end = match.end()
        else:
            break
        space = _WORD_SPACE.match(text, match.end())
        if not space:
            break
        pos = space.end()
    return end


def _valid_cn_name(name: str) -> bool:
    if len(name) < 2 or len(name) > 4:
        return False
    if not re.fullmatch(r"[\u4e00-\u9fa5]{2,4}", name):
        return False
    if any(ch in name for ch in "的是在了和与"):
        return False
    for stop in _NAME_STOPWORDS:
        if stop in name:
            return False
    if name[:2] in COMPOUND_SURNAMES:
        return len(name) >= 3
    return name[0] in SURNAMES


def _trim_cn_candidate(raw: str):
    """Return the longest valid name prefix of raw (or None)."""
    # Cut at the first stopword / non-Chinese boundary
    cut = len(raw)
    for stop in _NAME_STOPWORDS:
        idx = raw.find(stop)
        if idx != -1:
            cut = min(cut, idx)
    raw = raw[:cut]
    if not raw:
        return None
    # Compound surname first, then single surname; prefer longest valid name (up to 4 chars)
    for length in range(min(4, len(raw)), 1, -1):
        cand = raw[:length]
        if cand[:2] in COMPOUND_SURNAMES and len(cand) >= 3:
            return cand
        if cand[0] in SURNAMES and _valid_cn_name(cand):
            return cand
    return None


def _detect_addresses(text: str):
    spans = []
    # All three patterns use whitespace internally. Give them a view with
    # hard boundaries for every line separator, without shifting positions.
    text = _LINE_BREAK.sub(",", text)
    for rx in _ADDR_PATTERNS:
        for m in rx.finditer(text):
            start, end = m.start(), m.end()
            raw = m.group(0)
            trim = _ADDR_TRIM_PREFIX.match(raw)
            if trim:
                start += trim.end()
                raw = raw[trim.end():]
            label = _ADDR_TRAILING_LABEL.search(raw)
            if label:
                raw = raw[:label.start()]
            raw = raw.rstrip()
            end = start + len(raw)
            if _VENUE_ONLY.fullmatch(raw) and text.startswith(("窗口", "面试", "报到", "办理"), end):
                continue
            if len(raw) >= 4:
                spans.append((start, end, "address", raw))
    return spans


def _detect_names(text: str):
    spans = []
    for m in _CN_CUES.finditer(text):
        raw = m.group(1)
        cand = _trim_cn_candidate(raw)
        if cand:
            start = m.start(1)
            spans.append((start, start + len(cand), "name", cand))
    for m in _TITLE_AFTER.finditer(text):
        raw = m.group(1)
        # choose the shortest valid suffix ending at raw's end (2-4 chars)
        for length in range(2, min(4, len(raw)) + 1):
            cand = raw[-length:]
            if _valid_cn_name(cand):
                start = m.start(1) + len(raw) - length
                spans.append((start, start + length, "name", cand))
                break
    for cue in _FOREIGN_CUE.finditer(text):
        end = _foreign_name_end(text, cue)
        if end is not None:
            spans.append((cue.end(), end, "name", text[cue.end():end]))
    return spans


def detect_entities(text: str):
    """Return non-overlapping entities sorted by position.

    Each entity is a dict: {"type", "value", "start", "end"}.
    Longest span wins. Priority for ties: id_card > phone > bank_card > address > name.
    """
    priority = {"id_card": 1, "phone": 2, "bank_card": 3, "address": 4, "name": 5}
    candidates = []
    for m in ID_RE.finditer(text):
        if _is_cn_id_number(m.group(0)):
            candidates.append((priority["id_card"], -(m.end() - m.start()), m.start(), m.end(), "id_card", m.group(0)))
    phone_view = text.translate(_PHONE_TRANSLATION)
    for rx in (PHONE_RE, LANDLINE_RE):
        for m in rx.finditer(phone_view):
            start, end = m.span()
            if rx is PHONE_RE and _non_phone_context(phone_view, m):
                continue
            # Include a closing parenthesis only if it completes a phone group.
            if m.group().count("(") > m.group().count(")"):
                close = _PHONE_CLOSE.match(phone_view, end)
                if close:
                    end = close.end()
            candidates.append((priority["phone"], start - end, start, end, "phone", text[start:end]))
    for m in BANK_RE.finditer(text):
        candidates.append((priority["bank_card"], -(m.end() - m.start()), m.start(), m.end(), "bank_card", m.group(0)))
    for start, end, kind, value in _detect_names(text):
        candidates.append((priority["name"], -(end - start), start, end, kind, value))

    # In whitespace-delimited forms a name can look like an abbreviated city,
    # and a phone prefix like a room number. Mark just those field boundaries
    # as punctuation in the address view, preserving all original offsets.
    address_view = list(text)
    for _, _, start, end, kind, _ in candidates:
        boundary = end if kind == "name" else start - 1
        if 0 <= boundary < len(text) and text[boundary].isspace():
            address_view[boundary] = ","
    for start, end, kind, value in _detect_addresses("".join(address_view)):
        candidates.append((priority["address"], -(end - start), start, end, kind, value))

    # Longest span wins on overlap (a bank-card match must beat an 11-digit phone
    # subsequence inside it); ties fall back to type priority (id_card > phone > ...).
    candidates.sort(key=lambda c: (c[1], c[0], c[2]))
    selected = []
    for cand in candidates:
        _, _, start, end, kind, value = cand
        if any(not (end <= s or start >= e) for s, e, _, _ in selected):
            continue
        selected.append((start, end, kind, value))
    selected.sort(key=lambda x: x[0])
    return [{"type": k, "value": v, "start": s, "end": e} for s, e, k, v in selected]


def mask_text(text: str) -> dict:
    """Mask PII in text. Returns masked text, mapping and entity spans."""
    entities = detect_entities(text)
    counters = {}
    reserved = set(re.findall(r"\[[a-z_]+_[0-9]+\]", text))
    mapping = {}
    out = []
    cursor = 0
    enriched = []
    for ent in entities:
        start, end = ent["start"], ent["end"]
        out.append(text[cursor:start])
        kind = ent["type"]
        index = counters.get(kind, 0) + 1
        while f"[{kind}_{index}]" in reserved:
            index += 1
        counters[kind] = index
        placeholder = f"[{kind}_{index}]"
        out.append(placeholder)
        mapping[placeholder] = {"type": ent["type"], "value": ent["value"]}
        enriched.append({**ent, "placeholder": placeholder})
        cursor = end
    out.append(text[cursor:])
    return {"masked": "".join(out), "mapping": mapping, "entities": enriched}


def restore_text(masked: str, mapping: dict) -> str:
    result = masked
    for placeholder in sorted(mapping, key=len, reverse=True):
        result = result.replace(placeholder, mapping[placeholder]["value"])
    return result


def evaluate_samples(samples: list) -> dict:
    """Evaluate recall per entity type and false positive rate on a labeled set.

    Sample format: {"id": ..., "text": "...", "entities": [{"type": "...", "value": "..."}]}.
    Recall = detected labeled (type, value) pairs / total labeled pairs.
    Each label can be consumed once, including repeated identical pairs.
    False discovery rate = unlabeled detections / all detections.
    """
    totals = {"phone": 0, "id_card": 0, "bank_card": 0, "address": 0, "name": 0}
    hits = {k: 0 for k in totals}
    total_detections = 0
    false_positives = 0
    fp_samples = []
    negative_samples = 0
    negative_with_detection = 0
    for sample in samples:
        expected = Counter((e["type"], e["value"]) for e in sample.get("entities", []))
        is_negative = not expected
        if is_negative:
            negative_samples += 1
        for e in sample.get("entities", []):
            if e["type"] in totals:
                totals[e["type"]] += 1
        result = mask_text(sample["text"])
        detected = [(e["type"], e["value"]) for e in result["entities"]]
        if is_negative and detected:
            negative_with_detection += 1
        total_detections += len(detected)
        for key in detected:
            if expected[key]:
                expected[key] -= 1
                hits[key[0]] += 1
            else:
                false_positives += 1
                fp_samples.append({"sample_id": sample.get("id"), "entity": {"type": key[0], "value": key[1]}})
    recall = {k: (hits[k] / totals[k] if totals[k] else 1.0) for k in totals}
    false_discovery_rate = false_positives / total_detections if total_detections else 0.0
    false_positive_sample_rate = negative_with_detection / negative_samples if negative_samples else 0.0
    return {
        "samples": len(samples),
        "totals": totals,
        "hits": hits,
        "recall": recall,
        "total_detections": total_detections,
        "false_positives": false_positives,
        "false_discovery_rate": round(false_discovery_rate, 6),
        "negative_samples": negative_samples,
        "negative_samples_with_detections": negative_with_detection,
        "false_positive_sample_rate": round(false_positive_sample_rate, 6),
        "false_positive_examples": fp_samples[:20],
        "targets": {"phone": 1.0, "id_card": 1.0, "name": 0.95, "address": 0.95},
        "passed": (
            recall["phone"] >= 1.0
            and recall["id_card"] >= 1.0
            and recall["name"] >= 0.95
            and recall["address"] >= 0.95
        ),
    }
