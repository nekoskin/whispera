"""Train WhisperaVoiceLM: a ~3.8M-parameter multilingual (RU / EN / ZH / FA)
state-conditioned causal Transformer language model with domain dictionaries
and strictly grounded telemetry slots, exported to compact per-row int8 binary
format (WVLM v1) for pure-Go KV-cached CPU inference.
"""

import argparse
import os
import random
import re
import struct
import sys
import time

import torch
import torch.nn as nn
import torch.nn.functional as F

MAGIC = b"WVLM"
VERSION = 1
STATE_DIM = 36  # 32 telemetry/intent dims + 4 language one-hot (ru, en, zh, fa)

SPECIAL_TOKENS = [
    "<pad>",
    "<bos>",
    "<eos>",
    "<unk>",
    "<user>",
    "<ai>",
    "<journal>",
    "<sep>",
    "<ru>",
    "<en>",
    "<zh>",
    "<fa>",
]

# Grounded data slots: the LM generates semantic slot tokens, and Go substitutes
# 100% live verified telemetry at decode time so numbers are never hallucinated.
SLOT_TOKENS = [
    "{CTX}",
    "{DIALS}",
    "{DIAG}",
    "{DIAG_CONF}",
    "{MODE}",
    "{QUIC}",
    "{SPEED}",
    "{THR}",
    "{GRAMMAR}",
    "{MIMIC}",
    "{TRUST}",
    "{HYP}",
    "{HYP_PROB}",
    "{ENTROPY}",
    "{DPI_HOPS}",
    "{RECIPE}",
    "{RECIPE_REASON}",
    "{CONFIGS_COUNT}",
    "{PATTERNS}",
    "{TERM_DEF}",
]

# Multilingual domain + everyday dictionary (RU, EN, ZH, FA).
BASE_LEXICON_WORDS = [
    # --- Russian ---
    "сеть", "сети", "сетью", "канал", "канала", "каналу", "трафик", "трафика",
    "пакет", "пакета", "пакетов", "пакеты", "соединение", "соединения", "соединений",
    "подключение", "подключения", "подключений", "сервер", "сервера", "серверу",
    "клиент", "клиента", "провайдер", "провайдера", "цензор", "цензора", "тспу",
    "хендшейк", "хендшейка", "рукопожатие", "обход", "обхода", "обходы", "обходов",
    "рецепт", "рецепта", "рецепты", "конфиг", "конфига", "конфиги", "конфигов",
    "гипотеза", "гипотезы", "гипотезу", "убеждения", "энтропия", "энтропией",
    "мысль", "мысли", "рассуждение", "рассуждения", "модель", "модели", "нейросеть",
    "нейросети", "адаптер", "адаптера", "откат", "самозащита", "память", "дневник",
    "словарь", "словаря", "термин", "термина", "объясни", "объяснение", "расскажи",
    "покажи", "придумай", "создай", "сгенерируй", "подбери", "проверь", "статус",
    "диагноз", "диагностика", "скорость", "скорости", "задержка", "латентность",
    "троттлинг", "троттлинга", "тормозит", "лагает", "лимит", "объём", "объёма",
    "заморозка", "фриз", "обрыв", "обрывы", "сброс", "поддельный", "фальшивый",
    "чистый", "чистая", "чисто", "норма", "нормально", "стабильно", "стабильный",
    "работает", "живой", "жива", "упал", "упала", "блокирует", "блокировка",
    "режет", "дропает", "включён", "выключен", "активен", "активна", "выбрал",
    "выбрала", "переключил", "переключила", "сохранил", "сохранила", "нашёл",
    "нашла", "придумал", "придумала", "сплит", "фрагментация", "нарезка",
    "каскад", "мультисплит", "перестановка", "паддинг", "пауза", "паузы",
    "фантом", "фантомный", "приманка", "фрейминг", "мимикрия", "маскировка",
    "поток", "потока", "потоки", "режим", "режима", "доверие", "уверенность",
    "хоп", "хопа", "хопов", "дистанция", "паттерн", "паттернов", "сигнатура",
    "привет", "здравствуй", "помощь", "команды", "умеешь", "можешь", "дела",
    "сейчас", "происходит", "почему", "зачем", "какой", "какая", "какие",
    "сколько", "где", "когда", "как", "что", "кто", "да", "нет", "не", "на",
    "в", "по", "с", "к", "из", "от", "до", "за", "для", "при", "под", "без",
    "через", "после", "перед", "если", "то", "но", "а", "и", "или", "чтобы",
    "потому", "поэтому", "уже", "ещё", "пока", "только", "очень", "новый",
    "новая", "новые", "лучший", "рабочий", "проверенный", "сохранённый",
    "активный", "текущий", "последний", "быстрый", "надёжный", "безопасный",
    "честный", "реальный", "живые", "данные", "данных", "телеметрия", "отчёт",

    # --- English & Technical Protocol Terms ---
    "dpi", "gfw", "sni", "tls", "tcp", "udp", "quic", "http2", "websocket", "alpn",
    "ttl", "ipid", "mss", "rst", "syn", "ack", "ja3", "ja4", "pq", "ech",
    "ml-kem", "lora", "swarm", "ota", "ed25519", "clienthello", "handshake",
    "tinyfirst", "multicut", "recordcascade", "scramble", "phantomttl", "genepool",
    "worldmodel", "beam", "search", "active", "inference", "reuse", "split", "mux",
    "prewarm", "tls_classic", "http2_data", "masked_tls", "hls_video", "webrtc_call",
    "cloud_sync", "off", "on",
    "network", "channel", "link", "traffic", "packet", "packets", "connection",
    "connections", "server", "client", "isp", "censor", "bypass", "recipe",
    "config", "configs", "hypothesis", "beliefs", "entropy", "thought", "reasoning",
    "model", "neural", "adapter", "rollback", "memory", "journal", "dictionary",
    "term", "explain", "show", "invent", "create", "generate", "status", "diagnosis",
    "speed", "latency", "throttling", "throttle", "slow", "limit", "volume", "freeze",
    "reset", "forged", "clean", "stable", "healthy", "blocked", "blocking", "dropped",
    "enabled", "disabled", "active", "chosen", "switched", "saved", "found",
    "fragmentation", "cascade", "padding", "pause", "phantom", "decoy", "framing",
    "mimicry", "stream", "mode", "trust", "confidence", "hops", "distance", "pattern",
    "patterns", "hello", "hi", "help", "commands", "what", "why", "how", "when",
    "where", "which", "is", "are", "the", "a", "an", "to", "of", "in", "on", "for",
    "with", "without", "and", "or", "but", "not", "no", "yes", "currently", "now",
    "based", "live", "telemetry", "data", "new", "best", "proven", "working",

    # --- Chinese (Simplified 中文, tokenized per-char for CJK) ---
    "网", "络", "通", "道", "流", "量", "数", "据", "包", "连", "接", "服", "务", "器",
    "客", "户", "端", "运", "营", "商", "审", "查", "墙", "干", "扰", "阻", "断", "封",
    "锁", "绕", "过", "策", "略", "配", "置", "方", "案", "假", "设", "信", "念", "熵",
    "思", "考", "推", "理", "模", "型", "神", "经", "记", "忆", "日", "志", "词", "典",
    "术", "语", "解", "释", "显", "示", "生", "成", "发", "明", "创", "建", "状", "态",
    "诊", "断", "速", "度", "延", "迟", "限", "速", "冻", "结", "重", "置", "伪", "造",
    "干", "净", "正", "常", "稳", "定", "可", "用", "失", "败", "启", "用", "禁", "用",
    "当", "前", "选", "择", "切", "换", "保", "存", "分", "片", "切", "割", "级", "联",
    "乱", "序", "填", "充", "暂", "停", "幻", "影", "伪", "装", "模", "式", "信", "任",
    "跳", "数", "距", "离", "特", "征", "你", "好", "帮", "助", "命", "令", "什", "么",
    "为", "怎", "样", "如", "何", "多", "少", "是", "否", "不", "无", "有", "在", "的",
    "了", "和", "与", "或", "但", "因", "所", "以", "根", "据", "实", "时", "监", "测",
    "新", "最", "佳", "已", "验", "证", "自", "动", "回", "滚", "握", "手", "协", "议",

    # --- Persian / Farsi (فارسی) ---
    "شبکه", "کانال", "ترافیک", "بسته", "بسته‌ها", "اتصال", "اتصال‌ها", "سرور",
    "کلاینت", "سرویس‌دهنده", "فیلترینگ", "سانسور", "دورزدن", "روش", "کانفیگ",
    "کانفیگ‌ها", "فرضیه", "باورها", "آنتروپی", "فکر", "استدلال", "مدل", "عصبی",
    "حافظه", "گزارش", "فرهنگ‌لغت", "واژه", "توضیح", "نشان", "بساز", "طراحی",
    "وضعیت", "تشخیص", "سرعت", "تاخیر", "محدودیت", "کندی", "توقف", "ریست",
    "جعلی", "سالم", "تمیز", "پایدار", "فعال", "غیرفعال", "مسدود", "قطع",
    "انتخاب", "تغییر", "ذخیره", "تکه‌تکه", "برش", "آبشاری", "جابجایی", "پدینگ",
    "مکث", "شبح", "فریب", "قالب", "تقلید", "حالت", "اعتماد", "اطمینان", "گام",
    "فاصله", "الگو", "سلام", "درود", "راهنما", "دستورات", "چیست", "چرا", "چگونه",
    "چطور", "چقدر", "کدام", "است", "نیست", "هست", "دارد", "ندارد", "در", "به",
    "از", "با", "بدون", "برای", "بر", "روی", "تا", "و", "یا", "اما", "چون",
    "بنابراین", "اکنون", "فعلی", "جدید", "بهترین", "تاییدشده", "خودکار",
    "بازگشت", "داده", "داده‌های", "زنده", "واقعی", "هندشیک", "پروتکل",

    # Punctuation
    ".", ",", ":", ";", "!", "?", "-", "—", "(", ")", "/", "%", "→", "+", "，", "。", "：", "؟", "،",
]

# Identical tokenization rule implemented in Go:
# 1) {SLOT} tokens, 2) <special> tokens, 3) single CJK ideographs,
# 4) word runs (Latin/Cyrillic/Persian-Arabic/digits/_/-), 5) punctuation.
TOKEN_RE = re.compile(
    r"\{[A-Z0-9_]+\}|<[a-z]+>|[\u4e00-\u9fff]|[\u0600-\u06ff\u200c]+|[а-яёa-z0-9_-]+|[.,:;!?—()/%→+，。：؟،-]",
    re.IGNORECASE,
)


def tokenize_text(text: str):
    out = []
    for m in TOKEN_RE.finditer(text):
        tok = m.group(0)
        if tok.startswith("{") and tok.endswith("}"):
            out.append(tok)
        elif tok.startswith("<") and tok.endswith(">"):
            out.append(tok.lower())
        else:
            out.append(tok.lower())
    return out


LANG_INDEX = {"ru": 0, "en": 1, "zh": 2, "fa": 3}


def make_state_vec(regime: str, intent: str, lang: str, rng: random.Random):
    """Build a 36-dim normalized numeric state vector matching Go's ExtractVoiceState."""
    v = [0.0] * STATE_DIM
    reg_idx = {
        "clean": 0, "stateless_dpi": 1, "big_hello_pq": 2, "fingerprint_dpi": 3,
        "frag_detect": 4, "volume_or_throttle": 5, "stateful_dpi": 6, "quic_blocked": 7,
    }.get(regime, 0)
    v[reg_idx] = rng.uniform(0.72, 1.0)
    if regime != "clean":
        v[0] = rng.uniform(0.0, 0.15)
    v[8] = rng.uniform(0.65, 0.98) if regime == "volume_or_throttle" else rng.uniform(0.0, 0.12)
    v[9] = rng.uniform(0.65, 0.99) if regime == "volume_or_throttle" else rng.uniform(0.0, 0.20)
    v[10] = rng.uniform(0.0, 0.20) if regime == "quic_blocked" else rng.uniform(0.70, 0.99)
    v[11] = rng.uniform(0.65, 0.95)
    v[12] = rng.uniform(0.05, 0.20) if regime == "volume_or_throttle" else rng.uniform(0.40, 0.95)
    v[13] = rng.uniform(0.05, 0.30) if regime == "clean" else rng.uniform(0.25, 0.85)
    v[14] = 0.0 if regime == "clean" and rng.random() < 0.7 else 1.0
    v[15] = rng.uniform(0.0, 1.0)
    v[16] = rng.uniform(0.25, 0.75) if regime in ("stateless_dpi", "stateful_dpi") else 0.0
    v[17] = 0.0 if regime == "clean" else rng.uniform(0.2, 1.0)
    intents = [
        "status", "why", "think", "invent", "configs",
        "speed", "quic", "explain", "help", "journal",
    ]
    if intent in intents:
        v[18 + intents.index(intent)] = 1.0
    v[28] = rng.uniform(0.1, 1.0)
    v[29] = 0.0 if regime == "clean" else rng.uniform(0.2, 1.0)
    v[30] = 1.0 if intent == "explain" else 0.0
    v[31] = 1.0 if regime in ("volume_or_throttle", "fingerprint_dpi", "frag_detect") else 0.0
    v[32 + LANG_INDEX.get(lang, 0)] = 1.0
    return v


def lang_datasets():
    """Return prompts, responses, and journal templates for RU, EN, ZH, FA."""
    data = {}

    # ================= RUSSIAN =================
    data["ru"] = {
        "prompts": {
            "status": [
                "что сейчас с сетью?", "как дела с сетью?", "статус", "покажи статус сети",
                "что происходит на канале?", "есть ли блокировки?", "диагностика сети",
                "чо с сетью", "сеть чистая или dpi?", "сводка по сети", "проверь сеть",
            ],
            "why": [
                "почему ты выбрала этот режим?", "почему переключила обход?", "объясни свое решение",
                "что ты думаешь сейчас?", "покажи свои мысли", "какая сейчас гипотеза?",
                "расскажи ход рассуждений", "зачем этот рецепт?",
            ],
            "think": [
                "подумай над сетью", "проанализируй трафик", "какие у тебя гипотезы?",
                "запусти рассуждение", "что говорит модель мира?", "разбери ситуацию с dpi",
            ],
            "invent": [
                "придумай новый обход", "сгенерируй обход", "подбери новый рецепт обхода",
                "создай новый конфиг обхода", "сделай новый обход dpi", "попробуй другой обход",
            ],
            "configs": [
                "покажи конфиги", "какие конфиги сохранены?", "какой сейчас активный рецепт?",
                "сколько конфигов найдено?", "что в памяти обходов?",
            ],
            "speed": [
                "почему тормозит?", "какая скорость?", "есть ли троттлинг?",
                "режут ли скорость?", "есть ли лимит объёма?",
            ],
            "quic": [
                "работает ли quic?", "что с quic?", "udp проходит?", "почему quic включён или выключен?",
            ],
            "explain": [
                "что такое sni?", "что такое dpi?", "объясни что такое phantomttl",
                "что такое scramble?", "что такое multicut?", "что такое tinyfirst?",
                "объясни термин из словаря", "что такое lora и swarm?", "что такое ipid и ttl?",
            ],
            "help": [
                "привет", "здравствуй", "кто ты?", "что ты умеешь?", "помощь", "какие команды ты понимаешь?",
            ],
        },
        "responses": {
            ("status", "clean"): [
                "по живым данным канал {CTX} чистый: диагноз {DIAG} ({DIAG_CONF}), подключений {DIALS}, режим {MODE}, quic {QUIC}, фрейминг {GRAMMAR}. троттлинг {THR}, скорость {SPEED}, доверие {TRUST}. вмешиваться в трафик не нужно.",
                "сейчас сеть {CTX} стабильна без признаков dpi: {DIAG} ({DIAG_CONF}). режим {MODE}, quic {QUIC}, скорость {SPEED}, риск троттлинга {THR}, мимикрия {MIMIC}, доверие {TRUST}.",
            ],
            ("status", "stateless_dpi"): [
                "на канале {CTX} работает безстейтовый dpi: диагноз {DIAG} ({DIAG_CONF}), гипотеза {HYP} ({HYP_PROB}), хопов до dpi {DPI_HOPS}. активен обход {RECIPE}, режим {MODE}, доверие {TRUST}.",
            ],
            ("status", "stateful_dpi"): [
                "на {CTX} выявлен стейтфул dpi: гипотеза {HYP} ({HYP_PROB}), диагноз {DIAG} ({DIAG_CONF}), хопов {DPI_HOPS}. задействован каскадный обход {RECIPE}, скорость {SPEED}, доверие {TRUST}.",
            ],
            ("status", "big_hello_pq"): [
                "провайдер на {CTX} режет крупный clienthello с pq-ключами: диагноз {DIAG} ({DIAG_CONF}), гипотеза {HYP} ({HYP_PROB}). применяю компактный хендшейк без pq и ech: {RECIPE}.",
            ],
            ("status", "frag_detect"): [
                "на {CTX} срабатывает детектор фрагментации: диагноз {DIAG} ({DIAG_CONF}), гипотеза {HYP} ({HYP_PROB}). перехожу на неразрезанный хендшейк с перестановкой расширений: {RECIPE}.",
            ],
            ("status", "fingerprint_dpi"): [
                "фильтр на {CTX} реагирует на tls-отпечаток: диагноз {DIAG} ({DIAG_CONF}), гипотеза {HYP} ({HYP_PROB}). применяю перестановку и маскировку {GRAMMAR} / {MIMIC} в рецепте {RECIPE}.",
            ],
            ("status", "volume_or_throttle"): [
                "на {CTX} ограничение потока или троттлинг: риск {THR}, скорость {SPEED}, диагноз {DIAG} ({DIAG_CONF}), гипотеза {HYP} ({HYP_PROB}). включены фрейминг {GRAMMAR}, мимикрия {MIMIC} и рецепт {RECIPE}.",
            ],
            ("status", "quic_blocked"): [
                "на {CTX} блокируется udp/quic ({QUIC}), гипотеза {HYP} ({HYP_PROB}). трафик переведён на tcp-обход {RECIPE}, режим {MODE}, скорость {SPEED}.",
            ],
            ("why", "any"): [
                "моя ведущая гипотеза по {CTX} — {HYP} ({HYP_PROB}, энтропия {ENTROPY}), диагноз {DIAG} ({DIAG_CONF}). выбран рецепт {RECIPE}. ход рассуждения: {RECIPE_REASON}",
            ],
            ("think", "any"): [
                "провела цикл рассуждений по {CTX}: гипотеза {HYP} ({HYP_PROB}), энтропия {ENTROPY}, дистанция dpi {DPI_HOPS}. модель мира выбрала {RECIPE}. вывод: {RECIPE_REASON}",
            ],
            ("invent", "any"): [
                "придумала новый рецепт обхода для {CTX} под гипотезу {HYP} ({HYP_PROB}): {RECIPE}. обоснование модели мира: {RECIPE_REASON}",
            ],
            ("configs", "any"): [
                "в хранилище {CONFIGS_COUNT} проверенных конфигов. для {CTX} активный рецепт: {RECIPE} (гипотеза {HYP} {HYP_PROB}, фрейминг {GRAMMAR}, паттернов {PATTERNS}). при деградации сработает авто-откат.",
            ],
            ("speed", "clean"): [
                "по {CTX} скорость {SPEED}, риск троттлинга {THR}, диагноз {DIAG} ({DIAG_CONF}). искусственного замедления нет.",
            ],
            ("speed", "volume_or_throttle"): [
                "на {CTX} риск троттлинга {THR} при скорости {SPEED}, гипотеза {HYP} ({HYP_PROB}). активна защита {RECIPE} ({GRAMMAR}, {MIMIC}).",
            ],
            ("speed", "any"): [
                "по {CTX} активная скорость {SPEED}, риск троттлинга {THR}, режим {MODE}. при просадке селектор переключит ветку.",
            ],
            ("quic", "quic_blocked"): [
                "quic на {CTX} заблокирован ({QUIC}), гипотеза {HYP} ({HYP_PROB}). работаю по tcp-рецепту {RECIPE}.",
            ],
            ("quic", "any"): [
                "статус quic на {CTX}: {QUIC}, режим {MODE}. при срывах udp трафик автоматически уходит в tcp.",
            ],
            ("explain", "any"): [
                "по словарю: {TERM_DEF}",
            ],
            ("help", "any"): [
                "привет! я локальная нейросеть whispera (ru/en/zh/fa): анализирую трафик, проверяю гипотезы о dpi, придумываю обходы и конфиги. спроси про статус, скорость, quic, мысли, конфиги, новый обход или термин из словаря.",
            ],
        },
        "journal": {
            "clean": "дневник {CTX}: канал чистый ({DIAG} {DIAG_CONF}), скорость {SPEED}, троттлинг {THR}, quic {QUIC}.",
            "stateless_dpi": "дневник {CTX}: безстейтовый dpi ({DIAG} {DIAG_CONF}, хопов {DPI_HOPS}). активен рецепт {RECIPE}. {RECIPE_REASON}",
            "stateful_dpi": "дневник {CTX}: стейтфул dpi ({HYP} {HYP_PROB}, хопов {DPI_HOPS}). синтезирован каскадный обход {RECIPE}. {RECIPE_REASON}",
            "big_hello_pq": "дневник {CTX}: режется большой clienthello ({DIAG} {DIAG_CONF}). компактный рецепт {RECIPE}.",
            "frag_detect": "дневник {CTX}: детектор фрагментации ({DIAG} {DIAG_CONF}). неразрезанный рецепт {RECIPE}.",
            "fingerprint_dpi": "дневник {CTX}: фильтр по отпечатку ({DIAG} {DIAG_CONF}). маскировка {GRAMMAR}/{MIMIC}, рецепт {RECIPE}.",
            "volume_or_throttle": "дневник {CTX}: лимит или троттлинг ({THR}, скорость {SPEED}). защита {RECIPE} ({GRAMMAR}, {MIMIC}).",
            "quic_blocked": "дневник {CTX}: quic блокируется ({QUIC}). закреплён tcp-обход {RECIPE}.",
        },
    }

    # ================= ENGLISH =================
    data["en"] = {
        "prompts": {
            "status": [
                "what is the network status?", "how is the network?", "status",
                "show network diagnosis", "is there any dpi blocking?", "check the link",
            ],
            "why": [
                "why did you pick this mode?", "explain your decision", "what are you thinking?",
                "show your reasoning", "what is the current hypothesis?",
            ],
            "think": [
                "think about the network", "analyze the traffic", "run world model reasoning",
                "what are your hypotheses?",
            ],
            "invent": [
                "invent a new bypass", "generate a new bypass config", "create a new dpi bypass",
                "synthesize a bypass recipe",
            ],
            "configs": [
                "show saved configs", "what configs are active?", "how many configs are stored?",
                "show active recipe",
            ],
            "speed": [
                "why is it slow?", "what is the speed?", "is there throttling?", "is there a volume cap?",
            ],
            "quic": [
                "is quic working?", "what about quic?", "is udp blocked?",
            ],
            "explain": [
                "what is sni?", "what is dpi?", "explain phantomttl", "what is scramble?",
                "what is multicut?", "explain dictionary term", "what is quic?",
            ],
            "help": [
                "hello", "hi", "who are you?", "help", "what can you do?",
            ],
        },
        "responses": {
            ("status", "clean"): [
                "live telemetry for {CTX} is clean: diagnosis {DIAG} ({DIAG_CONF}) over {DIALS} dials, mode {MODE}, quic {QUIC}, framing {GRAMMAR}. throttle risk {THR}, speed {SPEED}, trust {TRUST}. no extra bypass needed.",
            ],
            ("status", "stateless_dpi"): [
                "stateless dpi detected on {CTX}: diagnosis {DIAG} ({DIAG_CONF}), hypothesis {HYP} ({HYP_PROB}), dpi distance {DPI_HOPS} hops. active bypass recipe {RECIPE}, mode {MODE}, trust {TRUST}.",
            ],
            ("status", "stateful_dpi"): [
                "stateful dpi detected on {CTX}: hypothesis {HYP} ({HYP_PROB}), diagnosis {DIAG} ({DIAG_CONF}), {DPI_HOPS} hops. running layered cascade recipe {RECIPE}, speed {SPEED}, trust {TRUST}.",
            ],
            ("status", "big_hello_pq"): [
                "large clienthello / pq blocking on {CTX}: diagnosis {DIAG} ({DIAG_CONF}), hypothesis {HYP} ({HYP_PROB}). using compact no-pq no-ech recipe {RECIPE}.",
            ],
            ("status", "frag_detect"): [
                "fragmentation detector active on {CTX}: diagnosis {DIAG} ({DIAG_CONF}), hypothesis {HYP} ({HYP_PROB}). switching to unfragmented scrambled hello {RECIPE}.",
            ],
            ("status", "fingerprint_dpi"): [
                "tls fingerprint filtering on {CTX}: diagnosis {DIAG} ({DIAG_CONF}), hypothesis {HYP} ({HYP_PROB}). applying extension permutation with {GRAMMAR} / {MIMIC} in recipe {RECIPE}.",
            ],
            ("status", "volume_or_throttle"): [
                "throttling or volume freeze on {CTX}: throttle risk {THR}, speed {SPEED}, diagnosis {DIAG} ({DIAG_CONF}), hypothesis {HYP} ({HYP_PROB}). active protection {RECIPE} with {GRAMMAR} and {MIMIC}.",
            ],
            ("status", "quic_blocked"): [
                "udp / quic is blocked on {CTX} ({QUIC}), hypothesis {HYP} ({HYP_PROB}). routed over tcp bypass recipe {RECIPE}, mode {MODE}, speed {SPEED}.",
            ],
            ("why", "any"): [
                "leading hypothesis for {CTX} is {HYP} ({HYP_PROB}, entropy {ENTROPY}), neural diagnosis {DIAG} ({DIAG_CONF}). selected recipe {RECIPE}. reasoning: {RECIPE_REASON}",
            ],
            ("think", "any"): [
                "completed world-model reasoning for {CTX}: hypothesis {HYP} ({HYP_PROB}), entropy {ENTROPY}, dpi hops {DPI_HOPS}. chosen recipe {RECIPE}. {RECIPE_REASON}",
            ],
            ("invent", "any"): [
                "synthesized a new bypass recipe for {CTX} targeting {HYP} ({HYP_PROB}): {RECIPE}. world-model reasoning: {RECIPE_REASON}",
            ],
            ("configs", "any"): [
                "there are {CONFIGS_COUNT} proven configs saved. active recipe for {CTX}: {RECIPE} (hypothesis {HYP} {HYP_PROB}, framing {GRAMMAR}, patterns {PATTERNS}). automatic rollback is armed.",
            ],
            ("speed", "clean"): [
                "link {CTX} speed is {SPEED}, throttle risk {THR}, diagnosis {DIAG} ({DIAG_CONF}). no throttling detected.",
            ],
            ("speed", "volume_or_throttle"): [
                "throttling detected on {CTX}: risk {THR}, speed {SPEED}, hypothesis {HYP} ({HYP_PROB}). active mitigation {RECIPE} ({GRAMMAR}, {MIMIC}).",
            ],
            ("speed", "any"): [
                "active speed on {CTX} is {SPEED}, throttle risk {THR}, mode {MODE}. automatic rotation triggers if speed drops.",
            ],
            ("quic", "quic_blocked"): [
                "quic on {CTX} is blocked ({QUIC}), hypothesis {HYP} ({HYP_PROB}). keeping traffic on tcp recipe {RECIPE}.",
            ],
            ("quic", "any"): [
                "quic status on {CTX}: {QUIC}, mode {MODE}. falls back to tcp automatically on udp drops.",
            ],
            ("explain", "any"): [
                "dictionary definition: {TERM_DEF}",
            ],
            ("help", "any"): [
                "hello! i am the local whispera neural engine (ru/en/zh/fa). ask about network status, speed, quic, my reasoning, saved configs, invent a new bypass, or explain any term from the dictionary.",
            ],
        },
        "journal": {
            "clean": "journal {CTX}: clean link ({DIAG} {DIAG_CONF}), speed {SPEED}, throttle {THR}, quic {QUIC}.",
            "stateless_dpi": "journal {CTX}: stateless dpi ({DIAG} {DIAG_CONF}, hops {DPI_HOPS}). active recipe {RECIPE}.",
            "stateful_dpi": "journal {CTX}: stateful dpi ({HYP} {HYP_PROB}, hops {DPI_HOPS}). cascade recipe {RECIPE}.",
            "big_hello_pq": "journal {CTX}: big hello block ({DIAG} {DIAG_CONF}). compact recipe {RECIPE}.",
            "frag_detect": "journal {CTX}: frag detector ({DIAG} {DIAG_CONF}). unfragmented recipe {RECIPE}.",
            "fingerprint_dpi": "journal {CTX}: fingerprint dpi ({DIAG} {DIAG_CONF}). {GRAMMAR}/{MIMIC} recipe {RECIPE}.",
            "volume_or_throttle": "journal {CTX}: throttle/cap ({THR}, {SPEED}). mitigation {RECIPE}.",
            "quic_blocked": "journal {CTX}: quic blocked ({QUIC}). tcp recipe {RECIPE}.",
        },
    }

    # ================= CHINESE (中文) =================
    data["zh"] = {
        "prompts": {
            "status": [
                "现在网络状态怎么样？", "网络正常吗？", "状态", "检查网络诊断", "有阻断或干扰吗？",
            ],
            "why": [
                "为什么选择这个模式？", "解释你的决策", "你现在在想什么？", "当前假设是什么？",
            ],
            "think": [
                "分析一下网络流量", "开始推理", "世界模型怎么判断？", "有哪些假设？",
            ],
            "invent": [
                "发明一个新的绕过方案", "生成新的绕过配置", "创建一个新的dpi绕过", "换一个绕过策略",
            ],
            "configs": [
                "显示保存的配置", "当前配置是什么？", "有多少个绕过方案？",
            ],
            "speed": [
                "为什么这么慢？", "现在速度多少？", "有限速吗？", "有流量冻结吗？",
            ],
            "quic": [
                "quic可用吗？", "udp能通吗？", "quic状态如何？",
            ],
            "explain": [
                "什么是sni？", "什么是dpi？", "解释phantomttl", "什么是scramble？", "解释词典术语",
            ],
            "help": [
                "你好", "你是谁？", "帮助", "你会做什么？",
            ],
        },
        "responses": {
            ("status", "clean"): [
                "根据实时监测，通道 {CTX} 干净稳定：诊断 {DIAG}（{DIAG_CONF}），连接数 {DIALS}，模式 {MODE}，quic {QUIC}，限速风险 {THR}，速度 {SPEED}，信任度 {TRUST}。无需额外绕过。",
            ],
            ("status", "stateless_dpi"): [
                "通道 {CTX} 检测到无状态 dpi 干扰：诊断 {DIAG}（{DIAG_CONF}），假设 {HYP}（{HYP_PROB}），距离 {DPI_HOPS} 跳。当前启用绕过方案 {RECIPE}，模式 {MODE}。",
            ],
            ("status", "stateful_dpi"): [
                "通道 {CTX} 存在有状态 dpi 审查：假设 {HYP}（{HYP_PROB}），诊断 {DIAG}（{DIAG_CONF}），距离 {DPI_HOPS} 跳。已切换级联绕过方案 {RECIPE}，速度 {SPEED}。",
            ],
            ("status", "big_hello_pq"): [
                "通道 {CTX} 阻断大体积 clienthello / pq 握手：诊断 {DIAG}（{DIAG_CONF}）。已启用精简方案 {RECIPE}（关闭 pq 与 ech）。",
            ],
            ("status", "frag_detect"): [
                "通道 {CTX} 检测到分片识别：诊断 {DIAG}（{DIAG_CONF}）。已切换为不分片扩展乱序方案 {RECIPE}。",
            ],
            ("status", "fingerprint_dpi"): [
                "通道 {CTX} 触发 tls 指纹过滤：诊断 {DIAG}（{DIAG_CONF}）。启用乱序与伪装 {GRAMMAR} / {MIMIC}，方案 {RECIPE}。",
            ],
            ("status", "volume_or_throttle"): [
                "通道 {CTX} 存在限速或流量冻结：限速风险 {THR}，速度 {SPEED}，假设 {HYP}（{HYP_PROB}）。启用 {GRAMMAR} / {MIMIC} 保护方案 {RECIPE}。",
            ],
            ("status", "quic_blocked"): [
                "通道 {CTX} 的 udp / quic 被阻断（{QUIC}），假设 {HYP}（{HYP_PROB}）。已切换 tcp 绕过方案 {RECIPE}，速度 {SPEED}。",
            ],
            ("why", "any"): [
                "对 {CTX} 的主要假设是 {HYP}（{HYP_PROB}，熵 {ENTROPY}），神经诊断 {DIAG}（{DIAG_CONF}）。因此选择方案 {RECIPE}。推理过程：{RECIPE_REASON}",
            ],
            ("think", "any"): [
                "已完成 {CTX} 的世界模型推理：假设 {HYP}（{HYP_PROB}），熵 {ENTROPY}，dpi 跳数 {DPI_HOPS}。选择方案 {RECIPE}。{RECIPE_REASON}",
            ],
            ("invent", "any"): [
                "已为 {CTX} 生成新的绕过方案（针对 {HYP} {HYP_PROB}）：{RECIPE}。推理说明：{RECIPE_REASON}",
            ],
            ("configs", "any"): [
                "当前已保存 {CONFIGS_COUNT} 个已验证配置。{CTX} 正在使用 {RECIPE}（假设 {HYP} {HYP_PROB}，模式 {MODE}，特征 {PATTERNS}），异常时会自动回滚。",
            ],
            ("speed", "clean"): [
                "通道 {CTX} 当前速度 {SPEED}，限速风险 {THR}，诊断 {DIAG}（{DIAG_CONF}），未发现限速。",
            ],
            ("speed", "volume_or_throttle"): [
                "通道 {CTX} 检测到限速风险 {THR}，速度 {SPEED}，假设 {HYP}（{HYP_PROB}）。已启用保护方案 {RECIPE}（{GRAMMAR}，{MIMIC}）。",
            ],
            ("speed", "any"): [
                "通道 {CTX} 实时速度 {SPEED}，限速风险 {THR}，模式 {MODE}。",
            ],
            ("quic", "quic_blocked"): [
                "通道 {CTX} 的 quic 已阻断（{QUIC}），已使用 tcp 方案 {RECIPE}。",
            ],
            ("quic", "any"): [
                "通道 {CTX} 的 quic 状态：{QUIC}，模式 {MODE}。",
            ],
            ("explain", "any"): [
                "词典解释：{TERM_DEF}",
            ],
            ("help", "any"): [
                "你好！我是本地 whispera 神经网络（支持中/俄/英/波斯语），可根据实时网络数据诊断 dpi、推理假设、生成绕过配置并解释词典术语。",
            ],
        },
        "journal": {
            "clean": "日志 {CTX}：网络干净（{DIAG} {DIAG_CONF}），速度 {SPEED}，限速 {THR}，quic {QUIC}。",
            "stateless_dpi": "日志 {CTX}：无状态 dpi（{DIAG} {DIAG_CONF}，跳数 {DPI_HOPS}），启用 {RECIPE}。",
            "stateful_dpi": "日志 {CTX}：有状态 dpi（{HYP} {HYP_PROB}，跳数 {DPI_HOPS}），启用级联方案 {RECIPE}。",
            "big_hello_pq": "日志 {CTX}：大握手阻断（{DIAG} {DIAG_CONF}），方案 {RECIPE}。",
            "frag_detect": "日志 {CTX}：分片检测（{DIAG} {DIAG_CONF}），方案 {RECIPE}。",
            "fingerprint_dpi": "日志 {CTX}：指纹过滤（{DIAG} {DIAG_CONF}），方案 {RECIPE}。",
            "volume_or_throttle": "日志 {CTX}：限速/冻结（{THR}，{SPEED}），方案 {RECIPE}。",
            "quic_blocked": "日志 {CTX}：quic 阻断（{QUIC}），切换 tcp 方案 {RECIPE}。",
        },
    }

    # ================= FARSI / PERSIAN (فارسی) =================
    data["fa"] = {
        "prompts": {
            "status": [
                "وضعیت شبکه چطور است؟", "شبکه سالم است؟", "وضعیت", "گزارش شبکه", "آیا فیلترینگ فعال است؟",
            ],
            "why": [
                "چرا این حالت را انتخاب کردی؟", "توضیح بده چرا این روش است؟", "الان چه فکری می‌کنی؟", "فرضیه فعلی چیست؟",
            ],
            "think": [
                "شبکه را تحلیل کن", "استدلال مدل را نشان بده", "چه فرضیه‌هایی داری؟",
            ],
            "invent": [
                "یک روش جدید دورزدن بساز", "کانفیگ جدید بساز", "یک دورزدن جدید طراحی کن",
            ],
            "configs": [
                "کانفیگ‌ها را نشان بده", "روش فعال چیست؟", "چند کانفیگ ذخیره شده؟",
            ],
            "speed": [
                "چرا سرعت کم است؟", "سرعت چقدر است؟", "آیا محدودیت سرعت هست؟",
            ],
            "quic": [
                "آیا quic کار می‌کند؟", "وضعیت quic چیست؟", "آیا udp مسدود است؟",
            ],
            "explain": [
                "sni چیست؟", "dpi چیست؟", "phantomttl را توضیح بده", "scramble چیست؟", "توضیح واژه فرهنگ‌لغت",
            ],
            "help": [
                "سلام", "درود", "تو کی هستی؟", "راهنما", "چه کارهایی می‌توانی انجام دهی؟",
            ],
        },
        "responses": {
            ("status", "clean"): [
                "بر اساس داده‌های زنده، کانال {CTX} سالم است: تشخیص {DIAG} ({DIAG_CONF}) با {DIALS} اتصال، حالت {MODE}، وضعیت quic {QUIC}، محدودیت {THR}، سرعت {SPEED} و اعتماد {TRUST}. نیازی به دورزدن اضافه نیست.",
            ],
            ("status", "stateless_dpi"): [
                "در کانال {CTX} فیلترینگ dpi مشاهده شد: تشخیص {DIAG} ({DIAG_CONF})، فرضیه {HYP} ({HYP_PROB})، فاصله {DPI_HOPS} گام. روش فعال {RECIPE} و حالت {MODE} است.",
            ],
            ("status", "stateful_dpi"): [
                "در {CTX} فیلترینگ پیشرفته dpi فعال است: فرضیه {HYP} ({HYP_PROB})، تشخیص {DIAG} ({DIAG_CONF})، فاصله {DPI_HOPS} گام. روش آبشاری {RECIPE} با سرعت {SPEED} فعال شد.",
            ],
            ("status", "big_hello_pq"): [
                "کانال {CTX} هندشیک بزرگ pq را مسدود می‌کند: تشخیص {DIAG} ({DIAG_CONF}). روش سبک بدون pq و ech فعال شد: {RECIPE}.",
            ],
            ("status", "frag_detect"): [
                "تشخیص تکه‌تکه شدن روی {CTX} فعال است: {DIAG} ({DIAG_CONF}). روش بدون برش با جابجایی افزونه‌ها انتخاب شد: {RECIPE}.",
            ],
            ("status", "fingerprint_dpi"): [
                "فیلترینگ اثرانگشت tls روی {CTX}: {DIAG} ({DIAG_CONF}). روش {RECIPE} با قالب {GRAMMAR} و تقلید {MIMIC} فعال است.",
            ],
            ("status", "volume_or_throttle"): [
                "محدودیت سرعت یا توقف جریان روی {CTX}: خطر {THR}، سرعت {SPEED}، فرضیه {HYP} ({HYP_PROB}). محافظت {RECIPE} با {GRAMMAR} و {MIMIC} فعال شد.",
            ],
            ("status", "quic_blocked"): [
                "پروتکل udp / quic روی {CTX} مسدود است ({QUIC})، فرضیه {HYP} ({HYP_PROB}). ترافیک روی روش tcp {RECIPE} قرار گرفت.",
            ],
            ("why", "any"): [
                "فرضیه اصلی برای {CTX} برابر {HYP} ({HYP_PROB}، آنتروپی {ENTROPY}) و تشخیص {DIAG} ({DIAG_CONF}) است. روش {RECIPE} انتخاب شد. استدلال: {RECIPE_REASON}",
            ],
            ("think", "any"): [
                "تحلیل مدل برای {CTX} کامل شد: فرضیه {HYP} ({HYP_PROB})، آنتروپی {ENTROPY}، فاصله dpi {DPI_HOPS}. روش انتخابی {RECIPE}. {RECIPE_REASON}",
            ],
            ("invent", "any"): [
                "روش جدید دورزدن برای {CTX} تحت فرضیه {HYP} ({HYP_PROB}) ساخته شد: {RECIPE}. استدلال مدل: {RECIPE_REASON}",
            ],
            ("configs", "any"): [
                "در حافظه {CONFIGS_COUNT} کانفیگ تاییدشده ذخیره است. روش فعال {CTX}: {RECIPE} (فرضیه {HYP} {HYP_PROB}، قالب {GRAMMAR}، الگوها {PATTERNS}). بازگشت خودکار فعال است.",
            ],
            ("speed", "clean"): [
                "سرعت {CTX} برابر {SPEED} و خطر محدودیت {THR} است ({DIAG} {DIAG_CONF}). کندی غیرعادی وجود ندارد.",
            ],
            ("speed", "volume_or_throttle"): [
                "خطر محدودیت روی {CTX} برابر {THR} با سرعت {SPEED} است ({HYP} {HYP_PROB}). روش محافظتی {RECIPE} ({GRAMMAR}، {MIMIC}) فعال است.",
            ],
            ("speed", "any"): [
                "سرعت واقعی {CTX} برابر {SPEED}، خطر محدودیت {THR} و حالت {MODE} است.",
            ],
            ("quic", "quic_blocked"): [
                "وضعیت quic روی {CTX} مسدود است ({QUIC}). اتصال روی روش tcp {RECIPE} کار می‌کند.",
            ],
            ("quic", "any"): [
                "وضعیت quic روی {CTX}: {QUIC}، حالت {MODE}.",
            ],
            ("explain", "any"): [
                "تعریف فرهنگ‌لغت: {TERM_DEF}",
            ],
            ("help", "any"): [
                "سلام! من شبکه عصبی محلی whispera هستم (فارسی/روسی/انگلیسی/چینی). درباره وضعیت شبکه، سرعت، quic، فرضیه‌ها، کانفیگ‌ها، ساخت روش جدید یا واژه‌های فرهنگ‌لغت بپرس.",
            ],
        },
        "journal": {
            "clean": "گزارش {CTX}: شبکه سالم است ({DIAG} {DIAG_CONF})، سرعت {SPEED}، محدودیت {THR}، quic {QUIC}.",
            "stateless_dpi": "گزارش {CTX}: فیلترینگ dpi ({DIAG} {DIAG_CONF}، فاصله {DPI_HOPS}). روش {RECIPE}.",
            "stateful_dpi": "گزارش {CTX}: dpi پیشرفته ({HYP} {HYP_PROB}، فاصله {DPI_HOPS}). روش {RECIPE}.",
            "big_hello_pq": "گزارش {CTX}: مسدودسازی pq ({DIAG} {DIAG_CONF}). روش {RECIPE}.",
            "frag_detect": "گزارش {CTX}: تشخیص برش ({DIAG} {DIAG_CONF}). روش {RECIPE}.",
            "fingerprint_dpi": "گزارش {CTX}: فیلترینگ اثرانگشت ({DIAG} {DIAG_CONF}). روش {RECIPE}.",
            "volume_or_throttle": "گزارش {CTX}: محدودیت/توقف ({THR}، {SPEED}). روش {RECIPE}.",
            "quic_blocked": "گزارش {CTX}: مسدودی quic ({QUIC}). روش tcp {RECIPE}.",
        },
    }

    return data


def build_training_corpus(seed: int = 42, repeats: int = 10):
    rng = random.Random(seed)
    all_lang = lang_datasets()
    regimes = [
        "clean", "stateless_dpi", "stateful_dpi", "big_hello_pq",
        "frag_detect", "fingerprint_dpi", "volume_or_throttle", "quic_blocked",
    ]
    samples = []
    for _ in range(repeats):
        for lang, pack in all_lang.items():
            lang_tok = f"<{lang}>"
            for regime in regimes:
                for intent, q_list in pack["prompts"].items():
                    resp_pool = pack["responses"].get((intent, regime)) or pack["responses"].get((intent, "any"))
                    if not resp_pool:
                        continue
                    for q in q_list:
                        ans = rng.choice(resp_pool)
                        st = make_state_vec(regime, intent, lang, rng)
                        seq = ["<bos>", lang_tok, "<user>"] + tokenize_text(q) + ["<ai>"] + tokenize_text(ans) + ["<eos>"]
                        samples.append((st, seq))
                jtxt = pack["journal"][regime]
                st = make_state_vec(regime, "journal", lang, rng)
                seq = ["<bos>", lang_tok, "<journal>"] + tokenize_text(jtxt) + ["<eos>"]
                samples.append((st, seq))
    rng.shuffle(samples)
    return samples


def build_vocab(samples):
    vocab = []
    seen = set()

    def add(tok):
        if tok not in seen:
            seen.add(tok)
            vocab.append(tok)

    for tok in SPECIAL_TOKENS:
        add(tok)
    for tok in SLOT_TOKENS:
        add(tok)
    for tok in BASE_LEXICON_WORDS:
        add(tok.lower() if not tok.startswith("{") else tok)
    for _, seq in samples:
        for tok in seq:
            add(tok)
    tok2id = {t: i for i, t in enumerate(vocab)}
    return vocab, tok2id


class RMSNorm(nn.Module):
    def __init__(self, dim: int, eps: float = 1e-6):
        super().__init__()
        self.eps = eps
        self.weight = nn.Parameter(torch.ones(dim))

    def forward(self, x):
        rms = torch.rsqrt(x.pow(2).mean(-1, keepdim=True) + self.eps)
        return x * rms * self.weight


class CausalBlock(nn.Module):
    def __init__(self, d_model: int, n_heads: int, d_ff: int, dropout: float = 0.05):
        super().__init__()
        self.d_model = d_model
        self.n_heads = n_heads
        self.head_dim = d_model // n_heads
        self.ln1 = RMSNorm(d_model)
        self.wq = nn.Linear(d_model, d_model, bias=False)
        self.wk = nn.Linear(d_model, d_model, bias=False)
        self.wv = nn.Linear(d_model, d_model, bias=False)
        self.wo = nn.Linear(d_model, d_model, bias=False)
        self.ln2 = RMSNorm(d_model)
        self.w1 = nn.Linear(d_model, d_ff, bias=True)
        self.w2 = nn.Linear(d_ff, d_model, bias=True)
        self.drop = nn.Dropout(dropout)

    def forward(self, x):
        B, T, C = x.shape
        h = self.ln1(x)
        q = self.wq(h).view(B, T, self.n_heads, self.head_dim).transpose(1, 2)
        k = self.wk(h).view(B, T, self.n_heads, self.head_dim).transpose(1, 2)
        v = self.wv(h).view(B, T, self.n_heads, self.head_dim).transpose(1, 2)
        att = (q @ k.transpose(-2, -1)) * (self.head_dim ** -0.5)
        mask = torch.triu(torch.ones(T, T, device=x.device, dtype=torch.bool), diagonal=1)
        att = att.masked_fill(mask, float("-inf"))
        att = F.softmax(att, dim=-1)
        att = self.drop(att)
        y = (att @ v).transpose(1, 2).contiguous().view(B, T, C)
        x = x + self.drop(self.wo(y))
        h2 = self.ln2(x)
        x = x + self.drop(self.w2(F.gelu(self.w1(h2), approximate="tanh")))
        return x


class WhisperaVoiceLM(nn.Module):
    def __init__(self, vocab_size: int, d_model: int = 256, n_layers: int = 4, n_heads: int = 8, d_ff: int = 768, max_seq: int = 160, state_dim: int = STATE_DIM):
        super().__init__()
        self.vocab_size = vocab_size
        self.d_model = d_model
        self.n_layers = n_layers
        self.n_heads = n_heads
        self.d_ff = d_ff
        self.max_seq = max_seq
        self.state_dim = state_dim

        self.tok_emb = nn.Embedding(vocab_size, d_model)
        self.pos_emb = nn.Embedding(max_seq, d_model)
        self.state_fc1 = nn.Linear(state_dim, d_model, bias=True)
        self.state_fc2 = nn.Linear(d_model, d_model * 2, bias=True)
        self.blocks = nn.ModuleList([CausalBlock(d_model, n_heads, d_ff) for _ in range(n_layers)])
        self.ln_f = RMSNorm(d_model)
        self.lm_head = nn.Linear(d_model, vocab_size, bias=False)
        self.lm_head.weight = self.tok_emb.weight

        self.apply(self._init_weights)

    def _init_weights(self, m):
        if isinstance(m, nn.Linear):
            nn.init.normal_(m.weight, mean=0.0, std=0.02)
            if m.bias is not None:
                nn.init.zeros_(m.bias)
        elif isinstance(m, nn.Embedding):
            nn.init.normal_(m.weight, mean=0.0, std=0.02)

    def forward(self, state_vec, token_ids):
        B, T = token_ids.shape
        st = self.state_fc2(F.gelu(self.state_fc1(state_vec), approximate="tanh")).view(B, 2, self.d_model)
        tok = self.tok_emb(token_ids)
        x = torch.cat([st, tok], dim=1)
        pos = torch.arange(2 + T, device=token_ids.device)
        x = x + self.pos_emb(pos).unsqueeze(0)
        for blk in self.blocks:
            x = blk(x)
        x = self.ln_f(x)
        return self.lm_head(x[:, 2:, :])


def export_wvlm_int8(model: WhisperaVoiceLM, vocab, out_path: str):
    model.eval()
    sd = {k: v.detach().cpu().float() for k, v in model.state_dict().items() if k != "lm_head.weight"}

    buf = bytearray()
    buf += MAGIC
    buf += struct.pack(
        "<IIIIIIII",
        VERSION,
        model.vocab_size,
        model.d_model,
        model.n_layers,
        model.n_heads,
        model.d_ff,
        model.max_seq,
        model.state_dim,
    )
    for tok in vocab:
        tb = tok.encode("utf-8")
        buf += struct.pack("<H", len(tb))
        buf += tb

    buf += struct.pack("<I", len(sd))
    for name, tensor in sd.items():
        nb = name.encode("utf-8")
        buf += struct.pack("<H", len(nb))
        buf += nb
        if tensor.ndim == 2:
            rows, cols = tensor.shape
        elif tensor.ndim == 1:
            rows, cols = 1, tensor.shape[0]
            tensor = tensor.unsqueeze(0)
        else:
            raise ValueError(f"unsupported ndim {tensor.ndim} for {name}")
        buf += struct.pack("<II", rows, cols)
        if rows * cols >= 256:
            buf += struct.pack("<B", 1)
            max_abs = tensor.abs().amax(dim=1).clamp(min=1e-8)
            scales = max_abs / 127.0
            q = torch.round(tensor / scales.unsqueeze(1)).clamp(-127, 127).to(torch.int8)
            for s in scales.tolist():
                buf += struct.pack("<f", s)
            buf += bytes(q.to(torch.uint8).reshape(-1).tolist())
        else:
            buf += struct.pack("<B", 0)
            for val in tensor.reshape(-1).tolist():
                buf += struct.pack("<f", val)

    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    tmp = out_path + ".tmp"
    with open(tmp, "wb") as f:
        f.write(buf)
    os.replace(tmp, out_path)
    return len(buf)


def main():
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=r"d:\Whispera-test\core\protocol\voice_lm.bin")
    ap.add_argument("--steps", type=int, default=2200)
    ap.add_argument("--batch", type=int, default=96)
    ap.add_argument("--lr", type=float, default=1.2e-3)
    ap.add_argument("--d-model", type=int, default=256)
    ap.add_argument("--layers", type=int, default=4)
    ap.add_argument("--heads", type=int, default=8)
    ap.add_argument("--d-ff", type=int, default=768)
    ap.add_argument("--seed", type=int, default=42)
    args = ap.parse_args()

    random.seed(args.seed)
    torch.manual_seed(args.seed)

    if torch.cuda.is_available():
        device = torch.device("cuda")
        if getattr(torch.version, "hip", None):
            torch.backends.cudnn.enabled = False
        dev_name = torch.cuda.get_device_name(0)
    else:
        device = torch.device("cpu")
        dev_name = "cpu"
    print(f"[VoiceLM] device: {dev_name}", flush=True)

    samples = build_training_corpus(seed=args.seed, repeats=12)
    vocab, tok2id = build_vocab(samples)
    pad_id = tok2id["<pad>"]
    ai_id = tok2id["<ai>"]
    journal_id = tok2id["<journal>"]
    unk_id = tok2id["<unk>"]

    max_len = max(len(s) for _, s in samples)
    max_seq = max(144, max_len + 8)
    print(f"[VoiceLM] corpus: {len(samples)} samples (RU/EN/ZH/FA), vocab: {len(vocab)} tokens, max_len: {max_len}", flush=True)

    N = len(samples)
    states = torch.zeros((N, STATE_DIM), dtype=torch.float32)
    tokens = torch.full((N, max_len), pad_id, dtype=torch.long)
    loss_mask = torch.zeros((N, max_len - 1), dtype=torch.float32)

    for i, (st, seq) in enumerate(samples):
        states[i] = torch.tensor(st, dtype=torch.float32)
        ids = [tok2id.get(t, unk_id) for t in seq]
        tokens[i, :len(ids)] = torch.tensor(ids, dtype=torch.long)
        start_gen = 1
        if ai_id in ids:
            start_gen = ids.index(ai_id) + 1
        elif journal_id in ids:
            start_gen = ids.index(journal_id) + 1
        for pos in range(start_gen - 1, len(ids) - 1):
            loss_mask[i, pos] = 1.0

    states = states.to(device)
    tokens = tokens.to(device)
    loss_mask = loss_mask.to(device)

    model = WhisperaVoiceLM(
        vocab_size=len(vocab),
        d_model=args.d_model,
        n_layers=args.layers,
        n_heads=args.heads,
        d_ff=args.d_ff,
        max_seq=max_seq,
        state_dim=STATE_DIM,
    ).to(device)

    n_params = sum(p.numel() for p in model.parameters())
    print(f"[VoiceLM] parameters: {n_params:,} (d={args.d_model}, L={args.layers}, H={args.heads}, ff={args.d_ff})", flush=True)

    opt = torch.optim.AdamW(model.parameters(), lr=args.lr, weight_decay=0.01)
    sched = torch.optim.lr_scheduler.CosineAnnealingLR(opt, T_max=args.steps, eta_min=args.lr * 0.05)

    t0 = time.time()
    best_loss = 1e9
    best_sd = None
    model.train()
    for step in range(1, args.steps + 1):
        idx = torch.randint(0, N, (args.batch,), device=device)
        st_b = states[idx]
        inp = tokens[idx, :-1]
        tgt = tokens[idx, 1:]
        msk = loss_mask[idx]

        logits = model(st_b, inp)
        ce = F.cross_entropy(logits.reshape(-1, len(vocab)), tgt.reshape(-1), reduction="none").view_as(tgt)
        loss = (ce * msk).sum() / msk.sum().clamp(min=1.0)

        opt.zero_grad()
        loss.backward()
        torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
        opt.step()
        sched.step()

        lv = loss.item()
        if lv < best_loss:
            best_loss = lv
            best_sd = {k: v.detach().cpu().clone() for k, v in model.state_dict().items()}
        if step == 1 or step % 250 == 0 or step == args.steps:
            elapsed = time.time() - t0
            print(f"[VoiceLM] step {step}/{args.steps}: loss={lv:.4f} best={best_loss:.4f} ({elapsed:.1f}s)", flush=True)

    if best_sd is not None:
        model.load_state_dict(best_sd)

    size_bytes = export_wvlm_int8(model, vocab, args.out)
    print(f"[VoiceLM] exported {args.out}: {size_bytes:,} bytes ({size_bytes / 1024:.1f} KB), {n_params:,} params", flush=True)

    rng = random.Random(args.seed)
    model.eval()
    with torch.no_grad():
        for test_lang, test_reg, test_int, test_q in [
            ("ru", "clean", "status", "что сейчас с сетью?"),
            ("en", "stateful_dpi", "why", "why did you pick this mode?"),
            ("zh", "stateless_dpi", "invent", "发明一个新的绕过方案"),
            ("fa", "volume_or_throttle", "speed", "چرا سرعت کم است؟"),
        ]:
            st = torch.tensor([make_state_vec(test_reg, test_int, test_lang, rng)], dtype=torch.float32, device=device)
            ids = [tok2id["<bos>"], tok2id[f"<{test_lang}>"], tok2id["<user>"]] + [tok2id.get(t, unk_id) for t in tokenize_text(test_q)] + [tok2id["<ai>"]]
            for _ in range(56):
                inp = torch.tensor([ids], dtype=torch.long, device=device)
                logits = model(st, inp)[0, -1]
                nxt = int(logits.argmax().item())
                if nxt == tok2id["<eos>"]:
                    break
                ids.append(nxt)
            gen_toks = [vocab[i] for i in ids[ids.index(ai_id) + 1:]]
            sep = "" if test_lang == "zh" else " "
            print(f"[SAMPLE {test_lang.upper()}] Q: {test_q} -> A: {sep.join(gen_toks)}", flush=True)


if __name__ == "__main__":
    main()
