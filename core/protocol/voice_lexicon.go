package protocol

import (
	"encoding/json"
	"os"
	"strings"
	"sync"
	"unicode"
)

// VoiceLang identifies one of the 4 native VoiceLM languages.
type VoiceLang string

const (
	LangRU VoiceLang = "ru"
	LangEN VoiceLang = "en"
	LangZH VoiceLang = "zh"
	LangFA VoiceLang = "fa"
)

// DetectVoiceLang inspects Unicode script blocks to pick the matching language.
func DetectVoiceLang(text string) VoiceLang {
	var cyr, cjk, arab, lat int
	for _, r := range text {
		switch {
		case unicode.In(r, unicode.Cyrillic):
			cyr++
		case (r >= 0x4E00 && r <= 0x9FFF) || (r >= 0x3400 && r <= 0x4DBF):
			cjk++
		case (r >= 0x0600 && r <= 0x06FF) || (r >= 0x0750 && r <= 0x077F) || (r >= 0xFB50 && r <= 0xFDFF):
			arab++
		case unicode.In(r, unicode.Latin):
			lat++
		}
	}
	switch {
	case cjk > 0 && cjk >= cyr && cjk >= arab:
		return LangZH
	case arab > 0 && arab >= cyr && arab >= cjk:
		return LangFA
	case cyr > 0:
		return LangRU
	case lat > 0:
		return LangEN
	default:
		return LangRU
	}
}

// LexiconEntry holds multilingual definitions and synonyms for a domain or custom term.
type LexiconEntry struct {
	Term     string            `json:"term"`
	Aliases  []string          `json:"aliases,omitempty"`
	Defs     map[string]string `json:"defs"` // lang ("ru"|"en"|"zh"|"fa") -> explanation
	Category string            `json:"category,omitempty"`
}

// VoiceLexicon manages built-in 4-language (RU/EN/ZH/FA) dictionaries plus a
// user-extensible JSON dictionary (%APPDATA%\whispera\vocab.json).
type VoiceLexicon struct {
	mu      sync.RWMutex
	path    string
	builtin map[string]LexiconEntry
	custom  map[string]LexiconEntry
}

var (
	sharedLexiconOnce sync.Once
	sharedLexiconInst *VoiceLexicon
)

func SharedLexicon() *VoiceLexicon {
	sharedLexiconOnce.Do(func() {
		sharedLexiconInst = NewVoiceLexicon("")
	})
	return sharedLexiconInst
}

func NewVoiceLexicon(path string) *VoiceLexicon {
	l := &VoiceLexicon{
		path:    path,
		builtin: defaultMultilingualLexicon(),
		custom:  map[string]LexiconEntry{},
	}
	if path != "" {
		_ = l.Load(path)
	}
	return l
}

func (l *VoiceLexicon) SetPath(path string) {
	l.mu.Lock()
	l.path = path
	l.mu.Unlock()
	if path != "" {
		_ = l.Load(path)
	}
}

func (l *VoiceLexicon) Load(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var entries []LexiconEntry
	if err := json.Unmarshal(data, &entries); err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, e := range entries {
		key := strings.ToLower(strings.TrimSpace(e.Term))
		if key != "" && len(e.Defs) > 0 {
			l.custom[key] = e
		}
	}
	return nil
}

func (l *VoiceLexicon) Save() error {
	l.mu.RLock()
	path := l.path
	if path == "" {
		l.mu.RUnlock()
		return nil
	}
	entries := make([]LexiconEntry, 0, len(l.custom))
	for _, e := range l.custom {
		entries = append(entries, e)
	}
	l.mu.RUnlock()
	data, err := json.MarshalIndent(entries, "", "  ")
	if err != nil {
		return err
	}
	return AtomicWriteFile(path, data, 0o600)
}

// AddTerm inserts or updates a custom term in the user dictionary and persists it.
func (l *VoiceLexicon) AddTerm(e LexiconEntry) error {
	key := strings.ToLower(strings.TrimSpace(e.Term))
	if key == "" {
		return nil
	}
	l.mu.Lock()
	l.custom[key] = e
	l.mu.Unlock()
	return l.Save()
}

// AllEntries returns built-in + custom entries (custom overrides built-in on collision).
func (l *VoiceLexicon) AllEntries() []LexiconEntry {
	l.mu.RLock()
	defer l.mu.RUnlock()
	merged := make(map[string]LexiconEntry, len(l.builtin)+len(l.custom))
	for k, v := range l.builtin {
		merged[k] = v
	}
	for k, v := range l.custom {
		merged[k] = v
	}
	out := make([]LexiconEntry, 0, len(merged))
	for _, v := range merged {
		out = append(out, v)
	}
	return out
}

// LookupInText finds the best matching term referenced inside a user question
// and returns its definition in lang (falling back to English/Russian if needed).
func (l *VoiceLexicon) LookupInText(text string, lang VoiceLang) (term, def string, ok bool) {
	lower := strings.ToLower(text)
	l.mu.RLock()
	defer l.mu.RUnlock()

	matchMap := func(m map[string]LexiconEntry) (string, string, bool) {
		bestTerm, bestDef := "", ""
		bestLen := 0
		for k, e := range m {
			candidates := append([]string{k}, e.Aliases...)
			for _, cand := range candidates {
				c := strings.ToLower(strings.TrimSpace(cand))
				if len(c) < 2 {
					continue
				}
				if strings.Contains(lower, c) && len(c) > bestLen {
					d := e.Defs[string(lang)]
					if d == "" {
						d = e.Defs["ru"]
					}
					if d == "" {
						d = e.Defs["en"]
					}
					if d != "" {
						bestTerm, bestDef, bestLen = e.Term, d, len(c)
					}
				}
			}
		}
		return bestTerm, bestDef, bestLen > 0
	}

	if t, d, found := matchMap(l.custom); found {
		return t, d, true
	}
	return matchMap(l.builtin)
}

func defaultMultilingualLexicon() map[string]LexiconEntry {
	entries := []LexiconEntry{
		{
			Term:    "SNI",
			Aliases: []string{"server name", "имя сервера"},
			Defs: map[string]string{
				"ru": "SNI (Server Name Indication) — открытое имя домена в начале TLS ClientHello, по которому DPI чаще всего решает, блокировать ли соединение.",
				"en": "SNI (Server Name Indication) is the plaintext hostname sent inside the TLS ClientHello that DPI boxes commonly inspect to block connections.",
				"zh": "SNI（服务器名称指示）是 TLS ClientHello 中明文发送的目标域名，审查设备（DPI/GFW）常据此触发阻断。",
				"fa": "SNI نام دامنه به‌صورت متن ساده در ابتدای TLS ClientHello است که سامانه‌های فیلترینگ DPI معمولاً بر اساس آن اتصال را مسدود می‌کنند.",
			},
		},
		{
			Term:    "DPI",
			Aliases: []string{"тспу", "gfw", "цензор", "فیلترینگ", "审查"},
			Defs: map[string]string{
				"ru": "DPI (Deep Packet Inspection / ТСПУ) — система глубокого анализа пакетов провайдера, способная сбрасывать TLS по SNI, отпечатку JA3/JA4, размеру ClientHello или резать скорость.",
				"en": "DPI (Deep Packet Inspection) inspects packet payloads and flow patterns to inject forged RSTs, drop large handshakes, or throttle streams.",
				"zh": "DPI（深度包检测）通过分析握手负载、指纹和流量特征来注入伪造 RST、丢弃大握手包或限速。",
				"fa": "DPI (بازرسی عمیق بسته) محتوای بسته‌ها و الگوی جریان را تحلیل می‌کند تا با ارسال RST جعلی، قطع هندشیک یا کاهش سرعت ارتباط را محدود کند.",
			},
		},
		{
			Term:    "PhantomTTL",
			Aliases: []string{"phantom", "фантом", "фантомный", "幻影", "شبح"},
			Defs: map[string]string{
				"ru": "PhantomTTL — отправка пакета-приманки с низким IP TTL: пакет доходит до DPI и сбивает его парсер, но уничтожается маршрутизатором раньше, чем долетит до сервера.",
				"en": "PhantomTTL injects a decoy packet with a short IP TTL so it reaches and desynchronizes the on-path DPI box, but expires before reaching the real server.",
				"zh": "PhantomTTL 发送低 TTL 诱饵包，使其到达审查设备扰乱其状态机，但在到达真实服务器前因跳数耗尽被丢弃。",
				"fa": "PhantomTTL بسته فریبنده با TTL کوتاه ارسال می‌کند تا به دستگاه فیلترینگ برسد و تحلیلگر آن را مختل کند، اما قبل از رسیدن به سرور منقضی شود.",
			},
		},
		{
			Term:    "Scramble",
			Aliases: []string{"перестановка", "乱序", "جابجایی"},
			Defs: map[string]string{
				"ru": "Scramble — перестройка расширений TLS ClientHello: сдвиг SNI в конец, вставка padding до SNI или Chrome-перестановка расширений против статических фильтров.",
				"en": "Scramble reorders TLS ClientHello extensions (moving SNI late, inserting pre-SNI padding, or Chrome-style permutation) to defeat fixed-window DPI.",
				"zh": "Scramble 重排 TLS ClientHello 扩展（后置 SNI、前置填充或 Chrome 风格乱序），以绕过固定窗口检测与静态指纹。",
				"fa": "Scramble ترتیب افزونه‌های TLS ClientHello را تغییر می‌دهد (انتقال SNI به انتها، افزودن پدینگ پیش از SNI یا جابجایی سبک کروم) تا از فیلترهای ثابت عبور کند.",
			},
		},
		{
			Term:    "MultiCut",
			Aliases: []string{"мультисплит", "tinyfirst", "recordcascade", "сплит", "фрагментация", "分片", "برش"},
			Defs: map[string]string{
				"ru": "MultiCut / TinyFirst / RecordCascade — программируемая нарезка ClientHello по точкам до/внутри/после SNI с чередованием TLS-записей, TCP-сегментов и пауз.",
				"en": "MultiCut / TinyFirst / RecordCascade slice the TLS ClientHello across header, pre-SNI, mid-SNI, and MSS boundaries using alternating TLS records, TCP segments, and pauses.",
				"zh": "MultiCut / TinyFirst / RecordCascade 按预设切点（头部、SNI 前/中/后、MSS）结合 TLS 记录与 TCP 分段及暂停来拆解握手。",
				"fa": "MultiCut / TinyFirst / RecordCascade بسته ClientHello را در نقاط کلیدی (سرآیند، وسط SNI و مرز MSS) با ترکیب رکوردهای TLS، سگمنت‌های TCP و مکث‌ها تکه می‌کند.",
			},
		},
		{
			Term:    "QUIC",
			Aliases: []string{"udp", "http3"},
			Defs: map[string]string{
				"ru": "QUIC — быстрый транспорт поверх UDP (HTTP/3). Если провайдер блокирует или глушит UDP, клиент автоматически переходит на защищённый TCP-обход.",
				"en": "QUIC is a low-latency UDP transport (HTTP/3). When an ISP blocks UDP, the client automatically falls back to TCP bypass paths.",
				"zh": "QUIC 是基于 UDP 的低延迟传输协议（HTTP/3）；当运营商阻断 UDP 时，客户端会自动回退到 TCP 绕过链路。",
				"fa": "QUIC پروتکل انتقال سریع روی UDP است؛ در صورت مسدود بودن UDP توسط سرویس‌دهنده، کلاینت به‌طور خودکار به مسیر TCP منتقل می‌شود.",
			},
		},
		{
			Term:    "Throttle",
			Aliases: []string{"троттлинг", "лимит", "volume", "заморозка", "限速", "محدودیت"},
			Defs: map[string]string{
				"ru": "Троттлинг и Volume Cap — замедление скорости ниже 256 KB/s (в 5× ниже пика) или обрыв потока после 16–32 KB. Против них работают смена ветки, фрейминг, мимикрия и ротация потока.",
				"en": "Throttling / Volume Cap limits speed or freezes a flow after 16–32 KB. Mitigated via arm rotation, polymorphic framing, traffic mimicry, and proactive connection rotation.",
				"zh": "限速与流量冻结（Volume Cap）会在传输 16–32 KB 后中断或压低带宽，通过链路轮换、多态帧封装和流量伪装来规避。",
				"fa": "محدودیت سرعت و توقف جریان (Volume Cap) سرعت را کاهش می‌دهد یا پس از ۱۶ تا ۳۲ کیلوبایت جریان را متوقف می‌کند و با تغییر مسیر، قالب‌بندی و تقلید ترافیک خنثی می‌شود.",
			},
		},
		{
			Term:    "LoRA",
			Aliases: []string{"swarm", "ota", "адаптер", "антитела"},
			Defs: map[string]string{
				"ru": "LoRA и Swarm — компактные адаптеры под конкретного провайдера с защитой от отравления (откат + медиана по рою), которые можно дистиллировать в подписанный Ed25519 OTA-файл весов.",
				"en": "LoRA & Swarm are per-ISP low-rank adapters with Byzantine median protection and auto-rollback that can be distilled into signed Ed25519 OTA weight updates.",
				"zh": "LoRA 与 Swarm 是针对运营商的低秩适配器，具备防投毒回滚与中位数聚合，并可蒸馏为 Ed25519 签名的 OTA 权重。",
				"fa": "LoRA و Swarm آداپتورهای کم‌حجم ویژه هر سرویس‌دهنده با محافظت در برابر مسمومیت و بازگشت خودکار هستند که می‌توانند به به‌روزرسانی امضاشده OTA تبدیل شوند.",
			},
		},
		{
			Term:    "IPID",
			Aliases: []string{"ttl", "rst", "forged", "поддельный"},
			Defs: map[string]string{
				"ru": "IPID и TTL — поля IPv4-заголовка. У поддельных RST от DPI часто нулевой IPID, сброшенный DF и другой TTL, по разнице которого мыслитель вычисляет дистанцию до DPI в хопах.",
				"en": "IPID and TTL are IPv4 header fields; forged DPI RSTs often show IPID=0, DF=0, and a distinct TTL delta used to estimate DPI hop distance.",
				"zh": "IPID 与 TTL 是 IPv4 头部字段；DPI 伪造的 RST 常出现 IPID=0、DF=0 及异常 TTL，可用于估算审查设备跳数距离。",
				"fa": "IPID و TTL فیلدهای سرآیند IPv4 هستند؛ بسته‌های RST جعلی DPI معمولاً دارای IPID=0 و اختلاف TTL هستند که برای تخمین فاصله گامی DPI به کار می‌رود.",
			},
		},
		{
			Term:    "WorldModel",
			Aliases: []string{"thinker", "мыслитель", "beam", "гипотеза", "модель мира", "推理", "استدلال"},
			Defs: map[string]string{
				"ru": "Модель мира (BypassThinker) — модуль рассуждения поверх 252k-нейросети: ведёт 8 байесовских гипотез о DPI, симулирует рецепты через Beam Search и Active Inference и сохраняет рабочие конфиги.",
				"en": "WorldModel (BypassThinker) is a System-2 planner over the 252k neural net: it maintains 8 Bayesian DPI hypotheses, simulates recipes via Beam Search + Active Inference, and persists proven configs.",
				"zh": "世界模型（BypassThinker）运行在 252k 神经网络之上，维护 8 种贝叶斯审查假设，通过束搜索与主动推理模拟绕过方案并保存已验证配置。",
				"fa": "مدل جهان (BypassThinker) موتور استدلال روی شبکه عصبی است که ۸ فرضیه بیزی DPI را دنبال می‌کند و با جستجوی پرتویی بهترین روش دورزدن را شبیه‌سازی و ذخیره می‌کند.",
			},
		},
	}
	m := make(map[string]LexiconEntry, len(entries))
	for _, e := range entries {
		m[strings.ToLower(e.Term)] = e
	}
	return m
}

// ClassifyVoiceIntent performs fast multilingual NLU intent tagging across
// RU, EN, ZH, and FA to condition the VoiceLM state vector and trigger tools.
func ClassifyVoiceIntent(text string) string {
	s := strings.ToLower(strings.TrimSpace(text))
	if s == "" {
		return "status"
	}
	hasAny := func(subs ...string) bool {
		for _, sub := range subs {
			if strings.Contains(s, sub) {
				return true
			}
		}
		return false
	}
	switch {
	case hasAny("примени", "активируй", "откати", "откат конфиг", "измени scr", "смени scr", "поставь scr", "смени mimic", "смени grammar", "поставь пауз", "apply candidate", "apply recipe", "rollback config", "change scr", "set scr"):
		return "apply_edit"
	case hasAny("что такое", "объясни", "словарь", "термин", "что значит", "explain", "dictionary", "什么是", "解释", "词典", "توضیح", "فرهنگ"):
		return "explain"
	case hasAny("придумай", "сгенерируй", "изобрети", "создай", "новый обход", "подбери", "попробуй другой", "invent", "generate", "synthesize", "create", "发明", "生成", "创建", "换一个", "بساز", "طراحی"):
		return "invent"
	case hasAny("подумай", "проанализируй", "рассуждение", "модель мира", "разбери", "think", "analyze", "world model", "分析", "推理", "世界模型", "تحلیل", "استدلال"):
		return "think"
	case hasAny("почему", "зачем", "мысли", "думаешь", "гипотез", "обоснуй", "why", "decision", "thinking", "hypothesis", "reason", "为什么", "假设", "在想什么", "چرا", "فرضیه", "فکر"):
		return "why"
	case hasAny("конфиг", "рецепт", "памяти", "config", "recipe", "stored", "saved", "配置", "方案", "کانفیگ"):
		return "configs"
	case hasAny("скорост", "тормоз", "троттл", "лага", "лимит", "объём", "фриз", "speed", "slow", "throttl", "volume", "cap", "慢", "速度", "限速", "冻结", "سرعت", "کند", "محدودیت"):
		return "speed"
	case hasAny("quic", "udp", "квик"):
		return "quic"
	case hasAny("what is", "چیست"):
		if hasAny("status", "network", "وضعیت", "شبکه") {
			return "status"
		}
		return "explain"
	case hasAny("привет", "здравств", "помощ", "умеешь", "можешь", "кто ты", "команд", "hello", "hi", "help", "who are you", "can you", "你好", "帮助", "你是谁", "سلام", "درود", "راهنما"):
		return "help"
	case hasAny("статус", "сеть", "сет", "канал", "трафик", "блок", "dpi", "диагноз", "status", "network", "link", "check", "状态", "网络", "وضعیت", "شبکه"):
		return "status"
	default:
		if len([]rune(s)) <= 4 {
			return "help"
		}
		return "status"
	}
}
