package protocol

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"
)

// VoiceReply is the structured response returned by AskVoiceLM / AskChatStream.
type VoiceReply struct {
	Answer       string                   `json:"answer"`
	Engine       string                   `json:"engine"`
	SessionID    string                   `json:"session_id,omitempty"`
	Lang         string                   `json:"lang"`
	Intent       string                   `json:"intent"`
	Context      string                   `json:"context"`
	Hypothesis   string                   `json:"hypothesis"`
	Recipe       string                   `json:"recipe,omitempty"`
	Tokens       int                      `json:"tokens"`
	LatencyMs    int64                    `json:"latency_ms"`
	Params       int                      `json:"voice_lm_params"`
	Beliefs      map[string]float64       `json:"beliefs,omitempty"`
	ActiveConfig *SynthesizedClientConfig `json:"active_config,omitempty"`
}

// VoiceLiveInput collects verified telemetry from the live engine for grounding.
type VoiceLiveInput struct {
	Context      string
	Dials        int
	Diag         string
	DiagConf     float64
	Mode         string
	QUICOK       bool
	QUICProb     float64
	SpeedBps     int64
	ThrottleRisk float64
	CapActive    float64
	Grammar      string
	Mimic        string
	Trust        float64
	Hypothesis   string
	HypProb      float64
	Entropy      float64
	DPIHops      int
	Recipe       string
	RecipeReason string
	ConfigsCount int
	Patterns     int
	TermDef      string
	Beliefs      map[string]float64
	ActiveConfig *SynthesizedClientConfig
}

func gatherLiveVoiceInput(ctxFilter, question string, lang VoiceLang, intent string) VoiceLiveInput {
	snaps := NeuralSnapshot()
	sort.Slice(snaps, func(i, j int) bool { return snaps[i].Dials > snaps[j].Dials })

	var chosen *NeuralView
	for i := range snaps {
		if ctxFilter != "" && strings.Contains(snaps[i].Ctx, ctxFilter) {
			chosen = &snaps[i]
			break
		}
		if chosen == nil && !strings.HasSuffix(snaps[i].Ctx, "/udp|joint") {
			chosen = &snaps[i]
		}
	}
	if chosen == nil && len(snaps) > 0 {
		chosen = &snaps[0]
	}

	in := VoiceLiveInput{
		Context:    "default",
		Diag:       "none",
		DiagConf:   1.0,
		Mode:       "reuse",
		QUICOK:     true,
		QUICProb:   0.80,
		Grammar:    "tls_classic",
		Mimic:      "off",
		Trust:      0.80,
		Hypothesis: HypClean.String(),
		HypProb:    0.50,
		Patterns:   len(BlockPatterns()),
	}
	if chosen != nil {
		in.Context = chosen.Ctx
		in.Dials = chosen.Dials
		in.Diag = chosen.Diag
		in.DiagConf = chosen.DiagConf
		in.Mode = chosen.Mode
		in.QUICOK = chosen.QUICOK
		in.QUICProb = chosen.QUICProb
		in.SpeedBps = chosen.ExpectedKBps << 10
		in.ThrottleRisk = chosen.ThrottleRisk
		in.CapActive = chosen.CapConf
		in.Grammar = chosen.WireGrammar
		in.Mimic = chosen.MimicMode
		in.Trust = chosen.Trust
	}

	thinker := SharedThinker()
	if rawJSON, err := thinker.ConfigStore().ExportAllJSON(); err == nil {
		var m map[string]*SynthesizedClientConfig
		if jsonErr := jsonUnmarshal(rawJSON, &m); jsonErr == nil {
			in.ConfigsCount = len(m)
		}
	}
	if cfg, ok := thinker.ConfigStore().Active(in.Context); ok && cfg != nil {
		in.ActiveConfig = cfg
		in.Recipe = cfg.Recipe.Summary()
		in.RecipeReason = cfg.Recipe.Reasoning
	}

	// When user asks to invent a new bypass or think deeply, execute real System-2 Think().
	if intent == "invent" || intent == "think" {
		h := NewHandshakeStrategy()
		ev := h.JointThinkEvidence(in.Context, polPresets(), false, false)
		rec, tr := thinker.Think(ev)
		in.Hypothesis = tr.TopHypothesis
		in.HypProb = tr.TopProb
		in.Entropy = tr.Entropy
		in.DPIHops = tr.DPIHops
		in.Recipe = rec.Summary()
		in.RecipeReason = tr.Reasoning
		in.Beliefs = tr.Beliefs
	} else if tr, ok := thinker.LastTrace(in.Context); ok {
		in.Hypothesis = tr.TopHypothesis
		in.HypProb = tr.TopProb
		in.Entropy = tr.Entropy
		in.DPIHops = tr.DPIHops
		if in.Recipe == "" {
			in.Recipe = tr.ChosenSummary
		}
		if in.RecipeReason == "" {
			in.RecipeReason = tr.Reasoning
		}
		in.Beliefs = tr.Beliefs
	} else {
		in.Beliefs = thinker.Beliefs(in.Context)
		bestH, bestP := HypClean.String(), 0.0
		for k, v := range in.Beliefs {
			if v > bestP {
				bestH, bestP = k, v
			}
		}
		in.Hypothesis, in.HypProb = bestH, bestP
	}

	if in.Recipe == "" {
		in.Recipe = "clean-baseline (i0/rec:r1)"
	}
	if in.RecipeReason == "" {
		switch lang {
		case LangEN:
			in.RecipeReason = "no active DPI intervention detected on current link."
		case LangZH:
			in.RecipeReason = "当前链路未检测到明显 DPI 干扰，保持基线模式。"
		case LangFA:
			in.RecipeReason = "در لینک فعلی مداخله DPI مشاهده نشده و حالت پایه حفظ شده است."
		default:
			in.RecipeReason = "вмешательство DPI на текущем канале не зафиксировано, сохранён базовый профиль."
		}
	}

	if intent == "explain" {
		if _, def, ok := SharedLexicon().LookupInText(question, lang); ok {
			in.TermDef = def
		} else {
			switch lang {
			case LangEN:
				in.TermDef = "known dictionary terms: SNI, DPI, PhantomTTL, Scramble, MultiCut, QUIC, Throttle, LoRA, IPID, WorldModel. You can add custom terms to vocab.json."
			case LangZH:
				in.TermDef = "内置词典包含：SNI、DPI、PhantomTTL、Scramble、MultiCut、QUIC、Throttle、LoRA、IPID、WorldModel，也可在 vocab.json 中扩展自定义术语。"
			case LangFA:
				in.TermDef = "واژه‌های موجود در فرهنگ‌لغت: SNI، DPI، PhantomTTL، Scramble، MultiCut، QUIC، Throttle، LoRA، IPID، WorldModel. می‌توانید واژه‌های جدید به vocab.json اضافه کنید."
			default:
				in.TermDef = "в словаре есть термины: SNI, DPI, PhantomTTL, Scramble, MultiCut, QUIC, Throttle, LoRA, IPID, WorldModel. Свои термины можно добавить в vocab.json."
			}
		}
	}

	return in
}

func jsonUnmarshal(data []byte, v any) error {
	return json.Unmarshal(data, v)
}

func formatSpeed(bps int64, lang VoiceLang) string {
	if bps <= 0 {
		switch lang {
		case LangEN:
			return "unmeasured"
		case LangZH:
			return "暂无测速"
		case LangFA:
			return "اندازه‌گیری‌نشده"
		default:
			return "не измерена"
		}
	}
	if bps >= 1<<20 {
		return fmt.Sprintf("%.2f MB/s", float64(bps)/float64(1<<20))
	}
	return fmt.Sprintf("%d KB/s", bps>>10)
}

func formatQUIC(ok bool, prob float64, lang VoiceLang) string {
	pct := int(math.Round(prob * 100))
	if ok {
		switch lang {
		case LangEN:
			return fmt.Sprintf("ON (%d%%)", pct)
		case LangZH:
			return fmt.Sprintf("可用 (%d%%)", pct)
		case LangFA:
			return fmt.Sprintf("فعال (%d%%)", pct)
		default:
			return fmt.Sprintf("ON (%d%%)", pct)
		}
	}
	switch lang {
	case LangEN:
		return fmt.Sprintf("OFF (%d%%)", pct)
	case LangZH:
		return fmt.Sprintf("禁用 (%d%%)", pct)
	case LangFA:
		return fmt.Sprintf("غیرفعال (%d%%)", pct)
	default:
		return fmt.Sprintf("OFF (%d%%)", pct)
	}
}

func renderJournalTemplate(in VoiceLiveInput, lang VoiceLang) string {
	spd := formatSpeed(in.SpeedBps, lang)
	quicStr := formatQUIC(in.QUICOK, in.QUICProb, lang)
	thrPct := int(math.Round(in.ThrottleRisk * 100))
	diagPct := int(math.Round(in.DiagConf * 100))
	hypPct := int(math.Round(in.HypProb * 100))

	quicBlocked := !in.QUICOK || (in.Hypothesis == HypQUICBlocked.String() && in.HypProb >= 0.45)
	throttled := in.ThrottleRisk >= 0.55 || in.CapActive >= 0.65 || (in.Hypothesis == HypVolumeOrThrottle.String() && in.HypProb >= 0.45)
	activeDPI := in.Hypothesis != HypClean.String() && in.HypProb >= 0.45

	switch lang {
	case LangEN:
		switch {
		case quicBlocked:
			return fmt.Sprintf("journal %s: quic blocked (%s). pinned tcp bypass %s.", in.Context, quicStr, in.Recipe)
		case throttled:
			return fmt.Sprintf("journal %s: cap or throttle (%d%%, speed %s). protection %s (%s, %s).",
				in.Context, thrPct, spd, in.Recipe, in.Grammar, in.Mimic)
		case activeDPI:
			return fmt.Sprintf("journal %s: detected %s (%d%%, speed %s). bypass %s (%s, %s).",
				in.Context, in.Hypothesis, hypPct, spd, in.Recipe, in.Grammar, in.Mimic)
		default:
			return fmt.Sprintf("journal %s: link clean (%s %d%%), speed %s, throttle %d%%, quic %s.",
				in.Context, in.Diag, diagPct, spd, thrPct, quicStr)
		}
	case LangZH:
		switch {
		case quicBlocked:
			return fmt.Sprintf("日志 %s：QUIC 受阻（%s），已固定 TCP 方案 %s。", in.Context, quicStr, in.Recipe)
		case throttled:
			return fmt.Sprintf("日志 %s：检测到限速或配额（%d%%，速度 %s），当前方案 %s（%s，%s）。",
				in.Context, thrPct, spd, in.Recipe, in.Grammar, in.Mimic)
		case activeDPI:
			return fmt.Sprintf("日志 %s：检测到 %s（%d%%，速度 %s），当前方案 %s（%s，%s）。",
				in.Context, in.Hypothesis, hypPct, spd, in.Recipe, in.Grammar, in.Mimic)
		default:
			return fmt.Sprintf("日志 %s：链路正常（%s %d%%），速度 %s，限速风险 %d%%，QUIC %s。",
				in.Context, in.Diag, diagPct, spd, thrPct, quicStr)
		}
	case LangFA:
		switch {
		case quicBlocked:
			return fmt.Sprintf("گزارش %s: QUIC مسدود است (%s). مسیر TCP تثبیت شد: %s.", in.Context, quicStr, in.Recipe)
		case throttled:
			return fmt.Sprintf("گزارش %s: محدودیت یا افت سرعت (%d%%، سرعت %s). روش فعال: %s (%s، %s).",
				in.Context, thrPct, spd, in.Recipe, in.Grammar, in.Mimic)
		case activeDPI:
			return fmt.Sprintf("گزارش %s: تشخیص %s (%d%%، سرعت %s). روش فعال: %s (%s، %s).",
				in.Context, in.Hypothesis, hypPct, spd, in.Recipe, in.Grammar, in.Mimic)
		default:
			return fmt.Sprintf("گزارش %s: کانال پاک است (%s %d%%)، سرعت %s، افت سرعت %d%%، QUIC %s.",
				in.Context, in.Diag, diagPct, spd, thrPct, quicStr)
		}
	default:
		switch {
		case quicBlocked:
			return fmt.Sprintf("дневник %s: quic блокируется (%s). закреплён tcp-обход %s.", in.Context, quicStr, in.Recipe)
		case throttled:
			return fmt.Sprintf("дневник %s: лимит или троттлинг (%d%%, скорость %s). защита %s (%s, %s).",
				in.Context, thrPct, spd, in.Recipe, in.Grammar, in.Mimic)
		case activeDPI:
			return fmt.Sprintf("дневник %s: обнаружен %s (%d%%, скорость %s). защита %s (%s, %s).",
				in.Context, in.Hypothesis, hypPct, spd, in.Recipe, in.Grammar, in.Mimic)
		default:
			return fmt.Sprintf("дневник %s: канал чистый (%s %d%%), скорость %s, троттлинг %d%%, quic %s.",
				in.Context, in.Diag, diagPct, spd, thrPct, quicStr)
		}
	}
}

func renderVoiceTemplate(in VoiceLiveInput, intent string, lang VoiceLang, toolOut string) string {
	if intent == "journal" {
		return renderJournalTemplate(in, lang)
	}
	spd := formatSpeed(in.SpeedBps, lang)
	quicStr := formatQUIC(in.QUICOK, in.QUICProb, lang)
	thrPct := int(math.Round(in.ThrottleRisk * 100))
	diagPct := int(math.Round(in.DiagConf * 100))
	hypPct := int(math.Round(in.HypProb * 100))

	var ans string
	switch lang {
	case LangEN:
		switch intent {
		case "explain":
			ans = in.TermDef
		case "why":
			ans = fmt.Sprintf("Context %s: hypothesis %s (%d%%, diag %s %d%%). Active recipe %s — %s",
				in.Context, in.Hypothesis, hypPct, in.Diag, diagPct, in.Recipe, in.RecipeReason)
		case "invent", "think":
			ans = fmt.Sprintf("Planned bypass for %s: %s (hypothesis %s %d%%, grammar %s, mimic %s). %s",
				in.Context, in.Recipe, in.Hypothesis, hypPct, in.Grammar, in.Mimic, in.RecipeReason)
		case "configs":
			ans = fmt.Sprintf("Saved configs: %d. Active for %s: %s (grammar %s, mimic %s).",
				in.ConfigsCount, in.Context, in.Recipe, in.Grammar, in.Mimic)
		case "speed":
			ans = fmt.Sprintf("Speed on %s: %s, throttle risk %d%%, trust %.2f, dials %d.",
				in.Context, spd, thrPct, in.Trust, in.Dials)
		case "quic":
			ans = fmt.Sprintf("QUIC on %s: %s. Active recipe: %s.", in.Context, quicStr, in.Recipe)
		case "help":
			ans = "I can report link status, speed, QUIC state, explain DPI terms, synthesize or edit bypass recipes, and show saved configs."
		default: // status
			ans = fmt.Sprintf("Link %s: diag %s (%d%%), hypothesis %s (%d%%), speed %s, throttle %d%%, QUIC %s, recipe %s.",
				in.Context, in.Diag, diagPct, in.Hypothesis, hypPct, spd, thrPct, quicStr, in.Recipe)
		}
	case LangZH:
		switch intent {
		case "explain":
			ans = in.TermDef
		case "why":
			ans = fmt.Sprintf("链路 %s：假设 %s（%d%%，诊断 %s %d%%），当前方案 %s — %s",
				in.Context, in.Hypothesis, hypPct, in.Diag, diagPct, in.Recipe, in.RecipeReason)
		case "invent", "think":
			ans = fmt.Sprintf("已为 %s 生成绕过方案：%s（假设 %s %d%%，语法 %s，拟态 %s）。%s",
				in.Context, in.Recipe, in.Hypothesis, hypPct, in.Grammar, in.Mimic, in.RecipeReason)
		case "configs":
			ans = fmt.Sprintf("已保存配置：%d 个。%s 当前激活：%s（%s，%s）。",
				in.ConfigsCount, in.Context, in.Recipe, in.Grammar, in.Mimic)
		case "speed":
			ans = fmt.Sprintf("链路 %s 速度：%s，限速风险 %d%%，信任度 %.2f，连接数 %d。",
				in.Context, spd, thrPct, in.Trust, in.Dials)
		case "quic":
			ans = fmt.Sprintf("链路 %s 的 QUIC 状态：%s，当前方案：%s。", in.Context, quicStr, in.Recipe)
		case "help":
			ans = "我可以查看网络状态、速度、QUIC 状态、解释 DPI 术语、生成或修改绕过配置并管理历史方案。"
		default:
			ans = fmt.Sprintf("网络 %s：诊断 %s（%d%%），假设 %s（%d%%），速度 %s，限速 %d%%，QUIC %s，方案 %s。",
				in.Context, in.Diag, diagPct, in.Hypothesis, hypPct, spd, thrPct, quicStr, in.Recipe)
		}
	case LangFA:
		switch intent {
		case "explain":
			ans = in.TermDef
		case "why":
			ans = fmt.Sprintf("شبکه %s: فرضیه %s (%d%%، تشخیص %s %d%%). روش فعال %s — %s",
				in.Context, in.Hypothesis, hypPct, in.Diag, diagPct, in.Recipe, in.RecipeReason)
		case "invent", "think":
			ans = fmt.Sprintf("روش دورزدن برای %s طراحی شد: %s (فرضیه %s %d%%، گرامر %s، شبیه‌سازی %s). %s",
				in.Context, in.Recipe, in.Hypothesis, hypPct, in.Grammar, in.Mimic, in.RecipeReason)
		case "configs":
			ans = fmt.Sprintf("تعداد کانفیگ‌های ذخیره‌شده: %d. فعال برای %s: %s (%s، %s).",
				in.ConfigsCount, in.Context, in.Recipe, in.Grammar, in.Mimic)
		case "speed":
			ans = fmt.Sprintf("سرعت در %s: %s، ریسک محدودیت %d%%، اعتماد %.2f، تعداد اتصال %d.",
				in.Context, spd, thrPct, in.Trust, in.Dials)
		case "quic":
			ans = fmt.Sprintf("وضعیت QUIC در %s: %s. روش فعال: %s.", in.Context, quicStr, in.Recipe)
		case "help":
			ans = "می‌توانم وضعیت شبکه، سرعت، وضعیت QUIC، توضیح اصطلاحات DPI و ساخت یا ویرایش روش‌های دورزدن را گزارش دهم."
		default:
			ans = fmt.Sprintf("وضعیت %s: تشخیص %s (%d%%)، فرضیه %s (%d%%)، سرعت %s، محدودیت %d%%، QUIC %s، روش %s.",
				in.Context, in.Diag, diagPct, in.Hypothesis, hypPct, spd, thrPct, quicStr, in.Recipe)
		}
	default:
		switch intent {
		case "explain":
			ans = in.TermDef
		case "why":
			ans = fmt.Sprintf("Сеть %s: гипотеза %s (%d%%, диагноз %s %d%%). Активный рецепт %s — %s",
				in.Context, in.Hypothesis, hypPct, in.Diag, diagPct, in.Recipe, in.RecipeReason)
		case "invent", "think":
			ans = fmt.Sprintf("Подобран обход для %s: %s (гипотеза %s %d%%, грамматика %s, мимикрия %s). %s",
				in.Context, in.Recipe, in.Hypothesis, hypPct, in.Grammar, in.Mimic, in.RecipeReason)
		case "configs":
			ans = fmt.Sprintf("Сохранённых конфигов: %d. Активный для %s: %s (%s, %s).",
				in.ConfigsCount, in.Context, in.Recipe, in.Grammar, in.Mimic)
		case "speed":
			ans = fmt.Sprintf("Скорость на %s: %s, риск троттлинга %d%%, доверие %.2f, попыток %d.",
				in.Context, spd, thrPct, in.Trust, in.Dials)
		case "quic":
			ans = fmt.Sprintf("QUIC на %s: %s. Активный рецепт: %s.", in.Context, quicStr, in.Recipe)
		case "help":
			ans = "Могу показать статус сети, скорость, QUIC, объяснить термины DPI, подобрать или изменить рецепт обхода и показать сохранённые конфиги."
		default:
			ans = fmt.Sprintf("Сеть %s: диагноз %s (%d%%), гипотеза %s (%d%%), скорость %s, троттлинг %d%%, QUIC %s, рецепт %s.",
				in.Context, in.Diag, diagPct, in.Hypothesis, hypPct, spd, thrPct, quicStr, in.Recipe)
		}
	}

	if toolOut = strings.TrimSpace(toolOut); toolOut != "" {
		return toolOut + "\n" + ans
	}
	return ans
}

// VoiceChatRequest configures a ChatGPT-style hybrid multi-turn streaming chat request.
type VoiceChatRequest struct {
	Question      string  `json:"question"`
	Context       string  `json:"context,omitempty"`
	SessionID     string  `json:"session_id,omitempty"`
	Temperature   float64 `json:"temperature,omitempty"`
	TopP          float64 `json:"top_p,omitempty"`
	DisableBridge bool    `json:"disable_bridge,omitempty"` // force built-in templates
}

// resolveFollowUpIntent carries context from prior turns for short follow-ups like "подробнее?" or "ещё?".
func resolveFollowUpIntent(question string, history []ChatMessage) string {
	intent := ClassifyVoiceIntent(question)
	lower := strings.ToLower(strings.TrimSpace(question))
	isShortFollowUp := len([]rune(lower)) <= 24 && (strings.Contains(lower, "подробн") ||
		strings.Contains(lower, "детал") || strings.Contains(lower, "more") ||
		strings.Contains(lower, "details") || strings.Contains(lower, "详细") ||
		strings.Contains(lower, "بیشتر"))
	if isShortFollowUp && intent == "status" && len(history) > 0 {
		return "why"
	}
	return intent
}

// AskChatStream runs the hybrid dialogue engine:
//  1. Reads multi-turn session history & live grounded telemetry + executes core tools.
//  2. If an external/local LLM (Ollama / LM Studio / OpenAI-compatible API) is reachable,
//     streams a grounded response with full conversation memory.
//  3. Otherwise renders a deterministic, zero-weight template response in RU/EN/ZH/FA.
func AskChatStream(ctx context.Context, req VoiceChatRequest, onDelta func(delta string)) (VoiceReply, error) {
	start := time.Now()
	if req.SessionID == "" {
		req.SessionID = "default"
	}
	mem := SharedChatMemory()
	history := mem.History(req.SessionID)
	lang := DetectVoiceLang(req.Question)
	intent := resolveFollowUpIntent(req.Question, history)
	in := gatherLiveVoiceInput(req.Context, req.Question, lang, intent)
	toolOut := executeEngineTool(intent, req.Question, &in)

	// Path 1: Hybrid external/local LLM bridge (Ollama / LM Studio / OpenAI API)
	if !req.DisableBridge {
		sysPrompt := buildGroundedSystemPrompt(in, lang, toolOut)
		if ans, engineLabel, err := SharedLLMBridge().StreamChat(ctx, sysPrompt, history, req.Question, req.Temperature, onDelta); err == nil && ans != "" {
			mem.Append(req.SessionID, "user", req.Question)
			mem.Append(req.SessionID, "assistant", ans)
			return VoiceReply{
				Answer:       ans,
				Engine:       engineLabel,
				SessionID:    req.SessionID,
				Lang:         string(lang),
				Intent:       intent,
				Context:      in.Context,
				Hypothesis:   in.Hypothesis,
				Recipe:       in.Recipe,
				Tokens:       len(strings.Fields(ans)),
				LatencyMs:    time.Since(start).Milliseconds(),
				Params:       0,
				Beliefs:      in.Beliefs,
				ActiveConfig: in.ActiveConfig,
			}, nil
		}
	}

	// Path 2: Lightweight zero-weight template renderer (RU/EN/ZH/FA)
	answer := strings.TrimSpace(renderVoiceTemplate(in, intent, lang, toolOut))
	words := strings.Fields(answer)
	if onDelta != nil {
		for i, w := range words {
			if i > 0 {
				onDelta(" " + w)
			} else {
				onDelta(w)
			}
		}
	}
	mem.Append(req.SessionID, "user", req.Question)
	mem.Append(req.SessionID, "assistant", answer)

	return VoiceReply{
		Answer:       answer,
		Engine:       "template",
		SessionID:    req.SessionID,
		Lang:         string(lang),
		Intent:       intent,
		Context:      in.Context,
		Hypothesis:   in.Hypothesis,
		Recipe:       in.Recipe,
		Tokens:       len(words),
		LatencyMs:    time.Since(start).Milliseconds(),
		Params:       0,
		Beliefs:      in.Beliefs,
		ActiveConfig: in.ActiveConfig,
	}, nil
}

// AskVoiceLM answers a natural-language question in RU, EN, ZH, or FA using
// lightweight grounded templates backed by live telemetry + lexicon.
func AskVoiceLM(question, ctxFilter string) (VoiceReply, error) {
	return AskChatStream(context.Background(), VoiceChatRequest{
		Question:      question,
		Context:       ctxFilter,
		Temperature:   0,
		DisableBridge: true,
	}, nil)
}

// GenerateVoiceJournalEntry formats a grounded journal entry in lang and
// optionally writes it to SharedAIJournal.
func GenerateVoiceJournalEntry(ctxFilter string, lang VoiceLang, write bool) (string, error) {
	if lang == "" {
		lang = LangRU
	}
	in := gatherLiveVoiceInput(ctxFilter, "", lang, "journal")
	entry := strings.TrimSpace(renderJournalTemplate(in, lang))
	if write && entry != "" {
		_ = SharedAIJournal().Write(in.Context, entry)
	}
	return entry, nil
}
