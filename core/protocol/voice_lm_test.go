package protocol

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestVoiceLM4LanguagesLexiconAndJournal(t *testing.T) {
	cases := []struct {
		q          string
		wantLang   string
		wantIntent string
	}{
		{"что сейчас с сетью?", "ru", "status"},
		{"придумай новый обход", "ru", "invent"},
		{"что такое PhantomTTL?", "ru", "explain"},
		{"what is the network status?", "en", "status"},
		{"what is SNI?", "en", "explain"},
		{"现在网络状态怎么样？", "zh", "status"},
		{"什么是DPI？", "zh", "explain"},
		{"وضعیت شبکه چطور است؟", "fa", "status"},
		{"SNI چیست؟", "fa", "explain"},
	}

	for _, tc := range cases {
		rep, err := AskVoiceLM(tc.q, "")
		if err != nil {
			t.Fatalf("AskVoiceLM(%q): %v", tc.q, err)
		}
		if rep.Lang != tc.wantLang {
			t.Fatalf("AskVoiceLM(%q) lang=%s want %s", tc.q, rep.Lang, tc.wantLang)
		}
		if rep.Intent != tc.wantIntent {
			t.Fatalf("AskVoiceLM(%q) intent=%s want %s", tc.q, rep.Intent, tc.wantIntent)
		}
		if rep.Answer == "" {
			t.Fatalf("AskVoiceLM(%q) returned empty answer", tc.q)
		}
		if strings.Contains(rep.Answer, "{") || strings.Contains(rep.Answer, "}") {
			t.Fatalf("AskVoiceLM(%q) leaked unresolved slot token: %q", tc.q, rep.Answer)
		}
		t.Logf("[%s/%s %dms %dtok] Q: %s -> A: %s", rep.Lang, rep.Intent, rep.LatencyMs, rep.Tokens, tc.q, rep.Answer)
	}

	// Custom dictionary persistence + lookup.
	dir := t.TempDir()
	lex := SharedLexicon()
	lex.SetPath(filepath.Join(dir, "vocab.json"))
	if err := lex.AddTerm(LexiconEntry{
		Term: "БС-тест",
		Defs: map[string]string{"ru": "Тестовое пользовательское определение из vocab.json."},
	}); err != nil {
		t.Fatalf("AddTerm: %v", err)
	}
	rep, err := AskVoiceLM("что такое БС-тест?", "")
	if err != nil || !strings.Contains(rep.Answer, "vocab.json") {
		t.Fatalf("custom vocab term not used in answer: err=%v ans=%q", err, rep.Answer)
	}

	// AI Journal write + tail.
	jPath := filepath.Join(dir, "ai-journal.log")
	SharedAIJournal().SetPath(jPath)
	entry, err := GenerateVoiceJournalEntry("", LangRU, true)
	if err != nil || entry == "" {
		t.Fatalf("GenerateVoiceJournalEntry: err=%v entry=%q", err, entry)
	}
	lines := SharedAIJournal().Tail(5)
	if len(lines) == 0 {
		t.Fatal("expected at least 1 entry in ai-journal.log")
	}
	t.Logf("[JOURNAL] %s", lines[len(lines)-1])
}

func TestVoiceLMStreamingSamplingAndChatMemory(t *testing.T) {
	sid := "test-stream-session"
	SharedChatMemory().Clear(sid)
	defer SharedChatMemory().Clear(sid)

	var chunks []string
	rep, err := AskChatStream(context.Background(), VoiceChatRequest{
		Question:      "что сейчас с сетью?",
		SessionID:     sid,
		Temperature:   0.65,
		TopP:          0.90,
		DisableBridge: true,
	}, func(delta string) {
		chunks = append(chunks, delta)
	})
	if err != nil {
		t.Fatalf("AskChatStream: %v", err)
	}
	if len(chunks) < 5 {
		t.Fatalf("expected streamed token chunks >= 5, got %d", len(chunks))
	}
	if got := strings.TrimSpace(strings.Join(chunks, "")); got != rep.Answer {
		t.Fatalf("streamed chunks mismatch:\nchunks=%q\nanswer=%q", got, rep.Answer)
	}
	if rep.Engine != "template" {
		t.Fatalf("expected template engine, got %s", rep.Engine)
	}

	// Follow-up question uses multi-turn memory.
	rep2, err := AskChatStream(context.Background(), VoiceChatRequest{
		Question:      "а подробнее?",
		SessionID:     sid,
		Temperature:   0.5,
		DisableBridge: true,
	}, nil)
	if err != nil {
		t.Fatalf("follow-up AskChatStream: %v", err)
	}
	if rep2.Intent != "why" {
		t.Fatalf("expected follow-up intent=why, got %s", rep2.Intent)
	}
	if hist := SharedChatMemory().History(sid); len(hist) != 4 {
		t.Fatalf("expected 4 stored chat messages (2 turns), got %d", len(hist))
	}
}

func TestHybridLLMBridgeOpenAISSEAndOllamaAndFallback(t *testing.T) {
	origCfg := SharedLLMBridge().Config()
	defer func() { _ = SharedLLMBridge().Configure(origCfg) }()
	sid := "test-bridge-session"
	SharedChatMemory().Clear(sid)
	defer SharedChatMemory().Clear(sid)

	// 1. Mock OpenAI SSE server verifying grounded telemetry + streaming.
	var seenSystem string
	openaiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if len(body.Messages) > 0 {
			seenSystem = body.Messages[0].Content
		}
		w.Header().Set("Content-Type", "text/event-stream")
		for _, tok := range []string{"Привет! ", "По живым данным ", "канал чистый."} {
			b, _ := json.Marshal(map[string]any{
				"choices": []map[string]any{{"delta": map[string]string{"content": tok}}},
			})
			fmt.Fprintf(w, "data: %s\n\n", b)
		}
		fmt.Fprint(w, "data: [DONE]\n\n")
	}))
	defer openaiSrv.Close()

	_ = SharedLLMBridge().Configure(LLMBridgeConfig{
		Enabled:  true,
		Provider: "openai",
		BaseURL:  openaiSrv.URL,
		Model:    "gpt-test",
		APIKey:   "sk-test",
	})
	var streamed strings.Builder
	rep, err := AskChatStream(context.Background(), VoiceChatRequest{
		Question:  "что с сетью и как дела?",
		SessionID: sid,
	}, func(d string) { streamed.WriteString(d) })
	if err != nil {
		t.Fatalf("OpenAI bridge AskChatStream: %v", err)
	}
	if rep.Engine != "llm:gpt-test" {
		t.Fatalf("expected engine llm:gpt-test, got %s", rep.Engine)
	}
	if streamed.String() != "Привет! По живым данным канал чистый." {
		t.Fatalf("unexpected OpenAI streamed answer: %q", streamed.String())
	}
	if !strings.Contains(seenSystem, "LIVE WHISPERA ENGINE TELEMETRY") {
		t.Fatalf("system prompt did not include live engine telemetry: %q", seenSystem)
	}

	// 2. Mock Ollama NDJSON streaming server.
	ollamaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-ndjson")
		fmt.Fprintln(w, `{"message":{"content":"Сеть "},"done":false}`)
		fmt.Fprintln(w, `{"message":{"content":"работает отлично."},"done":false}`)
		fmt.Fprintln(w, `{"message":{"content":""},"done":true}`)
	}))
	defer ollamaSrv.Close()

	_ = SharedLLMBridge().Configure(LLMBridgeConfig{
		Enabled:  true,
		Provider: "ollama",
		BaseURL:  ollamaSrv.URL,
		Model:    "qwen2.5:7b",
	})
	repOl, err := AskChatStream(context.Background(), VoiceChatRequest{
		Question:  "как сеть?",
		SessionID: sid,
	}, nil)
	if err != nil {
		t.Fatalf("Ollama bridge AskChatStream: %v", err)
	}
	if repOl.Engine != "ollama:qwen2.5:7b" || repOl.Answer != "Сеть работает отлично." {
		t.Fatalf("unexpected Ollama reply: %+v", repOl)
	}

	// 3. Unreachable bridge seamlessly falls back to built-in templates.
	_ = SharedLLMBridge().Configure(LLMBridgeConfig{
		Enabled:  true,
		Provider: "openai",
		BaseURL:  "http://127.0.0.1:1",
		Model:    "dead-model",
	})
	repFb, err := AskChatStream(context.Background(), VoiceChatRequest{
		Question:  "что сейчас с сетью?",
		SessionID: sid,
	}, nil)
	if err != nil {
		t.Fatalf("fallback AskChatStream failed: %v", err)
	}
	if repFb.Engine != "template" || repFb.Answer == "" {
		t.Fatalf("expected seamless template fallback, got engine=%s ans=%q", repFb.Engine, repFb.Answer)
	}
}

func TestVoiceIntentHelpAndOllamaAdvisorRecipe(t *testing.T) {
	if got := ClassifyVoiceIntent("что ты можешь"); got != "help" {
		t.Fatalf("expected help for 'что ты можешь', got %s", got)
	}
	if got := ClassifyVoiceIntent("пп"); got != "help" {
		t.Fatalf("expected help for short noise 'пп', got %s", got)
	}

	origCfg := SharedLLMBridge().Config()
	defer func() { _ = SharedLLMBridge().Configure(origCfg) }()

	// Dead loopback Ollama must honestly report Available=false.
	_ = SharedLLMBridge().Configure(LLMBridgeConfig{
		Enabled:  true,
		Provider: "ollama",
		BaseURL:  "http://127.0.0.1:1",
		Model:    "qwen2.5:7b",
	})
	if st := SharedLLMBridge().Status(context.Background()); st.Available {
		t.Fatalf("dead local ollama falsely reported Available=true: %+v", st)
	}

	// Mock live Ollama server acting as BypassThinker advisor.
	advSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/tags" {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"models":[{"name":"qwen2.5:7b"}]}`)
			return
		}
		w.Header().Set("Content-Type", "application/x-ndjson")
		fmt.Fprintln(w, `{"message":{"content":"{\"split_mode\":5,\"split_pos\":1,\"records\":4,\"pause_ms\":6,\"scramble\":2,\"drop_pq\":false,\"drop_ech\":true,\"pad_to_mss\":true,\"grammar\":\"masked_tls\",\"mimic\":\"hls_video\",\"reasoning\":\"cascade with pre-SNI pad\"}"},"done":false}`)
		fmt.Fprintln(w, `{"message":{"content":""},"done":true}`)
	}))
	defer advSrv.Close()

	_ = SharedLLMBridge().Configure(LLMBridgeConfig{
		Enabled:  true,
		Provider: "ollama",
		BaseURL:  advSrv.URL,
		Model:    "qwen2.5:7b",
	})
	if st := SharedLLMBridge().Status(context.Background()); !st.Available {
		t.Fatalf("live mock ollama reported Available=false: %+v", st)
	}
	rec, err := SharedLLMBridge().SuggestBypassRecipe(context.Background(), VoiceLiveInput{
		Context:    "advisor-test|isp|joint",
		Diag:       "stateless_sni",
		DiagConf:   0.88,
		Hypothesis: "stateful_dpi",
		HypProb:    0.85,
	})
	if err != nil {
		t.Fatalf("SuggestBypassRecipe: %v", err)
	}
	if rec.Hello.SplitMode != 5 || rec.Hello.Scramble != 2 || rec.Post.Grammar != "masked_tls" {
		t.Fatalf("unexpected advisor recipe: %+v", rec)
	}
}

func TestRecipeExplainDetailedAndChatManualEditRollback(t *testing.T) {
	dir := t.TempDir()
	ctx := "edit-test|isp|joint"
	SharedThinker().ConfigurePaths(filepath.Join(dir, "thinker.json"), filepath.Join(dir, "configs.json"))
	defer SharedThinker().ResetContext(ctx)

	base := BypassRecipe{
		Origin: "mutated",
		Hello: HelloProgramSpec{
			Ident:     0,
			SplitMode: 2,
			SplitPos:  1,
			Records:   2,
			PauseMs:   4,
			Scramble:  1,
		},
		Post: PostHandshakeSpec{
			Grammar:     "masked_tls",
			Mimic:       "hls_video",
			DisableQUIC: true,
		},
	}
	cfg := SharedThinker().ApplyManualRecipe(ctx, base)
	expl := cfg.Recipe.ExplainDetailed(LangRU)
	for _, want := range []string{"Ident", "SplitMode", "4 ms pause", "scr1", "masked_tls", "hls_video", "DisableQUIC=true"} {
		if !strings.Contains(expl, want) {
			t.Fatalf("ExplainDetailed missing %q:\n%s", want, expl)
		}
	}

	in := VoiceLiveInput{Context: ctx, ActiveConfig: &cfg, Recipe: cfg.Recipe.Summary()}
	out := applyChatRecipeCommand("смени scr1 на scr2 и поставь паузу 10ms", &in)
	if !strings.Contains(out, "scr2") || !strings.Contains(out, "p10ms") {
		t.Fatalf("manual edit command did not apply scr2/p10ms: %s", out)
	}
	if active, ok := SharedThinker().ConfigStore().Active(ctx); !ok || active.Recipe.Hello.Scramble != 2 || active.Recipe.Hello.PauseMs != 10 {
		t.Fatalf("active config not updated: ok=%v active=%+v", ok, active)
	}

	rbOut := applyChatRecipeCommand("откати конфиг", &in)
	if !strings.Contains(rbOut, "Rolled back") {
		t.Fatalf("rollback command failed: %s", rbOut)
	}
	if active, ok := SharedThinker().ConfigStore().Active(ctx); !ok || active.Recipe.Hello.Scramble != 1 {
		t.Fatalf("config did not roll back to scr1: ok=%v active=%+v", ok, active)
	}
}

func TestRealAIInteractionAndCustomMimicWireExecution(t *testing.T) {
	dir := t.TempDir()
	mimicsPath := filepath.Join(dir, "mimics.json")
	SharedMimicRegistry().SetPath(mimicsPath)

	// 1. Built-in ai_interaction really executes non-zero paced SSE chunking.
	mm, custom := ResolveMimic("ai_interaction", nil)
	if mm != MimicAIInteraction || custom != nil {
		t.Fatalf("expected built-in MimicAIInteraction, got mm=%v custom=%+v", mm, custom)
	}
	var st mimicState
	st.setProfile(mm, custom)
	seenSmall, seenPace := false, false
	for i := 0; i < 20; i++ {
		dl, _, pace := st.plan(2048)
		if dl >= 96 && dl <= 280 {
			seenSmall = true
		}
		if pace > 0 {
			seenPace = true
		}
	}
	if !seenSmall || !seenPace {
		t.Fatalf("ai_interaction mimic did not produce real SSE chunk sizes/pacing: small=%v pace=%v", seenSmall, seenPace)
	}

	// 2. Arbitrary novel mimic profile ("social_feed") synthesizes a real parametric
	// wire profile, persists to mimics.json, and executes in mimicState.plan().
	mm2, spec2 := ResolveMimic("social_feed", nil)
	if mm2 != MimicCustom || spec2 == nil || spec2.Name != "social_feed" || spec2.Phase0Max < 160 {
		t.Fatalf("unexpected synthesized custom mimic: mm=%v spec=%+v", mm2, spec2)
	}
	reloaded := NewMimicRegistry(mimicsPath)
	if got, ok := reloaded.Get("social_feed"); !ok || got.Phase0Max != spec2.Phase0Max {
		t.Fatalf("custom mimic did not persist in mimics.json: ok=%v got=%+v", ok, got)
	}
	var st2 mimicState
	st2.setProfile(mm2, spec2)
	dl, pad, _ := st2.plan(4096)
	if dl <= 0 || dl > 4096 || pad < 0 {
		t.Fatalf("custom mimic plan returned invalid framing: dl=%d pad=%d", dl, pad)
	}

	// 3. Chat command "смени mimic на ai_interaction" and "смени mimic на git_push" both work.
	ctx := "mimic-cmd-test|isp|joint"
	SharedThinker().ConfigurePaths(filepath.Join(dir, "thinker.json"), filepath.Join(dir, "configs.json"))
	defer SharedThinker().ResetContext(ctx)
	cfg := SharedThinker().ApplyManualRecipe(ctx, BypassRecipe{
		Hello: HelloProgramSpec{Ident: 0, SplitMode: 2, Records: 2},
		Post:  PostHandshakeSpec{Grammar: "masked_tls", Mimic: "hls_video"},
	})
	in := VoiceLiveInput{Context: ctx, ActiveConfig: &cfg, Recipe: cfg.Recipe.Summary()}
	out1 := applyChatRecipeCommand("смени mimic на ai_interaction", &in)
	if !strings.Contains(out1, "m:ai_interaction") {
		t.Fatalf("expected ai_interaction applied, got: %s", out1)
	}
	out2 := applyChatRecipeCommand("смени mimic на git_push", &in)
	if !strings.Contains(out2, "m:git_push") {
		t.Fatalf("expected custom git_push applied, got: %s", out2)
	}
}
