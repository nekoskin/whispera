package protocol

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/nekoskin/whispera/core/protocol/fingerprint"
)

// ChatMessage represents a single turn in a multi-turn conversation.
type ChatMessage struct {
	Role    string `json:"role"` // system|user|assistant|tool
	Content string `json:"content"`
	AtUnix  int64  `json:"at,omitempty"`
}

// ChatMemory stores bounded per-session multi-turn dialogue history.
type ChatMemory struct {
	mu       sync.Mutex
	sessions map[string][]ChatMessage
	maxTurns int
}

var (
	sharedChatMemOnce sync.Once
	sharedChatMemInst *ChatMemory
)

func SharedChatMemory() *ChatMemory {
	sharedChatMemOnce.Do(func() {
		sharedChatMemInst = &ChatMemory{
			sessions: map[string][]ChatMessage{},
			maxTurns: 16,
		}
	})
	return sharedChatMemInst
}

func (m *ChatMemory) History(sessionID string) []ChatMessage {
	if sessionID == "" {
		sessionID = "default"
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	src := m.sessions[sessionID]
	out := make([]ChatMessage, len(src))
	copy(out, src)
	return out
}

func (m *ChatMemory) Append(sessionID, role, content string) {
	if sessionID == "" {
		sessionID = "default"
	}
	content = strings.TrimSpace(content)
	if content == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	h := append(m.sessions[sessionID], ChatMessage{
		Role:    role,
		Content: content,
		AtUnix:  time.Now().Unix(),
	})
	if len(h) > m.maxTurns {
		h = h[len(h)-m.maxTurns:]
	}
	m.sessions[sessionID] = h
}

func (m *ChatMemory) Clear(sessionID string) {
	if sessionID == "" {
		sessionID = "default"
	}
	m.mu.Lock()
	delete(m.sessions, sessionID)
	m.mu.Unlock()
}

// LLMBridgeConfig configures an optional local or remote LLM backend
// (Ollama, LM Studio, llama-server, or OpenAI-compatible API).
// When unreachable or unconfigured, AskChat seamlessly falls back to embedded VoiceLM.
type LLMBridgeConfig struct {
	Enabled     bool    `json:"enabled"`
	Provider    string  `json:"provider"` // auto|ollama|openai
	BaseURL     string  `json:"base_url"` // e.g. http://127.0.0.1:11434 or https://api.openai.com/v1
	Model       string  `json:"model"`    // e.g. qwen2.5:7b, llama3.2, gpt-4o-mini
	APIKey      string  `json:"api_key,omitempty"`
	Temperature float64 `json:"temperature,omitempty"`
	MaxTokens   int     `json:"max_tokens,omitempty"`
}

// LLMBridgeStatus reports active bridge configuration without exposing secrets.
type LLMBridgeStatus struct {
	Enabled     bool    `json:"enabled"`
	Provider    string  `json:"provider"`
	BaseURL     string  `json:"base_url"`
	Model       string  `json:"model"`
	HasAPIKey   bool    `json:"has_api_key"`
	Available   bool    `json:"available"`
	Temperature float64 `json:"temperature"`
	MaxTokens   int     `json:"max_tokens"`
}

type LLMBridge struct {
	mu   sync.RWMutex
	path string
	cfg  LLMBridgeConfig
}

var (
	sharedLLMOnce sync.Once
	sharedLLMInst *LLMBridge
)

func SharedLLMBridge() *LLMBridge {
	sharedLLMOnce.Do(func() {
		sharedLLMInst = NewLLMBridge("")
	})
	return sharedLLMInst
}

func NewLLMBridge(path string) *LLMBridge {
	b := &LLMBridge{
		path: path,
		cfg: LLMBridgeConfig{
			Enabled:     true,
			Provider:    "openai",
			BaseURL:     "http://127.0.0.1:8089/v1",
			Model:       "gemma-4-E4B_q4_0-it.gguf",
			Temperature: 0.7,
			MaxTokens:   512,
		},
	}
	b.applyEnvLocked()
	if path != "" {
		_ = b.Load(path)
	}
	return b
}

func (b *LLMBridge) applyEnvLocked() {
	if u := strings.TrimSpace(os.Getenv("WHISPERA_LLM_URL")); u != "" {
		b.cfg.BaseURL = u
		b.cfg.Enabled = true
	}
	if m := strings.TrimSpace(os.Getenv("WHISPERA_LLM_MODEL")); m != "" {
		b.cfg.Model = m
	}
	if k := strings.TrimSpace(os.Getenv("WHISPERA_LLM_KEY")); k != "" {
		b.cfg.APIKey = k
	} else if k := strings.TrimSpace(os.Getenv("OPENAI_API_KEY")); k != "" && b.cfg.APIKey == "" {
		b.cfg.APIKey = k
	}
	if p := strings.TrimSpace(os.Getenv("WHISPERA_LLM_PROVIDER")); p != "" {
		b.cfg.Provider = strings.ToLower(p)
	}
}

func (b *LLMBridge) SetPath(path string) {
	b.mu.Lock()
	b.path = path
	b.mu.Unlock()
	if path != "" {
		_ = b.Load(path)
	}
}

func (b *LLMBridge) Load(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var cfg LLMBridgeConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.cfg = cfg
	if b.cfg.Temperature <= 0 {
		b.cfg.Temperature = 0.7
	}
	if b.cfg.MaxTokens <= 0 {
		b.cfg.MaxTokens = 512
	}
	b.applyEnvLocked()
	return nil
}

func (b *LLMBridge) Configure(cfg LLMBridgeConfig) error {
	b.mu.Lock()
	if cfg.Provider == "" {
		cfg.Provider = "auto"
	}
	if cfg.Temperature <= 0 {
		cfg.Temperature = 0.7
	}
	if cfg.MaxTokens <= 0 {
		cfg.MaxTokens = 512
	}
	if cfg.APIKey == "" && b.cfg.APIKey != "" && cfg.BaseURL == b.cfg.BaseURL {
		cfg.APIKey = b.cfg.APIKey
	}
	b.cfg = cfg
	path := b.path
	b.mu.Unlock()
	if path == "" {
		return nil
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return AtomicWriteFile(path, data, 0o600)
}

func (b *LLMBridge) Config() LLMBridgeConfig {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.cfg
}

// resolveBackend detects either the explicitly configured endpoint or a locally
// running Ollama (11434) / LM Studio (1234) server. When verifyReachable is true,
// local loopback endpoints are actively probed so Status() never reports false availability.
func (b *LLMBridge) resolveBackend(ctx context.Context, verifyReachable bool) (provider, baseURL, model, apiKey string, ok bool) {
	cfg := b.Config()
	if !cfg.Enabled {
		return "", "", "", "", false
	}
	if cfg.BaseURL != "" {
		prov := cfg.Provider
		if prov == "" || prov == "auto" {
			if strings.Contains(cfg.BaseURL, ":11434") || strings.Contains(strings.ToLower(cfg.BaseURL), "ollama") {
				prov = "ollama"
			} else {
				prov = "openai"
			}
		}
		cleanURL := strings.TrimRight(cfg.BaseURL, "/")
		isLocal := strings.Contains(cleanURL, "127.0.0.1") || strings.Contains(cleanURL, "localhost")
		probedModel, reachable := b.probeBackend(ctx, prov, cleanURL, cfg.APIKey)
		if verifyReachable && isLocal && !reachable {
			return "", "", "", "", false
		}
		m := cfg.Model
		if m == "" || (prov == "ollama" && reachable && probedModel != "" && !b.hasOllamaModel(ctx, cleanURL, m)) {
			if probedModel != "" {
				m = probedModel
			}
		}
		if m == "" {
			if prov == "ollama" {
				m = "qwen2.5:7b"
			} else {
				m = "gpt-4o-mini"
			}
		}
		return prov, cleanURL, m, cfg.APIKey, true
	}

	// Auto-detect local llama-server (8089), Ollama (11434), LM Studio (1234).
	if m, ok := b.probeBackend(ctx, "openai", "http://127.0.0.1:8089/v1", ""); ok {
		if cfg.Model != "" {
			m = cfg.Model
		}
		if m == "" {
			m = "gemma-4-E4B_q4_0-it.gguf"
		}
		return "openai", "http://127.0.0.1:8089/v1", m, "", true
	}
	if m, ok := b.probeBackend(ctx, "ollama", "http://127.0.0.1:11434", ""); ok {
		if cfg.Model != "" {
			m = cfg.Model
		}
		if m == "" {
			m = "qwen2.5:7b"
		}
		return "ollama", "http://127.0.0.1:11434", m, "", true
	}
	// Auto-detect local LM Studio / llama-server on 127.0.0.1:1234/v1
	if m, ok := b.probeBackend(ctx, "openai", "http://127.0.0.1:1234/v1", ""); ok {
		if cfg.Model != "" {
			m = cfg.Model
		}
		if m == "" {
			m = "local-model"
		}
		return "openai", "http://127.0.0.1:1234/v1", m, "", true
	}
	return "", "", "", "", false
}

func (b *LLMBridge) hasOllamaModel(ctx context.Context, baseURL, want string) bool {
	pctx, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
	defer cancel()
	req, err := http.NewRequestWithContext(pctx, http.MethodGet, baseURL+"/api/tags", nil)
	if err != nil {
		return false
	}
	resp, err := (&http.Client{Timeout: 300 * time.Millisecond}).Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		if resp != nil {
			resp.Body.Close()
		}
		return false
	}
	defer resp.Body.Close()
	var tags struct {
		Models []struct {
			Name string `json:"name"`
		} `json:"models"`
	}
	if json.NewDecoder(resp.Body).Decode(&tags) != nil {
		return false
	}
	for _, m := range tags.Models {
		if strings.EqualFold(m.Name, want) || strings.HasPrefix(strings.ToLower(m.Name), strings.ToLower(want)+":") {
			return true
		}
	}
	return false
}

func (b *LLMBridge) probeBackend(ctx context.Context, provider, baseURL, apiKey string) (firstModel string, reachable bool) {
	pctx, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
	defer cancel()
	client := &http.Client{Timeout: 300 * time.Millisecond}
	baseURL = strings.TrimRight(baseURL, "/")

	if provider == "ollama" {
		req, err := http.NewRequestWithContext(pctx, http.MethodGet, baseURL+"/api/tags", nil)
		if err != nil {
			return "", false
		}
		resp, err := client.Do(req)
		if err != nil || resp.StatusCode != http.StatusOK {
			if resp != nil {
				resp.Body.Close()
			}
			return "", false
		}
		defer resp.Body.Close()
		var tags struct {
			Models []struct {
				Name string `json:"name"`
			} `json:"models"`
		}
		if json.NewDecoder(resp.Body).Decode(&tags) == nil && len(tags.Models) > 0 {
			return tags.Models[0].Name, true
		}
		return "", true
	}

	req, err := http.NewRequestWithContext(pctx, http.MethodGet, baseURL+"/models", nil)
	if err != nil {
		return "", false
	}
	if apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+apiKey)
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		// Some OpenAI-compatible mock/proxy servers only serve /chat/completions.
		return "", resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusMethodNotAllowed
	}
	var list struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if json.NewDecoder(resp.Body).Decode(&list) == nil && len(list.Data) > 0 {
		return list.Data[0].ID, true
	}
	return "", true
}

func (b *LLMBridge) Status(ctx context.Context) LLMBridgeStatus {
	cfg := b.Config()
	prov, url, model, key, avail := b.resolveBackend(ctx, true)
	if !avail {
		prov, url, model, key = cfg.Provider, cfg.BaseURL, cfg.Model, cfg.APIKey
	}
	return LLMBridgeStatus{
		Enabled:     cfg.Enabled,
		Provider:    prov,
		BaseURL:     url,
		Model:       model,
		HasAPIKey:   key != "",
		Available:   avail,
		Temperature: cfg.Temperature,
		MaxTokens:   cfg.MaxTokens,
	}
}

// buildGroundedSystemPrompt builds a factual system prompt grounded in real
// live Whispera neural telemetry, exact code-derived recipe specs, Thinker beliefs,
// configs, and lexicon so the LLM never guesses or hallucinates recipe codes.
func buildGroundedSystemPrompt(in VoiceLiveInput, lang VoiceLang, toolOut string) string {
	var sb strings.Builder
	sb.WriteString("You are Whispera AI, a strictly honest technical assistant built into the Whispera DPI-bypass engine.\n")
	sb.WriteString("CRITICAL HONESTY RULES:\n")
	sb.WriteString("1. Reply naturally and clearly in the user's language (Russian, English, Chinese, or Persian/Farsi).\n")
	sb.WriteString("2. NEVER invent numbers, metrics, mode names, or code meanings. NEVER guess abbreviations!\n")
	sb.WriteString("3. Use ONLY the exact code definitions in RECIPE CODE REFERENCE and the real active/proposed recipe blocks below.\n")
	sb.WriteString("   In particular: ONLY these WireGrammars exist: tls_classic, http2_data, masked_tls, websocket.\n")
	sb.WriteString("   Built-in MimicModes: off, hls_video, webrtc_call, cloud_sync, ai_interaction (LLM HTTPS/SSE token stream), plus any custom parametric mimic profile registered in mimics.json.\n")
	sb.WriteString("4. You CAN actually apply the latest proposed candidate, edit recipe fields (scr0..3, pNms, rN, grammar, mimic including ai_interaction or custom names, noQUIC, noPQ, noECH, pad1560), or rollback the config when the user asks; report ONLY what is confirmed in EXECUTED ENGINE ACTION.\n\n")

	sb.WriteString("=== RECIPE CODE REFERENCE (EXACT SOURCE-CODE MEANINGS) ===\n")
	sb.WriteString("- iN: Ident = TLS browser fingerprint preset index N (i0 = Chrome Auto, etc.)\n")
	sb.WriteString("- rec:rN / tcp:rN / mix:rN / tiny:rN / mcut:rN / casc:rN: SplitMode + Records count (rec=TLS record split, tcp=TCP segment split, mix=mixed TLS record + TCP segment split, tiny=1-2B first record + SNI cut, mcut=multi-cut points, casc=alternating record+TCP cascade)\n")
	sb.WriteString("- pNms: PauseMs = N milliseconds pause between ClientHello fragments\n")
	sb.WriteString("- scr0..scr3: Scramble = ClientHello extension layout (scr0=off, scr1=move SNI to end before Padding/PSK, scr2=insert RFC-7685 padding BEFORE SNI, scr3=Chrome extension shuffle)\n")
	sb.WriteString("- ttlN: PhantomTTL = low-TTL decoy IP packet (0=disabled)\n")
	sb.WriteString("- noPQ / noECH / padN: DropPQ (strip ML-KEM PQ keyshare) / DropECH / PadClientHelloTo N bytes\n")
	sb.WriteString("- g:<name>: WireGrammar = post-handshake framing (tls_classic | http2_data | masked_tls | websocket)\n")
	sb.WriteString("- m:<name>: MimicMode = post-handshake traffic mimicry (off | hls_video | webrtc_call | cloud_sync | ai_interaction | any registered custom profile in mimics.json)\n")
	sb.WriteString("- noQUIC: DisableQUIC = true (enforced on QUIC lane: forces TCP/TLS instead of UDP/QUIC)\n\n")

	sb.WriteString("=== LIVE WHISPERA ENGINE TELEMETRY ===\n")
	fmt.Fprintf(&sb, "Context: %s | Dials: %d | Neural Diagnosis: %s (%.0f%%) | Trust: %.2f\n",
		in.Context, in.Dials, in.Diag, in.DiagConf*100, in.Trust)
	fmt.Fprintf(&sb, "Mode: %s | QUIC: %s | Speed: %s | Throttle Risk: %.0f%%\n",
		in.Mode, formatQUIC(in.QUICOK, in.QUICProb, lang), formatSpeed(in.SpeedBps, lang), in.ThrottleRisk*100)
	fmt.Fprintf(&sb, "Framing: %s | Mimicry: %s | Block Patterns: %d | Saved Configs: %d\n",
		in.Grammar, in.Mimic, in.Patterns, in.ConfigsCount)
	fmt.Fprintf(&sb, "Thinker Top Hypothesis: %s (%.0f%%, entropy=%.2f, dpiHops=%d)\n",
		in.Hypothesis, in.HypProb*100, in.Entropy, in.DPIHops)
	fmt.Fprintf(&sb, "Active Recipe Summary: %s\n", in.Recipe)
	fmt.Fprintf(&sb, "Thinker Reasoning: %s\n", in.RecipeReason)

	if sni := normalizeDomain(strings.SplitN(in.Context, "|", 2)[0]); sni != "" {
		sig := SharedSignatureGuard().Status(in.Context, sni)
		fmt.Fprintf(&sb, "Signature Guard: risk=%.0f%%, frame_divergence=%.0f%% (%d frames), burned_ja4=%d, sni_cloned=%v\n",
			sig.Risk*100, sig.Divergence*100, sig.DivergenceFrames, len(sig.BurnedJA4s), sig.ActiveClonedSNI)
		if prof, ok := SharedSNICloneProfiler().Get(sni); ok && prof != nil {
			fmt.Fprintf(&sb, "SNI Clone (%s): alpn=%v (neg=%s), grammar=%s, mimic=%s, source=%s, samples=%d, med=%dB\n",
				prof.Host, prof.ALPN, prof.NegotiatedALPN, prof.Grammar, prof.MimicName, prof.Source, prof.Samples, prof.SizeP50)
		}
	}
	fmt.Fprintf(&sb, "Collected TLS Fingerprints Pool: %d / %d\n", fingerprint.PoolSize(), fingerprint.CollectedCapacity())
	if in.ActiveConfig != nil {
		sb.WriteString("\n=== ACTIVE PROVEN RECIPE (EXACT FIELDS FROM CODE) ===\n")
		fmt.Fprintf(&sb, "Stats: samples=%d, survival_ema=%.4f, avg_latency_ms=%.1f\n",
			in.ActiveConfig.Samples, in.ActiveConfig.Survival, in.ActiveConfig.AvgLatMs)
		sb.WriteString(in.ActiveConfig.Recipe.ExplainDetailed(lang))
	}
	if cand, ok := SharedThinker().ConfigStore().LatestCustomRecipe(); ok {
		sb.WriteString("\n=== LATEST PROPOSED CANDIDATE RECIPE (NOT YET ACTIVE UNLESS APPLIED) ===\n")
		sb.WriteString(cand.ExplainDetailed(lang))
	}
	if in.TermDef != "" {
		fmt.Fprintf(&sb, "\nLexicon Entry: %s\n", in.TermDef)
	}
	if toolOut != "" {
		fmt.Fprintf(&sb, "\n=== EXECUTED ENGINE ACTION ===\n%s\n", toolOut)
	}
	return sb.String()
}

// applyChatRecipeCommand executes real user-requested recipe edits, candidate
// activation, or config rollback directly on BypassThinker & BypassConfigStore.
func applyChatRecipeCommand(question string, in *VoiceLiveInput) string {
	lower := strings.ToLower(question)
	thinker := SharedThinker()

	if strings.Contains(lower, "откат") || strings.Contains(lower, "rollback") {
		if prev, ok := thinker.ConfigStore().Rollback(in.Context); ok && prev != nil {
			in.ActiveConfig = prev
			in.Recipe = prev.Recipe.Summary()
			return fmt.Sprintf("Rolled back %s to previous proven config: %s", in.Context, prev.Recipe.Summary())
		}
		return "Rollback skipped: no previous backup config exists for " + in.Context
	}

	// Start from either the latest proposed candidate (if user asked to apply it)
	// or the currently active recipe.
	var base BypassRecipe
	hasBase := false
	if (strings.Contains(lower, "кандидат") || strings.Contains(lower, "предложен") || strings.Contains(lower, "новый") || strings.Contains(lower, "candidate")) &&
		(strings.Contains(lower, "примен") || strings.Contains(lower, "активир") || strings.Contains(lower, "apply")) {
		if cand, ok := thinker.ConfigStore().LatestCustomRecipe(); ok {
			base = cand
			base.Origin = "manual:applied_candidate"
			hasBase = true
		}
	}
	if !hasBase && in.ActiveConfig != nil {
		base = in.ActiveConfig.Recipe
		base.Origin = "manual:edited"
		hasBase = true
	}
	if !hasBase {
		return "No active or candidate recipe available to edit for " + in.Context
	}

	before := base.Summary()
	changed := base.Origin == "manual:applied_candidate"

	// Parse explicit parameter edits.
	for i := 0; i <= 3; i++ {
		tag := fmt.Sprintf("scr%d", i)
		if strings.Contains(lower, "на "+tag) || strings.Contains(lower, "to "+tag) || strings.Contains(lower, "поставь "+tag) || strings.Contains(lower, "set "+tag) {
			base.Hello.Scramble = i
			changed = true
		}
	}
	for _, g := range []string{"tls_classic", "http2_data", "masked_tls", "websocket"} {
		if strings.Contains(lower, g) {
			base.Post.Grammar = g
			changed = true
		}
	}
	for _, mm := range []string{"hls_video", "webrtc_call", "cloud_sync", "ai_interaction"} {
		if strings.Contains(lower, mm) {
			base.Post.Mimic = mm
			base.Post.CustomMimic = nil
			changed = true
		}
	}
	// Allow arbitrary custom mimic names like "m:social_feed" or "mimic на game_stream"
	if !changed {
		for _, marker := range []string{"m:", "mimic на ", "mimic to ", "мимик на "} {
			if idx := strings.Index(lower, marker); idx >= 0 {
				rest := strings.TrimSpace(lower[idx+len(marker):])
				if fields := strings.Fields(rest); len(fields) > 0 {
					rawName := strings.Trim(fields[0], ".,!?;:\"'`")
					if rawName != "" && rawName != "off" {
						mm, custom := ResolveMimic(rawName, nil)
						if mm == MimicCustom && custom != nil {
							base.Post.Mimic = custom.Name
							base.Post.CustomMimic = custom
						} else {
							base.Post.Mimic = mm.String()
							base.Post.CustomMimic = nil
						}
						changed = true
						break
					}
				}
			}
		}
	}
	if strings.Contains(lower, "mimic off") || strings.Contains(lower, "мимик выкл") || strings.Contains(lower, "без мимик") {
		base.Post.Mimic = "off"
		changed = true
	}
	if strings.Contains(lower, "noech") || strings.Contains(lower, "drop_ech") {
		base.Hello.DropECH = true
		changed = true
	}
	if strings.Contains(lower, "nopq") || strings.Contains(lower, "drop_pq") {
		base.Hello.DropPQ = true
		changed = true
	}
	if strings.Contains(lower, "включи quic") || strings.Contains(lower, "enable quic") {
		base.Post.DisableQUIC = false
		changed = true
	} else if strings.Contains(lower, "выключи quic") || strings.Contains(lower, "noquic") || strings.Contains(lower, "disable quic") {
		base.Post.DisableQUIC = true
		changed = true
	}
	for _, p := range []int{0, 2, 4, 5, 8, 10, 15, 20} {
		tag := fmt.Sprintf("%dms", p)
		if strings.Contains(lower, tag) || strings.Contains(lower, fmt.Sprintf("паузу %d", p)) || strings.Contains(lower, fmt.Sprintf("пауза %d", p)) {
			base.Hello.PauseMs = p
			changed = true
		}
	}

	if !changed {
		return "No supported parameter change was matched. Active recipe remains " + before
	}
	base.ID = ""
	base.Name = ""
	cfg := thinker.ApplyManualRecipe(in.Context, base)
	in.ActiveConfig = &cfg
	in.Recipe = cfg.Recipe.Summary()
	return fmt.Sprintf("Applied manual change for %s: %s -> %s (saved to synthesized-configs.json; previous config backed up for rollback).",
		in.Context, before, cfg.Recipe.Summary())
}

// executeEngineTool runs real core actions requested by the user's intent so
// both external LLMs and embedded VoiceLM act on real state.
func executeEngineTool(intent, question string, in *VoiceLiveInput) string {
	switch intent {
	case "apply_edit":
		return applyChatRecipeCommand(question, in)
	case "invent", "think":
		extra := ""
		if intent == "invent" {
			tctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
			if adv, err := SharedLLMBridge().SuggestBypassRecipe(tctx, *in); err == nil && adv != nil {
				extra = fmt.Sprintf(" LLM advisor proposed validated candidate %s (%s) and saved it to custom_recipes in synthesized-configs.json (NOT yet active until applied or tested).", adv.Summary(), adv.Reasoning)
			}
			cancel()
		}
		return fmt.Sprintf("Ran BypassThinker.Think(%s): top_hypothesis=%s (%.0f%%), entropy=%.2f, dpi_hops=%d, chosen_recipe=%s. %s%s",
			in.Context, in.Hypothesis, in.HypProb*100, in.Entropy, in.DPIHops, in.Recipe, in.RecipeReason, extra)
	case "configs":
		if raw, err := SharedThinker().ConfigStore().ExportAllJSON(); err == nil && len(raw) > 2 {
			s := string(raw)
			if len(s) > 1200 {
				s = s[:1200] + "..."
			}
			return "Saved BypassConfigStore JSON: " + s
		}
		return "BypassConfigStore currently has 0 saved configs."
	default:
		return ""
	}
}

// StreamChat streams a response from an available LLM backend (Ollama / OpenAI-compatible).
// Returns (answer, modelLabel, err).
func (b *LLMBridge) StreamChat(ctx context.Context, systemPrompt string, history []ChatMessage, userMsg string, temp float64, onDelta func(string)) (string, string, error) {
	prov, baseURL, model, apiKey, ok := b.resolveBackend(ctx, false)
	if !ok {
		return "", "", errors.New("no external LLM backend available")
	}
	cfg := b.Config()
	if temp <= 0 {
		temp = cfg.Temperature
	}
	maxTok := cfg.MaxTokens
	if maxTok <= 0 {
		maxTok = 512
	}

	msgs := make([]map[string]string, 0, len(history)+2)
	msgs = append(msgs, map[string]string{"role": "system", "content": systemPrompt})
	for _, m := range history {
		if m.Role == "user" || m.Role == "assistant" {
			msgs = append(msgs, map[string]string{"role": m.Role, "content": m.Content})
		}
	}
	msgs = append(msgs, map[string]string{"role": "user", "content": userMsg})

	if prov == "ollama" {
		ans, err := streamOllama(ctx, baseURL, model, msgs, temp, maxTok, onDelta)
		return ans, "ollama:" + model, err
	}
	ans, err := streamOpenAICompat(ctx, baseURL, model, apiKey, msgs, temp, maxTok, onDelta)
	return ans, "llm:" + model, err
}

func streamOllama(ctx context.Context, baseURL, model string, msgs []map[string]string, temp float64, maxTok int, onDelta func(string)) (string, error) {
	payload, _ := json.Marshal(map[string]any{
		"model":    model,
		"messages": msgs,
		"stream":   true,
		"options": map[string]any{
			"temperature": temp,
			"num_predict": maxTok,
		},
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/api/chat", bytes.NewReader(payload))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: 90 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return "", fmt.Errorf("ollama status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var full strings.Builder
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var chunk struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
			Done bool `json:"done"`
		}
		if json.Unmarshal([]byte(line), &chunk) != nil {
			continue
		}
		if chunk.Message.Content != "" {
			full.WriteString(chunk.Message.Content)
			if onDelta != nil {
				onDelta(chunk.Message.Content)
			}
		}
		if chunk.Done {
			break
		}
	}
	if err := sc.Err(); err != nil {
		return full.String(), err
	}
	if full.Len() == 0 {
		return "", errors.New("ollama returned empty response")
	}
	return strings.TrimSpace(full.String()), nil
}

func streamOpenAICompat(ctx context.Context, baseURL, model, apiKey string, msgs []map[string]string, temp float64, maxTok int, onDelta func(string)) (string, error) {
	reqBody := map[string]any{
		"model":       model,
		"messages":    msgs,
		"temperature": temp,
		"max_tokens":  maxTok,
		"stream":      true,
	}
	// Disable verbose hidden thinking loops on local llama-server (e.g. Gemma 4 / Qwen 3)
	// so answers stream immediately in 1-3 seconds instead of exhausting max_tokens in reasoning_content.
	if apiKey == "" && (strings.Contains(baseURL, "127.0.0.1") || strings.Contains(baseURL, "localhost")) {
		reqBody["chat_template_kwargs"] = map[string]any{"enable_thinking": false}
	}
	payload, _ := json.Marshal(reqBody)
	endpoint := baseURL + "/chat/completions"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	if apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+apiKey)
	}
	client := &http.Client{Timeout: 90 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return "", fmt.Errorf("llm status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	// Support both SSE streaming ("data: {...}") and plain JSON fallback.
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if strings.Contains(ct, "application/json") && !strings.Contains(ct, "event-stream") {
		var plain struct {
			Choices []struct {
				Message struct {
					Content string `json:"content"`
				} `json:"message"`
			} `json:"choices"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&plain); err != nil {
			return "", err
		}
		if len(plain.Choices) == 0 || plain.Choices[0].Message.Content == "" {
			return "", errors.New("llm returned empty json response")
		}
		ans := strings.TrimSpace(plain.Choices[0].Message.Content)
		if onDelta != nil {
			onDelta(ans)
		}
		return ans, nil
	}

	var full strings.Builder
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		data := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if data == "" || data == "[DONE]" {
			if data == "[DONE]" {
				break
			}
			continue
		}
		var ev struct {
			Choices []struct {
				Delta struct {
					Content          string `json:"content"`
					ReasoningContent string `json:"reasoning_content"`
				} `json:"delta"`
			} `json:"choices"`
		}
		if json.Unmarshal([]byte(data), &ev) != nil || len(ev.Choices) == 0 {
			continue
		}
		if d := ev.Choices[0].Delta.Content; d != "" {
			full.WriteString(d)
			if onDelta != nil {
				onDelta(d)
			}
		}
	}
	if err := sc.Err(); err != nil {
		return full.String(), err
	}
	if full.Len() == 0 {
		return "", errors.New("llm returned empty stream")
	}
	return strings.TrimSpace(full.String()), nil
}

// SuggestBypassRecipe uses an available Ollama / LLM advisor to synthesize a
// fresh, validated BypassRecipe JSON candidate from live DPI telemetry, adding
// it directly to BypassThinker's candidate pool for WorldModel evaluation.
func (b *LLMBridge) SuggestBypassRecipe(ctx context.Context, in VoiceLiveInput) (*BypassRecipe, error) {
	if _, _, _, _, ok := b.resolveBackend(ctx, true); !ok {
		return nil, errors.New("ollama advisor unavailable")
	}
	sys := "You are a DPI-bypass protocol synthesizer. Output ONLY one valid JSON object with fields: " +
		`{"split_mode":0..5,"split_pos":0..4,"records":1..6,"pause_ms":0..20,"scramble":0..3,"drop_pq":bool,"drop_ech":bool,"pad_to_mss":bool,"grammar":"tls_classic|http2_data|masked_tls|websocket","mimic":"off|hls_video|webrtc_call|cloud_sync|ai_interaction|<custom_name>","custom_mimic":{"name":"...","phase0_min":96,"phase0_max":320,"phase0_burst_min":4,"phase0_burst_max":12,"phase0_pace_min_ms":2,"phase0_pace_max_ms":6,"phase1_min":500,"phase1_max":1400,"phase1_burst_min":1,"phase1_burst_max":2,"phase1_pace_min_ms":4,"phase1_pace_max_ms":12,"max_pad":256},"reasoning":"short string"}` +
		". custom_mimic is optional unless mimic is a custom name. No markdown fences or extra text."
	user := fmt.Sprintf("Context=%s diag=%s(%.0f%%) hyp=%s(%.0f%%) dpiHops=%d throttle=%.0f%% quic=%v current_recipe=%s. Suggest an improved bypass recipe JSON.",
		in.Context, in.Diag, in.DiagConf*100, in.Hypothesis, in.HypProb*100, in.DPIHops, in.ThrottleRisk*100, in.QUICOK, in.Recipe)

	raw, modelLabel, err := b.StreamChat(ctx, sys, nil, user, 0.4, nil)
	if err != nil {
		return nil, err
	}
	start := strings.IndexByte(raw, '{')
	end := strings.LastIndexByte(raw, '}')
	if start < 0 || end <= start {
		return nil, errors.New("advisor did not return JSON object")
	}
	var spec struct {
		SplitMode   int               `json:"split_mode"`
		SplitPos    int               `json:"split_pos"`
		Records     int               `json:"records"`
		PauseMs     int               `json:"pause_ms"`
		Scramble    int               `json:"scramble"`
		DropPQ      bool              `json:"drop_pq"`
		DropECH     bool              `json:"drop_ech"`
		PadToMSS    bool              `json:"pad_to_mss"`
		Grammar     string            `json:"grammar"`
		Mimic       string            `json:"mimic"`
		CustomMimic *MimicProfileSpec `json:"custom_mimic,omitempty"`
		Reasoning   string            `json:"reasoning"`
	}
	if err := json.Unmarshal([]byte(raw[start:end+1]), &spec); err != nil {
		return nil, err
	}
	mm, customSpec := ResolveMimic(spec.Mimic, spec.CustomMimic)
	mimicName := mm.String()
	if mm == MimicCustom && customSpec != nil {
		mimicName = customSpec.Name
	}
	// Strict bounds validation before allowing execution on the wire.
	r := BypassRecipe{
		Origin:     "advisor:" + modelLabel,
		Hypothesis: in.Hypothesis,
		Hello: HelloProgramSpec{
			Ident:     0,
			SplitMode: clampInt(spec.SplitMode, 0, 5),
			SplitPos:  clampInt(spec.SplitPos, 0, 4),
			Records:   clampInt(spec.Records, 1, 8),
			PauseMs:   clampInt(spec.PauseMs, 0, 25),
			Scramble:  clampInt(spec.Scramble, 0, 3),
			DropPQ:    spec.DropPQ,
			DropECH:   spec.DropECH,
			PadToMSS:  spec.PadToMSS,
		},
		Post: PostHandshakeSpec{
			Grammar:     spec.Grammar,
			Mimic:       mimicName,
			CustomMimic: customSpec,
		},
		Reasoning: spec.Reasoning,
	}
	if _, ok := ParseWireGrammar(r.Post.Grammar); !ok {
		r.Post.Grammar = "tls_classic"
	}
	r.EnsureID()
	SharedThinker().ConfigStore().ImportRecipe(r)
	return &r, nil
}
