package client

import (
	"context"
	"encoding/json"
	"io"
	stdlog "log"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/nekoskin/whispera/core/protocol"
	"github.com/nekoskin/whispera/core/protocol/fingerprint"
)

func startControlServer(ctx context.Context) {
	mux := http.NewServeMux()

	mux.HandleFunc("/connections", handleConnections)
	mux.HandleFunc("/dns", handleDNS)
	mux.HandleFunc("/camo", handleCamo)
	mux.HandleFunc("/wake", handleWake)
	mux.HandleFunc("/policy", handlePolicy)
	mux.HandleFunc("/policy/reset", handlePolicyReset)
	mux.HandleFunc("/policy/ota", handlePolicyOTA)
	mux.HandleFunc("/neural", handleNeural)
	mux.HandleFunc("/neural/ask", handleNeuralAsk)
	mux.HandleFunc("/neural/say", handleNeuralSay)
	mux.HandleFunc("/neural/journal", handleNeuralJournal)
	mux.HandleFunc("/neural/vocab", handleNeuralVocab)
	mux.HandleFunc("/neural/llm", handleNeuralLLM)
	mux.HandleFunc("/neural/chat/reset", handleNeuralChatReset)
	mux.HandleFunc("/neural/mimics", handleNeuralMimics)
	mux.HandleFunc("/neural/mimic/learn", handleNeuralMimicLearn)
	mux.HandleFunc("/neural/sni/clone", handleNeuralSNIClone)
	mux.HandleFunc("/neural/fingerprints", handleNeuralFingerprints)
	mux.HandleFunc("/neural/fingerprints/learn", handleNeuralFingerprintsLearn)
	mux.HandleFunc("/neural/signatures", handleNeuralSignatures)
	mux.HandleFunc("/patterns", handlePatterns)

	limitBody := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			maxBytes := int64(1 << 20)
			if r.URL.Path == "/policy/ota" {
				maxBytes = 2 << 20
			}
			r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
			next.ServeHTTP(w, r)
		})
	}

	srv := &http.Server{Addr: controlAddr, Handler: limitBody(mux)}
	go func() {
		<-ctx.Done()
		srv.Close()
	}()
	go func() {
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			stdlog.Printf("Control server error: %v", err)
		}
	}()
}

func handleWake(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	n := 0
	if reconnectEntry != nil {
		for _, e := range pool.List() {
			e.mu.Lock()
			enabled, mgr := e.Enabled, e.mgr
			e.mu.Unlock()
			if enabled && (mgr == nil || !mgr.IsConnected()) {
				go reconnectEntry(e)
				n++
			}
		}
	}
	json.NewEncoder(w).Encode(map[string]int{"reconnecting": n})
}

func handlePolicy(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(protocol.PolicyScoreSnapshot())
}

func handleNeural(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(protocol.NeuralSnapshot())
}

func handleNeuralAsk(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Question      string  `json:"question"`
		Context       string  `json:"context"`
		SessionID     string  `json:"session_id"`
		Stream        bool    `json:"stream"`
		Temperature   float64 `json:"temperature"`
		TopP          float64 `json:"top_p"`
		DisableBridge bool    `json:"disable_bridge"`
	}
	if r.Method == http.MethodGet {
		req.Question = r.URL.Query().Get("q")
		req.Context = r.URL.Query().Get("context")
		req.SessionID = r.URL.Query().Get("session_id")
		req.Stream = r.URL.Query().Get("stream") == "1" || r.URL.Query().Get("stream") == "true"
	} else {
		_ = json.NewDecoder(r.Body).Decode(&req)
		if r.URL.Query().Get("stream") == "1" {
			req.Stream = true
		}
	}
	if strings.TrimSpace(req.Question) == "" {
		req.Question = "что сейчас с сетью?"
	}
	chatReq := protocol.VoiceChatRequest{
		Question:      req.Question,
		Context:       req.Context,
		SessionID:     req.SessionID,
		Temperature:   req.Temperature,
		TopP:          req.TopP,
		DisableBridge: req.DisableBridge,
	}

	if req.Stream {
		w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")
		flusher, _ := w.(http.Flusher)
		reply, err := protocol.AskChatStream(r.Context(), chatReq, func(delta string) {
			b, _ := json.Marshal(map[string]string{"delta": delta})
			_, _ = w.Write([]byte("data: "))
			_, _ = w.Write(b)
			_, _ = w.Write([]byte("\n\n"))
			if flusher != nil {
				flusher.Flush()
			}
		})
		if err != nil {
			b, _ := json.Marshal(map[string]string{"error": err.Error()})
			_, _ = w.Write([]byte("data: "))
			_, _ = w.Write(b)
			_, _ = w.Write([]byte("\n\n"))
			if flusher != nil {
				flusher.Flush()
			}
			return
		}
		donePayload, _ := json.Marshal(map[string]any{"done": true, "reply": reply})
		_, _ = w.Write([]byte("data: "))
		_, _ = w.Write(donePayload)
		_, _ = w.Write([]byte("\n\n"))
		if flusher != nil {
			flusher.Flush()
		}
		return
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	reply, err := protocol.AskChatStream(r.Context(), chatReq, nil)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	json.NewEncoder(w).Encode(reply)
}

func handleNeuralLLM(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if r.Method == http.MethodPost {
		var cfg protocol.LLMBridgeConfig
		if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		if err := protocol.SharedLLMBridge().Configure(cfg); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
	}
	json.NewEncoder(w).Encode(protocol.SharedLLMBridge().Status(r.Context()))
}

func handleNeuralChatReset(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	sid := r.URL.Query().Get("session_id")
	protocol.SharedChatMemory().Clear(sid)
	json.NewEncoder(w).Encode(map[string]any{"cleared": true, "session_id": sid})
}

func handleNeuralMimics(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	var builtins []protocol.MimicProfileSpec
	for _, m := range []protocol.MimicMode{
		protocol.MimicHLSStreaming, protocol.MimicWebRTC,
		protocol.MimicCloudSync, protocol.MimicAIInteraction,
	} {
		if sp, ok := protocol.BuiltinMimicSpec(m); ok {
			builtins = append(builtins, sp)
		}
	}
	json.NewEncoder(w).Encode(map[string]any{
		"builtin":      builtins,
		"custom":       protocol.SharedMimicRegistry().All(),
		"live_learner": protocol.SharedLiveMimicLearner().Stats(),
		"sni_clones":   protocol.SharedSNICloneProfiler().All(),
	})
}

func handleNeuralSNIClone(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if r.Method == http.MethodGet {
		json.NewEncoder(w).Encode(map[string]any{
			"clones": protocol.SharedSNICloneProfiler().All(),
		})
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "GET or POST required", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Host string `json:"host"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.Host) == "" {
		http.Error(w, "bad json or missing host", http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	prof, err := protocol.SharedSNICloneProfiler().ProbeSync(ctx, req.Host)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	json.NewEncoder(w).Encode(prof)
}

func handleNeuralFingerprints(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	cat := fingerprint.CollectedCatalog()
	json.NewEncoder(w).Encode(map[string]any{
		"capacity": fingerprint.CollectedCapacity(),
		"count":    len(cat),
		"pool":     cat,
	})
}

func handleNeuralFingerprintsLearn(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Path string `json:"path"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.Path) == "" {
		http.Error(w, "bad json or missing path", http.StatusBadRequest)
		return
	}
	added, total, ja4s, err := fingerprint.CollectFromPcap(req.Path)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	json.NewEncoder(w).Encode(map[string]any{
		"added":         added,
		"total_hellos":  total,
		"distinct_ja4s": ja4s,
		"pool_size":     fingerprint.PoolSize(),
	})
}

func handleNeuralSignatures(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	json.NewEncoder(w).Encode(map[string]any{
		"signatures": protocol.SharedSignatureGuard().AllStatuses(),
	})
}

func handleNeuralMimicLearn(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Path string `json:"path"`
		Name string `json:"name"`
		SNI  string `json:"sni"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.Path) == "" {
		http.Error(w, "bad json or missing path", http.StatusBadRequest)
		return
	}
	_, rep, err := protocol.LearnMimicFromPcap(req.Path, req.Name, req.SNI)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	json.NewEncoder(w).Encode(rep)
}

func handleNeuralSay(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	lang := protocol.VoiceLang(strings.ToLower(strings.TrimSpace(r.URL.Query().Get("lang"))))
	if lang == "" {
		lang = protocol.LangRU
	}
	ctxFilter := r.URL.Query().Get("context")
	entry, err := protocol.GenerateVoiceJournalEntry(ctxFilter, lang, true)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	json.NewEncoder(w).Encode(map[string]any{
		"lang":    string(lang),
		"entry":   entry,
		"journal": protocol.SharedAIJournal().Path(),
	})
}

func handleNeuralJournal(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	n := 25
	if s := r.URL.Query().Get("n"); s != "" {
		if parsed, err := strconv.Atoi(s); err == nil && parsed > 0 && parsed <= 200 {
			n = parsed
		}
	}
	json.NewEncoder(w).Encode(map[string]any{
		"path":    protocol.SharedAIJournal().Path(),
		"entries": protocol.SharedAIJournal().Tail(n),
	})
}

func handleNeuralVocab(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if r.Method == http.MethodPost {
		var entry protocol.LexiconEntry
		if err := json.NewDecoder(r.Body).Decode(&entry); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		if err := protocol.SharedLexicon().AddTerm(entry); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"added": entry.Term})
		return
	}
	json.NewEncoder(w).Encode(protocol.SharedLexicon().AllEntries())
}

func handlePolicyOTA(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.Method == http.MethodGet {
		json.NewEncoder(w).Encode(map[string]uint32{"version": protocol.OTAVersion()})
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "GET or POST required", http.StatusMethodNotAllowed)
		return
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, 2<<20))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	savePath := ""
	if p := onlinePolicyPath(); p != "" {
		savePath = filepath.Join(filepath.Dir(p), "policy-ota.bin")
	}
	v, err := protocol.ApplyOTABundle(data, nil, savePath)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	json.NewEncoder(w).Encode(map[string]uint32{"version": v})
}

func handlePolicyReset(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	resetBypassMemory(true)
	json.NewEncoder(w).Encode(map[string]bool{"reset": true})
}

func handlePatterns(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(protocol.BlockPatterns())
}

func handleConnections(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	entries := pool.List()
	views := make([]entryView, 0, len(entries))
	for _, e := range entries {
		views = append(views, toView(e))
	}
	json.NewEncoder(w).Encode(views)
}

func handleDNS(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if globalDNS == nil {
		http.Error(w, "dns not available", http.StatusServiceUnavailable)
		return
	}
	if r.Method == http.MethodPost {
		var body struct {
			Upstream string `json:"upstream"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		globalDNS.SetUpstream(body.Upstream)
		json.NewEncoder(w).Encode(map[string]string{"upstream": globalDNS.GetUpstream()})
		return
	}
	json.NewEncoder(w).Encode(map[string]string{"upstream": globalDNS.GetUpstream()})
}

func camoState() map[string]int {
	records, min, max := protocol.Shape.Get()
	fillIdle, fillInterval, fillMin, fillMax := protocol.Shape.Filler()
	chunkMin, chunkMax := protocol.Shape.Chunk()
	return map[string]int{
		"pad_records":        records,
		"pad_min":            min,
		"pad_max":            max,
		"filler_idle_ms":     fillIdle,
		"filler_interval_ms": fillInterval,
		"filler_min":         fillMin,
		"filler_max":         fillMax,
		"chunk_min":          chunkMin,
		"chunk_max":          chunkMax,
	}
}

func handleCamo(w http.ResponseWriter, r *http.Request) {
	records, min, max := protocol.Shape.Get()
	fillIdle, fillInterval, fillMin, fillMax := protocol.Shape.Filler()
	chunkMin, chunkMax := protocol.Shape.Chunk()
	if r.Method == http.MethodGet {
		json.NewEncoder(w).Encode(camoState())
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "GET or POST required", http.StatusMethodNotAllowed)
		return
	}
	body := struct {
		PadRecords       *int `json:"pad_records"`
		PadMin           *int `json:"pad_min"`
		PadMax           *int `json:"pad_max"`
		FillerIdleMs     *int `json:"filler_idle_ms"`
		FillerIntervalMs *int `json:"filler_interval_ms"`
		FillerMin        *int `json:"filler_min"`
		FillerMax        *int `json:"filler_max"`
		ChunkMin         *int `json:"chunk_min"`
		ChunkMax         *int `json:"chunk_max"`
	}{}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	if body.PadRecords != nil {
		records = *body.PadRecords
	}
	if body.PadMin != nil {
		min = *body.PadMin
	}
	if body.PadMax != nil {
		max = *body.PadMax
	}
	if body.FillerIdleMs != nil {
		fillIdle = *body.FillerIdleMs
	}
	if body.FillerIntervalMs != nil {
		fillInterval = *body.FillerIntervalMs
	}
	if body.FillerMin != nil {
		fillMin = *body.FillerMin
	}
	if body.FillerMax != nil {
		fillMax = *body.FillerMax
	}
	if body.ChunkMin != nil {
		chunkMin = *body.ChunkMin
	}
	if body.ChunkMax != nil {
		chunkMax = *body.ChunkMax
	}
	if err := protocol.Shape.Set(records, min, max); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := protocol.Shape.SetFiller(fillIdle, fillInterval, fillMin, fillMax); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := protocol.Shape.SetChunk(chunkMin, chunkMax); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	json.NewEncoder(w).Encode(camoState())
}
