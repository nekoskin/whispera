package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/nekoskin/whispera/core/asn_bypass"
	"github.com/nekoskin/whispera/core/protocol"
	"github.com/nekoskin/whispera/core/protocol/fingerprint"
)

func defaultDataDir() string {
	if cfgDir, err := os.UserConfigDir(); err == nil && cfgDir != "" {
		return filepath.Join(cfgDir, "whispera")
	}
	return "."
}

func streamViaAPI(apiURL, question, sessionID string, temp float64, onDelta func(string)) (protocol.VoiceReply, bool) {
	body, _ := json.Marshal(map[string]any{
		"question":    question,
		"session_id":  sessionID,
		"stream":      true,
		"temperature": temp,
	})
	client := &http.Client{Timeout: 90 * time.Second}
	resp, err := client.Post(strings.TrimRight(apiURL, "/")+"/neural/ask?stream=1", "application/json", bytes.NewReader(body))
	if err != nil {
		return protocol.VoiceReply{}, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return protocol.VoiceReply{}, false
	}

	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	var finalReply protocol.VoiceReply
	gotDone := false
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		var ev struct {
			Delta string               `json:"delta"`
			Done  bool                 `json:"done"`
			Reply *protocol.VoiceReply `json:"reply"`
		}
		if json.Unmarshal([]byte(payload), &ev) != nil {
			continue
		}
		if ev.Delta != "" && onDelta != nil {
			onDelta(ev.Delta)
		}
		if ev.Done && ev.Reply != nil {
			finalReply = *ev.Reply
			gotDone = true
		}
	}
	return finalReply, gotDone
}

func loadLocalState(dir string) {
	_ = protocol.LoadOnlinePolicy(filepath.Join(dir, "policy-online.json"))
	protocol.SharedThinker().ConfigurePaths(
		filepath.Join(dir, "policy-thinker.json"),
		filepath.Join(dir, "synthesized-configs.json"),
	)
	protocol.SharedAIJournal().SetPath(filepath.Join(dir, "ai-journal.log"))
	protocol.SharedLexicon().SetPath(filepath.Join(dir, "vocab.json"))
	protocol.SharedLLMBridge().SetPath(filepath.Join(dir, "llm.json"))
	protocol.SharedMimicRegistry().SetPath(filepath.Join(dir, "mimics.json"))
	protocol.SharedSNICloneProfiler().SetPath(filepath.Join(dir, "sni-clones.json"))
	protocol.SharedSignatureGuard().SetPath(filepath.Join(dir, "signature-guard.json"))
	protocol.SharedVMInventor().ConfigurePath(filepath.Join(dir, "invented-programs.json"))
	fingerprint.SetCollectDir(filepath.Join(dir, "fingerprints"))
}

func main() {
	api := flag.String("api", "http://127.0.0.1:10801", "Running Whisp control API base URL")
	dataDir := flag.String("data", defaultDataDir(), "Whispera state directory for offline mode")
	once := flag.String("ask", "", "Ask a single question and exit")
	tempFlag := flag.Float64("temp", 0.55, "Sampling temperature (0=greedy, 0.5-0.8=creative)")
	session := flag.String("session", "console", "Conversation session ID")
	flag.Parse()

	loadLocalState(*dataDir)
	temperature := *tempFlag

	answerQuestion := func(q string) {
		q = strings.TrimSpace(q)
		if q == "" {
			return
		}
		if q == "/clear" {
			protocol.SharedChatMemory().Clear(*session)
			_, _ = (&http.Client{Timeout: 2 * time.Second}).Post(strings.TrimRight(*api, "/")+"/neural/chat/reset?session_id="+*session, "application/json", nil)
			fmt.Println("(память диалога очищена)")
			return
		}
		if strings.HasPrefix(q, "/temp ") {
			if v, err := strconv.ParseFloat(strings.TrimSpace(strings.TrimPrefix(q, "/temp ")), 64); err == nil && v >= 0 && v <= 1.5 {
				temperature = v
				fmt.Printf("temperature = %.2f\n", temperature)
				return
			}
			fmt.Println("формат: /temp 0.65")
			return
		}
		if strings.HasPrefix(q, "/llm") {
			parts := strings.Fields(q)
			syncLiveLLM := func(cfg *protocol.LLMBridgeConfig) (protocol.LLMBridgeStatus, bool) {
				client := &http.Client{Timeout: 3 * time.Second}
				var resp *http.Response
				var err error
				if cfg == nil {
					resp, err = client.Get(strings.TrimRight(*api, "/") + "/neural/llm")
				} else {
					b, _ := json.Marshal(*cfg)
					resp, err = client.Post(strings.TrimRight(*api, "/")+"/neural/llm", "application/json", bytes.NewReader(b))
				}
				if err != nil || resp.StatusCode != http.StatusOK {
					if resp != nil {
						resp.Body.Close()
					}
					return protocol.LLMBridgeStatus{}, false
				}
				defer resp.Body.Close()
				var st protocol.LLMBridgeStatus
				if json.NewDecoder(resp.Body).Decode(&st) != nil {
					return protocol.LLMBridgeStatus{}, false
				}
				return st, true
			}
			if len(parts) == 1 {
				st, synced := syncLiveLLM(nil)
				if !synced {
					st = protocol.SharedLLMBridge().Status(context.Background())
				}
				fmt.Printf("LLM Bridge: available=%v provider=%s url=%s model=%s key=%v\n",
					st.Available, st.Provider, st.BaseURL, st.Model, st.HasAPIKey)
				if !st.Available && st.Provider == "ollama" {
					fmt.Println("Подсказка: Ollama включена саппортом по умолчанию (http://127.0.0.1:11434), но сейчас не запущена — отвечают встроенные шаблоны.")
				}
				fmt.Println("Настроить: /llm <url> <model> [api_key] | /llm off")
				return
			}
			cfg := protocol.SharedLLMBridge().Config()
			if parts[1] == "off" {
				cfg.Enabled = false
				_ = protocol.SharedLLMBridge().Configure(cfg)
				_, _ = syncLiveLLM(&cfg)
				fmt.Println("LLM Bridge отключён (работают только встроенные шаблоны)")
				return
			}
			cfg.Enabled = true
			cfg.Provider = "auto"
			cfg.BaseURL = parts[1]
			if len(parts) >= 3 {
				cfg.Model = parts[2]
			}
			if len(parts) >= 4 {
				cfg.APIKey = parts[3]
			}
			if err := protocol.SharedLLMBridge().Configure(cfg); err != nil {
				fmt.Printf("ошибка сохранения llm.json: %v\n", err)
				return
			}
			st, synced := syncLiveLLM(&cfg)
			if !synced {
				st = protocol.SharedLLMBridge().Status(context.Background())
			}
			fmt.Printf("Сохранено в llm.json: provider=%s url=%s model=%s available=%v\n",
				st.Provider, st.BaseURL, st.Model, st.Available)
			if !st.Available {
				fmt.Println("Внимание: сервер по этому адресу сейчас не отвечает, поэтому активен фолбэк на встроенные шаблоны.")
			}
			return
		}
		if strings.HasPrefix(q, "/invent") {
			inv := protocol.SharedVMInventor()
			fmt.Println(inv.StatsSummary())
			list := inv.ListInventions()
			if len(list) > 0 {
				fmt.Println("Изобретённые программы (invented-programs.json):")
				for i, rec := range list {
					if i >= 8 {
						break
					}
					fmt.Printf("  [%d] wins=%d/%d ema=%.2f lat=%.0fms %s\n",
						i+1, rec.Wins, rec.Trials, rec.EMA, rec.AvgLatMs, rec.Program.Summary())
				}
			}
			gen := protocol.SharedVMGenerator()
			if gen.Loaded {
				fmt.Println("Свежий синтез VMGeneratorNet (stateful_dpi + signature_dpi):")
				var feat [protocol.VMFeatureDim]float32
				feat[protocol.HypStatefulDPI] = 0.70
				feat[protocol.HypSignatureDPI] = 0.20
				feat[9] = 0.90
				feat[13] = 0.50
				feat[15] = 1.0
				for i := 0; i < 3; i++ {
					p, pred := gen.Generate(feat, asn_bypass.DefaultCaps(), 0.85, nil)
					if i > 0 {
						p = protocol.MutateVMProgram(p, asn_bypass.DefaultCaps(), nil)
					}
					if p != nil {
						fmt.Printf("  -> pred=%.2f %s\n", pred, p.Summary())
					}
				}
			}
			return
		}
		if strings.HasPrefix(q, "/journal") {
			lines := protocol.SharedAIJournal().Tail(15)
			if len(lines) == 0 {
				fmt.Println("(дневник пока пуст)")
				return
			}
			for _, ln := range lines {
				fmt.Println(ln)
			}
			return
		}
		if strings.HasPrefix(q, "/say") {
			lang := protocol.LangRU
			parts := strings.Fields(q)
			if len(parts) > 1 {
				lang = protocol.VoiceLang(strings.ToLower(parts[1]))
			}
			entry, err := protocol.GenerateVoiceJournalEntry("", lang, true)
			if err != nil {
				fmt.Printf("ошибка: %v\n", err)
				return
			}
			fmt.Printf("[AI %s] %s\n", strings.ToUpper(string(lang)), entry)
			return
		}
		if strings.HasPrefix(q, "/mimics") {
			fmt.Println("Встроенные профили:")
			for _, m := range []protocol.MimicMode{
				protocol.MimicHLSStreaming, protocol.MimicWebRTC,
				protocol.MimicCloudSync, protocol.MimicAIInteraction,
			} {
				if sp, ok := protocol.BuiltinMimicSpec(m); ok {
					fmt.Printf("  %-15s %s\n", sp.Name, sp.Summary())
				}
			}
			custom := protocol.SharedMimicRegistry().All()
			if len(custom) > 0 {
				fmt.Println("Измеренные / пользовательские профили (mimics.json):")
				for _, sp := range custom {
					fmt.Printf("  %-15s %s\n                  %s\n", sp.Name, sp.Summary(), sp.Description)
				}
			}
			clones := protocol.SharedSNICloneProfiler().All()
			if len(clones) > 0 {
				fmt.Println("Клоны сервисов SNI (sni-clones.json):")
				for _, cl := range clones {
					fmt.Printf("  %-24s alpn=%v grammar=%s mimic=%s source=%s samples=%d med=%dB\n",
						cl.Host, cl.ALPN, cl.Grammar, cl.MimicName, cl.Source, cl.Samples, cl.SizeP50)
				}
			}
			return
		}
		if strings.HasPrefix(q, "/clone ") {
			host := strings.TrimSpace(strings.TrimPrefix(q, "/clone "))
			if host == "" {
				fmt.Println("формат: /clone <домен_sni>")
				return
			}
			fmt.Printf("Снимаю реальный эталон с %s:443...\n", host)
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			prof, err := protocol.SharedSNICloneProfiler().ProbeSync(ctx, host)
			cancel()
			if err != nil {
				fmt.Printf("ошибка зондирования %s: %v\n", host, err)
				return
			}
			if b, err := json.Marshal(map[string]string{"host": host}); err == nil {
				_, _ = (&http.Client{Timeout: 8 * time.Second}).Post(strings.TrimRight(*api, "/")+"/neural/sni/clone", "application/json", bytes.NewReader(b))
			}
			fmt.Printf("Снят клон SNI %s:\n  ALPN=%v (negotiated=%s) | Grammar=%s | TLS=0x%04x\n  Mimic=%s (%d wire записей, med=%dB, gap=%.1fms)\n  %s\n",
				prof.Host, prof.ALPN, prof.NegotiatedALPN, prof.Grammar, prof.TLSVersion,
				prof.MimicName, prof.Samples, prof.SizeP50, prof.GapP50Ms, prof.Spec.Summary())
			return
		}
		if strings.HasPrefix(q, "/fps") {
			cat := fingerprint.CollectedCatalog()
			fmt.Printf("Собранные TLS-отпечатки (%d / %d):\n", len(cat), fingerprint.CollectedCapacity())
			for i, m := range cat {
				if i >= 20 {
					fmt.Printf("  ... и ещё %d\n", len(cat)-20)
					break
				}
				fmt.Printf("  %-36s fam=%-8s len=%4dB pq=%v ech=%v live=%v alpn=%v\n",
					m.JA4, m.Family, m.HelloLen, m.HasPQ, m.HasECH, m.Live, m.ALPN)
			}
			return
		}
		if strings.HasPrefix(q, "/learn-fp ") {
			pcapPath := strings.Trim(strings.TrimSpace(strings.TrimPrefix(q, "/learn-fp ")), "\"'")
			added, total, ja4s, err := fingerprint.CollectFromPcap(pcapPath)
			if err != nil {
				fmt.Printf("ошибка извлечения отпечатков: %v\n", err)
				return
			}
			if b, err := json.Marshal(map[string]string{"path": pcapPath}); err == nil {
				_, _ = (&http.Client{Timeout: 5 * time.Second}).Post(strings.TrimRight(*api, "/")+"/neural/fingerprints/learn", "application/json", bytes.NewReader(b))
			}
			fmt.Printf("Извлечено из %s: ClientHello=%d, новых в пул=%d, всего в пуле=%d, уникальных JA4=%d\n",
				pcapPath, total, added, fingerprint.PoolSize(), len(ja4s))
			for i, j := range ja4s {
				if i >= 10 {
					break
				}
				fmt.Printf("  %s\n", j)
			}
			return
		}
		if strings.HasPrefix(q, "/sig") {
			st := protocol.SharedSignatureGuard().AllStatuses()
			if len(st) == 0 {
				fmt.Println("Сигнатурных аномалий пока не зафиксировано.")
				return
			}
			for _, s := range st {
				fmt.Printf("  %s (sni=%s): risk=%.0f%% div=%.0f%%(%d фреймов) burned_ja4=%d cloned=%v\n",
					s.Context, s.SNI, s.Risk*100, s.Divergence*100, s.DivergenceFrames, len(s.BurnedJA4s), s.ActiveClonedSNI)
			}
			return
		}
		if strings.HasPrefix(q, "/learn-pcap ") {
			parts := strings.Fields(strings.TrimSpace(strings.TrimPrefix(q, "/learn-pcap ")))
			if len(parts) == 0 {
				fmt.Println("формат: /learn-pcap <путь_к_pcapng> [имя_профиля] [sni_фильтр]")
				return
			}
			pcapPath := strings.Trim(parts[0], "\"'")
			profName := ""
			sniFilter := ""
			if len(parts) >= 2 {
				profName = parts[1]
			}
			if len(parts) >= 3 {
				sniFilter = parts[2]
			}
			spec, rep, err := protocol.LearnMimicFromPcap(pcapPath, profName, sniFilter)
			if err != nil {
				fmt.Printf("ошибка анализа pcap: %v\n", err)
				return
			}
			// Sync with running Whisp client if online.
			if b, err := json.Marshal(map[string]string{"path": pcapPath, "name": spec.Name, "sni": sniFilter}); err == nil {
				_, _ = (&http.Client{Timeout: 5 * time.Second}).Post(strings.TrimRight(*api, "/")+"/neural/mimic/learn", "application/json", bytes.NewReader(b))
			}
			fmt.Printf("Снят реальный профиль '%s' из %s:\n", spec.Name, pcapPath)
			fmt.Printf("  Пакетов всего: %d | data-фреймов: %d | потоков: %d\n", rep.TotalPackets, rep.UsedPackets, rep.TLSFlows)
			fmt.Printf("  Размеры (p15/p50/p85): %d / %d / %d B | паузы (p50/p85): %.1f / %.1f ms\n", rep.SizeP15, rep.SizeP50, rep.SizeP85, rep.GapP50Ms, rep.GapP85Ms)
			if len(rep.TopSNIs) > 0 {
				fmt.Printf("  Найденные SNI: %s\n", strings.Join(rep.TopSNIs, ", "))
			}
			fmt.Printf("  Профиль: %s\n", spec.Summary())
			fmt.Printf("  Сохранено в mimics.json. Чтобы применить: смени mimic на %s\n", spec.Name)
			return
		}
		if strings.HasPrefix(q, "/vocab") {
			for _, e := range protocol.SharedLexicon().AllEntries() {
				fmt.Printf("  %-14s %s\n", e.Term, e.Defs["ru"])
			}
			return
		}
		if strings.HasPrefix(q, "/add ") {
			spec := strings.TrimSpace(strings.TrimPrefix(q, "/add "))
			if eq := strings.IndexByte(spec, '='); eq > 0 {
				term := strings.TrimSpace(spec[:eq])
				def := strings.TrimSpace(spec[eq+1:])
				lang := string(protocol.DetectVoiceLang(def))
				_ = protocol.SharedLexicon().AddTerm(protocol.LexiconEntry{
					Term: term,
					Defs: map[string]string{lang: def},
				})
				fmt.Printf("добавлено в словарь (%s): %s\n", lang, term)
				return
			}
			fmt.Println("формат: /add термин=определение")
			return
		}

		printedHeader := false
		onDelta := func(delta string) {
			if !printedHeader {
				fmt.Print("AI> ")
				printedHeader = true
			}
			fmt.Print(delta)
		}

		if rep, ok := streamViaAPI(*api, q, *session, temperature, onDelta); ok {
			if printedHeader {
				fmt.Printf("\n   [%s | live | %s | %dms]\n", rep.Engine, strings.ToUpper(rep.Lang), rep.LatencyMs)
			} else {
				fmt.Printf("AI> %s\n   [%s | live | %s | %dms]\n", rep.Answer, rep.Engine, strings.ToUpper(rep.Lang), rep.LatencyMs)
			}
			return
		}
		rep, err := protocol.AskChatStream(context.Background(), protocol.VoiceChatRequest{
			Question:    q,
			SessionID:   *session,
			Temperature: temperature,
			TopP:        0.90,
		}, onDelta)
		if err != nil {
			fmt.Printf("ошибка: %v\n", err)
			return
		}
		if printedHeader {
			fmt.Printf("\n   [%s | local | %s | %dms]\n", rep.Engine, strings.ToUpper(rep.Lang), rep.LatencyMs)
		} else {
			fmt.Printf("AI> %s\n   [%s | local | %s | %dms]\n", rep.Answer, rep.Engine, strings.ToUpper(rep.Lang), rep.LatencyMs)
		}
	}

	if *once != "" {
		answerQuestion(*once)
		return
	}

	st := protocol.SharedLLMBridge().Status(context.Background())
	engineInfo := "built-in templates (RU/EN/ZH/FA)"
	if st.Available {
		engineInfo = fmt.Sprintf("LLM Bridge %s:%s + fallback templates", st.Provider, st.Model)
	}
	fmt.Printf("Whispera AI Chat [%s]\n", engineInfo)
	fmt.Println("Команды: /llm [url model key|off], /clone <sni>, /fps, /learn-fp <pcap>, /sig, /learn-pcap <file> [name] [sni], /mimics, /temp 0.65, /clear, /say [ru|en|zh|fa], /journal, /vocab, /add термин=определение, exit")

	sc := bufio.NewScanner(os.Stdin)
	for {
		fmt.Print("\nYou> ")
		if !sc.Scan() {
			break
		}
		line := strings.TrimSpace(sc.Text())
		if line == "exit" || line == "quit" {
			break
		}
		answerQuestion(line)
	}
}
