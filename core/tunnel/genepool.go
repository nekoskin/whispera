package tunnel

import (
	"context"
	stdlog "log"
	mrand "math/rand"
	"net"
	"os"
	"sync"
	"time"

	"github.com/nekoskin/whispera/core/asn_bypass"
	"github.com/nekoskin/whispera/core/protocol"
	"github.com/nekoskin/whispera/core/protocol/fingerprint"
	utls "github.com/refraction-networking/utls"
)

const (
	autoEvolveFailTrigger = 3
	winnerRollbackFails   = 2
	tier1MaxProbes        = 2
	antiBurnMaxProbes     = 5
	antiBurnCooldown      = 20 * time.Second
)

var (
	forcedGeneOnce sync.Once
	forcedGeneVal  protocol.Gene
	forcedGeneSet  bool
)

type evolveTracker struct {
	mu           sync.Mutex
	consecFails  map[string]int
	winnerFails  map[string]int
	tier1Steps   map[string]int
	exploreFails map[string]int
	lastProbeAt  map[string]time.Time
	coolUntil    map[string]time.Time
	active       map[string]bool
	lastWinner   map[string]string
	now          func() time.Time
}

var sharedEvolve = newEvolveTracker()

func newEvolveTracker() *evolveTracker {
	return &evolveTracker{
		consecFails:  map[string]int{},
		winnerFails:  map[string]int{},
		tier1Steps:   map[string]int{},
		exploreFails: map[string]int{},
		lastProbeAt:  map[string]time.Time{},
		coolUntil:    map[string]time.Time{},
		active:       map[string]bool{},
		lastWinner:   map[string]string{},
		now:          time.Now,
	}
}

func (t *evolveTracker) clock() time.Time {
	if t.now != nil {
		return t.now()
	}
	return time.Now()
}

// nextTier1 returns an RFC-valid soft-evasion gene (TCP split at SNI, then 2 TLS records)
// before escalating to heavier BypassVM/Geneva probes.
func (t *evolveTracker) nextTier1(netKey string, presets int) (protocol.Gene, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	step := t.tier1Steps[netKey]
	if step >= tier1MaxProbes {
		return protocol.Gene{}, false
	}
	t.tier1Steps[netKey] = step + 1
	ident := 0
	if presets > 0 {
		ident = ident % presets
	}
	if step == 0 {
		return protocol.Gene{
			Ident:     ident,
			SplitMode: asn_bypass.SplitModeTCP,
			Records:   2,
			DropPQ:    true,
		}, true
	}
	return protocol.Gene{
		Ident:     ident,
		SplitMode: asn_bypass.SplitModeRecord,
		Records:   2,
		DropPQ:    true,
	}, true
}

// admitExplore enforces the Anti-Burn Budget: caps consecutive failed exploratory
// BypassVM probes at antiBurnMaxProbes (5) with a 20s cooldown and returns any
// pacing delay (500ms -> 1s -> 2s) needed before sending the next probe.
func (t *evolveTracker) admitExplore(netKey string) (allowed bool, pace time.Duration) {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.clock()
	if until, ok := t.coolUntil[netKey]; ok {
		if now.Before(until) {
			return false, 0
		}
		delete(t.coolUntil, netKey)
		t.exploreFails[netKey] = 0
	}
	fails := t.exploreFails[netKey]
	if fails > 0 {
		want := 500 * time.Millisecond
		for i := 1; i < fails && want < 2*time.Second; i++ {
			want *= 2
		}
		if want > 2*time.Second {
			want = 2 * time.Second
		}
		if last := t.lastProbeAt[netKey]; !last.IsZero() {
			if rem := last.Add(want).Sub(now); rem > 0 {
				pace = rem
			}
		}
	}
	t.lastProbeAt[netKey] = now.Add(pace)
	return true, pace
}

func (t *evolveTracker) noteExploreOutcome(netKey string, alive bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if alive {
		t.exploreFails[netKey] = 0
		t.tier1Steps[netKey] = 0
		delete(t.coolUntil, netKey)
		return
	}
	t.exploreFails[netKey]++
	if t.exploreFails[netKey] >= antiBurnMaxProbes {
		t.coolUntil[netKey] = t.clock().Add(antiBurnCooldown)
		stdlog.Printf("[EVOLVE] anti-burn budget reached (%d probes) for %s -> pausing %s",
			antiBurnMaxProbes, netKey, antiBurnCooldown)
	}
}

func (t *evolveTracker) noteStandard(netKey string, ok bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if ok {
		t.consecFails[netKey] = 0
		t.active[netKey] = false
		return
	}
	t.consecFails[netKey]++
}

func (t *evolveTracker) shouldEngage(netKey string, stalled bool, anyAlive bool, diag protocol.CensorClass, diagConf float64) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.active[netKey] {
		return true
	}
	fastDiag := diagConf >= 0.75 && t.consecFails[netKey] >= 1 &&
		(diag == protocol.CensorStatelessSNI || diag == protocol.CensorFragDetect || diag == protocol.CensorFingerprint)
	if !anyAlive && (stalled || t.consecFails[netKey] >= autoEvolveFailTrigger || fastDiag) {
		t.active[netKey] = true
		stdlog.Printf("[EVOLVE] activated for %s (fails=%d stalled=%v diag=%s:%.2f)", netKey, t.consecFails[netKey], stalled, diag, diagConf)
		return true
	}
	return false
}

func (t *evolveTracker) noteWinner(netKey string, g protocol.Gene, lat time.Duration) {
	s := g.String()
	t.mu.Lock()
	prev := t.lastWinner[netKey]
	if prev != s {
		t.lastWinner[netKey] = s
	}
	t.mu.Unlock()
	if prev != s {
		stdlog.Printf("[EVOLVE] winner %s for %s (%dms)", s, netKey, lat.Milliseconds())
	}
}

func (t *evolveTracker) noteWinnerOutcome(netKey string, alive bool) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if alive {
		t.winnerFails[netKey] = 0
		return false
	}
	t.winnerFails[netKey]++
	if t.winnerFails[netKey] >= winnerRollbackFails {
		t.winnerFails[netKey] = 0
		t.consecFails[netKey] = 0
		t.active[netKey] = false
		delete(t.lastWinner, netKey)
		return true
	}
	return false
}

func (t *evolveTracker) resetNet(netKey string) {
	t.mu.Lock()
	delete(t.consecFails, netKey)
	delete(t.winnerFails, netKey)
	delete(t.tier1Steps, netKey)
	delete(t.exploreFails, netKey)
	delete(t.lastProbeAt, netKey)
	delete(t.coolUntil, netKey)
	delete(t.active, netKey)
	delete(t.lastWinner, netKey)
	t.mu.Unlock()
}

func ResetAutoEvolve() {
	sharedEvolve.mu.Lock()
	sharedEvolve.consecFails = map[string]int{}
	sharedEvolve.winnerFails = map[string]int{}
	sharedEvolve.tier1Steps = map[string]int{}
	sharedEvolve.exploreFails = map[string]int{}
	sharedEvolve.lastProbeAt = map[string]time.Time{}
	sharedEvolve.coolUntil = map[string]time.Time{}
	sharedEvolve.active = map[string]bool{}
	sharedEvolve.lastWinner = map[string]string{}
	sharedEvolve.mu.Unlock()
}

func genePool() *protocol.GenePool {
	return protocol.SharedGenePool(fingerprint.PresetCount())
}

func forcedGene() (protocol.Gene, bool) {
	forcedGeneOnce.Do(func() {
		if g, ok := protocol.ParseGene(os.Getenv("WHISPERA_GENE")); ok {
			forcedGeneVal, forcedGeneSet = g, true
		}
	})
	return forcedGeneVal, forcedGeneSet
}

func autoEvolveEnabled(disabled bool) bool {
	if disabled || os.Getenv("WHISPERA_AUTO_EVOLVE") == "0" {
		return false
	}
	return true
}

func applyIdent(c *protocol.ClientConfig, ident int) {
	c.HelloID = fingerprint.PresetAt(ident)
	c.HelloRaw = nil
}

func applyBypassPlan(netKey string, strategy *protocol.HandshakeStrategy, c *protocol.ClientConfig, d tcpBypassDialer, presets int, fragmented bool, autoEvolve bool, forUDP bool, postStreamNeeded bool) (protocol.Gene, *protocol.BypassRecipe, bool) {
	if c != nil && c.ServerName != "" {
		// Always warm up the carbon-copy SNI service clone asynchronously (zero dial latency).
		protocol.SharedSNICloneProfiler().EnsureAsync(c.ServerName)
	}
	if d == nil {
		return protocol.Gene{}, nil, false
	}
	if g, forced := forcedGene(); forced {
		applyGeneToConfig(c, d, g)
		return g, nil, true
	}
	pool := genePool()
	thinker := protocol.SharedThinker()
	explicit := protocol.GenePoolEnabled()
	engaged := explicit
	var diag protocol.CensorClass
	var diagConf float64
	if strategy != nil {
		diag, diagConf = strategy.JointDiagnosis(netKey)
	}
	_, hasCachedCfg := thinker.ConfigStore().Active(netKey)
	_, hasPoolWin := pool.HasWinner(netKey)
	hasProvenWinner := hasCachedCfg || hasPoolWin
	if !engaged && autoEvolve {
		if hasProvenWinner {
			engaged = true
		} else if c != nil && protocol.SharedSignatureGuard().Status(netKey, c.ServerName).Risk >= 0.45 {
			engaged = true
		} else {
			stalled := false
			anyAlive := false
			if strategy != nil {
				stalled, _ = strategy.JointSearchStalled(netKey)
				anyAlive = strategy.JointAnyAlive(netKey, presets, fragmented)
			}
			engaged = sharedEvolve.shouldEngage(netKey, stalled, anyAlive, diag, diagConf)
		}
	}
	if !engaged {
		// Even on standard clean dials, match the cloned SNI's real ALPN if measured.
		if c != nil && c.ServerName != "" && len(c.ALPN) == 0 {
			if prof, ok := protocol.SharedSNICloneProfiler().Get(c.ServerName); ok && prof != nil && len(prof.ALPN) > 0 {
				c.ALPN = append([]string(nil), prof.ALPN...)
			}
		}
		return protocol.Gene{}, nil, false
	}
	// 3-tier escalation + Anti-Burn Budget when exploring without a proven winner:
	// Tier 1 tries RFC-valid soft splits (TCP mid-SNI, then 2 TLS records) before
	// escalating to heavier BypassVM/Geneva probes; Tier 2 is paced and capped.
	if !hasProvenWinner && !explicit {
		allowed, pace := sharedEvolve.admitExplore(netKey)
		if !allowed {
			return protocol.Gene{}, nil, false
		}
		if pace > 0 {
			time.Sleep(pace)
		}
		if g, ok := sharedEvolve.nextTier1(netKey, presets); ok {
			applyGeneToConfig(c, d, g)
			return g, nil, true
		}
	}
	if strategy != nil {
		ev := strategy.JointThinkEvidence(netKey, presets, forUDP, sharedWire.hasInjector())
		recipe, trace := thinker.Think(ev)
		if trace.Mode != "exploit" || trace.Step <= 3 {
			stdlog.Printf("[THINK] ctx=%s step=%d mode=%s hyp=%s(%.0f%%) eval=%d recipe=%s E=%.2f IG=%.3f",
				netKey, trace.Step, trace.Mode, trace.TopHypothesis, trace.TopProb*100,
				trace.CandidatesEvaluated, trace.ChosenSummary, trace.ExpectedSurvival, trace.ExpectedInfoGain)
		}
		applyRecipeToConfig(netKey, c, d, recipe, ev.SigAction, !forUDP && postStreamNeeded)
		return recipe.ToGene(), &recipe, true
	}
	guide := protocol.GeneGuide{
		Diag:     diag,
		DiagConf: diagConf,
	}
	g := pool.SelectWithGuide(netKey, guide)
	applyGeneToConfig(c, d, g)
	return g, nil, true
}

func applyGene(netKey string, strategy *protocol.HandshakeStrategy, c *protocol.ClientConfig, d tcpBypassDialer, presets int, fragmented bool, autoEvolve bool) (protocol.Gene, bool) {
	g, _, used := applyBypassPlan(netKey, strategy, c, d, presets, fragmented, autoEvolve, false, false)
	return g, used
}

func applyRecipeToConfig(netKey string, c *protocol.ClientConfig, d tcpBypassDialer, r protocol.BypassRecipe, sigAdv protocol.SigActionAdvice, postStreamNeeded bool) {
	applyIdent(c, r.Hello.Ident)
	// Anti-Signature JA4 rotation: rotate to a fresh non-burned browser ClientHello
	// from the 128-entry live pool whenever the preset JA4 is burned OR proactively
	// according to the 680k neural sigHead's ja4_rotate probability.
	burnedJA4 := protocol.SharedSignatureGuard().BurnedJA4Set(netKey, c.ServerName)
	presetJA4 := fingerprint.PresetJA4(r.Hello.Ident)
	rotProb := r.Post.JA4RotateProb
	if sigAdv.JA4RotateProb > rotProb {
		rotProb = sigAdv.JA4RotateProb
	}
	proactiveRotate := len(burnedJA4) > 0 &&  rotProb >= 0.45 && mrand.Float64() < rotProb
	if (presetJA4 != "" && burnedJA4[presetJA4]) || (r.Hypothesis == "signature_dpi" && len(burnedJA4) > 0) || proactiveRotate {
		if freshRaw, _, ok := fingerprint.PickFreshExcluding(burnedJA4, ""); ok {
			c.HelloID = utls.HelloCustom
			c.HelloRaw = freshRaw
		}
	}

	c.DropPQ = r.Hello.DropPQ
	if r.Hello.DropECH {
		c.DropECH = true
	}
	c.PadToMSS = r.Hello.PadToMSS
	c.PadTarget = r.Hello.PadTarget
	padJit := r.Hello.PadJitter
	if sigAdv.PadJitterBytes > padJit {
		padJit = sigAdv.PadJitterBytes
	}
	if padJit <= 0 && r.Hypothesis == "signature_dpi" {
		padJit = 64
	}
	if padJit > 0 && c.PadTarget > 0 {
		// Per-dial ClientHello length jitter (±padJit bytes) defeats static length signatures.
		c.PadTarget += mrand.Intn(2*padJit+1) - padJit
		if c.PadTarget < 512 {
			c.PadTarget = 512
		}
	}
	c.Scramble = r.Hello.Scramble

	// Polymorphic opening-flight masking (breaks TLS-in-TLS & first-packet signatures).
	if postStreamNeeded {
		openSplit := max(r.Post.OpeningSplit, sigAdv.OpeningSplit)
		openJit := max(r.Post.OpeningJitter, sigAdv.OpeningJitter)
		if openSplit > 1 || openJit > 0 {
			c.OpeningSplit = openSplit
			c.OpeningJitter = openJit
		}
	}

	// Carbon-copy SNI service cloning: align ALPN with the real measured profile
	// of c.ServerName; apply post-handshake Grammar/Mimic/Shape/Filler only when
	// live post-handshake kills are actually confirmed on this network.
	cloneProf, hasClone := protocol.SharedSNICloneProfiler().Get(c.ServerName)
	if len(r.Hello.ALPN) > 0 {
		c.ALPN = append([]string(nil), r.Hello.ALPN...)
	} else if hasClone && cloneProf != nil && len(cloneProf.ALPN) > 0 {
		c.ALPN = append([]string(nil), cloneProf.ALPN...)
	}
	if sharedWire.hasInjector() {
		if r.Hello.PhantomTTL > 0 && r.Hello.PhantomTTL <= 32 {
			sharedWire.setPhantom(uint8(r.Hello.PhantomTTL), false)
		} else {
			sharedWire.setPhantom(0, false)
		}
	}
	if postStreamNeeded {
		if r.Post.Mimic == "sni_clone" {
			if hasClone && cloneProf != nil {
				if cloneProf.MimicName != "" {
					r.Post.Mimic = cloneProf.MimicName
				} else {
					r.Post.Mimic = "off"
				}
				if r.Post.Grammar == "" || r.Post.Grammar == "tls_classic" {
					r.Post.Grammar = cloneProf.Grammar
				}
			} else {
				r.Post.Mimic = "off"
			}
		} else if hasClone && cloneProf != nil && (r.Hypothesis == "signature_dpi" || sigAdv.SNIMimicBlend >= 0.65) && (r.Post.Mimic == "" || r.Post.Mimic == "off") {
			if cloneProf.MimicName != "" {
				r.Post.Mimic = cloneProf.MimicName
			}
			if r.Post.Grammar == "" || r.Post.Grammar == "tls_classic" {
				r.Post.Grammar = cloneProf.Grammar
			}
		}
		fillerMs := r.Post.FillerIdleMs
		if fillerMs == 0 && sigAdv.DecoyIdleMs > 0 {
			fillerMs = sigAdv.DecoyIdleMs
		}
		if r.Post.Grammar != "" || r.Post.Mimic != "" || r.Post.CustomMimic != nil || r.Post.PadRecords > 0 || r.Post.ChunkMin > 0 || fillerMs > 0 {
			if c.Levers == nil {
				c.Levers = &protocol.ConnLevers{}
			}
			if g, ok := protocol.ParseWireGrammar(r.Post.Grammar); ok && g != protocol.GrammarTLSClassic {
				c.Levers.Camo.Grammar = g
			}
			if r.Post.Mimic != "" || r.Post.CustomMimic != nil {
				mm, custom := protocol.ResolveMimic(r.Post.Mimic, r.Post.CustomMimic)
				if mm != protocol.MimicOff {
					c.Levers.Camo.Mimic = mm
					c.Levers.Camo.CustomMimic = custom
				}
			}
			if r.Post.PadRecords > 0 && r.Post.PadMax >= r.Post.PadMin && r.Post.PadMin > 0 {
				_ = protocol.Shape.Set(r.Post.PadRecords, r.Post.PadMin, r.Post.PadMax)
				c.Levers.Shaped = true
			} else if r.Post.PadRecords > 0 {
				c.Levers.Shaped = true
			}
			if r.Post.ChunkMax >= r.Post.ChunkMin && r.Post.ChunkMin > 0 {
				_ = protocol.Shape.SetChunk(r.Post.ChunkMin, r.Post.ChunkMax)
				c.Levers.Shaped = true
			}
			if fillerMs > 0 {
				_ = protocol.Shape.SetFiller(fillerMs, max(250, fillerMs), 64, 256)
			}
			if r.Post.OpeningFillMs > 0 {
				_ = protocol.Shape.SetOpening(r.Post.OpeningFillMs, max(25, r.Post.OpeningFillMs/4))
			}
		}
	}
	shape := r.HelloShape()
	if sigAdv.SplitJitterBytes > shape.SplitJitterBytes {
		shape.SplitJitterBytes = sigAdv.SplitJitterBytes
	}
	if sigAdv.PauseJitterMs > shape.PauseJitterMs {
		shape.PauseJitterMs = sigAdv.PauseJitterMs
	}
	gene := r.ToGene()
	c.TCPDialer = func(ctx context.Context, network, addr string) (net.Conn, error) {
		writeGene(gene)
		return d.DialTCPWithHelloShape(ctx, network, addr, shape)
	}
}

func applyGeneToConfig(c *protocol.ClientConfig, d tcpBypassDialer, g protocol.Gene) {
	applyIdent(c, g.Ident)
	c.DropPQ = g.DropPQ
	if g.DropECH {
		c.DropECH = true
	}
	c.PadToMSS = g.PadToMSS
	c.Scramble = g.Scramble
	if sharedWire.hasInjector() {
		if g.PhantomTTL > 0 && g.PhantomTTL <= 32 {
			sharedWire.setPhantom(uint8(g.PhantomTTL), false)
		} else {
			sharedWire.setPhantom(0, false)
		}
	}
	c.TCPDialer = func(ctx context.Context, network, addr string) (net.Conn, error) {
		writeGene(g)
		return d.DialTCPWithHelloShape(ctx, network, addr, asn_bypass.HelloShape{
			SplitMode: g.SplitMode,
			SplitPos:  g.SplitPos,
			Records:   g.Records,
			PauseMs:   g.PauseMs,
		})
	}
}

func writeGene(g protocol.Gene) {
	path := os.Getenv("WHISPERA_GENE_FILE")
	if path == "" {
		return
	}
	_ = protocol.AtomicWriteFile(path, []byte(g.String()), 0o644)
}

func observeBypassPlan(netKey string, strategy *protocol.HandshakeStrategy, presets int, g protocol.Gene, recipe *protocol.BypassRecipe, alive bool, latency time.Duration, symptom protocol.Symptom, wire protocol.WireVerdict, measure protocol.DialMeasure, overIPv6 bool) {
	if !alive && symptom == protocol.SymptomTCPSilent {
		return
	}
	observeGene(netKey, strategy, presets, g, alive, latency, symptom, wire)
	if recipe != nil {
		protocol.SharedThinker().Observe(netKey, protocol.ThinkOutcome{
			Recipe:     *recipe,
			Alive:      alive,
			Latency:    latency,
			Symptom:    symptom,
			Wire:       wire,
			Packets:    measure.Packets,
			GoodputBps: measure.GoodputBps,
			Passport:   protocol.PassportFromMeasure(overIPv6, measure),
		})
	}
	sharedEvolve.noteExploreOutcome(netKey, alive)
	if sharedEvolve.noteWinnerOutcome(netKey, alive) {
		protocol.SharedThinker().ConfigStore().Evict(netKey)
		stdlog.Printf("[EVOLVE] winner failed %dx for %s -> rolling back to clean standard profile", winnerRollbackFails, netKey)
	}
}

func observeGene(netKey string, strategy *protocol.HandshakeStrategy, presets int, g protocol.Gene, alive bool, latency time.Duration, symptom protocol.Symptom, wire protocol.WireVerdict) {
	if _, forced := forcedGene(); forced {
		return
	}
	live := 0
	if alive {
		live = 1
	}
	stdlog.Printf("[INFO] gene_trace %d,%s,%d", time.Now().UnixMilli(), g, live)
	pool := genePool()
	pool.ObserveWithSymptom(netKey, g, alive, latency, symptom, wire)
	if strategy != nil {
		strategy.NoteJointGeneOutcome(netKey, g, presets, alive)
	}
	if alive {
		if win, ok := pool.HasWinner(netKey); ok {
			sharedEvolve.noteWinner(netKey, win, latency)
		}
	}
}

func hasEvolvedWinner(netKey string, autoEvolve bool) bool {
	if !autoEvolve && !protocol.GenePoolEnabled() {
		return false
	}
	if _, ok := protocol.SharedThinker().ConfigStore().Active(netKey); ok {
		return true
	}
	_, ok := genePool().HasWinner(netKey)
	return ok
}
