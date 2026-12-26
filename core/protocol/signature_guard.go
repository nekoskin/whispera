package protocol

import (
	"encoding/json"
	"math"
	"sort"
	"strings"
	"sync"
	"time"
)

// SignatureStatus summarizes real signature-detection pressure for a (context, sni) pair.
type SignatureStatus struct {
	Context          string   `json:"context"`
	SNI              string   `json:"sni"`
	Risk             float64  `json:"risk"`              // 0..1 combined real risk
	Divergence       float64  `json:"divergence"`        // 0..1 frame-length distance to SNI clone
	DivergenceFrames int      `json:"divergence_frames"` // real outgoing frames measured
	BurnedJA4s       []string `json:"burned_ja4s,omitempty"`
	BurnedTuples     int      `json:"burned_tuples"`
	ActiveClonedSNI  bool     `json:"active_cloned_sni"`
}

type sigTupleStat struct {
	Context        string `json:"ctx"`
	SNI            string `json:"sni"`
	JA4            string `json:"ja4"`
	Grammar        string `json:"grammar"`
	Mimic          string `json:"mimic"`
	Alive          int    `json:"alive"`
	Fails          int    `json:"fails"`
	ConsecFails    int    `json:"consec_fails"`
	PostHelloKills int    `json:"post_hello_kills"`
	BurnedUntil    int64  `json:"burned_until,omitempty"`
	UpdatedAt      int64  `json:"updated_at"`
}

type frameRing struct {
	sizes []int
	head  int
	count int
}

func (r *frameRing) push(sz int, capSize int) {
	if len(r.sizes) < capSize {
		r.sizes = append(r.sizes, sz)
		r.count = len(r.sizes)
	} else {
		r.sizes[r.head] = sz
		r.head = (r.head + 1) % capSize
		r.count = capSize
	}
}

func (r *frameRing) snapshot() []int {
	if r.count == 0 {
		return nil
	}
	out := make([]int, r.count)
	copy(out, r.sizes[:r.count])
	return out
}

type sigGuardDisk struct {
	Version int                      `json:"v"`
	Updated int64                    `json:"updated"`
	Tuples  map[string]*sigTupleStat `json:"tuples"`
}

// SignatureGuard detects DPI signature pressure (burned JA4/grammar/mimic tuples
// and real statistical divergence between outgoing tunnel frame lengths and the
// cloned SNI service's empirical frame distribution).
type SignatureGuard struct {
	mu         sync.Mutex
	path       string
	tuples     map[string]*sigTupleStat
	sniFrames  map[string]*frameRing
	dirty      bool
	lastSave   time.Time
	now        func() time.Time
}

var (
	sharedSigGuardOnce sync.Once
	sharedSigGuardInst *SignatureGuard
)

func SharedSignatureGuard() *SignatureGuard {
	sharedSigGuardOnce.Do(func() {
		sharedSigGuardInst = NewSignatureGuard("")
	})
	return sharedSigGuardInst
}

func NewSignatureGuard(path string) *SignatureGuard {
	g := &SignatureGuard{
		path:      path,
		tuples:    map[string]*sigTupleStat{},
		sniFrames: map[string]*frameRing{},
		now:       time.Now,
	}
	if path != "" {
		_ = g.Load(path)
	}
	return g
}

func (g *SignatureGuard) SetPath(path string) {
	g.mu.Lock()
	g.path = path
	g.mu.Unlock()
	if path != "" {
		_ = g.Load(path)
	}
}

func (g *SignatureGuard) Load(path string) error {
	var disk sigGuardDisk
	if err := ReadJSONWithBackup(path, &disk); err != nil {
		return err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if disk.Tuples != nil {
		g.tuples = disk.Tuples
	}
	return nil
}

func (g *SignatureGuard) Save() error {
	return g.saveWithMinInterval(0)
}

func (g *SignatureGuard) SaveDebounced(minInterval time.Duration) error {
	return g.saveWithMinInterval(minInterval)
}

func (g *SignatureGuard) saveWithMinInterval(minInterval time.Duration) error {
	g.mu.Lock()
	path := g.path
	if path == "" {
		g.mu.Unlock()
		return nil
	}
	if minInterval > 0 && (!g.dirty || (!g.lastSave.IsZero() && time.Since(g.lastSave) < minInterval)) {
		g.mu.Unlock()
		return nil
	}
	disk := sigGuardDisk{
		Version: 1,
		Updated: g.now().Unix(),
		Tuples:  g.tuples,
	}
	data, err := json.MarshalIndent(disk, "", "  ")
	g.dirty = false
	g.lastSave = time.Now()
	g.mu.Unlock()
	if err != nil {
		return err
	}
	return AtomicWriteFile(path, data, 0o600)
}

func sigTupleKey(ctx, sni, ja4, grammar, mimic string) string {
	return ctx + "|" + normalizeDomain(sni) + "|" + ja4 + "|" + grammar + "|" + mimic
}

// Observe records the real wire result of a dial using (ctx, sni, ja4, grammar, mimic).
// Repeated failures or post-ServerHello / mid-stream signature kills place that
// tuple's JA4 into exponential cooldown so the engine rotates to a fresh fingerprint.
func (g *SignatureGuard) Observe(ctx, sni, ja4, grammar, mimic string, alive bool, symptom Symptom, wire WireVerdict) {
	sni = normalizeDomain(sni)
	if ctx == "" {
		ctx = defaultGeneNet
	}
	if grammar == "" {
		grammar = "tls_classic"
	}
	if mimic == "" {
		mimic = "off"
	}
	key := sigTupleKey(ctx, sni, ja4, grammar, mimic)
	now := g.now()

	g.mu.Lock()
	st, ok := g.tuples[key]
	if !ok {
		st = &sigTupleStat{
			Context: ctx,
			SNI:     sni,
			JA4:     ja4,
			Grammar: grammar,
			Mimic:   mimic,
		}
		g.tuples[key] = st
	}
	st.UpdatedAt = now.Unix()
	if alive {
		st.Alive++
		st.ConsecFails = 0
		st.BurnedUntil = 0
	} else {
		st.Fails++
		st.ConsecFails++
		// Post-handshake kill or active RST/rejection on this specific signature tuple.
		sigKill := wire == WireForgedReset || wire == WireCutOff ||
			symptom == SymptomHelloReset || symptom == SymptomHelloRejected ||
			symptom == SymptomLiveReset || symptom == SymptomStallVolume
		if sigKill {
			st.PostHelloKills++
		}
		if st.ConsecFails >= 2 || (sigKill && st.ConsecFails >= 1 && st.PostHelloKills >= 2) {
			cooldown := 2 * time.Minute
			if st.ConsecFails == 3 {
				cooldown = 6 * time.Minute
			} else if st.ConsecFails >= 4 {
				cooldown = 15 * time.Minute
			}
			st.BurnedUntil = now.Add(cooldown).Unix()
		}
	}
	// Cap stored tuples to 256 (evict oldest).
	if len(g.tuples) > 256 {
		var oldestK string
		var oldestAt int64 = 1<<62 - 1
		for k, v := range g.tuples {
			if v.UpdatedAt < oldestAt {
				oldestAt = v.UpdatedAt
				oldestK = k
			}
		}
		if oldestK != "" && oldestK != key {
			delete(g.tuples, oldestK)
		}
	}
	g.dirty = true
	g.mu.Unlock()
	_ = g.SaveDebounced(10 * time.Second)
}

// ObserveTunnelFrame records the actual wire byte length of an outgoing
// FramedConn data frame for sni so DistributionDivergence measures real traffic.
func (g *SignatureGuard) ObserveTunnelFrame(sni string, wireBytes int) {
	sni = normalizeDomain(sni)
	if sni == "" || wireBytes <= 0 {
		return
	}
	g.mu.Lock()
	r, ok := g.sniFrames[sni]
	if !ok {
		if len(g.sniFrames) >= 32 {
			g.mu.Unlock()
			return
		}
		r = &frameRing{sizes: make([]int, 0, 128)}
		g.sniFrames[sni] = r
	}
	r.push(wireBytes, 128)
	g.mu.Unlock()
}

// DistributionDivergence computes the real empirical divergence (0..1) between
// our outgoing tunnel frame lengths on sni and the cloned SNI service's measured
// distribution. Returns (0, n) when fewer than 16 frames or no SNI clone exist.
func (g *SignatureGuard) DistributionDivergence(sni string) (float64, int) {
	sni = normalizeDomain(sni)
	if sni == "" {
		return 0, 0
	}
	g.mu.Lock()
	r := g.sniFrames[sni]
	var sizes []int
	if r != nil {
		sizes = r.snapshot()
	}
	g.mu.Unlock()

	if len(sizes) < 16 {
		return 0, len(sizes)
	}
	prof, ok := SharedSNICloneProfiler().Get(sni)
	if !ok || prof == nil || (prof.Spec.Phase0Max <= 0 && prof.Spec.Phase1Max <= 0) {
		return 0, len(sizes)
	}

	sort.Ints(sizes)
	outMed := float64(sizes[len(sizes)/2])
	refMed := float64(prof.SizeP50)
	if refMed <= 0 {
		refMed = float64(prof.Spec.Phase0Max+prof.Spec.Phase1Min) / 2.0
	}
	if refMed < 128 {
		refMed = 128
	}

	// 1. Relative median error (capped at 1.0).
	medErr := math.Min(1.0, math.Abs(outMed-refMed)/math.Max(refMed, 256.0))

	// 2. Fraction of outgoing frames outside the SNI clone's empirical size envelope.
	envLo := int(float64(min(prof.Spec.Phase0Min, prof.Spec.Phase1Min)) * 0.70)
	envHi := int(float64(max(prof.Spec.Phase0Max, prof.Spec.Phase1Max)) * 1.30)
	if envHi < envLo+256 {
		envHi = envLo + 256
	}
	outside := 0
	var mean float64
	for _, sz := range sizes {
		mean += float64(sz)
		if sz < envLo || sz > envHi {
			outside++
		}
	}
	mean /= float64(len(sizes))
	outFrac := float64(outside) / float64(len(sizes))

	// 3. Static-length signature penalty: if all outgoing frames have almost
	// identical length (CV < 0.08), statistical DPI easily flags fixed-frame VPNs.
	var variance float64
	for _, sz := range sizes {
		d := float64(sz) - mean
		variance += d * d
	}
	cv := 0.0
	if mean > 1 {
		cv = math.Sqrt(variance/float64(len(sizes))) / mean
	}
	staticPen := 0.0
	if cv < 0.08 {
		staticPen = (0.08 - cv) / 0.08 * 0.40
	}

	div := 0.45*medErr + 0.40*outFrac + staticPen
	if div > 1.0 {
		div = 1.0
	}
	if div < 0 {
		div = 0
	}
	return div, len(sizes)
}

// BurnedJA4Set returns every JA4 fingerprint currently in cooldown for (ctx, sni).
func (g *SignatureGuard) BurnedJA4Set(ctx, sni string) map[string]bool {
	sni = normalizeDomain(sni)
	nowUnix := g.now().Unix()
	out := map[string]bool{}
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, st := range g.tuples {
		if st.BurnedUntil <= nowUnix || st.JA4 == "" {
			continue
		}
		if (ctx != "" && st.Context == ctx) || (sni != "" && st.SNI == sni) {
			out[st.JA4] = true
		}
	}
	return out
}

// IsTupleBurned reports whether a specific (ctx, sni, ja4, grammar, mimic)
// signature is currently in cooldown.
func (g *SignatureGuard) IsTupleBurned(ctx, sni, ja4, grammar, mimic string) bool {
	key := sigTupleKey(ctx, sni, ja4, grammar, mimic)
	nowUnix := g.now().Unix()
	g.mu.Lock()
	defer g.mu.Unlock()
	st, ok := g.tuples[key]
	return ok && st.BurnedUntil > nowUnix
}

// Status computes the honest SignatureStatus for (ctx, sni).
func (g *SignatureGuard) Status(ctx, sni string) SignatureStatus {
	sni = normalizeDomain(sni)
	if sni == "" && ctx != "" {
		sni = normalizeDomain(strings.SplitN(ctx, "|", 2)[0])
	}
	nowUnix := g.now().Unix()

	burnedJA4Map := map[string]bool{}
	burnedTuples := 0
	totalKills := 0
	totalAlive := 0

	g.mu.Lock()
	for _, st := range g.tuples {
		if (ctx != "" && st.Context != ctx) && (sni == "" || st.SNI != sni) {
			continue
		}
		totalAlive += st.Alive
		totalKills += st.PostHelloKills
		if st.BurnedUntil > nowUnix {
			burnedTuples++
			if st.JA4 != "" {
				burnedJA4Map[st.JA4] = true
			}
		}
	}
	g.mu.Unlock()

	var burnedJA4s []string
	for j := range burnedJA4Map {
		burnedJA4s = append(burnedJA4s, j)
	}
	sort.Strings(burnedJA4s)

	div, divFrames := g.DistributionDivergence(sni)
	_, hasClone := SharedSNICloneProfiler().Get(sni)

	// Combine real burned-tuple pressure + post-hello kill rate + frame divergence.
	burnScore := math.Min(0.75, 0.30*float64(burnedTuples))
	killRate := 0.0
	if totalKills+totalAlive >= 3 {
		killRate = float64(totalKills) / float64(totalKills+totalAlive)
	}
	risk := math.Min(1.0, burnScore+0.35*killRate+0.30*div)

	return SignatureStatus{
		Context:          ctx,
		SNI:              sni,
		Risk:             risk,
		Divergence:       div,
		DivergenceFrames: divFrames,
		BurnedJA4s:       burnedJA4s,
		BurnedTuples:     burnedTuples,
		ActiveClonedSNI:  hasClone,
	}
}

// AllStatuses returns SignatureStatus for every observed context/SNI.
func (g *SignatureGuard) AllStatuses() []SignatureStatus {
	type pair struct{ ctx, sni string }
	seen := map[pair]bool{}
	g.mu.Lock()
	for _, st := range g.tuples {
		seen[pair{st.Context, st.SNI}] = true
	}
	for sni := range g.sniFrames {
		seen[pair{"", sni}] = true
	}
	g.mu.Unlock()

	out := make([]SignatureStatus, 0, len(seen))
	for p := range seen {
		out = append(out, g.Status(p.ctx, p.sni))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Context != out[j].Context {
			return out[i].Context < out[j].Context
		}
		return out[i].SNI < out[j].SNI
	})
	return out
}

// ResetAll clears all burned signature cooldowns and frame divergence history.
func (g *SignatureGuard) ResetAll() {
	g.mu.Lock()
	g.tuples = map[string]*sigTupleStat{}
	g.sniFrames = map[string]*frameRing{}
	g.dirty = false
	g.mu.Unlock()
}
