package protocol

import (
	"encoding/json"
	"fmt"
	"math"
	mrand "math/rand"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/nekoskin/whispera/core/asn_bypass"
)

// CensorHypothesis enumerates the causal hypotheses the cognitive Thinker
// reasons over via Bayesian belief updates and Active Inference.
type CensorHypothesis int

const (
	HypClean CensorHypothesis = iota
	HypStatelessDPI
	HypStatefulDPI
	HypBigHelloPQ
	HypFragDetect
	HypFingerprintDPI
	HypVolumeOrThrottle
	HypQUICBlocked
	HypSignatureDPI
	hypCount
)

var hypNames = [hypCount]string{
	"clean",
	"stateless_dpi",
	"stateful_dpi",
	"big_hello_pq",
	"frag_detect",
	"fingerprint_dpi",
	"volume_or_throttle",
	"quic_blocked",
	"signature_dpi",
}

func (h CensorHypothesis) String() string {
	if h < 0 || h >= hypCount {
		return "unknown"
	}
	return hypNames[h]
}

// ThinkEvidence bundles wire observations, neural diagnostics, and network
// passport information fed into one cognitive reasoning cycle.
type ThinkEvidence struct {
	Context       string
	Passport      NetPassport
	NeuralDiag    CensorClass
	NeuralConf    float64
	ThrottleRisk  float64
	CapActive     float64
	PredCapBytes  int64
	QUICProb      float64
	Presets       int
	Synthesized   *Gene
	ScoreGene     func(Gene) float64
	AllowPhantom  bool // true when pcap/injector is available for PhantomTTL
	ForUDP        bool
	RecentPackets []WirePacket
	SNI           string
	SigRisk       float64
	SigDivergence float64
	BurnedJA4s    int
	SigAction     SigActionAdvice
}

// ThinkOutcome records the real-world wire result of executing a BypassRecipe.
type ThinkOutcome struct {
	Recipe     BypassRecipe
	Alive      bool
	Latency    time.Duration
	Symptom    Symptom
	Wire       WireVerdict
	Packets    []WirePacket
	GoodputBps int64
	Throttled  bool
	LiveDiedAt int64 // bytes transferred before live freeze/reset (0 if none)
	Passport   NetPassport
}

// ThoughtTrace is an inspectable record of a single System-2 reasoning pass.
type ThoughtTrace struct {
	AtUnix              int64              `json:"at"`
	Step                int                `json:"step"`
	TopHypothesis       string             `json:"top_hypothesis"`
	TopProb             float64            `json:"top_prob"`
	Entropy             float64            `json:"entropy"`
	DPIHops             int                `json:"dpi_hops,omitempty"`
	Mode                string             `json:"mode"` // exploit|explore|diagnose
	CandidatesEvaluated int                `json:"candidates_evaluated"`
	ChosenID            string             `json:"chosen_id"`
	ChosenSummary       string             `json:"chosen_summary"`
	ExpectedSurvival    float64            `json:"expected_survival"`
	ExpectedInfoGain    float64            `json:"expected_info_gain"`
	Reasoning           string             `json:"reasoning"`
	Beliefs             map[string]float64 `json:"beliefs"`
}

type recipeStat struct {
	Recipe    BypassRecipe `json:"recipe"`
	Alive     int          `json:"alive"`
	Total     int          `json:"total"`
	Fails     int          `json:"fails"`
	EMA       float64      `json:"ema"`
	AvgLatMs  float64      `json:"avg_lat_ms,omitempty"`
	BestBps   int64        `json:"best_bps,omitempty"`
	LastTried int64        `json:"last_tried,omitempty"`
	LastAlive int64        `json:"last_alive,omitempty"`
	Promoted  bool         `json:"promoted,omitempty"`
}

func (rs *recipeStat) empiricalRate() float64 {
	if rs.Total == 0 {
		return 0.5
	}
	lap := float64(rs.Alive+1) / float64(rs.Total+2)
	return 0.35*lap + 0.65*rs.EMA
}

func (rs *recipeStat) isProvenWinner() bool {
	return rs.Total >= 2 && rs.Alive >= 2 && rs.EMA >= 0.65 && rs.Fails < 2
}

type netMind struct {
	Beliefs     [hypCount]float64      `json:"beliefs"`
	DPIHops     int                    `json:"dpi_hops,omitempty"`
	Passport    NetPassport            `json:"passport,omitempty"`
	Recipes     map[string]*recipeStat `json:"recipes"`
	ActiveKey   string                 `json:"active_key,omitempty"`
	Step        int                    `json:"step"`
	ConsecFails int                    `json:"consec_fails"`
	Traces      []ThoughtTrace         `json:"traces,omitempty"`
	Updated     int64                  `json:"updated"`
}

func newNetMind() *netMind {
	m := &netMind{
		Recipes: map[string]*recipeStat{},
		Updated: time.Now().Unix(),
	}
	// Prior: slightly favors clean network until failures occur.
	m.Beliefs = [hypCount]float64{
		HypClean:            0.38,
		HypStatelessDPI:     0.16,
		HypStatefulDPI:      0.10,
		HypBigHelloPQ:       0.09,
		HypFragDetect:       0.08,
		HypFingerprintDPI:   0.07,
		HypVolumeOrThrottle: 0.06,
		HypQUICBlocked:      0.04,
		HypSignatureDPI:     0.06,
	}
	return m
}

func normalizeBeliefs(b *[hypCount]float64) {
	const floor = 0.005
	sum := 0.0
	for i := range b {
		if math.IsNaN(b[i]) || b[i] < floor {
			b[i] = floor
		}
		sum += b[i]
	}
	for i := range b {
		b[i] /= sum
	}
}

func beliefEntropy(b [hypCount]float64) float64 {
	h := 0.0
	for _, p := range b {
		if p > 1e-9 {
			h -= p * math.Log2(p)
		}
	}
	return h
}

func topHypothesis(b [hypCount]float64) (CensorHypothesis, float64) {
	best := HypClean
	bestP := b[0]
	for i := CensorHypothesis(1); i < hypCount; i++ {
		if b[i] > bestP {
			best, bestP = i, b[i]
		}
	}
	return best, bestP
}

// estimateDPIHops infers approximate hop distance to an on-path DPI injector by
// comparing server SYN-ACK TTL with forged RST TTL (if both are visible).
func estimateDPIHops(pkts []WirePacket) int {
	var serverTTL, rstTTL int
	for _, p := range pkts {
		if !p.Inbound || p.TTL <= 0 {
			continue
		}
		if p.Flags&WireSYN != 0 && p.Flags&WireACK != 0 {
			serverTTL = p.TTL
		}
		if p.Flags&WireRST != 0 {
			rstTTL = p.TTL
		}
	}
	if rstTTL <= 0 {
		return 0
	}
	initTTL := func(ttl int) int {
		switch {
		case ttl <= 64:
			return 64
		case ttl <= 128:
			return 128
		default:
			return 255
		}
	}
	dpiDist := initTTL(rstTTL) - rstTTL
	if serverTTL > 0 {
		srvDist := initTTL(serverTTL) - serverTTL
		if dpiDist > 0 && dpiDist < srvDist {
			// Aim just past the DPI box and safely short of the server.
			hops := dpiDist + 1
			if hops >= srvDist {
				hops = max(2, srvDist-2)
			}
			return clampInt(hops, 2, 10)
		}
	}
	if dpiDist >= 2 && dpiDist <= 10 {
		return dpiDist
	}
	return 4
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

// WorldModel predicts P(survive | recipe, hypothesis) using causal protocol
// mechanics so the Thinker can simulate candidate bypass programs in memory
// before transmitting real packets.
func WorldModelPredict(r BypassRecipe, h CensorHypothesis, dpiHops int) float64 {
	hSpec := r.Hello
	pSpec := r.Post
	if hSpec.VM != nil {
		base := WorldModelPredictVM(hSpec.VM, h)
		if h == HypVolumeOrThrottle && (pSpec.Mimic != "" && pSpec.Mimic != "off") {
			base = math.Min(0.95, base+0.12)
		}
		if h == HypQUICBlocked && pSpec.DisableQUIC {
			base = math.Min(0.95, base+0.15)
		}
		return clampProb(base)
	}
	hasSplit := hSpec.Records > 1 || hSpec.SplitMode >= asn_bypass.SplitModeMixed || len(hSpec.CutPoints) > 0 || hSpec.FirstChunkBytes > 0
	hasMidSNI := hSpec.SplitPos == asn_bypass.SplitPosMidSNI || hSpec.SplitPos == asn_bypass.SplitPosMSSCross
	for _, c := range hSpec.CutPoints {
		if c == asn_bypass.CutMidSNI || c == asn_bypass.CutSNIFirst {
			hasMidSNI = true
		}
	}
	hasDeepDesync := hSpec.SplitMode == asn_bypass.SplitModeMixed ||
		hSpec.SplitMode == asn_bypass.SplitModeTinyFirst ||
		hSpec.SplitMode == asn_bypass.SplitModeMultiCut ||
		hSpec.SplitMode == asn_bypass.SplitModeRecordCascade
	hasPause := hSpec.PauseMs >= 3 || len(hSpec.PauseScheduleMs) > 0
	hasPad := hSpec.PadToMSS || hSpec.PadTarget >= 1460
	hasPhantom := hSpec.PhantomTTL >= 2 && hSpec.PhantomTTL <= 12

	switch h {
	case HypClean:
		// Everything survives on a clean link, slightly penalize exotic risky tricks.
		p := 0.96
		if hasPhantom {
			p -= 0.04
		}
		if hSpec.Scramble == 2 {
			p -= 0.02
		}
		return clampProb(p)

	case HypStatelessDPI:
		// Defeated cleanly by splitting SNI, tiny-first, multi-cut, or pushing SNI deep.
		p := 0.14
		if hasSplit {
			p += 0.34
		}
		if hasMidSNI {
			p += 0.24
		}
		if hSpec.SplitMode == asn_bypass.SplitModeTinyFirst || hSpec.SplitMode == asn_bypass.SplitModeTCP || hSpec.SplitMode == asn_bypass.SplitModeMixed {
			p += 0.14
		}
		if hSpec.Scramble == 1 || hSpec.Scramble == 2 {
			p += 0.12
		}
		if hasPhantom {
			p += 0.10
		}
		return clampProb(p)

	case HypStatefulDPI:
		// Reassembles simple 2-part splits; needs layered desync (cascade/multicut + scramble + pause + phantom/MSS).
		p := 0.08
		if hasDeepDesync {
			p += 0.28
		} else if hasSplit {
			p += 0.10
		}
		if hasMidSNI {
			p += 0.12
		}
		if hasPause {
			p += 0.14
		}
		if hSpec.Scramble >= 2 {
			p += 0.16
		} else if hSpec.Scramble == 1 {
			p += 0.08
		}
		if hasPad {
			p += 0.10
		}
		if hasPhantom {
			p += 0.18
			if dpiHops > 0 && absInt(hSpec.PhantomTTL-dpiHops) <= 2 {
				p += 0.06
			}
		}
		return clampProb(p)

	case HypBigHelloPQ:
		// Blocks >1460B ClientHello (ML-KEM PQ or oversized padding).
		p := 0.18
		if hSpec.DropPQ {
			p += 0.56
		}
		if hSpec.DropECH {
			p += 0.14
		}
		if hasPad {
			p -= 0.35
		}
		if hSpec.Scramble == 2 {
			p -= 0.15
		}
		return clampProb(p)

	case HypFragDetect:
		// Actively flags/blocks fragmented ClientHello; unfragmented + scramble/identity wins.
		p := 0.12
		if !hasSplit {
			p += 0.58
		} else if hSpec.SplitMode == asn_bypass.SplitModeTCP && hSpec.Records <= 2 {
			p += 0.22
		}
		if hSpec.Scramble == 1 || hSpec.Scramble == 3 {
			p += 0.16
		}
		if pSpec.Grammar == "masked_tls" || pSpec.Grammar == "http2_data" {
			p += 0.06
		}
		return clampProb(p)

	case HypFingerprintDPI:
		// Blocks static browser JA3/JA4 signatures; permutation + identity change + ALPN + HTTP2 grammar helps.
		p := 0.24
		if hSpec.Scramble == 3 {
			p += 0.32
		} else if hSpec.Scramble >= 1 {
			p += 0.18
		}
		if hSpec.DropECH {
			p += 0.10
		}
		if len(hSpec.ALPN) > 0 {
			p += 0.08
		}
		if pSpec.Grammar == "http2_data" || pSpec.Grammar == "masked_tls" {
			p += 0.14
		}
		if strings.HasPrefix(pSpec.Mimic, "sni_") {
			p += 0.14
		} else if strings.HasPrefix(pSpec.Mimic, "live_") || strings.HasPrefix(pSpec.Mimic, "pcap_") {
			p += 0.11
		} else if pSpec.Mimic == "cloud_sync" || pSpec.Mimic == "hls_video" {
			p += 0.08
		}
		return clampProb(p)

	case HypVolumeOrThrottle:
		// Handshake survives, live stream dies/throttles; post-handshake grammar/mimic/cap/shape wins.
		p := 0.35
		if pSpec.Grammar != "" && pSpec.Grammar != "tls_classic" {
			p += 0.22
		}
		if pSpec.Mimic != "" && pSpec.Mimic != "off" {
			p += 0.18
			if strings.HasPrefix(pSpec.Mimic, "sni_") || strings.HasPrefix(pSpec.Mimic, "live_") || strings.HasPrefix(pSpec.Mimic, "pcap_") {
				p += 0.04
			}
		}
		if pSpec.VolumeCapBytes > 0 {
			p += 0.15
		}
		if pSpec.PadRecords > 0 || pSpec.ChunkMin > 0 {
			p += 0.10
		}
		return clampProb(p)

	case HypQUICBlocked:
		p := 0.40
		if pSpec.DisableQUIC {
			p += 0.45
		}
		if hasSplit && hasMidSNI {
			p += 0.08
		}
		return clampProb(p)

	case HypSignatureDPI:
		// DPI flags static JA4, fixed frame lengths, or statistical divergence from the SNI service.
		p := 0.20
		if hSpec.Scramble == 3 {
			p += 0.24
		} else if hSpec.Scramble >= 1 {
			p += 0.12
		}
		if len(hSpec.ALPN) > 0 {
			p += 0.08
		}
		if hSpec.PadTarget > 0 {
			p += 0.08
		}
		if pSpec.Grammar == "http2_data" || pSpec.Grammar == "masked_tls" || pSpec.Grammar == "websocket" {
			p += 0.14
		}
		if strings.HasPrefix(pSpec.Mimic, "sni_") {
			p += 0.22
		} else if strings.HasPrefix(pSpec.Mimic, "live_") || strings.HasPrefix(pSpec.Mimic, "pcap_") {
			p += 0.16
		} else if pSpec.Mimic != "" && pSpec.Mimic != "off" {
			p += 0.08
		}
		if pSpec.PadRecords > 0 || pSpec.ChunkMin > 0 {
			p += 0.10
		}
		return clampProb(p)
	}
	return 0.5
}

func recipeOverhead(r BypassRecipe) float64 {
	cost := 0.0
	if r.Hello.Records > 1 {
		cost += 0.015 * float64(min(r.Hello.Records-1, 6))
	}
	if r.Hello.PauseMs > 0 {
		cost += 0.004 * float64(min(r.Hello.PauseMs, 30))
	}
	for _, ms := range r.Hello.PauseScheduleMs {
		cost += 0.003 * float64(min(ms, 25))
	}
	if r.Hello.PadToMSS || r.Hello.PadTarget >= 1460 {
		cost += 0.03
	}
	if r.Hello.PhantomTTL > 0 {
		cost += 0.025
	}
	if r.Post.Mimic != "" && r.Post.Mimic != "off" {
		cost += 0.02
	}
	return cost
}

func clampProb(p float64) float64 {
	if p < 0.02 {
		return 0.02
	}
	if p > 0.98 {
		return 0.98
	}
	return p
}

func absInt(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

// ExpectedInfoGain computes the mutual information I(H; Outcome(r)) in bits
// under the WorldModel — high when recipe r cleanly separates competing hypotheses.
func ExpectedInfoGain(r BypassRecipe, beliefs [hypCount]float64, dpiHops int) float64 {
	var pSurv [hypCount]float64
	pAlive := 0.0
	for h := CensorHypothesis(0); h < hypCount; h++ {
		pSurv[h] = WorldModelPredict(r, h, dpiHops)
		pAlive += beliefs[h] * pSurv[h]
	}
	pDead := 1.0 - pAlive
	hPrior := beliefEntropy(beliefs)
	var postAlive, postDead [hypCount]float64
	for h := CensorHypothesis(0); h < hypCount; h++ {
		if pAlive > 1e-9 {
			postAlive[h] = beliefs[h] * pSurv[h] / pAlive
		}
		if pDead > 1e-9 {
			postDead[h] = beliefs[h] * (1.0 - pSurv[h]) / pDead
		}
	}
	hPost := pAlive*beliefEntropy(postAlive) + pDead*beliefEntropy(postDead)
	ig := hPrior - hPost
	if ig < 0 {
		return 0
	}
	return ig
}

// BypassThinker is a System-2 cognitive reasoning engine layered on top of the
// neural policy. It maintains Bayesian censor beliefs, plans bypass programs
// via multi-step Beam Search through an internal WorldModel, persists episodic
// memory, and promotes/rolls back synthesized BypassConfigs.
type BypassThinker struct {
	mu       sync.Mutex
	path     string
	minds    map[string]*netMind
	store    *BypassConfigStore
	rng      *mrand.Rand
	dirty    bool
	lastSave time.Time
	maxHist  int
}

type thinkerDisk struct {
	Version int                 `json:"v"`
	Updated int64               `json:"updated"`
	Minds   map[string]*netMind `json:"minds"`
}

var (
	sharedThinkerOnce sync.Once
	sharedThinkerInst *BypassThinker
)

func SharedThinker() *BypassThinker {
	sharedThinkerOnce.Do(func() {
		sharedThinkerInst = NewBypassThinker("", "")
	})
	return sharedThinkerInst
}

func NewBypassThinker(statePath, configStorePath string) *BypassThinker {
	t := &BypassThinker{
		path:    statePath,
		minds:   map[string]*netMind{},
		store:   NewBypassConfigStore(configStorePath),
		rng:     mrand.New(mrand.NewSource(time.Now().UnixNano())),
		maxHist: 32,
	}
	if statePath != "" {
		_ = t.Load(statePath)
	}
	return t
}

func (t *BypassThinker) ConfigurePaths(statePath, configStorePath string) {
	t.mu.Lock()
	t.path = statePath
	t.mu.Unlock()
	if statePath != "" {
		_ = t.Load(statePath)
	}
	if configStorePath != "" {
		t.store.SetPath(configStorePath)
	}
}

func (t *BypassThinker) ConfigStore() *BypassConfigStore {
	return t.store
}

func (t *BypassThinker) Load(path string) error {
	var disk thinkerDisk
	if err := ReadJSONWithBackup(path, &disk); err != nil {
		return err
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if disk.Minds != nil {
		for k, m := range disk.Minds {
			if m == nil {
				continue
			}
			if m.Recipes == nil {
				m.Recipes = map[string]*recipeStat{}
			}
			normalizeBeliefs(&m.Beliefs)
			t.minds[k] = m
		}
	}
	return nil
}

func (t *BypassThinker) Save() error {
	return t.saveWithMinInterval(0)
}

func (t *BypassThinker) SaveDebounced(minInterval time.Duration) error {
	return t.saveWithMinInterval(minInterval)
}

func (t *BypassThinker) saveWithMinInterval(minInterval time.Duration) error {
	t.mu.Lock()
	path := t.path
	if path == "" {
		t.mu.Unlock()
		return nil
	}
	if minInterval > 0 && (!t.dirty || (!t.lastSave.IsZero() && time.Since(t.lastSave) < minInterval)) {
		t.mu.Unlock()
		return nil
	}
	disk := thinkerDisk{
		Version: 1,
		Updated: time.Now().Unix(),
		Minds:   t.minds,
	}
	data, err := json.MarshalIndent(disk, "", "  ")
	t.dirty = false
	t.lastSave = time.Now()
	t.mu.Unlock()
	if err != nil {
		return err
	}
	return AtomicWriteFile(path, data, 0o600)
}

func (t *BypassThinker) mindLocked(ctx string) *netMind {
	if ctx == "" {
		ctx = defaultGeneNet
	}
	m, ok := t.minds[ctx]
	if !ok || m == nil {
		m = newNetMind()
		t.minds[ctx] = m
	}
	return m
}

// assimilateNeuralEvidence blends the 252k neural policy's diagnosis into the
// Thinker's Bayesian belief vector without overwriting hard wire evidence.
func assimilateNeuralEvidence(m *netMind, ev ThinkEvidence) {
	if ev.NeuralConf >= 0.45 {
		w := 0.22 * ev.NeuralConf
		var target CensorHypothesis
		mapped := true
		switch ev.NeuralDiag {
		case CensorNone:
			target = HypClean
		case CensorStatelessSNI:
			target = HypStatelessDPI
		case CensorBigHello:
			target = HypBigHelloPQ
		case CensorFingerprint:
			target = HypFingerprintDPI
		case CensorFragDetect:
			target = HypFragDetect
		case CensorBurstFreeze, CensorVolumeCap, CensorVoiceTiming:
			target = HypVolumeOrThrottle
		default:
			mapped = false
		}
		if mapped {
			for i := range m.Beliefs {
				m.Beliefs[i] *= (1.0 - w)
			}
			m.Beliefs[target] += w
		}
	}
	if ev.ThrottleRisk >= 0.60 || ev.CapActive >= 0.65 {
		m.Beliefs[HypVolumeOrThrottle] *= 1.45
	}
	if ev.ForUDP && ev.QUICProb > 0 && ev.QUICProb < 0.30 {
		m.Beliefs[HypQUICBlocked] *= 1.6
	}
	if ev.SigRisk >= 0.35 || ev.BurnedJA4s > 0 || ev.SigDivergence >= 0.55 {
		boost := 1.0 + 1.2*ev.SigRisk + 0.35*ev.SigDivergence
		if ev.BurnedJA4s > 0 {
			boost += 0.35
		}
		m.Beliefs[HypSignatureDPI] *= boost
	}
	if hops := estimateDPIHops(ev.RecentPackets); hops > 0 {
		m.DPIHops = hops
	}
	if ev.Passport.valid() {
		m.Passport = ev.Passport
	}
	normalizeBeliefs(&m.Beliefs)
}

// Observe updates Bayesian censor hypotheses, episodic recipe stats, and
// promotes or rolls back synthesized BypassConfigs based on real wire outcomes.
func (t *BypassThinker) Observe(ctx string, out ThinkOutcome) {
	// Never penalize or discard a proven TLS bypass recipe when TCP SYN never
	// got a reply (ISP/routing blip); ClientHello was never even sent.
	if !out.Alive && out.Symptom == SymptomTCPSilent {
		return
	}
	out.Recipe.EnsureID()
	if out.Recipe.Hello.VM != nil {
		SharedVMInventor().Observe(ctx, out.Recipe.Hello.VM, out.Alive && !out.Throttled && out.LiveDiedAt == 0, out.Latency)
	}
	key := out.Recipe.Key()
	now := time.Now().Unix()

	t.mu.Lock()
	m := t.mindLocked(ctx)
	m.Updated = now
	if out.Passport.valid() {
		m.Passport = out.Passport
	}
	if hops := estimateDPIHops(out.Packets); hops > 0 {
		m.DPIHops = hops
	}

	// 1. Update recipe empirical statistics.
	rs, ok := m.Recipes[key]
	if !ok {
		rs = &recipeStat{Recipe: out.Recipe, EMA: 0.5}
		m.Recipes[key] = rs
	}
	rs.Total++
	rs.LastTried = now
	obs := 0.0
	if out.Alive && !out.Throttled && out.LiveDiedAt == 0 {
		obs = 1.0
		rs.Alive++
		rs.Fails = 0
		rs.LastAlive = now
		m.ConsecFails = 0
		if out.Latency > 0 {
			latMs := float64(out.Latency.Milliseconds())
			if rs.AvgLatMs == 0 {
				rs.AvgLatMs = latMs
			} else {
				rs.AvgLatMs = 0.75*rs.AvgLatMs + 0.25*latMs
			}
		}
		if out.GoodputBps > rs.BestBps {
			rs.BestBps = out.GoodputBps
		}
	} else {
		if out.Alive && (out.Throttled || out.LiveDiedAt > 0) {
			obs = 0.25 // handshake lived, post-handshake failed/throttled
		}
		rs.Fails++
		m.ConsecFails++
	}
	rs.EMA = 0.72*rs.EMA + 0.28*obs

	// 2. Bayesian belief update via WorldModel likelihood P(outcome | recipe, H).
	for h := CensorHypothesis(0); h < hypCount; h++ {
		pSurv := WorldModelPredict(out.Recipe, h, m.DPIHops)
		likelihood := pSurv
		if obs < 0.5 {
			likelihood = 1.0 - pSurv
		}
		// Add direct causal wire likelihoods.
		if out.Wire == WireForgedReset {
			switch h {
			case HypClean:
				likelihood *= 0.05
			case HypStatelessDPI, HypStatefulDPI:
				likelihood *= 1.55
			}
		}
		if out.LiveDiedAt > 0 || out.Throttled {
			if h == HypVolumeOrThrottle {
				likelihood *= 2.2
			} else if h == HypClean {
				likelihood *= 0.25
			}
		}
		if !out.Alive && (out.Recipe.Hello.Records > 1 || out.Recipe.Hello.SplitMode >= asn_bypass.SplitModeMixed) {
			if out.Symptom == SymptomHelloReset || out.Wire == WireForgedReset {
				if h == HypFragDetect || h == HypStatefulDPI {
					likelihood *= 1.25
				}
			}
		}
		if !out.Alive && !out.Recipe.Hello.DropPQ && out.Symptom == SymptomHelloSilent {
			if h == HypBigHelloPQ {
				likelihood *= 1.25
			}
		}
		m.Beliefs[h] *= math.Max(likelihood, 0.02)
	}
	normalizeBeliefs(&m.Beliefs)

	// 3. Promote proven winner to BypassConfigStore or rollback on degradation.
	topH, topP := topHypothesis(m.Beliefs)
	var promoteCfg *SynthesizedClientConfig
	isNewPromotion := false
	shouldRollback := false
	if rs.isProvenWinner() && topH != HypClean {
		isNewPromotion = m.ActiveKey != key || !rs.Promoted
		m.ActiveKey = key
		rs.Promoted = true
		// Persist store updates on first promotion or every 50 confirmations (avoid disk/journal spam).
		if isNewPromotion || rs.Total%50 == 0 {
			cfg := ExportClientConfig(ctx, rs.Recipe, topH.String(), topP, rs.EMA, rs.Total, rs.AvgLatMs)
			promoteCfg = &cfg
		}
	} else if m.ActiveKey == key && rs.Fails >= 2 {
		// Active recipe degraded: trigger rollback to previous proven config.
		m.ActiveKey = ""
		shouldRollback = true
	}

	// Keep recipe memory bounded per context (top 32 by empirical rate).
	if len(m.Recipes) > 32 {
		type rk struct {
			k string
			s float64
		}
		var list []rk
		for k, v := range m.Recipes {
			list = append(list, rk{k, v.empiricalRate()})
		}
		sort.Slice(list, func(i, j int) bool { return list[i].s > list[j].s })
		for i := 32; i < len(list); i++ {
			if list[i].k != m.ActiveKey {
				delete(m.Recipes, list[i].k)
			}
		}
	}
	t.dirty = true
	t.mu.Unlock()

	if promoteCfg != nil {
		t.store.Promote(*promoteCfg)
		if isNewPromotion {
			go func(c string) { _, _ = GenerateVoiceJournalEntry(c, LangRU, true) }(ctx)
		}
	} else if shouldRollback {
		if prev, ok := t.store.Rollback(ctx); ok && prev != nil {
			t.mu.Lock()
			t.mindLocked(ctx).ActiveKey = prev.Recipe.Key()
			t.mu.Unlock()
			_ = SharedAIJournal().Write(ctx, fmt.Sprintf("дневник %s: активный рецепт деградировал, выполнен автоматический откат к проверенному конфигу %s.", ctx, prev.Recipe.Summary()))
		}
	}
	if isNewPromotion || shouldRollback {
		_ = t.Save()
	} else {
		_ = t.SaveDebounced(5 * time.Second)
	}
}

// Think executes one System-2 cognitive planning pass:
//   1. Integrates neural diagnostics + wire evidence into Bayesian censor beliefs.
//   2. Seeds candidates from episodic memory, zero-shot passport transfer,
//      imported user configs, neural generative synthesis, and hypothesis archetypes.
//   3. Runs a 3-round Beam Search with causal mutations & crossover scored by
//      WorldModel survival + Active Inference Information Gain + Neural Score.
//   4. Logs an inspectable ThoughtTrace and returns the chosen BypassRecipe.
func (t *BypassThinker) Think(ev ThinkEvidence) (BypassRecipe, ThoughtTrace) {
	if ev.Presets <= 0 {
		ev.Presets = polPresets()
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	m := t.mindLocked(ev.Context)
	m.Step++
	m.Updated = time.Now().Unix()
	assimilateNeuralEvidence(m, ev)

	topH, topP := topHypothesis(m.Beliefs)
	ent := beliefEntropy(m.Beliefs)

	// Fast exploit path if we have a proven active winner and no consecutive failures.
	if m.ActiveKey != "" && m.ConsecFails == 0 {
		if rs, ok := m.Recipes[m.ActiveKey]; ok && rs.isProvenWinner() {
			trace := t.recordTraceLocked(m, topH, topP, ent, "exploit", 1, rs.Recipe, rs.empiricalRate(), 0,
				fmt.Sprintf("Exploiting proven recipe %s (EMA=%.2f over %d trials) under hypothesis %s (%.0f%%).",
					rs.Recipe.Summary(), rs.EMA, rs.Total, topH, topP*100))
			return rs.Recipe, trace
		}
	}

	// Build initial candidate pool.
	seen := map[string]bool{}
	var pool []BypassRecipe
	addCand := func(r BypassRecipe) {
		r.EnsureID()
		if !ev.AllowPhantom {
			r.Hello.PhantomTTL = 0
		}
		if r.Hello.Ident < 0 || r.Hello.Ident >= ev.Presets {
			r.Hello.Ident = 0
		}
		k := r.Key()
		if seen[k] {
			return
		}
		seen[k] = true
		pool = append(pool, r)
	}

	// Seed 1: Proven recipes from current context.
	for _, rs := range m.Recipes {
		if rs.Fails < 3 {
			addCand(rs.Recipe)
		}
	}
	// Seed 2: Zero-shot transfer from similar NetPassport contexts.
	if ev.Passport.valid() {
		for otherCtx, om := range t.minds {
			if otherCtx == ev.Context || om == nil || !om.Passport.valid() {
				continue
			}
			if passportDistance(ev.Passport, om.Passport) <= 0.35 {
				for _, rs := range om.Recipes {
					if rs.isProvenWinner() {
						cp := rs.Recipe
						cp.Origin = "transferred"
						cp.Reasoning = "transferred from similar network " + otherCtx
						addCand(cp)
					}
				}
			}
		}
	}
	// Seed 3: Custom/imported recipes from BypassConfigStore.
	for _, cr := range t.store.CustomRecipes() {
		addCand(cr)
	}
	// Seed 4: Neural generative head candidate (Offline-RL).
	if ev.Synthesized != nil {
		g := *ev.Synthesized
		addCand(BypassRecipe{
			Origin:     "neural",
			Hypothesis: topH.String(),
			Hello: HelloProgramSpec{
				Ident:       g.Ident,
				SplitMode:   g.SplitMode,
				SplitPos:    g.SplitPos,
				Records:     max(1, g.Records),
				PauseMs:     g.PauseMs,
				Scramble:    g.Scramble,
				PhantomTTL:  g.PhantomTTL,
				DropPQ:      g.DropPQ,
				DropECH:     g.DropECH,
				PadToMSS:    g.PadToMSS,
				SplitJitter: ev.SigAction.SplitJitterBytes,
				PauseJitter: ev.SigAction.PauseJitterMs,
				PadJitter:   ev.SigAction.PadJitterBytes,
			},
			Post: PostHandshakeSpec{
				OpeningSplit:  ev.SigAction.OpeningSplit,
				OpeningJitter: ev.SigAction.OpeningJitter,
				JA4RotateProb: ev.SigAction.JA4RotateProb,
				FillerIdleMs:  ev.SigAction.DecoyIdleMs,
			},
			Reasoning: "neural Offline-RL + polymorphic anti-signature synthesis",
		})
	}
	// Seed 5: Causal archetype programs tailored to active hypotheses.
	for _, arch := range t.hypothesisArchetypes(topH, m.DPIHops, ev) {
		addCand(arch)
	}
	// Seed 6: Autonomous BypassVM Inventor (Self-Play neural generator + genetic evolver + OOB/TinyHeader).
	vmBudget := 6
	if m.ConsecFails >= 1 || topH == HypStatefulDPI || topH == HypSignatureDPI {
		vmBudget = 10
	}
	for _, inv := range SharedVMInventor().InventCandidates(ev.Context, m.Beliefs, m.DPIHops, m.ConsecFails, ev, vmBudget) {
		addCand(inv)
	}

	// Utility function combining WorldModel + Empirical Memory + Active Inference + Neural Scorer.
	// InfoGain weight scales up when beliefs are uncertain (high entropy) or after failures.
	infoWeight := 0.0
	if ent > 1.2 || m.ConsecFails >= 1 {
		infoWeight = 0.22 * math.Min(ent/2.5, 1.0)
	}
	type scoredCand struct {
		r        BypassRecipe
		utility  float64
		expected float64
		infoGain float64
	}
	scoreOne := func(r BypassRecipe) scoredCand {
		expSurv := 0.0
		for h := CensorHypothesis(0); h < hypCount; h++ {
			expSurv += m.Beliefs[h] * WorldModelPredict(r, h, m.DPIHops)
		}
		ig := ExpectedInfoGain(r, m.Beliefs, m.DPIHops)
		nnBonus := 0.0
		if ev.ScoreGene != nil {
			nnScore := ev.ScoreGene(r.ToGene())
			if !math.IsNaN(nnScore) {
				nnBonus = 0.20 * nnScore
			}
		}
		empAdj := 0.0
		if rs, ok := m.Recipes[r.Key()]; ok && rs.Total > 0 {
			// Conjugate Bayesian update around WorldModel prior so a real wire win
			// boosts confidence instead of dragging it down toward 0.5.
			const priorStrength = 1.5
			wins := float64(rs.Alive)
			tot := float64(rs.Total)
			expSurv = (priorStrength*expSurv + wins) / (priorStrength + tot)
			if rs.Alive >= 1 && rs.Fails == 0 {
				empAdj += 0.10
			}
			if rs.Fails >= 2 {
				empAdj -= 0.35 * float64(min(rs.Fails, 4))
			} else if rs.Fails == 1 {
				empAdj -= 0.22
			}
			// Already tested recipes give less new diagnostic information.
			ig *= 1.0 / float64(1+rs.Total)
		}
		u := expSurv + nnBonus + infoWeight*ig - recipeOverhead(r) + empAdj
		return scoredCand{r: r, utility: u, expected: expSurv, infoGain: ig}
	}

	// Multi-step Beam Search (3 rounds of causal mutation + crossover in WorldModel).
	const (
		beamWidth  = 8
		beamRounds = 3
	)
	totalEvaluated := 0
	var beam []scoredCand
	for _, c := range pool {
		beam = append(beam, scoreOne(c))
		totalEvaluated++
	}
	sort.Slice(beam, func(i, j int) bool { return beam[i].utility > beam[j].utility })
	if len(beam) > beamWidth {
		beam = beam[:beamWidth]
	}

	for round := 0; round < beamRounds; round++ {
		var next []scoredCand
		next = append(next, beam...)
		for i := 0; i < len(beam); i++ {
			for _, mut := range t.causalMutations(beam[i].r, topH, m.DPIHops, ev) {
				mut.EnsureID()
				if !ev.AllowPhantom {
					mut.Hello.PhantomTTL = 0
				}
				k := mut.Key()
				if seen[k] {
					continue
				}
				seen[k] = true
				next = append(next, scoreOne(mut))
				totalEvaluated++
			}
		}
		if len(beam) >= 2 {
			child := t.crossoverRecipes(beam[0].r, beam[1].r, topH)
			child.EnsureID()
			if !ev.AllowPhantom {
				child.Hello.PhantomTTL = 0
			}
			k := child.Key()
			if !seen[k] {
				seen[k] = true
				next = append(next, scoreOne(child))
				totalEvaluated++
			}
		}
		sort.Slice(next, func(i, j int) bool { return next[i].utility > next[j].utility })
		if len(next) > beamWidth {
			next = next[:beamWidth]
		}
		beam = next
	}

	best := beam[0]
	mode := "exploit"
	if best.infoGain*infoWeight > 0.04 {
		mode = "diagnose"
	} else if _, seenBefore := m.Recipes[best.r.Key()]; !seenBefore {
		mode = "explore"
	}

	reason := fmt.Sprintf("Hypothesis=%s (%.0f%%, H=%.2f bits, dpiHops=%d). Simulated %d recipes across %d Beam rounds; picked %s (%s) with E[surv]=%.2f, InfoGain=%.3f bits.",
		topH, topP*100, ent, m.DPIHops, totalEvaluated, beamRounds, best.r.Summary(), best.r.Origin, best.expected, best.infoGain)
	best.r.Hypothesis = topH.String()
	best.r.Reasoning = reason
	best.r.EnsureID()

	trace := t.recordTraceLocked(m, topH, topP, ent, mode, totalEvaluated, best.r, best.expected, best.infoGain, reason)
	t.dirty = true
	return best.r, trace
}

func (t *BypassThinker) recordTraceLocked(m *netMind, topH CensorHypothesis, topP, ent float64, mode string, evaluated int, chosen BypassRecipe, expSurv, ig float64, reason string) ThoughtTrace {
	beliefsMap := make(map[string]float64, hypCount)
	for h := CensorHypothesis(0); h < hypCount; h++ {
		beliefsMap[h.String()] = math.Round(m.Beliefs[h]*1000) / 1000
	}
	tr := ThoughtTrace{
		AtUnix:              time.Now().Unix(),
		Step:                m.Step,
		TopHypothesis:       topH.String(),
		TopProb:             math.Round(topP*1000) / 1000,
		Entropy:             math.Round(ent*1000) / 1000,
		DPIHops:             m.DPIHops,
		Mode:                mode,
		CandidatesEvaluated: evaluated,
		ChosenID:            chosen.ID,
		ChosenSummary:       chosen.Summary(),
		ExpectedSurvival:    math.Round(expSurv*1000) / 1000,
		ExpectedInfoGain:    math.Round(ig*1000) / 1000,
		Reasoning:           reason,
		Beliefs:             beliefsMap,
	}
	m.Traces = append(m.Traces, tr)
	if len(m.Traces) > t.maxHist {
		m.Traces = m.Traces[len(m.Traces)-t.maxHist:]
	}
	return tr
}

func (t *BypassThinker) hypothesisArchetypes(topH CensorHypothesis, dpiHops int, ev ThinkEvidence) []BypassRecipe {
	capBytes := ev.PredCapBytes
	if capBytes <= 0 {
		capBytes = 16 << 10
	}
	// Core non-VM baseline & post-handshake archetypes; ClientHello desync
	// (TinyFirst / MultiCut / Cascade / OOB / TinyHeader) is synthesized dynamically
	// by VMInventor + VMGeneratorNet (Seed 6).
	all := []BypassRecipe{
		{
			Name:       "clean-baseline",
			Origin:     "thought",
			Hypothesis: HypClean.String(),
			Hello:      HelloProgramSpec{Ident: 0, SplitMode: asn_bypass.SplitModeRecord, SplitPos: asn_bypass.SplitPosAuto, Records: 1},
		},
		{
			Name:       "compact-no-pq-no-ech",
			Origin:     "thought",
			Hypothesis: HypBigHelloPQ.String(),
			Hello: HelloProgramSpec{
				Ident:     0,
				SplitMode: asn_bypass.SplitModeTCP,
				SplitPos:  asn_bypass.SplitPosMidSNI,
				Records:   2,
				DropPQ:    true,
				DropECH:   true,
			},
		},
		{
			Name:       "unfrag-scrambled-sni",
			Origin:     "thought",
			Hypothesis: HypFragDetect.String(),
			Hello: HelloProgramSpec{
				Ident:     0,
				SplitMode: asn_bypass.SplitModeRecord,
				SplitPos:  asn_bypass.SplitPosAuto,
				Records:   1,
				Scramble:  1,
				DropECH:   true,
			},
			Post: PostHandshakeSpec{Grammar: "masked_tls"},
		},
		{
			Name:       "ja4-permute-h2",
			Origin:     "thought",
			Hypothesis: HypFingerprintDPI.String(),
			Hello: HelloProgramSpec{
				Ident:     min(1, max(0, ev.Presets-1)),
				SplitMode: asn_bypass.SplitModeTCP,
				SplitPos:  asn_bypass.SplitPosMidSNI,
				Records:   2,
				Scramble:  3,
				DropECH:   true,
				ALPN:      []string{"h2", "http/1.1"},
			},
			Post: PostHandshakeSpec{Grammar: "http2_data", Mimic: "cloud_sync"},
		},
		{
			Name:       "anti-volume-hls-masked",
			Origin:     "thought",
			Hypothesis: HypVolumeOrThrottle.String(),
			Hello: HelloProgramSpec{
				Ident:     0,
				SplitMode: asn_bypass.SplitModeMixed,
				SplitPos:  asn_bypass.SplitPosMidSNI,
				Records:   2,
				PauseMs:   3,
			},
			Post: PostHandshakeSpec{
				Grammar:        "masked_tls",
				Mimic:          "hls_video",
				Mode:           "reuse",
				VolumeCapBytes: capBytes,
				PadRecords:     4,
				PadMin:         64,
				PadMax:         384,
				ChunkMin:       1024,
				ChunkMax:       4096,
			},
		},
		{
			Name:       "tcp-fallback-no-quic",
			Origin:     "thought",
			Hypothesis: HypQUICBlocked.String(),
			Hello: HelloProgramSpec{
				Ident:     0,
				SplitMode: asn_bypass.SplitModeMixed,
				SplitPos:  asn_bypass.SplitPosMidSNI,
				Records:   2,
				PauseMs:   4,
			},
			Post: PostHandshakeSpec{DisableQUIC: true, Mode: "reuse"},
		},
		{
			Name:       "anti-signature-rotate",
			Origin:     "thought",
			Hypothesis: HypSignatureDPI.String(),
			Hello: HelloProgramSpec{
				Ident:       min(1, max(0, ev.Presets-1)),
				SplitMode:   asn_bypass.SplitModeMixed,
				SplitPos:    asn_bypass.SplitPosMidSNI,
				Records:     2,
				PauseMs:     3,
				Scramble:    3,
				PadTarget:   1380,
				ALPN:        []string{"h2", "http/1.1"},
				SplitJitter: max(8, ev.SigAction.SplitJitterBytes),
				PauseJitter: max(2, ev.SigAction.PauseJitterMs),
				PadJitter:   max(64, ev.SigAction.PadJitterBytes),
			},
			Post: PostHandshakeSpec{
				Grammar:       "masked_tls",
				Mimic:         "sni_clone",
				PadRecords:    6,
				PadMin:        64,
				PadMax:        320,
				ChunkMin:      512,
				ChunkMax:      2048,
				OpeningSplit:  max(2, ev.SigAction.OpeningSplit),
				OpeningJitter: max(48, ev.SigAction.OpeningJitter),
				JA4RotateProb: math.Max(0.55, ev.SigAction.JA4RotateProb),
				FillerIdleMs:  ev.SigAction.DecoyIdleMs,
			},
		},
	}
	// If we have a real measured clone for the active SNI service, inject an
	// exact carbon-copy archetype matching that SNI's ALPN, Grammar, and Mimic!
	if sni := normalizeDomain(ev.SNI); sni != "" {
		if prof, ok := SharedSNICloneProfiler().Get(sni); ok && prof != nil {
			mimic := prof.MimicName
			if mimic == "" {
				mimic = "off"
			}
			all = append(all, BypassRecipe{
				Name:       "sni-clone-exact",
				Origin:     "thought",
				Hypothesis: HypSignatureDPI.String(),
				Hello: HelloProgramSpec{
					Ident:       0,
					SplitMode:   asn_bypass.SplitModeMixed,
					SplitPos:    asn_bypass.SplitPosMidSNI,
					Records:     2,
					PauseMs:     3,
					Scramble:    3,
					PadTarget:   1360,
					ALPN:        append([]string(nil), prof.ALPN...),
					SplitJitter: max(6, ev.SigAction.SplitJitterBytes),
					PauseJitter: max(2, ev.SigAction.PauseJitterMs),
					PadJitter:   max(48, ev.SigAction.PadJitterBytes),
				},
				Post: PostHandshakeSpec{
					Grammar:       prof.Grammar,
					Mimic:         mimic,
					PadRecords:    4,
					PadMin:        48,
					PadMax:        256,
					OpeningSplit:  max(2, ev.SigAction.OpeningSplit),
					OpeningJitter: max(40, ev.SigAction.OpeningJitter),
					JA4RotateProb: math.Max(0.45, ev.SigAction.JA4RotateProb),
					FillerIdleMs:  ev.SigAction.DecoyIdleMs,
				},
				Reasoning: fmt.Sprintf("exact carbon-copy clone of SNI %s (ALPN=%s, grammar=%s, mimic=%s)",
					prof.Host, prof.NegotiatedALPN, prof.Grammar, mimic),
			})
		}
	}
	// Prioritize archetypes matching current top hypothesis first.
	sort.SliceStable(all, func(i, j int) bool {
		return (all[i].Hypothesis == topH.String()) && (all[j].Hypothesis != topH.String())
	})
	return all
}

// causalMutations generates targeted structural edits to recipe r guided by the
// leading censor hypothesis (so the Thinker invents novel combinations instead
// of blind random walks).
func (t *BypassThinker) causalMutations(base BypassRecipe, topH CensorHypothesis, dpiHops int, ev ThinkEvidence) []BypassRecipe {
	var out []BypassRecipe
	clone := func(tag string) BypassRecipe {
		cp := base
		cp.ID = ""
		cp.Name = ""
		cp.Origin = "mutated"
		cp.Hypothesis = topH.String()
		cp.Hello.CutPoints = append([]int(nil), base.Hello.CutPoints...)
		cp.Hello.PauseScheduleMs = append([]int(nil), base.Hello.PauseScheduleMs...)
		cp.Hello.ALPN = append([]string(nil), base.Hello.ALPN...)
		cp.Hello.VM = base.Hello.VM.Clone()
		cp.Reasoning = tag
		return cp
	}

	// If base is a BypassVM program, emit targeted genetic VM mutations directly.
	if base.Hello.VM != nil {
		caps := asn_bypass.DefaultCaps()
		for k := 0; k < 2; k++ {
			mv := MutateVMProgram(base.Hello.VM, caps, t.rng)
			if mv != nil {
				mc := clone("vm-genetic-mutation")
				mc.Origin = "vm-mutated"
				mc.Hello.SplitMode = asn_bypass.SplitModeVM
				mc.Hello.VM = mv
				mc.Hello.Scramble = mv.Scramble
				mc.Hello.DropPQ = mv.DropPQ
				mc.Hello.DropECH = mv.DropECH
				mc.Hello.PadTarget = mv.PadTarget
				mc.Hello.PadToMSS = mv.PadTarget >= 1460
				out = append(out, mc)
			}
		}
	}

	// Mutation 1: Hypothesis-specific primary lever.
	m1 := clone("causal-primary")
	m1.Hello.VM = nil
	switch topH {
	case HypStatelessDPI:
		m1.Hello.SplitMode = asn_bypass.SplitModeTinyFirst
		m1.Hello.FirstChunkBytes = 1 + t.rng.Intn(2)
		m1.Hello.SplitPos = asn_bypass.SplitPosMidSNI
		m1.Hello.Records = 3
	case HypStatefulDPI:
		m1.Hello.SplitMode = asn_bypass.SplitModeRecordCascade
		m1.Hello.CutPoints = []int{asn_bypass.CutHeader, asn_bypass.CutBeforeSNI, asn_bypass.CutMidSNI, asn_bypass.CutMSS}
		m1.Hello.PauseScheduleMs = []int{3, 7, 5, 2}
		m1.Hello.Scramble = 2
		m1.Hello.PadToMSS = true
		m1.Hello.PadTarget = 1560
		if ev.AllowPhantom {
			if dpiHops > 0 {
				m1.Hello.PhantomTTL = dpiHops
			} else {
				m1.Hello.PhantomTTL = 3 + t.rng.Intn(4)
			}
		}
	case HypBigHelloPQ:
		m1.Hello.DropPQ = true
		m1.Hello.DropECH = true
		m1.Hello.PadToMSS = false
		m1.Hello.PadTarget = 0
		if m1.Hello.Scramble == 2 {
			m1.Hello.Scramble = 1
		}
	case HypFragDetect:
		m1.Hello.Records = 1
		m1.Hello.SplitMode = asn_bypass.SplitModeRecord
		m1.Hello.CutPoints = nil
		m1.Hello.FirstChunkBytes = 0
		m1.Hello.Scramble = 1 + (base.Hello.Scramble % 3)
	case HypFingerprintDPI:
		if ev.Presets > 1 {
			m1.Hello.Ident = (base.Hello.Ident + 1 + t.rng.Intn(ev.Presets-1)) % ev.Presets
		}
		m1.Hello.Scramble = 3
		m1.Post.Grammar = "http2_data"
		m1.Post.Mimic = "cloud_sync"
	case HypVolumeOrThrottle:
		m1.Post.Grammar = "masked_tls"
		m1.Post.Mimic = "hls_video"
		m1.Post.Mode = "split"
		m1.Post.PadRecords = 6
		m1.Post.PadMin = 80
		m1.Post.PadMax = 420
		if ev.PredCapBytes > 0 {
			m1.Post.VolumeCapBytes = ev.PredCapBytes
		} else {
			m1.Post.VolumeCapBytes = 16 << 10
		}
	case HypQUICBlocked:
		m1.Post.DisableQUIC = true
	case HypSignatureDPI:
		if ev.Presets > 1 {
			m1.Hello.Ident = (base.Hello.Ident + 1 + t.rng.Intn(ev.Presets-1)) % ev.Presets
		}
		m1.Hello.Scramble = 3
		m1.Hello.PadTarget = 1280 + t.rng.Intn(220)
		m1.Hello.SplitJitter = max(8, ev.SigAction.SplitJitterBytes)
		m1.Hello.PauseJitter = max(2, ev.SigAction.PauseJitterMs)
		m1.Hello.PadJitter = max(64, ev.SigAction.PadJitterBytes)
		m1.Post.PadRecords = 5
		m1.Post.PadMin = 48
		m1.Post.PadMax = 320
		m1.Post.OpeningSplit = max(2, ev.SigAction.OpeningSplit)
		m1.Post.OpeningJitter = max(48, ev.SigAction.OpeningJitter)
		m1.Post.JA4RotateProb = math.Max(0.55, ev.SigAction.JA4RotateProb)
		if prof, ok := SharedSNICloneProfiler().Get(ev.SNI); ok && prof != nil {
			m1.Hello.ALPN = append([]string(nil), prof.ALPN...)
			m1.Post.Grammar = prof.Grammar
			m1.Post.Mimic = prof.MimicName
		} else {
			m1.Post.Grammar = "masked_tls"
			m1.Post.Mimic = "sni_clone"
		}
	default:
		m1.Hello.Records = 1
		m1.Hello.PauseMs = 0
		m1.Hello.PhantomTTL = 0
	}
	out = append(out, m1)

	// Mutation 3: Empirical mimicry mutation from real measured live_*/pcap_*/sni_* profiles.
	if topH == HypSignatureDPI || topH == HypFingerprintDPI || topH == HypVolumeOrThrottle {
		if realProfiles := SharedMimicRegistry().All(); len(realProfiles) > 0 {
			pick := realProfiles[t.rng.Intn(len(realProfiles))]
			m3 := clone("empirical-mimic")
			m3.Post.Mimic = pick.Name
			if m3.Post.Grammar == "" || m3.Post.Grammar == "tls_classic" {
				m3.Post.Grammar = "masked_tls"
			}
			out = append(out, m3)
		}
	}

	// Mutation 2: Creative compositional exploration (new cut points / scramble / pause / ALPN).
	m2 := clone("creative-compose")
	switch t.rng.Intn(5) {
	case 0:
		m2.Hello.SplitMode = asn_bypass.SplitModeMultiCut
		m2.Hello.CutPoints = []int{asn_bypass.CutBeforeSNI, asn_bypass.CutSNIFirst, asn_bypass.CutMidSNI, asn_bypass.CutAfterSNI}
		m2.Hello.TCPPerChunk = !base.Hello.TCPPerChunk
		m2.Hello.Records = 5
	case 1:
		m2.Hello.Scramble = (base.Hello.Scramble + 1) % 4
		if m2.Hello.Scramble == 2 {
			m2.Hello.PadTarget = 1280
		}
	case 2:
		m2.Hello.PauseMs = 2 + t.rng.Intn(12)
		m2.Hello.PauseScheduleMs = []int{m2.Hello.PauseMs, m2.Hello.PauseMs / 2, m2.Hello.PauseMs + 3}
	case 3:
		if ev.Presets > 1 {
			m2.Hello.Ident = t.rng.Intn(ev.Presets)
		}
		m2.Hello.DropPQ = !base.Hello.DropPQ
	case 4:
		m2.Hello.DropECH = !base.Hello.DropECH
		if len(base.Hello.ALPN) == 0 {
			m2.Hello.ALPN = []string{"h2", "http/1.1"}
		} else {
			m2.Hello.ALPN = nil
		}
	}
	out = append(out, m2)

	return out
}

func (t *BypassThinker) crossoverRecipes(a, b BypassRecipe, topH CensorHypothesis) BypassRecipe {
	child := BypassRecipe{
		Origin:     "crossover",
		Hypothesis: topH.String(),
		Hello: HelloProgramSpec{
			Ident:           a.Hello.Ident,
			SplitMode:       a.Hello.SplitMode,
			SplitPos:        b.Hello.SplitPos,
			Records:         a.Hello.Records,
			PauseMs:         b.Hello.PauseMs,
			CutPoints:       append([]int(nil), a.Hello.CutPoints...),
			PauseScheduleMs: append([]int(nil), b.Hello.PauseScheduleMs...),
			FirstChunkBytes: a.Hello.FirstChunkBytes,
			TCPPerChunk:     a.Hello.TCPPerChunk,
			Scramble:        b.Hello.Scramble,
			PhantomTTL:      b.Hello.PhantomTTL,
			DropPQ:          a.Hello.DropPQ,
			DropECH:         b.Hello.DropECH,
			PadToMSS:        a.Hello.PadToMSS,
			PadTarget:       a.Hello.PadTarget,
			ALPN:            append([]string(nil), b.Hello.ALPN...),
		},
		Post:      b.Post,
		Reasoning: fmt.Sprintf("crossover(%s x %s)", a.ID, b.ID),
	}
	return child
}

// LastTrace returns the most recent ThoughtTrace for ctx, if any.
func (t *BypassThinker) LastTrace(ctx string) (ThoughtTrace, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	m, ok := t.minds[ctx]
	if !ok || m == nil || len(m.Traces) == 0 {
		return ThoughtTrace{}, false
	}
	return m.Traces[len(m.Traces)-1], true
}

// Beliefs returns a snapshot of the current Bayesian hypothesis distribution for ctx.
func (t *BypassThinker) Beliefs(ctx string) map[string]float64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	m := t.mindLocked(ctx)
	out := make(map[string]float64, hypCount)
	for h := CensorHypothesis(0); h < hypCount; h++ {
		out[h.String()] = m.Beliefs[h]
	}
	return out
}

// ResetContext clears episodic beliefs/recipes for a context (useful in tests or network reset).
func (t *BypassThinker) ResetContext(ctx string) {
	t.mu.Lock()
	delete(t.minds, ctx)
	t.mu.Unlock()
}

// ResetAll wipes all episodic minds and stored synthesized configs in memory.
func (t *BypassThinker) ResetAll() {
	t.mu.Lock()
	t.minds = map[string]*netMind{}
	t.dirty = false
	t.mu.Unlock()
	if t.store != nil {
		t.store.ResetAll()
	}
}

// ApplyManualRecipe activates a user-edited or advisor-synthesized BypassRecipe
// for ctx, promoting it into BypassConfigStore (keeping the old one for rollback)
// and setting it as the active recipe in BypassThinker.
func (t *BypassThinker) ApplyManualRecipe(ctx string, r BypassRecipe) SynthesizedClientConfig {
	r.EnsureID()
	key := r.Key()
	t.mu.Lock()
	m := t.mindLocked(ctx)
	topH, topP := topHypothesis(m.Beliefs)
	if _, ok := m.Recipes[key]; !ok {
		m.Recipes[key] = &recipeStat{
			Recipe:    r,
			Alive:     2,
			Total:     2,
			EMA:       0.75,
			LastTried: time.Now().Unix(),
			LastAlive: time.Now().Unix(),
			Promoted:  true,
		}
	}
	m.ActiveKey = key
	m.ConsecFails = 0
	m.Updated = time.Now().Unix()
	t.dirty = true
	t.mu.Unlock()

	cfg := ExportClientConfig(ctx, r, topH.String(), topP, 0.75, 2, 0)
	t.store.Promote(cfg)
	_ = t.Save()
	_ = SharedAIJournal().Write(ctx, fmt.Sprintf("дневник %s: вручную активирован рецепт %s (%s).", ctx, r.Summary(), r.Origin))
	return cfg
}
