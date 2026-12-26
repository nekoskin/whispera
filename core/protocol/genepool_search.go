package protocol

import (
	"encoding/json"
	"math"
	"math/rand"
	"os"
	"sort"
	"sync"
	"time"

	"github.com/nekoskin/whispera/core/asn_bypass"
	"github.com/nekoskin/whispera/core/protocol/fingerprint"
)

const (
	defaultGeneNet      = "default"
	geneScrambleModes   = 4
	geneSplitModes      = 3
	geneSplitPositions  = 5
	genePopCap          = 24
	geneNetCap          = 32
	geneCandidates      = 16
	geneExplore         = 0.25
	geneCross           = 0.35
	geneMaxRecords      = 12
	geneMaxPause        = 20
	geneEMAInit         = 0.5
	geneEMAAlpha        = 0.25
	geneWinnerThreshold = 0.60
)

var (
	genePhantomTTLs = []int{0, 2, 3, 4, 5, 8}
	geneRecordSteps = []int{1, 2, 3, 4, 6, 8}
	genePauseSteps  = []int{0, 2, 5, 10, 15}
)

type geneStat struct {
	Gene      Gene    `json:"gene"`
	Alive     int     `json:"alive"`
	Total     int     `json:"total"`
	EMARate   float64 `json:"ema"`
	AvgLatMs  float64 `json:"lat_ms,omitempty"`
	LastSeen  int64   `json:"last_seen,omitempty"`
	LastAlive int64   `json:"last_alive,omitempty"`
}

func (e *geneStat) rate() float64 {
	if e.Total == 0 {
		return geneEMAInit
	}
	lap := float64(e.Alive+1) / float64(e.Total+2)
	score := 0.35*lap + 0.65*e.EMARate
	if e.AvgLatMs > 0 {
		score -= math.Min(e.AvgLatMs/5000.0, 0.04)
	}
	return score
}

func (e *geneStat) isWinner() bool {
	return e.Total >= 1 && e.Alive >= 1 && e.EMARate >= geneWinnerThreshold
}

type geneSymptoms struct {
	RecordFails    int `json:"rec_fail,omitempty"`
	TCPFails       int `json:"tcp_fail,omitempty"`
	MixedFails     int `json:"mix_fail,omitempty"`
	DropPQFails    int `json:"dpq_fail,omitempty"`
	KeepPQFails    int `json:"kpq_fail,omitempty"`
	FastResetFails int `json:"rst_fail,omitempty"`
	SilentFails    int `json:"sil_fail,omitempty"`
	ZeroPauseFails int `json:"zp_fail,omitempty"`
	UnpaddedFails  int `json:"unpad_fail,omitempty"`
}

type netGenePool struct {
	Pop      []*geneStat  `json:"pop"`
	Symptoms geneSymptoms `json:"sym,omitempty"`
	Updated  int64        `json:"updated,omitempty"`
}

type genePoolSnapshot struct {
	Version int                     `json:"v"`
	Nets    map[string]*netGenePool `json:"nets"`
}

type GenePool struct {
	mu           sync.Mutex
	idents       int
	allowWireMut bool
	nets         map[string]*netGenePool
	rng          *rand.Rand
	rev          uint64
	saved        uint64
}

func NewGenePool(idents int) *GenePool {
	if idents < 1 {
		idents = 1
	}
	return &GenePool{
		idents:       idents,
		allowWireMut: os.Getenv("WHISPERA_GENE_FILE") != "",
		nets:         map[string]*netGenePool{},
		rng:          rand.New(rand.NewSource(time.Now().UnixNano())),
	}
}

func (s *GenePool) SetWireMutations(enabled bool) {
	s.mu.Lock()
	s.allowWireMut = enabled
	s.mu.Unlock()
}

func (s *GenePool) SetIdents(idents int) {
	if idents < 1 {
		return
	}
	s.mu.Lock()
	s.idents = idents
	s.mu.Unlock()
}

func (s *GenePool) netLocked(netKey string) *netGenePool {
	if netKey == "" {
		netKey = defaultGeneNet
	}
	np := s.nets[netKey]
	if np == nil {
		np = &netGenePool{
			Pop:     s.seedPop(),
			Updated: time.Now().Unix(),
		}
		s.nets[netKey] = np
		s.pruneNetsLocked()
	}
	return np
}

func (s *GenePool) seedPop() []*geneStat {
	i0 := 0
	i1 := 1 % s.idents
	seeds := []Gene{
		{Ident: i0, Records: 2, PauseMs: 0, SplitMode: asn_bypass.SplitModeTCP, SplitPos: asn_bypass.SplitPosMSSCross},
		{Ident: i1, Records: 2, PauseMs: 0, SplitMode: asn_bypass.SplitModeTCP, SplitPos: asn_bypass.SplitPosMSSCross},
		{Ident: i0, Records: 2, PauseMs: 5, SplitMode: asn_bypass.SplitModeTCP, SplitPos: asn_bypass.SplitPosMidSNI},
		{Ident: i0, Records: 2, PauseMs: 0, SplitMode: asn_bypass.SplitModeTCP, SplitPos: asn_bypass.SplitPosEarly},
		{Ident: i0, Records: 4, PauseMs: 5, SplitMode: asn_bypass.SplitModeTCP, SplitPos: asn_bypass.SplitPosAuto},
		{Ident: i0, Records: 2, PauseMs: 0, SplitMode: asn_bypass.SplitModeMixed, SplitPos: asn_bypass.SplitPosMSSCross},
		{Ident: i0, Records: 2, PauseMs: 5, SplitMode: asn_bypass.SplitModeMixed, SplitPos: asn_bypass.SplitPosMidSNI},
		{Ident: i0, Records: 3, PauseMs: 4, SplitMode: asn_bypass.SplitModeMixed, SplitPos: asn_bypass.SplitPosEarly},
		{Ident: i0, Records: 2, PauseMs: 0, SplitMode: asn_bypass.SplitModeRecord, SplitPos: asn_bypass.SplitPosMSSCross, DropPQ: true, PadToMSS: true},
		{Ident: i0, Records: 2, PauseMs: 6, SplitMode: asn_bypass.SplitModeRecord, SplitPos: asn_bypass.SplitPosEarly, DropECH: true},
		{Ident: i0, Records: 2, PauseMs: 0, SplitMode: asn_bypass.SplitModeRecord, SplitPos: asn_bypass.SplitPosLate},
		{Ident: i0, Records: 1, PauseMs: 0, SplitMode: asn_bypass.SplitModeRecord, SplitPos: asn_bypass.SplitPosAuto, DropPQ: true, PadToMSS: true},
		{Ident: i1, Records: 2, PauseMs: 8, SplitMode: asn_bypass.SplitModeRecord, SplitPos: asn_bypass.SplitPosMSSCross, DropECH: true},
	}
	pop := make([]*geneStat, 0, len(seeds))
	seen := map[Gene]bool{}
	for _, g := range seeds {
		if seen[g] {
			continue
		}
		seen[g] = true
		pop = append(pop, &geneStat{Gene: g, EMARate: geneEMAInit})
	}
	return pop
}

func (s *GenePool) SeedPriority(netKey string, g Gene) {
	s.mu.Lock()
	defer s.mu.Unlock()
	np := s.netLocked(netKey)
	g = s.clampGene(g)
	if existing := findGene(np.Pop, g); existing != nil {
		if existing.EMARate < geneEMAInit+0.15 {
			existing.EMARate = geneEMAInit + 0.15
		}
		return
	}
	np.Pop = append([]*geneStat{{Gene: g, EMARate: geneEMAInit + 0.15}}, np.Pop...)
	prunePop(np)
	s.rev++
}

func (s *GenePool) HasWinner(netKey string) (Gene, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if netKey == "" {
		netKey = defaultGeneNet
	}
	np := s.nets[netKey]
	if np == nil || len(np.Pop) == 0 {
		return Gene{}, false
	}
	best := bestGene(np.Pop)
	if best != nil && best.isWinner() {
		return s.clampGene(best.Gene), true
	}
	return Gene{}, false
}

type GeneGuide struct {
	ScoreGene   func(Gene) float64
	Diag        CensorClass
	DiagConf    float64
	Shape       ShapingAdvice
	Synthesized *Gene
}

func (s *GenePool) Select() Gene {
	return s.SelectGuided(defaultGeneNet, nil)
}

func (s *GenePool) SelectGuided(netKey string, scoreArm func(arm int) float64) Gene {
	var guide GeneGuide
	if scoreArm != nil {
		guide.ScoreGene = func(g Gene) float64 {
			return scoreArm(GeneArm(g, s.idents))
		}
	}
	return s.SelectWithGuide(netKey, guide)
}

func (s *GenePool) SelectWithGuide(netKey string, guide GeneGuide) Gene {
	s.mu.Lock()
	defer s.mu.Unlock()
	np := s.netLocked(netKey)
	if best := bestGene(np.Pop); best != nil && best.isWinner() {
		return s.clampGene(best.Gene)
	}

	candidates := make([]Gene, 0, geneCandidates+len(np.Pop)+1)
	seen := map[Gene]bool{}
	if guide.Synthesized != nil {
		sg := s.clampGene(*guide.Synthesized)
		if existing := findGene(np.Pop, sg); existing == nil || existing.Total == 0 {
			seen[sg] = true
			candidates = append(candidates, sg)
		}
	}
	for _, e := range np.Pop {
		if e.Total == 0 {
			g := s.clampGene(e.Gene)
			if !seen[g] {
				seen[g] = true
				candidates = append(candidates, g)
			}
		}
	}
	if len(candidates) == 0 {
		for i := 0; i < geneCandidates; i++ {
			c := s.clampGene(s.breedGuided(np))
			if seen[c] {
				continue
			}
			if existing := findGene(np.Pop, c); existing != nil && existing.Total > 0 {
				continue
			}
			seen[c] = true
			candidates = append(candidates, c)
		}
	}
	if len(candidates) == 0 {
		if best := bestGene(np.Pop); best != nil {
			return s.clampGene(best.Gene)
		}
		return Gene{Records: 2, SplitMode: asn_bypass.SplitModeTCP, SplitPos: asn_bypass.SplitPosMSSCross}
	}

	bestCand := candidates[0]
	bestScore := math.Inf(-1)
	for _, c := range candidates {
		prior := symptomPrior(c, np.Symptoms)
		neural := 0.5
		if guide.ScoreGene != nil {
			neural = guide.ScoreGene(c)
		}
		diagScore := 0.5
		if guide.Diag != CensorNone && guide.DiagConf >= 0.50 {
			aff := geneClassAffinity(guide.Diag, c)
			diagScore = (1-guide.DiagConf)*0.5 + guide.DiagConf*aff
		}
		shapeBonus := shapingPrior(c, guide.Shape)
		sc := 0.35*prior + 0.45*neural + 0.20*diagScore + shapeBonus + s.rng.Float64()*0.03
		if sc > bestScore {
			bestScore = sc
			bestCand = c
		}
	}

	if findGene(np.Pop, bestCand) == nil && len(np.Pop) < genePopCap*2 {
		np.Pop = append(np.Pop, &geneStat{Gene: bestCand, EMARate: geneEMAInit})
	}
	return bestCand
}

func shapingPrior(g Gene, shape ShapingAdvice) float64 {
	bonus := 0.0
	if shape.Padding && g.PadToMSS {
		bonus += 0.05
	} else if !shape.Padding && shape.PadProb > 0 && shape.PadProb < 0.30 && !g.PadToMSS {
		bonus += 0.03
	}
	if shape.PauseMs > 0 {
		diff := math.Abs(float64(g.PauseMs-shape.PauseMs)) / float64(geneMaxPause)
		bonus += 0.05 * (1 - diff)
	} else if shape.PauseNorm > 0 && shape.PauseNorm < 0.15 && g.PauseMs == 0 {
		bonus += 0.03
	}
	return bonus
}

func (s *GenePool) Observe(g Gene, alive bool) {
	s.ObserveWithSymptom(defaultGeneNet, g, alive, 0, "", WireNoSignature)
}

func (s *GenePool) ObserveWithSymptom(netKey string, g Gene, alive bool, latency time.Duration, symptom Symptom, wire WireVerdict) {
	s.mu.Lock()
	defer s.mu.Unlock()
	np := s.netLocked(netKey)
	g = s.clampGene(g)
	e := findGene(np.Pop, g)
	if e == nil {
		e = &geneStat{Gene: g, EMARate: geneEMAInit}
		np.Pop = append(np.Pop, e)
	}
	now := time.Now().Unix()
	e.Total++
	e.LastSeen = now
	if alive {
		e.Alive++
		e.LastAlive = now
		e.EMARate = (1-geneEMAAlpha)*e.EMARate + geneEMAAlpha
		if latency > 0 {
			ms := float64(latency.Milliseconds())
			if e.AvgLatMs == 0 {
				e.AvgLatMs = ms
			} else {
				e.AvgLatMs = 0.7*e.AvgLatMs + 0.3*ms
			}
		}
	} else {
		e.EMARate = (1 - geneEMAAlpha) * e.EMARate
		noteGeneFailure(&np.Symptoms, g, symptom, wire)
	}
	np.Updated = now
	prunePop(np)
	s.rev++
}

func noteGeneFailure(sym *geneSymptoms, g Gene, symptom Symptom, wire WireVerdict) {
	switch g.SplitMode {
	case asn_bypass.SplitModeRecord:
		sym.RecordFails++
	case asn_bypass.SplitModeTCP:
		sym.TCPFails++
	case asn_bypass.SplitModeMixed:
		sym.MixedFails++
	}
	if g.DropPQ {
		sym.DropPQFails++
	} else {
		sym.KeepPQFails++
	}
	if g.PauseMs == 0 {
		sym.ZeroPauseFails++
	}
	if !g.PadToMSS {
		sym.UnpaddedFails++
	}
	if symptom == SymptomHelloReset || wire == WireForgedReset {
		sym.FastResetFails++
	}
	if symptom == SymptomHelloSilent || wire == WireHelloDropped {
		sym.SilentFails++
	}
}

func symptomPrior(g Gene, sym geneSymptoms) float64 {
	score := 0.5
	if sym.RecordFails >= 2 {
		if g.SplitMode == asn_bypass.SplitModeTCP && sym.TCPFails <= sym.RecordFails/2 {
			score += 0.25
		} else if g.SplitMode == asn_bypass.SplitModeMixed && sym.MixedFails <= sym.RecordFails/2 {
			score += 0.22
		} else if g.SplitMode == asn_bypass.SplitModeRecord {
			score -= 0.15
		}
	}
	if sym.TCPFails >= 2 && sym.MixedFails < sym.TCPFails && g.SplitMode == asn_bypass.SplitModeMixed {
		score += 0.20
	}
	if sym.DropPQFails > sym.KeepPQFails && (!g.DropPQ || g.PadToMSS) {
		score += 0.15
	}
	if sym.KeepPQFails > sym.DropPQFails+1 && g.DropPQ {
		score += 0.12
	}
	if sym.ZeroPauseFails >= 2 && g.PauseMs > 0 {
		score += 0.12
	}
	if sym.FastResetFails >= 2 {
		if g.DropECH {
			score += 0.10
		}
		if g.SplitPos == asn_bypass.SplitPosEarly || g.SplitPos == asn_bypass.SplitPosMidSNI {
			score += 0.10
		}
	}
	if sym.SilentFails >= 2 {
		if g.SplitPos == asn_bypass.SplitPosMSSCross {
			score += 0.12
		}
		if g.PadToMSS {
			score += 0.10
		}
	}
	if score < 0.05 {
		return 0.05
	}
	if score > 0.99 {
		return 0.99
	}
	return score
}

func (s *GenePool) breedGuided(np *netGenePool) Gene {
	if len(np.Pop) == 0 {
		return Gene{Records: 2, SplitMode: asn_bypass.SplitModeTCP, SplitPos: asn_bypass.SplitPosMSSCross}
	}
	pick := func() Gene {
		if len(np.Pop) == 1 {
			return np.Pop[0].Gene
		}
		a := np.Pop[s.rng.Intn(len(np.Pop))]
		b := np.Pop[s.rng.Intn(len(np.Pop))]
		if a.rate() >= b.rate() {
			return a.Gene
		}
		return b.Gene
	}
	if len(np.Pop) >= 2 && s.rng.Float64() < geneCross {
		a := pick()
		b := pick()
		child := Gene{
			Ident:      a.Ident,
			Records:    b.Records,
			PauseMs:    b.PauseMs,
			Scramble:   a.Scramble,
			PhantomTTL: b.PhantomTTL,
			SplitMode:  a.SplitMode,
			SplitPos:   b.SplitPos,
			DropPQ:     a.DropPQ,
			DropECH:    b.DropECH,
			PadToMSS:   b.PadToMSS,
		}
		return s.mutate(child, np.Symptoms)
	}
	return s.mutate(pick(), np.Symptoms)
}

func (s *GenePool) mutate(g Gene, sym geneSymptoms) Gene {
	dims := 8
	if s.allowWireMut {
		dims = 10
	}
	flips := 1
	if s.rng.Float64() < 0.35 {
		flips = 2
	}
	for i := 0; i < flips; i++ {
		switch s.rng.Intn(dims) {
		case 0:
			if s.idents > 1 {
				g.Ident = (g.Ident + 1 + s.rng.Intn(s.idents-1)) % s.idents
			}
		case 1:
			g.Records = geneRecordSteps[s.rng.Intn(len(geneRecordSteps))]
		case 2:
			if sym.ZeroPauseFails >= 2 && s.rng.Float64() < 0.7 {
				g.PauseMs = genePauseSteps[1+s.rng.Intn(len(genePauseSteps)-1)]
			} else {
				g.PauseMs = genePauseSteps[s.rng.Intn(len(genePauseSteps))]
			}
		case 3:
			if sym.RecordFails >= 2 && s.rng.Float64() < 0.75 {
				g.SplitMode = 1 + s.rng.Intn(geneSplitModes-1)
			} else {
				g.SplitMode = s.rng.Intn(geneSplitModes)
			}
		case 4:
			g.SplitPos = s.rng.Intn(geneSplitPositions)
		case 5:
			g.DropPQ = !g.DropPQ
		case 6:
			g.DropECH = !g.DropECH
		case 7:
			g.PadToMSS = !g.PadToMSS
		case 8:
			g.Scramble = s.rng.Intn(geneScrambleModes)
		default:
			g.PhantomTTL = genePhantomTTLs[s.rng.Intn(len(genePhantomTTLs))]
		}
	}
	if !s.allowWireMut {
		g.Scramble = 0
		g.PhantomTTL = 0
	}
	return g
}

func (s *GenePool) clampGene(g Gene) Gene {
	if s.idents > 0 {
		g.Ident %= s.idents
		if g.Ident < 0 {
			g.Ident += s.idents
		}
	}
	if g.Records < 1 {
		g.Records = 1
	}
	if g.Records > geneMaxRecords {
		g.Records = geneMaxRecords
	}
	if g.PauseMs < 0 {
		g.PauseMs = 0
	}
	if g.PauseMs > geneMaxPause {
		g.PauseMs = geneMaxPause
	}
	if g.SplitMode < 0 || g.SplitMode >= geneSplitModes {
		g.SplitMode = asn_bypass.SplitModeRecord
	}
	if g.SplitPos < 0 || g.SplitPos >= geneSplitPositions {
		g.SplitPos = asn_bypass.SplitPosAuto
	}
	return g
}

func bestGene(pop []*geneStat) *geneStat {
	if len(pop) == 0 {
		return nil
	}
	best := pop[0]
	for _, e := range pop[1:] {
		if e.rate() > best.rate() || (e.rate() == best.rate() && e.Total > best.Total) {
			best = e
		}
	}
	return best
}

func findGene(pop []*geneStat, g Gene) *geneStat {
	for _, e := range pop {
		if e.Gene == g {
			return e
		}
	}
	return nil
}

func prunePop(np *netGenePool) {
	if len(np.Pop) <= genePopCap {
		return
	}
	sort.Slice(np.Pop, func(i, j int) bool { return np.Pop[i].rate() > np.Pop[j].rate() })
	np.Pop = np.Pop[:genePopCap]
}

func (s *GenePool) pruneNetsLocked() {
	if len(s.nets) <= geneNetCap {
		return
	}
	var oldestKey string
	oldestAt := int64(math.MaxInt64)
	for k, np := range s.nets {
		if np.Updated < oldestAt {
			oldestAt = np.Updated
			oldestKey = k
		}
	}
	if oldestKey != "" {
		delete(s.nets, oldestKey)
	}
}

func (s *GenePool) Save(path string) error {
	s.mu.Lock()
	if s.rev == s.saved {
		s.mu.Unlock()
		return nil
	}
	rev := s.rev
	snap := genePoolSnapshot{Version: 1, Nets: s.nets}
	data, err := json.Marshal(snap)
	s.mu.Unlock()
	if err != nil {
		return err
	}
	if err := AtomicWriteFile(path, data, 0o600); err != nil {
		return err
	}
	s.mu.Lock()
	s.saved = rev
	s.mu.Unlock()
	return nil
}

func (s *GenePool) Load(path string) error {
	var snap genePoolSnapshot
	if err := ReadJSONWithBackup(path, &snap); err != nil {
		return err
	}
	if snap.Nets == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nets = map[string]*netGenePool{}
	for k, np := range snap.Nets {
		if np == nil || len(np.Pop) == 0 {
			continue
		}
		valid := make([]*geneStat, 0, len(np.Pop))
		for _, e := range np.Pop {
			if e == nil {
				continue
			}
			e.Gene = s.clampGene(e.Gene)
			if e.EMARate <= 0 && e.Total == 0 {
				e.EMARate = geneEMAInit
			}
			valid = append(valid, e)
		}
		if len(valid) > 0 {
			np.Pop = valid
			prunePop(np)
			s.nets[k] = np
		}
	}
	s.saved = s.rev
	return nil
}

var (
	sharedGenesMu sync.Mutex
	sharedGenes   *GenePool
)

func SharedGenePool(idents int) *GenePool {
	sharedGenesMu.Lock()
	defer sharedGenesMu.Unlock()
	if sharedGenes == nil {
		sharedGenes = NewGenePool(idents)
	} else if idents > 0 {
		sharedGenes.SetIdents(idents)
	}
	return sharedGenes
}

func SaveGenePool(path string) error {
	sharedGenesMu.Lock()
	p := sharedGenes
	sharedGenesMu.Unlock()
	if p == nil {
		return nil
	}
	return p.Save(path)
}

func LoadGenePool(path string) error {
	return SharedGenePool(fingerprint.PresetCount()).Load(path)
}

func (s *GenePool) Reset() {
	s.mu.Lock()
	s.nets = map[string]*netGenePool{}
	s.rev++
	s.saved = s.rev
	s.mu.Unlock()
}

func ResetGenePool() {
	sharedGenesMu.Lock()
	p := sharedGenes
	sharedGenesMu.Unlock()
	if p != nil {
		p.Reset()
	}
}
