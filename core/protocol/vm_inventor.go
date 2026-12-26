package protocol

import (
	"encoding/json"
	"fmt"
	"math"
	mrand "math/rand"
	"sort"
	"sync"
	"time"

	"github.com/nekoskin/whispera/core/asn_bypass"
)

// InventedProgramRecord tracks real-world wire performance of an invented BypassVM program.
type InventedProgramRecord struct {
	Program   asn_bypass.VMProgram `json:"program"`
	Context   string               `json:"context"`
	Wins      int                  `json:"wins"`
	Trials    int                  `json:"trials"`
	Fails     int                  `json:"fails"`
	EMA       float64              `json:"ema"`
	AvgLatMs  float64              `json:"avg_lat_ms,omitempty"`
	Minimized bool                 `json:"minimized,omitempty"`
	CreatedAt int64                `json:"created_at"`
	LastUsed  int64                `json:"last_used"`
}

func (r *InventedProgramRecord) Rate() float64 {
	if r.Trials == 0 {
		return 0.5
	}
	lap := float64(r.Wins+1) / float64(r.Trials+2)
	return 0.35*lap + 0.65*r.EMA
}

type vmInventorDisk struct {
	Version      int                                            `json:"version"`
	SavedAt      int64                                          `json:"saved_at"`
	Programs     map[string]*InventedProgramRecord              `json:"programs"`
	FailedOpRate map[string][asn_bypass.VMOpcodeCount]float64   `json:"failed_op_rate,omitempty"`
	OOBFailCount map[string]int                                 `json:"oob_fail_count,omitempty"`
}

// VMInventor autonomously invents, mutates, crosses over, and minimizes BypassVM
// bytecode programs using VMGeneratorNet + genetic search, persisting discoveries
// atomically to invented-programs.json.
type VMInventor struct {
	mu           sync.Mutex
	path         string
	caps         asn_bypass.VMCaps
	gen          *VMGeneratorNet
	programs     map[string]*InventedProgramRecord
	failedOpRate map[string][asn_bypass.VMOpcodeCount]float64
	oobFailCount map[string]int
	dirty        bool
	lastSave     time.Time
	rng          *mrand.Rand
}

var (
	sharedVMInvOnce sync.Once
	sharedVMInvInst *VMInventor
)

// SharedVMInventor returns the singleton autonomous BypassVM program inventor.
func SharedVMInventor() *VMInventor {
	sharedVMInvOnce.Do(func() {
		sharedVMInvInst = NewVMInventor("", asn_bypass.DefaultCaps(), SharedVMGenerator())
	})
	return sharedVMInvInst
}

func NewVMInventor(path string, caps asn_bypass.VMCaps, gen *VMGeneratorNet) *VMInventor {
	inv := &VMInventor{
		path:         path,
		caps:         caps,
		gen:          gen,
		programs:     map[string]*InventedProgramRecord{},
		failedOpRate: map[string][asn_bypass.VMOpcodeCount]float64{},
		oobFailCount: map[string]int{},
		rng:          mrand.New(mrand.NewSource(time.Now().UnixNano())),
	}
	if path != "" {
		_ = inv.Load(path)
	}
	return inv
}

func (v *VMInventor) ConfigurePath(path string) {
	v.mu.Lock()
	v.path = path
	v.mu.Unlock()
	if path != "" {
		_ = v.Load(path)
	}
}

func (v *VMInventor) Load(path string) error {
	var disk vmInventorDisk
	if err := ReadJSONWithBackup(path, &disk); err != nil {
		return err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if disk.Programs != nil {
		for k, rec := range disk.Programs {
			if rec == nil || len(rec.Program.Ops) == 0 {
				continue
			}
			san := rec.Program.Sanitize(v.caps)
			if san == nil {
				continue
			}
			rec.Program = *san
			v.programs[k] = rec
		}
	}
	if disk.FailedOpRate != nil {
		v.failedOpRate = disk.FailedOpRate
	}
	if disk.OOBFailCount != nil {
		v.oobFailCount = disk.OOBFailCount
	}
	return nil
}

func (v *VMInventor) Save() error {
	return v.saveWithInterval(0)
}

func (v *VMInventor) SaveDebounced(minInterval time.Duration) error {
	return v.saveWithInterval(minInterval)
}

func (v *VMInventor) saveWithInterval(minInterval time.Duration) error {
	v.mu.Lock()
	if v.path == "" || !v.dirty {
		v.mu.Unlock()
		return nil
	}
	if minInterval > 0 && !v.lastSave.IsZero() && time.Since(v.lastSave) < minInterval {
		v.mu.Unlock()
		return nil
	}
	disk := vmInventorDisk{
		Version:      1,
		SavedAt:      time.Now().Unix(),
		Programs:     v.programs,
		FailedOpRate: v.failedOpRate,
		OOBFailCount: v.oobFailCount,
	}
	raw, err := json.MarshalIndent(disk, "", "  ")
	path := v.path
	if err == nil {
		v.dirty = false
		v.lastSave = time.Now()
	}
	v.mu.Unlock()
	if err != nil {
		return err
	}
	return AtomicWriteFile(path, raw, 0o600)
}

// Observe records the real wire result of executing a VMProgram and updates
// per-opcode failure feedback so VMGeneratorNet adapts away from blocked patterns.
func (v *VMInventor) Observe(ctx string, prog *asn_bypass.VMProgram, alive bool, lat time.Duration) {
	if prog == nil || len(prog.Ops) == 0 {
		return
	}
	san := prog.Sanitize(v.caps)
	key := san.Key()
	now := time.Now().Unix()

	v.mu.Lock()
	rec := v.programs[key]
	if rec == nil {
		rec = &InventedProgramRecord{
			Program:   *san,
			Context:   ctx,
			EMA:       0.5,
			CreatedAt: now,
		}
		v.programs[key] = rec
	}
	rec.Trials++
	rec.LastUsed = now
	outcome := 0.0
	if alive {
		rec.Wins++
		rec.Fails = 0
		outcome = 1.0
		if lat > 0 {
			ms := float64(lat.Milliseconds())
			if rec.AvgLatMs == 0 {
				rec.AvgLatMs = ms
			} else {
				rec.AvgLatMs = 0.75*rec.AvgLatMs + 0.25*ms
			}
		}
	} else {
		rec.Fails++
	}
	rec.EMA = 0.70*rec.EMA + 0.30*outcome

	// Update per-opcode failure histogram for this context so the neural generator
	// avoids opcodes that keep getting reset on this specific network.
	rates := v.failedOpRate[ctx]
	seenOp := [asn_bypass.VMOpcodeCount]bool{}
	for _, in := range san.Ops {
		if int(in.Op) < len(rates) && !seenOp[in.Op] {
			seenOp[in.Op] = true
			if alive {
				rates[in.Op] *= 0.65
			} else {
				rates[in.Op] = 0.75*rates[in.Op] + 0.25
			}
			if in.Op == asn_bypass.OpSendOOB {
				if alive {
					v.oobFailCount[ctx] = 0
				} else {
					v.oobFailCount[ctx]++
				}
			}
		}
	}
	v.failedOpRate[ctx] = rates

	// Bound persisted library to top 48 programs by empirical score.
	if len(v.programs) > 48 {
		type item struct {
			k string
			s float64
		}
		list := make([]item, 0, len(v.programs))
		for k, r := range v.programs {
			list = append(list, item{k, r.Rate() + 0.05*math.Min(float64(r.Wins), 5)})
		}
		sort.Slice(list, func(i, j int) bool { return list[i].s > list[j].s })
		for i := 48; i < len(list); i++ {
			delete(v.programs, list[i].k)
		}
	}
	v.dirty = true
	v.mu.Unlock()

	if alive && rec.Wins >= 2 {
		_ = v.Save()
	} else {
		_ = v.SaveDebounced(5 * time.Second)
	}
}

// BuildFeatures assembles the 32-dim sensor & belief feature vector for VMGeneratorNet.
func (v *VMInventor) BuildFeatures(ctx string, beliefs [hypCount]float64, dpiHops, consecFails int, ev ThinkEvidence) [VMFeatureDim]float32 {
	var f [VMFeatureDim]float32
	for i := 0; i < int(hypCount) && i < 9; i++ {
		f[i] = float32(beliefs[i])
	}
	f[9] = float32(ev.NeuralConf)
	f[10] = float32(ev.ThrottleRisk)
	f[11] = float32(ev.SigRisk)
	f[12] = float32(math.Min(ev.SigDivergence, 2.0) / 2.0)
	f[13] = float32(math.Min(float64(consecFails), 10.0) / 10.0)
	f[14] = float32(math.Min(float64(dpiHops), 16.0) / 16.0)

	v.mu.Lock()
	rates := v.failedOpRate[ctx]
	oobFails := v.oobFailCount[ctx]
	v.mu.Unlock()

	if v.caps&asn_bypass.CapOOB != 0 && oobFails < 4 {
		f[15] = 1.0
	}
	if v.caps&asn_bypass.CapL3Raw != 0 {
		f[16] = 1.0
	}
	f[17] = float32(math.Min(beliefEntropy(beliefs)/3.2, 1.0))
	f[18] = float32(ev.QUICProb)
	f[19] = float32(math.Min(float64(ev.BurnedJA4s)/8.0, 1.0))
	for i := 0; i < 12 && i+1 < int(asn_bypass.VMOpcodeCount); i++ {
		f[20+i] = float32(rates[i+1])
	}
	return f
}

// InventCandidates generates a diverse batch of BypassVM recipes for BypassThinker:
//   - Neural autoregressive synthesis from VMGeneratorNet (Self-Play trained)
//   - Proven invented programs from episodic memory (and minimized variants!)
//   - Genetic crossover & mutations of top winners
//   - Built-in OOB + TinyHeader + RecordVer archetypes when neural weights are unavailable or exploring
func (v *VMInventor) InventCandidates(ctx string, beliefs [hypCount]float64, dpiHops, consecFails int, ev ThinkEvidence, budget int) []BypassRecipe {
	if budget <= 0 {
		budget = 8
	}
	feat := v.BuildFeatures(ctx, beliefs, dpiHops, consecFails, ev)
	topH, _ := topHypothesis(beliefs)

	v.mu.Lock()
	caps := v.caps
	if v.oobFailCount[ctx] >= 4 {
		// Auto-disable OOB on networks/servers that reject URG bytes repeatedly.
		caps &^= asn_bypass.CapOOB
	}

	var winners []*InventedProgramRecord
	for _, r := range v.programs {
		if r.Wins >= 1 && r.Fails < 3 {
			winners = append(winners, r)
		}
	}
	sort.Slice(winners, func(i, j int) bool { return winners[i].Rate() > winners[j].Rate() })

	// 1. Collect candidate VMPrograms.
	seen := map[string]bool{}
	var progs []*asn_bypass.VMProgram
	addProg := func(p *asn_bypass.VMProgram) {
		if p == nil {
			return
		}
		san := p.Sanitize(caps)
		if san == nil {
			return
		}
		k := san.Key()
		if seen[k] {
			return
		}
		seen[k] = true
		progs = append(progs, san)
	}

	// (a) Top proven inventions + passive online minimization candidate.
	for i := 0; i < len(winners) && i < 2; i++ {
		cp := winners[i].Program.Clone()
		addProg(cp)
		// If a proven winner is long (>=5 ops), propose a 1-op shorter variant to minimize latency!
		if winners[i].Wins >= 3 && len(cp.Ops) >= 5 {
			if shrunk := dropOneOp(cp, caps, v.rng); shrunk != nil {
				shrunk.Origin = "vm-minimized"
				addProg(shrunk)
			}
		}
	}

	// (b) Neural autoregressive invention via Self-Play VMGeneratorNet.
	if v.gen != nil && v.gen.Loaded {
		temps := []float64{0.45, 0.80, 1.05, 1.25}
		for _, temp := range temps {
			if len(progs) >= budget {
				break
			}
			p, _ := v.gen.Generate(feat, caps, temp, v.rng)
			addProg(p)
		}
	}

	// (c) Genetic crossover + mutation of proven winners.
	if len(winners) >= 2 {
		child := CrossoverVMPrograms(&winners[0].Program, &winners[1].Program, caps, v.rng)
		addProg(child)
	}
	if len(winners) >= 1 {
		addProg(MutateVMProgram(&winners[0].Program, caps, v.rng))
	}

	// (d) Causal VM archetypes (OOB + TLS-1.0 record ver + TinyHeader + Multi-layer cascade)
	// ensuring strong exploration even on cold start.
	for _, arch := range vmArchetypes(topH, caps) {
		if len(progs) >= budget+2 {
			break
		}
		addProg(arch)
	}

	// Also mutate one archetype when under consecutive failures to invent fresh variants.
	if consecFails >= 1 && len(progs) > 0 {
		base := progs[v.rng.Intn(len(progs))]
		addProg(MutateVMProgram(base, caps, v.rng))
	}
	v.mu.Unlock()

	// Convert VMPrograms into executable BypassRecipes.
	out := make([]BypassRecipe, 0, len(progs))
	for _, p := range progs {
		ident := p.Ident
		if ev.Presets > 0 {
			ident = ident % ev.Presets
		}
		r := BypassRecipe{
			Origin:     p.Origin,
			Hypothesis: topH.String(),
			Hello: HelloProgramSpec{
				Ident:       ident,
				SplitMode:   asn_bypass.SplitModeVM,
				Records:     max(2, countVMRecords(p)),
				Scramble:    p.Scramble,
				DropPQ:      p.DropPQ,
				DropECH:     p.DropECH,
				PadToMSS:    p.PadTarget >= 1460,
				PadTarget:   p.PadTarget,
				SplitJitter: ev.SigAction.SplitJitterBytes,
				PauseJitter: ev.SigAction.PauseJitterMs,
				PadJitter:   ev.SigAction.PadJitterBytes,
				VM:          p,
			},
			Post: PostHandshakeSpec{
				DisableQUIC:   topH == HypQUICBlocked || topH == HypStatefulDPI || ev.QUICProb < 0.3,
				OpeningSplit:  ev.SigAction.OpeningSplit,
				OpeningJitter: ev.SigAction.OpeningJitter,
				JA4RotateProb: ev.SigAction.JA4RotateProb,
			},
			Reasoning: "autonomous BypassVM invention: " + p.Summary(),
		}
		r.EnsureID()
		out = append(out, r)
	}
	return out
}

func vmArchetypes(topH CensorHypothesis, caps asn_bypass.VMCaps) []*asn_bypass.VMProgram {
	var list []*asn_bypass.VMProgram
	if caps&asn_bypass.CapOOB != 0 {
		// Classic mobile stateful TSPU killer: 1-byte TLS record + MSG_OOB + SNI mid cascade + Scramble 1
		list = append(list, &asn_bypass.VMProgram{
			Origin:   "vm-archetype",
			Scramble: 1,
			Ops: []asn_bypass.VMInst{
				{Op: asn_bypass.OpSetRecordVer, Arg1: 1}, // 0x0301
				{Op: asn_bypass.OpCutTLS, Anchor: asn_bypass.AnchorByte1},
				{Op: asn_bypass.OpSendOOB, Arg1: 'a'},
				{Op: asn_bypass.OpPause, Arg1: 3},
				{Op: asn_bypass.OpSplitRecordTCP, Anchor: asn_bypass.AnchorSNIMid, Arg2: 3},
				{Op: asn_bypass.OpFlushRest, Arg1: 1},
			},
		})
		// Pure TCP stream + SNI-mid OOB + tiny send buffer (bypasses TLS record reassembly checks)
		list = append(list, &asn_bypass.VMProgram{
			Origin:   "vm-archetype",
			Scramble: 2,
			Ops: []asn_bypass.VMInst{
				{Op: asn_bypass.OpSetSndBuf, Arg1: 1}, // 4KB
				{Op: asn_bypass.OpCutTCP, Anchor: asn_bypass.AnchorSNIFirst},
				{Op: asn_bypass.OpSendOOB, Arg1: 0x20},
				{Op: asn_bypass.OpPause, Arg1: 4},
				{Op: asn_bypass.OpCutTCP, Anchor: asn_bypass.AnchorSNIMid},
				{Op: asn_bypass.OpFlushRest, Arg1: 0},
			},
		})
	}
	// Tiny 2-byte TLS header TCP split + polymorphic jitter + 0x0301 + microburst over SNI
	list = append(list, &asn_bypass.VMProgram{
		Origin:    "vm-archetype",
		Scramble:  1,
		PadTarget: 1560,
		Ops: []asn_bypass.VMInst{
			{Op: asn_bypass.OpSetRecordVer, Arg1: 1},
			{Op: asn_bypass.OpJitter, Arg1: 4, Arg2: 2},
			{Op: asn_bypass.OpTCPTinyHeader, Arg1: 2},
			{Op: asn_bypass.OpCutTLS, Anchor: asn_bypass.AnchorBeforeSNI},
			{Op: asn_bypass.OpPause, Arg1: 4},
			{Op: asn_bypass.OpSplitRecordTCP, Anchor: asn_bypass.AnchorSNIMid, Arg2: 3},
			{Op: asn_bypass.OpFlushRest, Arg1: 2},
		},
	})
	if topH == HypBigHelloPQ || topH == HypFragDetect {
		list = append(list, &asn_bypass.VMProgram{
			Origin:   "vm-archetype",
			DropPQ:   true,
			Scramble: 2,
			Ops: []asn_bypass.VMInst{
				{Op: asn_bypass.OpJitter, Arg1: 3, Arg2: 1},
				{Op: asn_bypass.OpCutTCP, Anchor: asn_bypass.AnchorSNIMid},
				{Op: asn_bypass.OpPause, Arg1: 2},
				{Op: asn_bypass.OpFlushRest, Arg1: 0},
			},
		})
	}
	return list
}

func countVMRecords(p *asn_bypass.VMProgram) int {
	if p == nil {
		return 1
	}
	n := 1
	for _, op := range p.Ops {
		switch op.Op {
		case asn_bypass.OpCutTLS, asn_bypass.OpSplitRecordTCP:
			n++
		case asn_bypass.OpMicroBurst:
			n += max(2, op.Arg1)
		}
	}
	return n
}

// MutateVMProgram applies 1-2 genetic mutations to a BypassVM program to invent
// novel bypass strategies.
func MutateVMProgram(base *asn_bypass.VMProgram, caps asn_bypass.VMCaps, rng *mrand.Rand) *asn_bypass.VMProgram {
	if base == nil {
		return nil
	}
	if rng == nil {
		rng = mrand.New(mrand.NewSource(time.Now().UnixNano()))
	}
	cp := base.Clone()
	cp.Origin = "vm-mutated"

	allowedOps := make([]asn_bypass.VMOpcode, 0, asn_bypass.VMOpcodeCount)
	for op := asn_bypass.VMOpcode(1); op < asn_bypass.VMOpcodeCount; op++ {
		if caps&op.RequiresCap() != 0 {
			allowedOps = append(allowedOps, op)
		}
	}

	nMuts := 1 + rng.Intn(2)
	for m := 0; m < nMuts; m++ {
		kind := rng.Intn(7)
		switch kind {
		case 0: // Insert a new atomic opcode at random position
			if len(cp.Ops) < asn_bypass.VMMaxOps && len(allowedOps) > 0 {
				op := allowedOps[rng.Intn(len(allowedOps))]
				inst := asn_bypass.VMInst{
					Op:     op,
					Anchor: asn_bypass.VMAnchor(rng.Intn(int(asn_bypass.VMAnchorCount))),
					Arg1:   DecodeVMArg1(op, rng.Intn(VMArg1Buckets)),
					Arg2:   DecodeVMArg2(op, rng.Intn(VMArg2Buckets)),
				}
				pos := rng.Intn(len(cp.Ops) + 1)
				cp.Ops = append(cp.Ops, asn_bypass.VMInst{})
				copy(cp.Ops[pos+1:], cp.Ops[pos:])
				cp.Ops[pos] = inst
			}
		case 1: // Delete one instruction (keeps program lean)
			if len(cp.Ops) > 2 {
				pos := rng.Intn(len(cp.Ops))
				cp.Ops = append(cp.Ops[:pos], cp.Ops[pos+1:]...)
			}
		case 2: // Mutate anchor of a cut/burst op
			if len(cp.Ops) > 0 {
				idx := rng.Intn(len(cp.Ops))
				cp.Ops[idx].Anchor = asn_bypass.VMAnchor(rng.Intn(int(asn_bypass.VMAnchorCount)))
			}
		case 3: // Mutate Arg1/Arg2
			if len(cp.Ops) > 0 {
				idx := rng.Intn(len(cp.Ops))
				op := cp.Ops[idx].Op
				cp.Ops[idx].Arg1 = DecodeVMArg1(op, rng.Intn(VMArg1Buckets))
				cp.Ops[idx].Arg2 = DecodeVMArg2(op, rng.Intn(VMArg2Buckets))
			}
		case 4: // Swap two adjacent instructions
			if len(cp.Ops) >= 2 {
				idx := rng.Intn(len(cp.Ops) - 1)
				cp.Ops[idx], cp.Ops[idx+1] = cp.Ops[idx+1], cp.Ops[idx]
			}
		case 5: // Flip cut family (CutTLS <-> CutTCP <-> SplitRecordTCP)
			for i := range cp.Ops {
				switch cp.Ops[i].Op {
				case asn_bypass.OpCutTLS:
					if rng.Intn(2) == 0 {
						cp.Ops[i].Op = asn_bypass.OpSplitRecordTCP
						cp.Ops[i].Arg2 = 3
					} else {
						cp.Ops[i].Op = asn_bypass.OpCutTCP
					}
					break
				case asn_bypass.OpCutTCP:
					cp.Ops[i].Op = asn_bypass.OpCutTLS
					break
				case asn_bypass.OpSplitRecordTCP:
					cp.Ops[i].Op = asn_bypass.OpCutTLS
					break
				}
			}
		case 6: // Mutate TLS pre-wire metadata (Scramble / DropPQ / PadTarget)
			switch rng.Intn(3) {
			case 0:
				cp.Scramble = rng.Intn(4)
			case 1:
				cp.DropPQ = !cp.DropPQ
			case 2:
				pads := []int{0, 1520, 1620}
				cp.PadTarget = pads[rng.Intn(len(pads))]
			}
		}
	}
	return cp.Sanitize(caps)
}

// CrossoverVMPrograms splices prefix instructions from `a` with suffix instructions from `b`.
func CrossoverVMPrograms(a, b *asn_bypass.VMProgram, caps asn_bypass.VMCaps, rng *mrand.Rand) *asn_bypass.VMProgram {
	if a == nil || b == nil || len(a.Ops) == 0 || len(b.Ops) == 0 {
		return nil
	}
	if rng == nil {
		rng = mrand.New(mrand.NewSource(time.Now().UnixNano()))
	}
	cutA := 1 + rng.Intn(len(a.Ops))
	cutB := rng.Intn(len(b.Ops))
	ops := make([]asn_bypass.VMInst, 0, cutA+len(b.Ops)-cutB)
	ops = append(ops, a.Ops[:cutA]...)
	ops = append(ops, b.Ops[cutB:]...)

	child := &asn_bypass.VMProgram{
		Version:   1,
		Origin:    "vm-crossover",
		Ops:       ops,
		Scramble:  a.Scramble,
		DropPQ:    b.DropPQ,
		DropECH:   a.DropECH || b.DropECH,
		PadTarget: b.PadTarget,
		Ident:     a.Ident,
	}
	return child.Sanitize(caps)
}

func dropOneOp(p *asn_bypass.VMProgram, caps asn_bypass.VMCaps, rng *mrand.Rand) *asn_bypass.VMProgram {
	if p == nil || len(p.Ops) <= 2 {
		return nil
	}
	idx := rng.Intn(len(p.Ops))
	cp := p.Clone()
	cp.Ops = append(cp.Ops[:idx], cp.Ops[idx+1:]...)
	return cp.Sanitize(caps)
}

// MinimizeVMProgram performs Geneva-style delta minimization: removes redundant
// instructions one by one as long as verifyFn(candidate) still succeeds.
func MinimizeVMProgram(prog *asn_bypass.VMProgram, caps asn_bypass.VMCaps, verifyFn func(*asn_bypass.VMProgram) bool) *asn_bypass.VMProgram {
	if prog == nil || verifyFn == nil {
		return prog
	}
	best := prog.Sanitize(caps)
	changed := true
	for changed && len(best.Ops) > 1 {
		changed = false
		for i := len(best.Ops) - 1; i >= 0; i-- {
			cand := best.Clone()
			cand.Ops = append(cand.Ops[:i], cand.Ops[i+1:]...)
			cand = cand.Sanitize(caps)
			if cand == nil || len(cand.Ops) >= len(best.Ops) {
				continue
			}
			if verifyFn(cand) {
				cand.Origin = "vm-minimized"
				best = cand
				changed = true
				break
			}
		}
	}
	return best
}

// WorldModelPredictVM predicts P(survive | vmProgram, hypothesis) from the actual
// atomic opcodes inside a BypassVM program.
func WorldModelPredictVM(p *asn_bypass.VMProgram, h CensorHypothesis) float64 {
	if p == nil || len(p.Ops) == 0 {
		return 0.5
	}
	var hasOOB, hasTinyHdr, hasVerMod, hasCasc, hasCutTLS, hasCutTCP, hasSNICut, hasJitter, hasPause, hasBurst bool
	recCount := 1
	totalPause := 0
	for _, in := range p.Ops {
		switch in.Op {
		case asn_bypass.OpSendOOB:
			hasOOB = true
		case asn_bypass.OpTCPTinyHeader:
			hasTinyHdr = true
		case asn_bypass.OpSetRecordVer:
			if in.Arg1 > 0 {
				hasVerMod = true
			}
		case asn_bypass.OpSplitRecordTCP:
			hasCasc = true
			recCount++
		case asn_bypass.OpCutTLS:
			hasCutTLS = true
			recCount++
		case asn_bypass.OpCutTCP:
			hasCutTCP = true
		case asn_bypass.OpJitter:
			if in.Arg1 > 0 {
				hasJitter = true
			}
		case asn_bypass.OpPause:
			hasPause = true
			totalPause += in.Arg1
		case asn_bypass.OpMicroBurst:
			hasBurst = true
			recCount += max(2, in.Arg1)
		}
		if in.Anchor == asn_bypass.AnchorSNIFirst || in.Anchor == asn_bypass.AnchorSNIMid || in.Anchor == asn_bypass.AnchorBeforeSNI {
			hasSNICut = true
		}
	}

	switch h {
	case HypClean:
		if hasOOB || recCount > 6 {
			return 0.88
		}
		return 0.96
	case HypStatelessDPI:
		score := 0.35
		if hasSNICut {
			score += 0.30
		}
		if hasCutTLS || hasCasc || hasCutTCP {
			score += 0.22
		}
		if hasOOB || hasTinyHdr {
			score += 0.08
		}
		return math.Min(0.95, score)
	case HypStatefulDPI:
		score := 0.20
		if hasOOB {
			score += 0.36 // MSG_OOB breaks naive stateful TCP stream reassemblers
		}
		if hasCasc || hasTinyHdr {
			score += 0.22
		}
		if hasVerMod {
			score += 0.08
		}
		if p.Scramble >= 1 {
			score += 0.14
		}
		if hasPause && totalPause >= 3 {
			score += 0.08
		}
		if hasSNICut {
			score += 0.07
		}
		return math.Min(0.96, score)
	case HypBigHelloPQ:
		if p.DropPQ {
			return 0.90
		}
		if hasCutTCP || hasOOB {
			return 0.65
		}
		return 0.28
	case HypFragDetect:
		if hasBurst || recCount >= 5 {
			return 0.22
		}
		if hasCutTCP && !hasCutTLS {
			return 0.86
		}
		if hasOOB && recCount <= 3 {
			return 0.80
		}
		return 0.55
	case HypFingerprintDPI:
		score := 0.40
		if p.Scramble >= 1 {
			score += 0.28
		}
		if hasVerMod {
			score += 0.10
		}
		if hasJitter {
			score += 0.12
		}
		return math.Min(0.92, score)
	case HypSignatureDPI:
		score := 0.32
		if hasJitter {
			score += 0.24
		}
		if p.Scramble >= 1 {
			score += 0.18
		}
		if hasOOB || hasTinyHdr {
			score += 0.14
		}
		if hasCasc {
			score += 0.10
		}
		return math.Min(0.95, score)
	case HypVolumeOrThrottle, HypQUICBlocked:
		return 0.72
	default:
		return 0.60
	}
}

// ListInventions returns a human-readable snapshot of invented programs sorted by win rate.
func (v *VMInventor) ListInventions() []InventedProgramRecord {
	v.mu.Lock()
	defer v.mu.Unlock()
	out := make([]InventedProgramRecord, 0, len(v.programs))
	for _, r := range v.programs {
		out = append(out, *r)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Wins != out[j].Wins {
			return out[i].Wins > out[j].Wins
		}
		return out[i].Rate() > out[j].Rate()
	})
	return out
}

// StatsSummary formats a concise status line for logs / AI chat.
func (v *VMInventor) StatsSummary() string {
	v.mu.Lock()
	defer v.mu.Unlock()
	proven := 0
	for _, r := range v.programs {
		if r.Wins >= 2 {
			proven++
		}
	}
	genInfo := "unloaded"
	if v.gen != nil && v.gen.Loaded {
		genInfo = fmt.Sprintf("loaded(%dk params)", v.gen.ParamCount/1000)
	}
	return fmt.Sprintf("VMInventor[gen=%s caps=0x%x stored=%d proven=%d]", genInfo, uint32(v.caps), len(v.programs), proven)
}

// ResetAll clears all stored invented BypassVM programs and per-opcode failure history.
func (v *VMInventor) ResetAll() {
	v.mu.Lock()
	v.programs = map[string]*InventedProgramRecord{}
	v.failedOpRate = map[string][asn_bypass.VMOpcodeCount]float64{}
	v.oobFailCount = map[string]int{}
	v.dirty = false
	v.mu.Unlock()
}
