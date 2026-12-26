package protocol

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"sync"

	"github.com/nekoskin/whispera/core/protocol/fingerprint"
)

type onlinePolicySnapshot struct {
	Frozen  string                         `json:"frozen"`
	Presets []string                       `json:"presets,omitempty"`
	Params  map[string][][]float64         `json:"params,omitempty"`
	Dials   map[string][]PolicyStep        `json:"dials,omitempty"`
	Deaths  map[string][]PolicyStep        `json:"deaths,omitempty"`
	History map[string][]int               `json:"history,omitempty"`
	Trust   map[string][polExperts]float64 `json:"trust,omitempty"`
	Steps   int                            `json:"steps"`

	Patterns    []BlockPattern `json:"patterns,omitempty"`
	LastPattern int            `json:"last_pattern,omitempty"`

	Speed       map[string][]armSpeed         `json:"speed,omitempty"`
	SmallFailed map[string]int64              `json:"small_failed,omitempty"`
	Hourly      map[string][polHours]hourStat `json:"hourly,omitempty"`
	Passports   map[string]NetPassport        `json:"passports,omitempty"`
	Adapters    map[string]*netAdapter        `json:"adapters,omitempty"`
	PeakBps     map[string]int64              `json:"peak_bps,omitempty"`
}

var polFrozenOnce struct {
	once sync.Once
	sum  string
}

func polFrozenFingerprint() string {
	polFrozenOnce.once.Do(func() {
		h := sha256.New()
		var buf [8]byte
		newPolParams().each(func(name string, m [][]float64) {
			h.Write([]byte(name))
			for _, row := range m {
				binary.LittleEndian.PutUint64(buf[:], uint64(len(row)))
				h.Write(buf[:])
				for _, v := range row {
					binary.LittleEndian.PutUint64(buf[:], math.Float64bits(v))
					h.Write(buf[:])
				}
			}
		})
		polFrozenOnce.sum = hex.EncodeToString(h.Sum(nil))
	})
	return polFrozenOnce.sum
}

func presetIdentities() []string {
	ids := make([]string, fingerprint.PresetCount())
	for i := range ids {
		id := fingerprint.PresetAt(i)
		ids[i] = id.Str()
	}
	return ids
}

func changedPresets(saved []string) map[int]bool {
	changed := map[int]bool{}
	for i, id := range presetIdentities() {
		if i >= len(saved) || saved[i] != id {
			changed[i] = true
		}
	}
	return changed
}

func (o *onlinePolicy) snapshot() onlinePolicySnapshot {
	return o.snapshotWithParams(true)
}

func (o *onlinePolicy) snapshotWithParams(includeParams bool) onlinePolicySnapshot {
	snap := onlinePolicySnapshot{
		Frozen:  polFrozenFingerprint(),
		Presets: presetIdentities(),
		Dials:   o.dials,
		Deaths:  o.deaths,
		Trust:   o.trust,
		Steps:   o.steps,

		Patterns:    o.patterns,
		LastPattern: o.lastPattern,

		Speed:       o.speed,
		SmallFailed: o.smallFailed,
		Hourly:      o.hourly,
		Passports:   o.passports,
		PeakBps:     o.peakBps,
	}
	if len(o.adapters) > 0 {
		snap.Adapters = o.adapters
	}
	if includeParams && o.tuned {
		snap.Params = map[string][][]float64{}
		o.live.each(func(name string, m [][]float64) { snap.Params[name] = m })
	}
	return snap
}

func (o *onlinePolicy) restore(snap onlinePolicySnapshot) {
	changed := changedPresets(snap.Presets)
	armKept := func(arm int) bool {
		preset, _ := JointArmParts(arm, fingerprint.PresetCount())
		return !changed[preset]
	}
	if live, ok := polParamsFrom(snap.Params); ok && snap.Frozen == polFrozenFingerprint() && len(changed) == 0 {
		o.live = live
		o.tuned = true
	}
	dials := snap.Dials
	if len(dials) == 0 {
		dials = polStepsFromHistory(snap.History)
	}
	saved := len(snap.Presets)
	for ctx, steps := range dials {
		if kept := polValidSteps(remapSteps(steps, saved), armKept); len(kept) > 0 {
			o.dials[ctx] = kept
		}
	}
	for ctx, deaths := range snap.Deaths {
		if kept := polValidSteps(remapSteps(deaths, saved), armKept); len(kept) > 0 {
			o.deaths[ctx] = kept
		}
	}
	for ctx, w := range snap.Trust {
		if validTrust(w) {
			o.trust[ctx] = w
		}
	}
	o.steps = snap.Steps
	for ctx, speed := range snap.Speed {
		if n := len(speed); n != JointArmCount(saved) && n != JointArmCount(saved)/armHoldStates {
			continue
		}
		kept := make([]armSpeed, polArms)
		for arm, s := range speed {
			if now, ok := JointArmRemap(arm, saved, fingerprint.PresetCount()); ok && now < polArms && armKept(now) && s.N > 0 && !math.IsNaN(s.Mean) {
				kept[now] = s
			}
		}
		o.speed[ctx] = kept
	}
	for ctx, failedAt := range snap.SmallFailed {
		if failedAt > 0 {
			o.smallFailed[ctx] = failedAt
		}
	}
	for ctx, buckets := range snap.Hourly {
		valid := true
		for _, b := range buckets {
			if math.IsNaN(b.Alive) || math.IsInf(b.Alive, 0) || b.Alive < 0 ||
				math.IsNaN(b.Dead) || math.IsInf(b.Dead, 0) || b.Dead < 0 ||
				math.IsNaN(b.Live) || math.IsInf(b.Live, 0) || b.Live < 0 {
				valid = false
				break
			}
		}
		if valid {
			o.hourly[ctx] = buckets
		}
	}
	for ctx, p := range snap.Passports {
		if !p.empty() && p.valid() {
			o.passports[ctx] = p
		}
	}
	for ctx, bps := range snap.PeakBps {
		if bps >= minValidGoodputBps {
			o.peakBps[ctx] = bps
		}
	}
	if snap.Frozen == polFrozenFingerprint() && len(changed) == 0 {
		for ctx, ad := range snap.Adapters {
			if ad.valid() {
				ad.ensureArms()
				o.adapters[ctx] = ad
			}
		}
	}
	for _, p := range snap.Patterns {
		if len(p.Mean) == polPacketFeat {
			o.patterns = append(o.patterns, p)
		}
	}
	if len(o.patterns) > 0 {
		o.lastPattern = snap.LastPattern
	}
}

func validTrust(w [polExperts]float64) bool {
	sum := 0.0
	for _, v := range w {
		if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
			return false
		}
		sum += v
	}
	return sum > 0
}

func polStepsFromHistory(history map[string][]int) map[string][]PolicyStep {
	out := map[string][]PolicyStep{}
	for ctx, tokens := range history {
		steps := make([]PolicyStep, 0, len(tokens))
		for _, tok := range tokens {
			outcome := DialAlive
			if tok%2 == 1 {
				outcome = DialHandshakeDead
			}
			steps = append(steps, PolicyStep{Arm: tok / 2, Outcome: outcome})
		}
		out[ctx] = steps
	}
	return out
}

func remapSteps(steps []PolicyStep, saved int) []PolicyStep {
	if saved == 0 || saved == fingerprint.PresetCount() {
		return steps
	}
	out := make([]PolicyStep, 0, len(steps))
	for _, s := range steps {
		if arm, ok := JointArmRemap(s.Arm, saved, fingerprint.PresetCount()); ok {
			s.Arm = arm
			out = append(out, s)
		}
	}
	return out
}

func polValidSteps(steps []PolicyStep, keep func(arm int) bool) []PolicyStep {
	var kept []PolicyStep
	for _, s := range polWindow(steps, polBlock) {
		if s.Arm < 0 || s.Arm >= polArms || s.Outcome < 0 || s.Outcome >= polOutcomes || !s.Wire.valid() ||
			math.IsNaN(s.Slow) || s.Slow < 0 || s.Slow > 1 || !s.Measure.valid() || !keep(s.Arm) {
			continue
		}
		if s.Measure.GoodputBps > 0 && s.Measure.GoodputBps < minValidGoodputBps {
			s.Measure.GoodputBps = 0
		}
		kept = append(kept, s)
	}
	return kept
}

func polParamsFrom(mats map[string][][]float64) (*polParams, bool) {
	if len(mats) == 0 {
		return nil, false
	}
	live := newPolParams()
	ok := true
	live.each(func(name string, m [][]float64) {
		src, found := mats[name]
		if !found || len(src) != len(m) {
			ok = false
			return
		}
		for i := range m {
			if len(src[i]) != len(m[i]) {
				ok = false
				return
			}
			for _, v := range src[i] {
				if math.IsNaN(v) || math.IsInf(v, 0) {
					ok = false
					return
				}
			}
		}
	})
	if !ok {
		return nil, false
	}
	live.each(func(name string, m [][]float64) {
		for i := range m {
			copy(m[i], mats[name][i])
		}
	})
	return live, true
}

func tunedBinPathFor(policyPath string) string {
	return filepath.Join(filepath.Dir(policyPath), "policy-tuned.bin")
}

func (o *onlinePolicy) save(path string) error {
	o.mu.Lock()
	if o.rev == o.saved && (!o.tuned || o.tunedRev == o.savedTunedRev) {
		o.mu.Unlock()
		return nil
	}
	rev := o.rev
	tuned := o.tuned
	tunedRev := o.tunedRev
	needBin := tuned && (tunedRev != o.savedTunedRev || o.savedTunedRev == 0)
	var binBytes []byte
	if needBin {
		binBytes = encodeBinaryTunedParams(o.live, polFrozenFingerprint())
	}
	// Keep policy-online.json compact (~70 KB instead of 5.5 MB): tuned weights
	// live in sibling policy-tuned.bin and are only rewritten when weights change.
	data, err := json.Marshal(o.snapshotWithParams(false))
	o.mu.Unlock()
	if err != nil {
		return err
	}
	if needBin && len(binBytes) > 0 {
		if berr := AtomicWriteFile(tunedBinPathFor(path), binBytes, 0o600); berr != nil {
			return berr
		}
	}
	if err := AtomicWriteFile(path, data, 0o600); err != nil {
		return err
	}
	o.mu.Lock()
	o.saved = rev
	if needBin {
		if tunedRev == 0 {
			o.tunedRev = 1
			tunedRev = 1
		}
		o.savedTunedRev = tunedRev
	}
	o.mu.Unlock()
	return nil
}

func (o *onlinePolicy) load(path string) error {
	var snap onlinePolicySnapshot
	if err := ReadJSONWithBackup(path, &snap); err != nil {
		return err
	}
	// Try sibling binary tuned weights first (if primary JSON omitted params).
	var binLive *polParams
	if len(snap.Params) == 0 && snap.Frozen == polFrozenFingerprint() && len(changedPresets(snap.Presets)) == 0 {
		for _, cand := range []string{tunedBinPathFor(path), tunedBinPathFor(path) + ".bak"} {
			if raw, rerr := os.ReadFile(cand); rerr == nil && len(raw) > 0 {
				if p, derr := decodeBinaryTunedParams(raw, polFrozenFingerprint()); derr == nil {
					binLive = p
					break
				}
			}
		}
	}
	o.mu.Lock()
	o.restore(snap)
	if binLive != nil && !o.tuned {
		o.live = binLive
		o.tuned = true
		o.tunedRev = 1
		o.savedTunedRev = 1
	} else if o.tuned {
		o.tunedRev = 1
		o.savedTunedRev = 0 // migrate legacy JSON params to policy-tuned.bin on next save
	}
	o.saved = o.rev
	o.mu.Unlock()
	return nil
}

func SaveOnlinePolicy(path string) error { return sharedOnlinePolicy().save(path) }

func LoadOnlinePolicy(path string) error { return sharedOnlinePolicy().load(path) }

func (o *onlinePolicy) reset() {
	o.mu.Lock()
	o.live = newPolParams()
	o.dials = map[string][]PolicyStep{}
	o.deaths = map[string][]PolicyStep{}
	o.chain = map[string][polChainDims]float64{}
	o.trust = map[string][polExperts]float64{}
	o.speed = map[string][]armSpeed{}
	o.smallFailed = map[string]int64{}
	o.liveDials = map[string][]liveDialRef{}
	o.hourly = map[string][polHours]hourStat{}
	o.passports = map[string]NetPassport{}
	o.adapters = map[string]*netAdapter{}
	o.peakBps = map[string]int64{}
	o.swarmPeers = map[string]int{}
	o.grammarSupported = map[string]bool{}
	o.patterns = nil
	o.lastPattern = 0
	o.steps = 0
	o.tuned = false
	o.tunedRev = 0
	o.savedTunedRev = 0
	o.rev++
	o.saved = o.rev
	o.mu.Unlock()
}

func ResetOnlinePolicy() { sharedOnlinePolicy().reset() }
