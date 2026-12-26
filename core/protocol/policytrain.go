package protocol

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	stdlog "log"
	"math"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/nekoskin/whispera/core/protocol/fingerprint"
)

const polOnlineStepEvery = 8

const (
	polLearnRate = 0.001
	polBeta1     = 0.85
	polBeta2     = 0.99
	polAdamEps   = 1e-8
	polInitStd   = 0.02
	polDropout   = 0.2
	polParityTol = 1e-9
	polServeOp   = "torchserve"

	polSelAlpha    = 0.5
	polSelLambda   = 32
	polSelCoverage = 0.9

	polRecLoss    = 0.5
	polRecBuckets = 16
	polGradClip   = 5.0
	polAuxLoss    = 1.0
	polDiagLoss   = 0.4
	polCapLoss    = 0.35
	polShapeLoss  = 0.25
	polGeneLoss   = 0.3
	polThrLoss    = 0.30
	polModeLoss   = 0.30
	polShiftLoss   = 0.25
	polCamoLoss    = 0.25
	polGenRLoss    = 0.25
	polSigAdvLoss  = 0.35
	polMPMLoss     = 0.20
	polMPMPretrain = 300
	polModDrop     = 0.1

	BlockPatternLimit = 16
	NoveltyFalseAlarm = 0.05

	polCapActiveThreshold  = 0.65
	polHoldThreshold       = 0.65
	polPadThreshold        = 0.65
	polThrottleRiskBar     = 0.75
	polThrottleBpsBar      = 96 << 10
	polThrottleRelCeiling  = 256 << 10
	minValidGoodputBps     = 4 << 10
	polAdapterTransferDist = 0.22
	polQUICBlockBar        = 0.25
)

const (
	expertNet = iota
	expertArmRate
	expertLastOutcome
	polExperts
)

const (
	polTrustPrior   = 0.8
	polTrustShare   = 0.05
	polTrustRetrain = 0.5
)

func polTrustStart() [polExperts]float64 {
	rest := (1 - polTrustPrior) / (polExperts - 1)
	return [polExperts]float64{polTrustPrior, rest, rest}
}

func laplace(alive, seen float64) float64 { return (alive + 1) / (seen + 2) }

func expertScores(steps, deaths []PolicyStep, arms int) (rate, last []float64) {
	presets := polPresets()
	alive, seen := make([]float64, arms), make([]float64, arms)
	lastAlive := make([]int, arms)
	lastAliveAt := make([]int64, arms)
	total, totalAlive := 0.0, 0.0
	record := func(a int, ok bool, atMs int64) {
		seen[a]++
		lastAlive[a] = 0
		if ok {
			alive[a]++
			lastAlive[a] = 1
			lastAliveAt[a] = atMs
		}
	}
	for _, s := range steps {
		if s.Arm < 0 || s.Arm >= arms {
			continue
		}
		total++
		if s.Outcome == DialAlive {
			totalAlive++
			record(s.Arm, true, s.AtMs)
			continue
		}
		if s.Outcome == DialHandshakeDead {
			hello := JointArmHello(s.Arm, presets)
			for a := 0; a < arms; a++ {
				if JointArmHello(a, presets) == hello {
					record(a, false, s.AtMs)
				}
			}
			continue
		}
		for a := 0; a < arms; a++ {
			if sameLevers(s.Arm, a, presets) {
				record(a, false, s.AtMs)
			}
		}
	}
	for _, d := range deaths {
		if d.Outcome != DialLiveDead || d.Arm < 0 || d.Arm >= arms {
			continue
		}
		diedAt := d.AtMs + d.Measure.LiveFor.Milliseconds()
		for a := 0; a < arms; a++ {
			if sameLevers(d.Arm, a, presets) && (seen[a] == 0 || diedAt >= lastAliveAt[a]) {
				seen[a]++
				lastAlive[a] = 0
			}
		}
	}
	window := laplace(totalAlive, total)
	rate, last = make([]float64, arms), make([]float64, arms)
	for a := range rate {
		rate[a] = (alive[a] + window) / (seen[a] + 1)
		last[a] = window
		if seen[a] > 0 {
			last[a] = (float64(lastAlive[a]) + window) / 2
		}
	}
	return rate, last
}

type polVerdict struct {
	mixed      []float64
	net        []float64
	check      float64
	trust      [polExperts]float64
	q          []float64
	diag       [polDiagClasses]float64
	capAct     float64
	capNrm     float64
	shape      [polShapeDims]float64
	thrRisk    float64
	thrBpsNorm float64
	hasGoodput bool
	modeProbs  [polModeClasses]float64
	quicProb   float64
	shiftProb  float64
	camo       [polCamoDims]float64
	genAction  [polGenActionDim]float64
	sigAction  [polSigActionDim]float64
}

func (o *onlinePolicy) trustOf(ctx string) [polExperts]float64 {
	if w, ok := o.trust[ctx]; ok {
		return w
	}
	return polTrustStart()
}

func (o *onlinePolicy) hourOf(ctx string, nowMs int64) [polHourDims]float64 {
	return hourFeatures(o.hourly[ctx], nowMs)
}

func (o *onlinePolicy) netOf(ctx string) [polNetDims]float64 {
	return netFeatures(o.passports[ctx])
}

func (o *onlinePolicy) verdictLocked(ctx string, nowMs int64, arms int) polVerdict {
	return o.verdictOf(ctx, o.dials[ctx], o.deaths[ctx], nowMs, arms)
}

func (o *onlinePolicy) verdictOf(ctx string, steps, deaths []PolicyStep, nowMs int64, arms int) polVerdict {
	d := o.live.decideAdapted(steps, deaths, nowMs, o.chainOf(ctx), o.hourOf(ctx, nowMs), o.netOf(ctx), o.adapters[ctx], arms)
	w := o.trustOf(ctx)
	v := polVerdict{
		mixed: d.scores, net: d.scores, check: d.trust, trust: w,
		q: d.q, diag: d.diag, capAct: d.capAct, capNrm: d.capNrm, shape: d.shape,
		thrRisk: d.thrRisk, thrBpsNorm: d.thrBpsNorm,
		modeProbs: d.modeProbs, quicProb: d.quicProb, shiftProb: d.shiftProb, camo: d.camo, genAction: d.genAction, sigAction: d.sigAction,
	}
	groundVerdict(ctx, steps, deaths, o.peakBps[ctx], &v)
	if w[expertNet] >= polTrustRetrain && d.trust >= polAliveBar {
		return v
	}
	rate, last := expertScores(polWindow(steps, polBlock-1), deaths, arms)
	netWeight := w[expertNet] * d.trust
	sum := netWeight + w[expertArmRate] + w[expertLastOutcome]
	mixed := make([]float64, arms)
	for a := range mixed {
		mixed[a] = (netWeight*d.scores[a] + w[expertArmRate]*rate[a] + w[expertLastOutcome]*last[a]) / sum
	}
	v.mixed = mixed
	return v
}

func (o *onlinePolicy) checkLocked(ctx string, arm int, alive bool) {
	steps := o.dials[ctx]
	nowMs := o.nowMs()
	net, _ := o.live.decide(steps, o.deaths[ctx], nowMs, o.chainOf(ctx), o.hourOf(ctx, nowMs), o.netOf(ctx), polArms)
	rate, last := expertScores(polWindow(steps, polBlock-1), o.deaths[ctx], polArms)
	predicted := [polExperts]float64{net[arm], rate[arm], last[arm]}
	w := o.trustOf(ctx)
	sum := 0.0
	for e, p := range predicted {
		p = math.Min(math.Max(p, polLossFloor), 1-polLossFloor)
		if !alive {
			p = 1 - p
		}
		w[e] *= p
		sum += w[e]
	}
	prior := polTrustStart()
	for e := range w {
		w[e] = (1-polTrustShare)*w[e]/sum + polTrustShare*prior[e]
	}
	o.trust[ctx] = w
}

var polZeroInit = []string{
	"wire", "meas", "pkt", "pkt_tail", "chain_query", "recent", "clock", "clock_query", "hour_query", "net_query",
	"conv_b", "diag_h_bias", "diag_bias", "mode_h_bias", "cap_bias", "mode_bias", "shift_bias",
	"ctrl_h_bias", "shape_bias", "thr_bias", "camo_bias", "gen_h_bias", "gen_bias", "sig_h_bias", "sig_bias",
}

type DialNote struct {
	Alive   bool
	Strong  bool
	Wire    WireVerdict
	Slow    float64
	Measure DialMeasure
}

type onlinePolicy struct {
	mu       sync.Mutex
	live     *polParams
	frozen   *polParams
	dials    map[string][]PolicyStep
	deaths   map[string][]PolicyStep
	chain    map[string][polChainDims]float64
	pending       int
	steps         int
	tuned         bool
	tunedRev      int
	savedTunedRev int
	nextID        uint64
	anchor   float64
	rev      int
	saved    int
	now      func() time.Time
	trainer  *polTrainer
	training bool
	trust    map[string][polExperts]float64

	novelty     polNovelty
	patterns    []BlockPattern
	lastPattern int

	speed       map[string][]armSpeed
	smallFailed map[string]int64
	liveDials   map[string][]liveDialRef
	hourly      map[string][polHours]hourStat
	passports   map[string]NetPassport
	adapters    map[string]*netAdapter
	peakBps          map[string]int64
	longevity        map[string]map[int]float64
	swarmPeers       map[string]int
	grammarSupported map[string]bool
	otaVersion       uint32
	frozenHash  string
}

const polLiveDialLimit = 256

type liveDialRef struct {
	id   uint64
	arm  int
	atMs int64
	dead bool
}

type armSpeed struct {
	N    int     `json:"n"`
	Mean float64 `json:"mean"`
}

func newOnlinePolicy() *onlinePolicy {
	return &onlinePolicy{
		live:        newPolParams(),
		frozen:      newPolParams(),
		dials:       map[string][]PolicyStep{},
		deaths:      map[string][]PolicyStep{},
		chain:       map[string][polChainDims]float64{},
		anchor:      polAnchor,
		now:         time.Now,
		trust:       map[string][polExperts]float64{},
		novelty:     shippedNovelty(),
		speed:       map[string][]armSpeed{},
		smallFailed: map[string]int64{},
		liveDials:   map[string][]liveDialRef{},
		hourly:      map[string][polHours]hourStat{},
		passports:   map[string]NetPassport{},
		adapters:    map[string]*netAdapter{},
		peakBps:          map[string]int64{},
		longevity:        map[string]map[int]float64{},
		swarmPeers:       map[string]int{},
		grammarSupported: map[string]bool{},
	}
}

const (
	deadArmDecay       = 16
	deadArmWeakFails   = 3
	polAliveBar        = 0.5
	polProbeFloor      = 0.05
	polLeverCost       = 0.02
	polSpeedExplore    = 0.1
	smallHelloCooldown = time.Hour

	reportedFreezeSpan = 120 * time.Second
)

func leverUtility(scores []float64) []float64 {
	out := make([]float64, len(scores))
	for a, s := range scores {
		presets := polPresets()
		out[a] = s - polLeverCost*(indicator(JointArmMigrates(a, presets))+indicator(JointArmHolds(a, presets))) - 0.15*indicator(JointArmShaped(a, presets))
	}
	return out
}

func (o *onlinePolicy) aliveArms(ctx string, arms int, fits func(int) bool) int {
	o.mu.Lock()
	defer o.mu.Unlock()
	nowMs := o.nowMs()
	scores := o.verdictLocked(ctx, nowMs, arms).mixed
	n := 0
	for a := 0; a < arms; a++ {
		if fits(a) && scores[a] >= polAliveBar {
			n++
		}
	}
	if n == 0 && o.probeArmLocked(ctx, scores, fits, o.dials[ctx], nowMs) >= 0 {
		n = 1
	}
	return n
}

func (o *onlinePolicy) anyAlive(ctx string, arms int, fits func(int) bool) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	scores := o.verdictLocked(ctx, o.nowMs(), arms).mixed
	best := bestFittingArm(scores, fits)
	return best >= 0 && scores[best] >= polAliveBar
}

func heldPreset(steps []PolicyStep, nowMs int64) (int, bool) {
	if len(steps) == 0 || steps[len(steps)-1].Outcome != DialHandshakeDead {
		return 0, false
	}
	start := steps[len(steps)-1].AtMs
	for i := len(steps) - 1; i >= 0 && steps[i].Outcome == DialHandshakeDead; i-- {
		start = steps[i].AtMs
	}
	if nowMs-start >= reportedFreezeSpan.Milliseconds() {
		return 0, false
	}
	preset, _ := JointArmParts(steps[len(steps)-1].Arm, polPresets())
	return preset, true
}

func withPreset(fits func(int) bool, preset int) func(int) bool {
	return func(a int) bool {
		p, _ := JointArmParts(a, polPresets())
		return p == preset && fits(a)
	}
}

func smallHelloFailed(steps []PolicyStep) bool {
	for _, s := range steps {
		if s.Outcome != DialAlive && JointArmDropPQ(s.Arm, polPresets()) {
			return true
		}
	}
	return false
}

func probeArm(scores []float64, fits func(int) bool, steps []PolicyStep) int {
	if smallHelloFailed(steps) {
		return -1
	}
	arm := bestFittingArm(leverUtility(scores), func(a int) bool { return fits(a) && JointArmDropPQ(a, polPresets()) })
	if arm < 0 || scores[arm] < polProbeFloor {
		return -1
	}
	return arm
}

func (o *onlinePolicy) smallHelloBlocked(ctx string, steps []PolicyStep, nowMs int64) bool {
	if smallHelloFailed(steps) {
		return true
	}
	failedAt, ok := o.smallFailed[ctx]
	return ok && nowMs-failedAt < smallHelloCooldown.Milliseconds()
}

func (o *onlinePolicy) probeArmLocked(ctx string, scores []float64, fits func(int) bool, steps []PolicyStep, nowMs int64) int {
	if o.smallHelloBlocked(ctx, steps, nowMs) {
		return -1
	}
	return probeArm(scores, fits, steps)
}

func (o *onlinePolicy) nowMs() int64 { return o.now().UnixMilli() }

func diedAfter(deaths []PolicyStep, last PolicyStep) bool {
	presets := polPresets()
	for _, d := range deaths {
		if sameLevers(d.Arm, last.Arm, presets) && d.AtMs+d.Measure.LiveFor.Milliseconds() >= last.AtMs {
			return true
		}
	}
	return false
}

func movedOffView(steps, deaths []PolicyStep, arm int, nowMs int64) ([]PolicyStep, []PolicyStep) {
	if arm < 0 {
		return steps, deaths
	}
	for i := len(steps) - 1; i >= 0; i-- {
		if steps[i].Arm != arm || steps[i].Outcome != DialAlive {
			continue
		}
		view := append([]PolicyStep(nil), steps...)
		view[i].Outcome = DialLiveDead
		view[i].Measure.LiveFor = time.Duration(nowMs-view[i].AtMs) * time.Millisecond
		return view, rememberDeath(deaths, view[i], nowMs)
	}
	return steps, rememberDeath(deaths, PolicyStep{Arm: arm, Outcome: DialLiveDead, AtMs: nowMs}, nowMs)
}

func (o *onlinePolicy) Select(ctx string, arms int, fits func(int) bool) int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.selectLocked(ctx, o.dials[ctx], o.deaths[ctx], arms, fits)
}

func (o *onlinePolicy) SelectMovedOff(ctx string, arms int, fits func(int) bool, arm int) int {
	o.mu.Lock()
	defer o.mu.Unlock()
	steps, deaths := movedOffView(o.dials[ctx], o.deaths[ctx], arm, o.nowMs())
	return o.selectLocked(ctx, steps, deaths, arms, fits)
}

const policySearchBudget = 8

func (o *onlinePolicy) SearchStalled(ctx string) (bool, int) {
	o.mu.Lock()
	defer o.mu.Unlock()
	steps := o.dials[ctx]
	fails := 0
	for i := len(steps) - 1; i >= 0 && steps[i].Outcome != DialAlive; i-- {
		fails++
	}
	return fails >= policySearchBudget, fails
}

func isThrottledBps(peak, bps int64) bool {
	if bps < minValidGoodputBps {
		return false
	}
	if bps < polThrottleBpsBar {
		return true
	}
	if bps < polThrottleRelCeiling && peak > 0 && bps*5 < peak {
		return true
	}
	return false
}

func (o *onlinePolicy) isThrottledLocked(ctx string, bps int64) bool {
	return isThrottledBps(o.peakBps[ctx], bps)
}

func groundVerdict(ctx string, steps, deaths []PolicyStep, peakBps int64, v *polVerdict) {
	var (
		hasHandshakeDead bool
		hasLiveDead      bool
		hasVolFreeze     bool
		hasVoiceLiveDead bool
		recentUDPDead    int
		validGP          []int64
	)
	checkLive := func(m DialMeasure) {
		hasLiveDead = true
		if m.LiveDown >= polCapMinBytes && m.LiveDown <= polCapMaxBytes {
			hasVolFreeze = true
		}
		if m.LiveFor >= 15*time.Second {
			hasVoiceLiveDead = true
		}
	}
	for i, s := range steps {
		switch s.Outcome {
		case DialHandshakeDead:
			hasHandshakeDead = true
			if len(steps)-i <= 5 {
				recentUDPDead++
			}
		case DialLiveDead:
			checkLive(s.Measure)
			if len(steps)-i <= 5 {
				recentUDPDead++
			}
		}
		if s.Measure.GoodputBps >= minValidGoodputBps {
			validGP = append(validGP, s.Measure.GoodputBps)
		}
	}
	for _, d := range deaths {
		checkLive(d.Measure)
	}

	// Ground diagnosis classes: move unsupported probability mass back to CensorNone
	// instead of renormalizing (which would artificially inflate small leftover noise).
	movedDiag := 0.0
	if !hasLiveDead {
		movedDiag += v.diag[CensorVolumeCap] + v.diag[CensorVoiceTiming]
		v.diag[CensorVolumeCap] = 0
		v.diag[CensorVoiceTiming] = 0
	} else {
		if !hasVolFreeze {
			movedDiag += v.diag[CensorVolumeCap]
			v.diag[CensorVolumeCap] = 0
		}
		if !hasVoiceLiveDead {
			movedDiag += v.diag[CensorVoiceTiming]
			v.diag[CensorVoiceTiming] = 0
		}
	}
	if !hasHandshakeDead {
		for _, c := range []CensorClass{CensorStatelessSNI, CensorBigHello, CensorFingerprint, CensorFragDetect, CensorBurstFreeze} {
			movedDiag += v.diag[c]
			v.diag[c] = 0
		}
	}
	v.diag[CensorNone] += movedDiag

	// Ground volume-cap freeze head and ModeCap: move unsupported ModeCap mass back to
	// ModeReuse so leftover modes (like ModeMux) are never artificially inflated.
	if !hasVolFreeze {
		if v.capAct > 0.15 {
			v.capAct = 0.15
		}
		v.modeProbs[ModeReuse] += v.modeProbs[ModeCap]
		v.modeProbs[ModeCap] = 0
	}

	// Ground voice-timing UDP hold and inner-tunnel camo to actual live-stream evidence.
	if !hasVoiceLiveDead && v.shape[0] > 0.15 {
		v.shape[0] = 0.15
	}
	if !hasLiveDead {
		v.camo = [polCamoDims]float64{}
	}

	// Ground throttling risk and expected speed directly to real active-burst goodput.
	if len(validGP) == 0 {
		v.hasGoodput = false
		v.thrRisk = 0
	} else {
		v.hasGoodput = true
		recent := validGP
		if len(recent) > 5 {
			recent = recent[len(recent)-5:]
		}
		sorted := append([]int64(nil), recent...)
		sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
		medBps := sorted[len(sorted)/2]
		v.thrBpsNorm = GoodputToNorm(medBps)

		thrCount := 0
		for _, bps := range recent {
			if isThrottledBps(peakBps, bps) {
				thrCount++
			}
		}
		v.thrRisk = float64(thrCount) / float64(len(recent))
	}

	// Ground QUIC availability: never report QUIC OFF from TCP-only failures or without
	// repeated failures on an actual UDP/QUIC context.
	isUDP := strings.Contains(ctx, "/udp")
	if (!isUDP || recentUDPDead < 2) && v.quicProb < 0.50 {
		v.quicProb = 0.50
	}

	// Ground regime shift: a clean stream with zero failures cannot be a DPI regime shift.
	if !hasHandshakeDead && !hasLiveDead {
		v.shiftProb = 0
	}
}

func (o *onlinePolicy) selectLocked(ctx string, steps, deaths []PolicyStep, arms int, fits func(int) bool) int {
	if arms < 1 {
		return 0
	}
	nowMs := o.nowMs()
	v := o.verdictOf(ctx, steps, deaths, nowMs, arms)
	if len(steps) > 0 {
		if last := steps[len(steps)-1]; last.Outcome == DialAlive && last.Arm < arms && fits(last.Arm) && !diedAfter(deaths, last) && !o.isThrottledLocked(ctx, last.Measure.GoodputBps) && v.thrRisk < polThrottleRiskBar {
			return last.Arm
		}
	}
	scores := v.mixed
	utility := leverUtility(scores)
	// Reward arms with proven clean longevity (survived >= 2m or >= 2 MB without dying).
	if bonuses := o.longevity[ctx]; len(bonuses) > 0 {
		for a, bonus := range bonuses {
			if a >= 0 && a < len(utility) && bonus > 0 {
				utility[a] += bonus
			}
		}
	}
	// Penalize arms whose latest measured live goodput in this context is actively throttled
	// so breaking stickiness actually rotates away to a faster arm.
	if len(steps) > 0 && o.peakBps[ctx] > 0 {
		seenGoodput := make([]bool, arms)
		for i := len(steps) - 1; i >= 0; i-- {
			a := steps[i].Arm
			if a < 0 || a >= arms || seenGoodput[a] || steps[i].Measure.GoodputBps <= 0 {
				continue
			}
			seenGoodput[a] = true
			if o.isThrottledLocked(ctx, steps[i].Measure.GoodputBps) {
				utility[a] -= 0.30
			}
		}
	}
	// Penalize arms whose preset JA4 is currently burned by SignatureGuard for this context.
	if sni := normalizeDomain(strings.SplitN(ctx, "|", 2)[0]); sni != "" {
		if burned := SharedSignatureGuard().BurnedJA4Set(ctx, sni); len(burned) > 0 {
			presets := polPresets()
			for p := 0; p < presets; p++ {
				if ja4 := fingerprint.PresetJA4(p); ja4 != "" && burned[ja4] {
					for a := range utility {
						if ap, _ := JointArmParts(a, presets); ap == p {
							utility[a] -= 0.35
						}
					}
				}
			}
		}
	}
	best := bestFittingArm(utility, fits)
	if best >= 0 && scores[best] < polAliveBar {
		if preset, held := heldPreset(steps, nowMs); held {
			if kept := bestFittingArm(utility, withPreset(fits, preset)); kept >= 0 {
				best, fits = kept, withPreset(fits, preset)
			}
		}
		if probe := o.probeArmLocked(ctx, scores, fits, steps, nowMs); probe >= 0 {
			return probe
		}
		return best
	}
	if best < 0 {
		return best
	}
	return o.fasterLocked(ctx, steps, utility, fits, best)
}

func helloFailedRecently(steps []PolicyStep, arm, presets int) bool {
	hello := JointArmHello(arm, presets)
	for i := len(steps) - 1; i >= 0; i-- {
		if JointArmHello(steps[i].Arm, presets) != hello {
			continue
		}
		return steps[i].Outcome == DialHandshakeDead
	}
	return false
}

func (o *onlinePolicy) fasterLocked(ctx string, steps []PolicyStep, utility []float64, fits func(int) bool, best int) int {
	presets := polPresets()
	preset, _ := JointArmParts(best, presets)
	dropPQ := JointArmDropPQ(best, presets)
	speed := o.speed[ctx]
	var candidates []int
	total, norm, measured := 0, 0.0, 0
	for a := range utility {
		if p, _ := JointArmParts(a, presets); p != preset || JointArmDropPQ(a, presets) != dropPQ || !sameLevers(a, best, presets) || !fits(a) || utility[a] < utility[best]-polLeverCost {
			continue
		}
		if a != best && helloFailedRecently(steps, a, presets) {
			continue
		}
		candidates = append(candidates, a)
		if a < len(speed) && speed[a].N > 0 {
			total += speed[a].N
			norm += speed[a].Mean
			measured++
		}
	}
	if len(candidates) < 2 {
		return best
	}
	unexplored := -1
	for _, a := range candidates {
		if (a >= len(speed) || speed[a].N == 0) && (unexplored < 0 || utility[a] > utility[unexplored]) {
			unexplored = a
		}
	}
	if unexplored >= 0 {
		return unexplored
	}
	if norm /= float64(measured); norm <= 0 {
		norm = 1
	}
	pick, bound := best, math.Inf(1)
	for _, a := range candidates {
		s := speed[a]
		if b := s.Mean/norm - math.Sqrt(polSpeedExplore*math.Log(float64(total))/float64(s.N)); b < bound {
			pick, bound = a, b
		}
	}
	return pick
}

func (o *onlinePolicy) adapterLocked(ctx string) *netAdapter {
	ad := o.adapters[ctx]
	if ad == nil {
		ad = newNetAdapter()
		o.adapters[ctx] = ad
	}
	return ad
}

func (o *onlinePolicy) adaptDialLocked(ctx string, steps, deaths []PolicyStep, nowMs int64, arm int, target float64) {
	if arm < 0 || arm >= polArms {
		return
	}
	d := o.live.decideFull(steps, deaths, nowMs, o.chainOf(ctx), o.hourOf(ctx, nowMs), o.netOf(ctx), polArms)
	o.adapterLocked(ctx).stepDial(d.q, o.live.armVec(arm), arm, target)
}

func (o *onlinePolicy) SetPassport(ctx string, p NetPassport) {
	if p.empty() || !p.valid() {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	merged := mergePassport(o.passports[ctx], p)
	if merged != o.passports[ctx] {
		o.passports[ctx] = merged
		o.rev++
	}
	if ad := o.adapters[ctx]; ad == nil || ad.Steps == 0 {
		bestDist := polAdapterTransferDist
		var donor *netAdapter
		for otherCtx, otherPass := range o.passports {
			if otherCtx == ctx {
				continue
			}
			otherAd := o.adapters[otherCtx]
			if otherAd == nil || otherAd.Steps < polAdapterMinCopy {
				continue
			}
			if dist := passportDistance(merged, otherPass); dist < bestDist {
				bestDist = dist
				donor = otherAd
			}
		}
		if donor != nil {
			o.adapters[ctx] = donor.cloneDamped(polAdapterDamp)
			o.rev++
		}
	}
}

// NoteLiveSurvival rewards an arm whose connection lived cleanly for a meaningful
// duration or transferred significant volume without stalling or being reset.
func (o *onlinePolicy) NoteLiveSurvival(ctx string, id uint64, down int64, lived time.Duration) {
	if lived < 2*time.Minute && down < 2<<20 {
		return
	}
	durScore := min(1.0, lived.Minutes()/5.0)
	volScore := min(1.0, float64(down)/float64(10<<20))
	sample := 0.06*durScore + 0.06*volScore // up to +0.12 utility bonus
	o.mu.Lock()
	defer o.mu.Unlock()
	arm := -1
	steps := o.dials[ctx]
	for i := len(steps) - 1; i >= 0; i-- {
		if steps[i].id == id {
			steps[i].Measure.LiveDown = down
			steps[i].Measure.LiveFor = lived
			arm = steps[i].Arm
			break
		}
	}
	if arm < 0 {
		for _, r := range o.liveDials[ctx] {
			if r.id == id {
				arm = r.arm
				break
			}
		}
	}
	if arm < 0 {
		return
	}
	if o.longevity == nil {
		o.longevity = map[string]map[int]float64{}
	}
	m := o.longevity[ctx]
	if m == nil {
		m = map[int]float64{}
		o.longevity[ctx] = m
	}
	if prev := m[arm]; prev == 0 {
		m[arm] = sample
	} else {
		m[arm] = 0.7*prev + 0.3*sample
	}
}

func (o *onlinePolicy) NoteLiveGoodput(ctx string, id uint64, down int64, dur time.Duration) {
	if down < 8<<10 || dur < 500*time.Millisecond {
		return
	}
	bps := int64(float64(down) / dur.Seconds())
	if bps < minValidGoodputBps {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if cur := o.peakBps[ctx]; cur == 0 {
		o.peakBps[ctx] = bps
	} else if bps > cur {
		// Smooth upward and cap single-sample TCP buffer spikes so one burst
		// cannot inflate peakBps to 48 MB/s and trigger false throttling.
		capped := min(bps, 2*cur)
		o.peakBps[ctx] = (3*cur + capped) / 4
	} else if bps > cur/3 {
		o.peakBps[ctx] = (15*cur + bps) / 16
	}
	steps := o.dials[ctx]
	arm := -1
	for i := len(steps) - 1; i >= 0; i-- {
		if steps[i].id == id {
			steps[i].Measure.GoodputBps = bps
			arm = steps[i].Arm
			break
		}
	}
	if arm < 0 {
		for _, r := range o.liveDials[ctx] {
			if r.id == id {
				arm = r.arm
				break
			}
		}
	}
	if arm >= 0 && o.isThrottledLocked(ctx, bps) {
		o.adaptDialLocked(ctx, o.dials[ctx], o.deaths[ctx], o.nowMs(), arm, 0.25)
		o.adapterLocked(ctx).RecordOutcome(false)
	}
	o.rev++
}

func (o *onlinePolicy) NoteGeneOutcome(ctx string, g Gene, presets int, alive bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if presets <= 0 {
		presets = polPresets()
	}
	nowMs := o.nowMs()
	d := o.live.decideFull(o.dials[ctx], o.deaths[ctx], nowMs, o.chainOf(ctx), o.hourOf(ctx, nowMs), o.netOf(ctx), polArms)
	target := 0.0
	if alive {
		target = 1.0
	}
	o.adapterLocked(ctx).stepGene(d.q, o.live.geneVec(g, presets), target)
	o.rev++
}

func (o *onlinePolicy) NoteDial(ctx string, arm int, note DialNote) uint64 {
	if arm < 0 || arm >= polArms {
		return 0
	}
	o.mu.Lock()
	defer o.mu.Unlock()

	o.rev++
	o.nextID++
	o.checkLocked(ctx, arm, note.Alive)
	nowMs := o.nowMs()
	target := 0.0
	if note.Alive {
		target = 1.0
	}
	o.adaptDialLocked(ctx, o.dials[ctx], o.deaths[ctx], nowMs, arm, target)
	o.adapterLocked(ctx).RecordOutcome(note.Alive)
	outcome := DialHandshakeDead
	if note.Alive {
		outcome = DialAlive
	}
	step := PolicyStep{Arm: arm, Outcome: outcome, Wire: note.Wire, AtMs: nowMs, Slow: note.Slow, Measure: note.Measure, Net: o.passports[ctx], id: o.nextID}
	o.dials[ctx] = polWindow(append(o.dials[ctx], step), polBlock)
	hb := o.hourly[ctx]
	updateHourStat(&hb, nowMs, outcome)
	o.hourly[ctx] = hb
	if JointArmDropPQ(arm, polPresets()) {
		if note.Alive {
			delete(o.smallFailed, ctx)
		} else {
			o.smallFailed[ctx] = nowMs
		}
	}
	if note.Alive {
		refs := append(o.liveDials[ctx], liveDialRef{id: o.nextID, arm: arm, atMs: nowMs})
		if len(refs) > polLiveDialLimit {
			refs = refs[len(refs)-polLiveDialLimit:]
		}
		o.liveDials[ctx] = refs
		speed := o.speed[ctx]
		if len(speed) != polArms {
			speed = make([]armSpeed, polArms)
		}
		speed[arm].N++
		speed[arm].Mean += (note.Slow - speed[arm].Mean) / float64(speed[arm].N)
		o.speed[ctx] = speed
	}

	o.pending++
	if o.pending >= polOnlineStepEvery || o.trust[ctx][expertNet] < polTrustRetrain {
		o.pending = 0
		o.trainLocked(ctx)
	}
	return o.nextID
}

func (o *onlinePolicy) NoteLiveDeath(ctx string, id uint64, down int64, lived time.Duration, tail []WirePacket) {
	o.mu.Lock()
	defer o.mu.Unlock()
	refs := o.liveDials[ctx]
	refIdx := -1
	for i := len(refs) - 1; i >= 0; i-- {
		if refs[i].id == id {
			refIdx = i
			break
		}
	}
	if refIdx >= 0 && refs[refIdx].dead {
		return
	}
	steps := o.dials[ctx]
	stepIdx := -1
	for i := range steps {
		if steps[i].id == id {
			stepIdx = i
			break
		}
	}
	if stepIdx >= 0 && steps[stepIdx].Outcome != DialAlive {
		return
	}
	if stepIdx < 0 && refIdx < 0 {
		return
	}
	nowMs := o.nowMs()
	var arm int
	var atMs int64
	if stepIdx >= 0 {
		arm, atMs = steps[stepIdx].Arm, steps[stepIdx].AtMs
	} else {
		arm, atMs = refs[refIdx].arm, refs[refIdx].atMs
	}
	if lived <= 0 && nowMs > atMs {
		lived = time.Duration(nowMs-atMs) * time.Millisecond
	}
	o.checkLocked(ctx, arm, false)
	if m := o.longevity[ctx]; m != nil && m[arm] > 0 {
		m[arm] *= 0.5
		if m[arm] < 0.005 {
			delete(m, arm)
		}
	}
	o.adaptDialLocked(ctx, o.dials[ctx], o.deaths[ctx], nowMs, arm, 0)
	o.adapterLocked(ctx).RecordOutcome(false)
	if refIdx >= 0 {
		refs[refIdx].dead = true
	}
	var deadStep PolicyStep
	if stepIdx >= 0 {
		steps[stepIdx].Outcome = DialLiveDead
		steps[stepIdx].Measure.LiveDown, steps[stepIdx].Measure.LiveFor, steps[stepIdx].Measure.Tail = down, lived, tail
		deadStep = steps[stepIdx]
	} else {
		deadStep = PolicyStep{
			Arm:     arm,
			Outcome: DialLiveDead,
			AtMs:    atMs,
			Measure: DialMeasure{LiveDown: down, LiveFor: lived, Tail: tail},
			id:      id,
		}
	}
	o.deaths[ctx] = rememberDeath(o.deaths[ctx], deadStep, nowMs)
	hb := o.hourly[ctx]
	updateHourStat(&hb, nowMs, DialLiveDead)
	o.hourly[ctx] = hb
	o.rev++
	o.trainLocked(ctx)
}

type BlockPattern struct {
	ID       int         `json:"id"`
	Outcome  DialOutcome `json:"outcome"`
	Wire     WireVerdict `json:"wire"`
	Seen     int         `json:"seen"`
	FirstMs  int64       `json:"first_ms"`
	LastMs   int64       `json:"last_ms"`
	Distance float64     `json:"distance"`
	Bar      float64     `json:"bar"`
	Mean     []float64   `json:"mean,omitempty"`
}

func (b BlockPattern) view() BlockPattern {
	b.Mean = nil
	return b
}

func (o *onlinePolicy) NotePattern(outcome DialOutcome, wire WireVerdict, pkts []WirePacket) (BlockPattern, bool) {
	g, class, ok := o.novelty.of(outcome)
	if !ok || len(pkts) == 0 {
		return BlockPattern{}, false
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	enc := o.frozen.encodePackets(pkts)
	bar := g.Bar[class]
	distance := g.distance(enc, g.Mean[class])
	if distance <= bar {
		return BlockPattern{}, false
	}
	now := o.nowMs()
	o.rev++
	nearest, nearestShare := -1, 1.0
	for i, p := range o.patterns {
		if p.Outcome != outcome || len(p.Mean) != len(enc) {
			continue
		}
		if share := g.distance(enc, p.Mean) / (bar * (1 + 1/float64(p.Seen))); share <= nearestShare {
			nearest, nearestShare = i, share
		}
	}
	if nearest >= 0 {
		p := &o.patterns[nearest]
		p.Seen++
		p.LastMs = now
		for k := range p.Mean {
			p.Mean[k] += (enc[k] - p.Mean[k]) / float64(p.Seen)
		}
		return p.view(), true
	}
	o.lastPattern++
	p := BlockPattern{ID: o.lastPattern, Outcome: outcome, Wire: wire, Seen: 1, FirstMs: now, LastMs: now, Distance: distance, Bar: bar, Mean: enc}
	o.patterns = append(o.patterns, p)
	if len(o.patterns) > BlockPatternLimit {
		stale := 0
		for i, q := range o.patterns {
			if q.LastMs < o.patterns[stale].LastMs {
				stale = i
			}
		}
		o.patterns = append(o.patterns[:stale], o.patterns[stale+1:]...)
	}
	return p.view(), true
}

func NoteBlockPattern(outcome DialOutcome, wire WireVerdict, pkts []WirePacket) (BlockPattern, bool) {
	return sharedOnlinePolicy().NotePattern(outcome, wire, pkts)
}

func BlockPatterns() []BlockPattern {
	o := sharedOnlinePolicy()
	o.mu.Lock()
	defer o.mu.Unlock()
	out := make([]BlockPattern, len(o.patterns))
	for i, p := range o.patterns {
		out[i] = p.view()
	}
	return out
}

func (o *onlinePolicy) trainLocked(ctx string) {
	if o.trainer == nil || o.training || len(o.dials[ctx]) == 0 {
		return
	}
	o.training = true
	go o.train(o.trainer, o.frozen, o.live.clone(), o.anchor, append([]PolicyStep(nil), o.dials[ctx]...))
}

func (o *onlinePolicy) train(t *polTrainer, frozen, live *polParams, anchor float64, window []PolicyStep) {
	next, err := t.step(frozen, live, anchor, window)
	o.mu.Lock()
	defer o.mu.Unlock()
	o.training = false
	if err != nil {
		if o.trainer == t {
			o.trainer = nil
			stdlog.Printf("[POLICY] fine-tuning stopped, the weights stay as they are: %v", err)
		}
		t.close()
		return
	}
	o.live, o.tuned = next, true
	o.tunedRev++
	o.steps++
	o.rev++
}

var onlinePolicyOnce struct {
	once sync.Once
	p    *onlinePolicy
}

func sharedOnlinePolicy() *onlinePolicy {
	onlinePolicyOnce.once.Do(func() { onlinePolicyOnce.p = newOnlinePolicy() })
	return onlinePolicyOnce.p
}

func SetPolicyTrainer(python, script string) {
	if script == "" {
		return
	}
	o := sharedOnlinePolicy()
	o.mu.Lock()
	o.trainer = newPolTrainer(python, script)
	o.mu.Unlock()
}

func (h *HandshakeStrategy) SelectJointOnline(ctx string, presets int, fragmented, migrate, holdable bool, movedOff int) (arm int, ok bool) {
	if !policyJointUsable(presets) {
		return 0, false
	}
	base := jointArmFits(fragmented)
	fits := func(a int) bool {
		return base(a) && (migrate || !JointArmMigrates(a, presets)) && (holdable || !JointArmHolds(a, presets))
	}
	return sharedOnlinePolicy().SelectMovedOff(ctx, JointArmCount(presets), fits, movedOff), true
}

func (h *HandshakeStrategy) SelectJointOnlineHeld(ctx string, presets int, fragmented, migrate, holdable bool, movedOff, preset int, dropPQ bool) (arm int, ok bool) {
	if !policyJointUsable(presets) {
		return 0, false
	}
	base := jointArmFits(fragmented)
	fits := func(a int) bool {
		return base(a) && (migrate || !JointArmMigrates(a, presets)) && (holdable || !JointArmHolds(a, presets)) &&
			JointArmMatchesFingerprint(a, presets, preset, dropPQ)
	}
	picked := sharedOnlinePolicy().SelectMovedOff(ctx, JointArmCount(presets), fits, movedOff)
	if picked < 0 {
		return 0, false
	}
	return picked, true
}

func (h *HandshakeStrategy) NoteJointOnline(ctx string, arm int, note DialNote) uint64 {
	return sharedOnlinePolicy().NoteDial(ctx, arm, note)
}

func (h *HandshakeStrategy) NoteJointLiveDeath(ctx string, id uint64, down int64, lived time.Duration, tail []WirePacket) {
	sharedOnlinePolicy().NoteLiveDeath(ctx, id, down, lived, tail)
}

func (h *HandshakeStrategy) JointTrust(ctx string) (net, check float64) {
	o := sharedOnlinePolicy()
	o.mu.Lock()
	defer o.mu.Unlock()
	v := o.verdictLocked(ctx, o.nowMs(), polArms)
	return v.trust[expertNet], v.check
}

func (o *onlinePolicy) chainOf(ctx string) [polChainDims]float64 {
	if c, ok := o.chain[ctx]; ok {
		return c
	}
	return chainFeatures(0, 0)
}

func (h *HandshakeStrategy) SetJointChain(ctx string, pos int, gap time.Duration) {
	o := sharedOnlinePolicy()
	o.mu.Lock()
	o.chain[ctx] = chainFeatures(pos, gap)
	o.mu.Unlock()
}

func (h *HandshakeStrategy) JointPredict(ctx string, arm int) float64 {
	if arm < 0 || arm >= polArms {
		return 0
	}
	o := sharedOnlinePolicy()
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.verdictLocked(ctx, o.nowMs(), polArms).mixed[arm]
}

func (h *HandshakeStrategy) JointScores(ctx string) []float64 {
	o := sharedOnlinePolicy()
	o.mu.Lock()
	defer o.mu.Unlock()
	mixed := o.verdictLocked(ctx, o.nowMs(), polArms).mixed
	out := make([]float64, len(mixed))
	copy(out, mixed)
	return out
}

func (h *HandshakeStrategy) JointDiagnosisProbs(ctx string) [polDiagClasses]float64 {
	o := sharedOnlinePolicy()
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.verdictLocked(ctx, o.nowMs(), polArms).diag
}

func (h *HandshakeStrategy) JointDiagnosis(ctx string) (CensorClass, float64) {
	probs := h.JointDiagnosisProbs(ctx)
	best := CensorNone
	bestP := probs[0]
	for c := CensorClass(1); c < polDiagClasses; c++ {
		if probs[c] > bestP {
			best = c
			bestP = probs[c]
		}
	}
	return best, bestP
}

func (h *HandshakeStrategy) JointPredictedCap(ctx string) (capBytes int64, confidence float64, ok bool) {
	o := sharedOnlinePolicy()
	o.mu.Lock()
	defer o.mu.Unlock()
	v := o.verdictLocked(ctx, o.nowMs(), polArms)
	if v.capAct < polCapActiveThreshold {
		return 0, v.capAct, false
	}
	return NormToCap(v.capNrm), v.capAct, true
}

func (h *HandshakeStrategy) JointShaping(ctx string) ShapingAdvice {
	o := sharedOnlinePolicy()
	o.mu.Lock()
	defer o.mu.Unlock()
	v := o.verdictLocked(ctx, o.nowMs(), polArms)
	holdProb := v.shape[0]
	padProb := v.shape[1]
	pauseNorm := v.shape[2]
	pauseMs := int(math.Round(pauseNorm * float64(geneMaxPause)))
	if pauseMs < 2 {
		pauseMs = 0
	}
	return ShapingAdvice{
		UDPHold:   holdProb >= polHoldThreshold,
		Padding:   padProb >= polPadThreshold,
		PauseMs:   pauseMs,
		HoldProb:  holdProb,
		PadProb:   padProb,
		PauseNorm: pauseNorm,
	}
}

func (h *HandshakeStrategy) JointScoreGene(ctx string, g Gene, presets int) float64 {
	return h.JointGeneScorer(ctx, presets)(g)
}

// SynthesizeGene directly generates a candidate bypass Gene from the Offline-RL
// generative policy head (along with its expected multi-objective return in [0,1]).
func (h *HandshakeStrategy) SynthesizeGene(ctx string, presets int) (Gene, float64) {
	o := sharedOnlinePolicy()
	o.mu.Lock()
	v := o.verdictLocked(ctx, o.nowMs(), polArms)
	o.mu.Unlock()
	if presets <= 0 {
		presets = polPresets()
	}
	bestArm := bestFittingArm(v.mixed, func(int) bool { return true })
	ident := 0
	if bestArm >= 0 {
		ident, _ = JointArmParts(bestArm, presets)
	}
	return SynthesizeGeneFromAction(v.genAction, ident)
}

// JointThinkEvidence collects all live neural diagnostics, wire packet history,
// network passport, and Offline-RL candidate gene for a cognitive Thinker pass.
func (h *HandshakeStrategy) JointThinkEvidence(ctx string, presets int, forUDP, allowPhantom bool) ThinkEvidence {
	o := sharedOnlinePolicy()
	o.mu.Lock()
	nowMs := o.nowMs()
	v := o.verdictLocked(ctx, nowMs, polArms)
	passport := o.passports[ctx]
	var recentPkts []WirePacket
	steps := o.dials[ctx]
	for i := len(steps) - 1; i >= 0 && len(recentPkts) == 0; i-- {
		if len(steps[i].Measure.Packets) > 0 {
			recentPkts = append([]WirePacket(nil), steps[i].Measure.Packets...)
		}
	}
	o.mu.Unlock()

	if presets <= 0 {
		presets = polPresets()
	}
	diag, diagConf := CensorNone, 0.0
	for c := CensorClass(0); int(c) < len(v.diag); c++ {
		if v.diag[c] > diagConf {
			diag, diagConf = c, v.diag[c]
		}
	}
	var predCap int64
	if v.capAct >= 0.55 {
		predCap = NormToCap(v.capNrm)
	}
	bestArm := bestFittingArm(v.mixed, func(int) bool { return true })
	ident := 0
	if bestArm >= 0 {
		ident, _ = JointArmParts(bestArm, presets)
	}
	syn, expRet := SynthesizeGeneFromAction(v.genAction, ident)
	var synPtr *Gene
	if expRet >= 0.35 {
		synPtr = &syn
	}
	sni := normalizeDomain(strings.SplitN(ctx, "|", 2)[0])
	sigSt := SharedSignatureGuard().Status(ctx, sni)
	return ThinkEvidence{
		Context:       ctx,
		Passport:      passport,
		NeuralDiag:    diag,
		NeuralConf:    diagConf,
		ThrottleRisk:  v.thrRisk,
		CapActive:     v.capAct,
		PredCapBytes:  predCap,
		QUICProb:      v.quicProb,
		Presets:       presets,
		Synthesized:   synPtr,
		ScoreGene:     h.JointGeneScorer(ctx, presets),
		AllowPhantom:  allowPhantom,
		ForUDP:        forUDP,
		RecentPackets: recentPkts,
		SNI:           sni,
		SigRisk:       sigSt.Risk,
		SigDivergence: sigSt.Divergence,
		BurnedJA4s:    len(sigSt.BurnedJA4s),
		SigAction:     SigAdviceFrom(v.sigAction),
	}
}

func (h *HandshakeStrategy) JointSigAdvice(ctx string) SigActionAdvice {
	o := sharedOnlinePolicy()
	o.mu.Lock()
	v := o.verdictLocked(ctx, o.nowMs(), polArms)
	o.mu.Unlock()
	return SigAdviceFrom(v.sigAction)
}

func (h *HandshakeStrategy) JointGeneScorer(ctx string, presets int) func(Gene) float64 {
	o := sharedOnlinePolicy()
	o.mu.Lock()
	nowMs := o.nowMs()
	v := o.verdictLocked(ctx, nowMs, polArms)
	steps := append([]PolicyStep(nil), polWindow(o.dials[ctx], polBlock-1)...)
	deaths := append([]PolicyStep(nil), o.deaths[ctx]...)
	live := o.live
	ad := o.adapters[ctx].cloneDamped(1.0)
	q := append([]float64(nil), v.q...)
	mixed := append([]float64(nil), v.mixed...)
	o.mu.Unlock()
	if presets <= 0 {
		presets = polPresets()
	}
	return func(g Gene) float64 {
		arm := GeneArm(g, presets)
		hazard := 0.0
		if arm >= 0 && arm < polArms {
			hazard = live.recentHazard(steps, deaths, nowMs, arm)
		}
		geneScore := live.scoreGeneAdapted(q, ad, g, presets, hazard)
		if arm >= 0 && arm < len(mixed) {
			return 0.65*geneScore + 0.35*mixed[arm]
		}
		return geneScore
	}
}

func (h *HandshakeStrategy) SetJointPassport(ctx string, p NetPassport) {
	sharedOnlinePolicy().SetPassport(ctx, p)
}

func (h *HandshakeStrategy) NoteJointLiveGoodput(ctx string, id uint64, down int64, dur time.Duration) {
	sharedOnlinePolicy().NoteLiveGoodput(ctx, id, down, dur)
}

func (h *HandshakeStrategy) NoteJointLiveSurvival(ctx string, id uint64, down int64, lived time.Duration) {
	sharedOnlinePolicy().NoteLiveSurvival(ctx, id, down, lived)
}

func (h *HandshakeStrategy) NoteJointGeneOutcome(ctx string, g Gene, presets int, alive bool) {
	sharedOnlinePolicy().NoteGeneOutcome(ctx, g, presets, alive)
}

func (h *HandshakeStrategy) JointThrottleRisk(ctx string) (risk float64, expectedBps int64) {
	o := sharedOnlinePolicy()
	o.mu.Lock()
	defer o.mu.Unlock()
	v := o.verdictLocked(ctx, o.nowMs(), polArms)
	return v.thrRisk, NormToGoodput(v.thrBpsNorm)
}

func (h *HandshakeStrategy) JointAdapterSteps(ctx string) int {
	o := sharedOnlinePolicy()
	o.mu.Lock()
	defer o.mu.Unlock()
	if ad := o.adapters[ctx]; ad != nil {
		return ad.Steps
	}
	return 0
}

func modeAdviceFrom(probs [polModeClasses]float64, quicProb float64) ModeAdvice {
	best := ModeReuse
	bestP := probs[0]
	for m := DataplaneMode(1); m < polModeClasses; m++ {
		if probs[m] > bestP {
			best = m
			bestP = probs[m]
		}
	}
	prewarm := 0
	if best == ModePrewarm {
		prewarm = 2
	} else if best == ModeCap {
		prewarm = 1
	}
	return ModeAdvice{
		Mode:         best,
		Confidence:   bestP,
		QUICOK:       quicProb >= polQUICBlockBar,
		QUICProb:     quicProb,
		PrewarmCount: prewarm,
	}
}

func (h *HandshakeStrategy) JointMode(ctx string) ModeAdvice {
	o := sharedOnlinePolicy()
	o.mu.Lock()
	defer o.mu.Unlock()
	v := o.verdictLocked(ctx, o.nowMs(), polArms)
	return modeAdviceFrom(v.modeProbs, v.quicProb)
}

func (h *HandshakeStrategy) JointRegimeShift(ctx string) float64 {
	o := sharedOnlinePolicy()
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.verdictLocked(ctx, o.nowMs(), polArms).shiftProb
}

func (h *HandshakeStrategy) JointCamo(ctx string) CamoProfile {
	o := sharedOnlinePolicy()
	o.mu.Lock()
	defer o.mu.Unlock()
	v := o.verdictLocked(ctx, o.nowMs(), polArms)
	p := camoProfileFrom(v.camo)
	bestDiag := CensorNone
	bestDiagP := v.diag[0]
	for c := CensorClass(1); c < polDiagClasses; c++ {
		if v.diag[c] > bestDiagP {
			bestDiag = c
			bestDiagP = v.diag[c]
		}
	}
	if bestDiagP >= 0.55 {
		p.Mimic = MimicForDiagnosis(bestDiag, p)
		p.Grammar = GrammarForDiagnosis(bestDiag)
	} else {
		p.Mimic = MimicForDiagnosis(CensorNone, p)
	}
	return p
}

type NeuralView struct {
	Ctx          string      `json:"ctx"`
	Diag         string      `json:"diag"`
	DiagConf     float64     `json:"diag_conf"`
	CapActive    bool        `json:"cap_active"`
	CapConf      float64     `json:"cap_conf"`
	CapKB        int64       `json:"cap_kb,omitempty"`
	ThrottleRisk float64     `json:"throttle_risk"`
	ExpectedKBps int64       `json:"expected_kbps"`
	Mode         string      `json:"mode"`
	ModeConf     float64     `json:"mode_conf"`
	QUICOK       bool        `json:"quic_ok"`
	QUICProb     float64     `json:"quic_prob"`
	QUICTested   bool        `json:"quic_tested"`
	RegimeShift  float64     `json:"regime_shift"`
	UDPHold      bool        `json:"udp_hold"`
	Padding      bool        `json:"padding"`
	PauseMs      int         `json:"pause_ms"`
	Camo         CamoProfile `json:"camo,omitzero"`
	WireGrammar  string      `json:"wire_grammar"`
	MimicMode    string      `json:"mimic_mode"`
	SwarmPeers   int         `json:"swarm_peers"`
	OTAVersion   uint32      `json:"ota_version"`
	AdapterSteps int         `json:"adapter_steps"`
	Transferred  bool        `json:"transferred,omitempty"`
	ActiveGene   string      `json:"active_gene,omitempty"`
	Trust        float64     `json:"net_trust"`
	Check        float64     `json:"check"`
	Dials        int         `json:"dials"`
}

func (h *HandshakeStrategy) SetGrammarNegotiated(ctx string, ok bool) {
	o := sharedOnlinePolicy()
	o.mu.Lock()
	if ok {
		o.grammarSupported[ctx] = true
	} else {
		delete(o.grammarSupported, ctx)
	}
	o.mu.Unlock()
}

func NeuralSnapshot() []NeuralView {
	o := sharedOnlinePolicy()
	o.mu.Lock()
	now := o.nowMs()
	ctxs := make([]string, 0, len(o.dials))
	for ctx := range o.dials {
		ctxs = append(ctxs, ctx)
	}
	views := make([]NeuralView, 0, len(ctxs))
	for _, ctx := range ctxs {
		v := o.verdictLocked(ctx, now, polArms)
		bestDiag := CensorNone
		bestDiagP := v.diag[0]
		for c := CensorClass(1); c < polDiagClasses; c++ {
			if v.diag[c] > bestDiagP {
				bestDiag = c
				bestDiagP = v.diag[c]
			}
		}
		mode := modeAdviceFrom(v.modeProbs, v.quicProb)
		pauseMs := int(math.Round(v.shape[2] * float64(geneMaxPause)))
		if pauseMs < 2 {
			pauseMs = 0
		}
		var capKB int64
		if v.capAct >= polCapActiveThreshold {
			capKB = NormToCap(v.capNrm) >> 10
		}
		adSteps, transferred := 0, false
		if ad := o.adapters[ctx]; ad != nil {
			adSteps, transferred = ad.Steps, ad.Transferred
		}
		camo := camoProfileFrom(v.camo)
		if bestDiag != CensorNone && bestDiagP >= 0.55 {
			camo.Mimic = MimicForDiagnosis(bestDiag, camo)
			if o.grammarSupported[ctx] {
				camo.Grammar = GrammarForDiagnosis(bestDiag)
			}
		} else {
			camo.Mimic = MimicForDiagnosis(CensorNone, camo)
		}
		var expKBps int64
		if v.hasGoodput {
			expKBps = NormToGoodput(v.thrBpsNorm) >> 10
		}
		quicOK, quicProb, quicTested := mode.QUICOK, mode.QUICProb, strings.Contains(ctx, "/udp")
		if !quicTested {
			if peerUDP := udpPeerContext(ctx); peerUDP != "" && len(o.dials[peerUDP]) > 0 {
				uv := o.verdictLocked(peerUDP, now, polArms)
				um := modeAdviceFrom(uv.modeProbs, uv.quicProb)
				quicOK, quicProb, quicTested = um.QUICOK, um.QUICProb, true
			}
		}
		views = append(views, NeuralView{
			Ctx:          ctx,
			Diag:         bestDiag.String(),
			DiagConf:     bestDiagP,
			CapActive:    v.capAct >= polCapActiveThreshold,
			CapConf:      v.capAct,
			CapKB:        capKB,
			ThrottleRisk: v.thrRisk,
			ExpectedKBps: expKBps,
			Mode:         mode.Mode.String(),
			ModeConf:     mode.Confidence,
			QUICOK:       quicOK,
			QUICProb:     quicProb,
			QUICTested:   quicTested,
			RegimeShift:  v.shiftProb,
			UDPHold:      v.shape[0] >= polHoldThreshold,
			Padding:      v.shape[1] >= polPadThreshold,
			PauseMs:      pauseMs,
			Camo:         camo,
			WireGrammar:  camo.Grammar.String(),
			MimicMode:    camo.Mimic.String(),
			SwarmPeers:   o.swarmPeers[ctx],
			OTAVersion:   o.otaVersion,
			AdapterSteps: adSteps,
			Transferred:  transferred,
			Trust:        v.trust[expertNet],
			Check:        v.check,
			Dials:        len(o.dials[ctx]),
		})
	}
	o.mu.Unlock()
	pool := SharedGenePool(polPresets())
	for i := range views {
		if win, ok := pool.HasWinner(views[i].Ctx); ok {
			views[i].ActiveGene = win.String()
		}
	}
	return views
}

func udpPeerContext(ctx string) string {
	if strings.Contains(ctx, "/udp") {
		return ""
	}
	parts := strings.Split(ctx, "|")
	if len(parts) < 3 {
		return ""
	}
	parts[1] += "/udp"
	return strings.Join(parts, "|")
}

func (h *HandshakeStrategy) JointSearchStalled(ctx string) (bool, int) {
	return sharedOnlinePolicy().SearchStalled(ctx)
}

func (o *onlinePolicy) lastAliveLocked(ctx string, arms int, fits func(int) bool) (int, bool) {
	steps := o.dials[ctx]
	if len(steps) == 0 {
		return 0, false
	}
	last := steps[len(steps)-1]
	if last.Outcome == DialAlive && last.Arm >= 0 && last.Arm < arms && fits(last.Arm) && !diedAfter(o.deaths[ctx], last) {
		return last.Arm, true
	}
	return 0, false
}

func (o *onlinePolicy) seedHelloFrom(ctx, baseCtx string, presets int, fits func(int) bool) (int, bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	arms := JointArmCount(presets)
	if _, ok := o.lastAliveLocked(ctx, arms, fits); ok {
		return 0, false
	}
	baseArm, ok := o.lastAliveLocked(baseCtx, arms, fits)
	if !ok {
		return 0, false
	}
	preset, budget := JointArmParts(baseArm, presets)
	arm, ok := JointArmFor(preset, budget, JointArmDropPQ(baseArm, presets), presets)
	if !ok || !fits(arm) || helloFailedRecently(o.dials[ctx], arm, presets) {
		return 0, false
	}
	return arm, true
}

func (h *HandshakeStrategy) JointLastAlive(ctx string, presets int, fragmented bool) (int, bool) {
	if !policyJointUsable(presets) {
		return 0, false
	}
	o := sharedOnlinePolicy()
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.lastAliveLocked(ctx, JointArmCount(presets), jointArmFits(fragmented))
}

func (h *HandshakeStrategy) JointSeedHello(ctx, baseCtx string, presets int, fragmented bool) (int, bool) {
	if !policyJointUsable(presets) {
		return 0, false
	}
	return sharedOnlinePolicy().seedHelloFrom(ctx, baseCtx, presets, jointArmFits(fragmented))
}

func (h *HandshakeStrategy) JointAnyAlive(ctx string, presets int, fragmented bool) bool {
	if !policyJointUsable(presets) {
		return true
	}
	return sharedOnlinePolicy().anyAlive(ctx, JointArmCount(presets), jointArmFits(fragmented))
}

func (h *HandshakeStrategy) JointAnyAliveHeld(ctx string, presets int, fragmented bool, preset int, dropPQ bool) bool {
	if !policyJointUsable(presets) {
		return true
	}
	base := jointArmFits(fragmented)
	return sharedOnlinePolicy().anyAlive(ctx, JointArmCount(presets), func(a int) bool {
		return base(a) && JointArmMatchesFingerprint(a, presets, preset, dropPQ)
	})
}

func (h *HandshakeStrategy) JointAliveArms(ctx string, presets int, fragmented bool) int {
	if !policyJointUsable(presets) {
		return 0
	}
	return sharedOnlinePolicy().aliveArms(ctx, JointArmCount(presets), jointArmFits(fragmented))
}

type PolicyArmView struct {
	Ctx    string    `json:"ctx"`
	Picked int       `json:"picked"`
	Preset int       `json:"preset"`
	Budget int       `json:"budget"`
	DropPQ bool      `json:"drop_pq"`
	Alive  int       `json:"alive_arms"`
	Trust  float64   `json:"net_trust"`
	Check  float64   `json:"check"`
	Scores []float64 `json:"scores"`
	Net    []float64 `json:"net_scores"`
}

func PolicyScoreSnapshot() []PolicyArmView {
	o := sharedOnlinePolicy()
	o.mu.Lock()
	defer o.mu.Unlock()
	presets := polPresets()
	now := o.nowMs()
	out := make([]PolicyArmView, 0, len(o.dials))
	for ctx := range o.dials {
		v := o.verdictLocked(ctx, now, polArms)
		scores := v.mixed
		best, alive := 0, 0
		for a := range scores {
			if scores[a] > scores[best] {
				best = a
			}
			if scores[a] >= polAliveBar {
				alive++
			}
		}
		preset, budget := JointArmParts(best, presets)
		out = append(out, PolicyArmView{
			Ctx: ctx, Picked: best, Preset: preset, Budget: budget,
			DropPQ: JointArmDropPQ(best, presets), Alive: alive, Trust: v.trust[expertNet], Check: v.check, Scores: scores, Net: v.net,
		})
	}
	return out
}

type polTrainConfig struct {
	Embd             int         `json:"embd"`
	Heads            int         `json:"heads"`
	Block            int         `json:"block"`
	Layers           int         `json:"layers"`
	Arms             int         `json:"arms"`
	HiddenScale      int         `json:"hidden_scale"`
	Outcomes         int         `json:"outcomes"`
	WireDims         int         `json:"wire_dims"`
	MeasDims         int         `json:"meas_dims"`
	SelAlpha         float64     `json:"sel_alpha"`
	SelLambda        float64     `json:"sel_lambda"`
	SelCoverage      float64     `json:"sel_coverage"`
	RecentDims       int         `json:"recent_dims"`
	PacketDims       int         `json:"packet_dims"`
	ConvCh           int         `json:"conv_ch"`
	ConvKernel       int         `json:"conv_kernel"`
	PacketHid        int         `json:"packet_hidden"`
	PacketLyrs       int         `json:"packet_layers"`
	HeadHidden       int         `json:"head_hidden"`
	GenActionDim     int         `json:"gen_action_dim"`
	GenRLoss         float64     `json:"gen_rl_loss"`
	SigActionDim     int         `json:"sig_action_dim"`
	SigAdvLoss       float64     `json:"sig_adv_loss"`
	MPMLoss          float64     `json:"mpm_loss"`
	MPMPretrain      int         `json:"mpm_pretrain"`
	RecLoss          float64     `json:"rec_loss"`
	RecBuckets       int         `json:"rec_buckets"`
	GradClip         float64     `json:"grad_clip"`
	AuxLoss          float64     `json:"aux_loss"`
	DiagLoss         float64     `json:"diag_loss"`
	CapLoss          float64     `json:"cap_loss"`
	ShapeLoss        float64     `json:"shape_loss"`
	GeneLoss         float64     `json:"gene_loss"`
	ThrLoss          float64     `json:"thr_loss"`
	ModeLoss         float64     `json:"mode_loss"`
	ShiftLoss        float64     `json:"shift_loss"`
	CamoLoss         float64     `json:"camo_loss"`
	ModDrop          float64     `json:"moddrop"`
	NoveltyAlpha     float64     `json:"novelty_alpha"`
	ChainAt          int         `json:"chain_at"`
	ChainMiss        []float64   `json:"chain_missing"`
	ClockDims        int         `json:"clock_dims"`
	HourDims         int         `json:"hour_dims"`
	NetDims          int         `json:"net_dims"`
	ChainDims        int         `json:"chain_dims"`
	GeneFeatDim      int         `json:"gene_feat_dim"`
	DiagClasses      int         `json:"diag_classes"`
	CapDims          int         `json:"cap_dims"`
	ShapeDims        int         `json:"shape_dims"`
	ThrDims          int         `json:"thr_dims"`
	ModeClasses      int         `json:"mode_classes"`
	ModeDims         int         `json:"mode_dims"`
	ShiftDims        int         `json:"shift_dims"`
	CamoDims         int         `json:"camo_dims"`
	ArmFeatures      [][]float64 `json:"arm_features"`
	ArmGeneFeatures  [][]float64 `json:"arm_gene_features"`
	GeneBankFeatures [][]float64 `json:"gene_bank_features"`
	GeneBankAffinity [][]float64 `json:"gene_bank_affinity"`
	NormEps          float64     `json:"norm_eps"`
	InitStd          float64     `json:"init_std"`
	ZeroInit         []string    `json:"zero_init"`
	Rate             float64     `json:"rate"`
	Beta1            float64     `json:"beta1"`
	Beta2            float64     `json:"beta2"`
	AdamEps          float64     `json:"adam_eps"`
	Dropout          float64     `json:"dropout"`
	Anchor           float64     `json:"anchor"`
}

func polTrainConfigFor(anchor float64) polTrainConfig {
	presets := polPresets()
	features := make([][]float64, polArms)
	armGenes := make([][]float64, polArms)
	for a := range features {
		features[a] = JointArmFeatures(a, presets)
		armGenes[a] = GeneFeatures(ArmGene(a, presets), presets)
	}
	bankFeats, bankAff := geneBankSpec(presets)
	return polTrainConfig{
		Embd: polEmbd, Heads: polHead, Block: polBlock, Layers: polLayer, Arms: polArms, HiddenScale: polHiddenScale,
		Outcomes: int(polOutcomes), WireDims: polWireDims, MeasDims: polMeasDims,
		SelAlpha: polSelAlpha, SelLambda: polSelLambda, SelCoverage: polSelCoverage, RecentDims: polRecentDims,
		ClockDims: polClockDims, HourDims: polHourDims, NetDims: polNetDims, ChainDims: polChainDims,
		GeneFeatDim: polGeneFeatDim, DiagClasses: int(polDiagClasses), CapDims: polCapDims, ShapeDims: polShapeDims, ThrDims: polThrDims,
		ModeClasses: int(polModeClasses), ModeDims: polModeDims, ShiftDims: polShiftDims, CamoDims: polCamoDims,
		PacketDims: polPacketDims, ConvCh: polConvCh, ConvKernel: polConvKernel, PacketHid: polPacketHidden, PacketLyrs: polPacketLayers, HeadHidden: polHeadHidden,
		GenActionDim: polGenActionDim, GenRLoss: polGenRLoss, SigActionDim: polSigActionDim, SigAdvLoss: polSigAdvLoss, MPMLoss: polMPMLoss, MPMPretrain: polMPMPretrain,
		RecLoss: polRecLoss, RecBuckets: polRecBuckets, GradClip: polGradClip, AuxLoss: polAuxLoss,
		DiagLoss: polDiagLoss, CapLoss: polCapLoss, ShapeLoss: polShapeLoss, GeneLoss: polGeneLoss, ThrLoss: polThrLoss,
		ModeLoss: polModeLoss, ShiftLoss: polShiftLoss, CamoLoss: polCamoLoss,
		NoveltyAlpha: NoveltyFalseAlarm,
		ModDrop:      polModDrop, ChainAt: polMeasDims - polChainDims, ChainMiss: chainMissing(),
		ArmFeatures: features, ArmGeneFeatures: armGenes, GeneBankFeatures: bankFeats, GeneBankAffinity: bankAff,
		NormEps: polNormEps, InitStd: polInitStd, ZeroInit: polZeroInit,
		Rate: polLearnRate, Beta1: polBeta1, Beta2: polBeta2, AdamEps: polAdamEps, Dropout: polDropout, Anchor: anchor,
	}
}

type polDoc struct {
	Arm           []int       `json:"arm"`
	Outcome       []int       `json:"outcome"`
	Wire          []int       `json:"wire"`
	Gap           []float64   `json:"gap"`
	Slow          []float64   `json:"slow"`
	Meas          [][]float64 `json:"meas,omitempty"`
	Packets       []int       `json:"packets"`
	Tail          []int       `json:"tail"`
	Chain         [][]float64 `json:"chain"`
	Recent        [][]float64 `json:"recent"`
	Clock         [][]float64 `json:"clock"`
	Hour          [][]float64 `json:"hour"`
	Net           [][]float64 `json:"net,omitempty"`
	Diag          []int       `json:"diag,omitempty"`
	CapActive     []float64   `json:"cap_active,omitempty"`
	CapTarget     []float64   `json:"cap_target,omitempty"`
	ShapeTarget   [][]float64 `json:"shape_target,omitempty"`
	ThrActive     []float64   `json:"thr_active,omitempty"`
	GoodputTarget []float64   `json:"goodput_target,omitempty"`
	ModeTarget    []int       `json:"mode_target,omitempty"`
	QuicTarget    []float64   `json:"quic_target,omitempty"`
	ShiftTarget   []float64   `json:"shift_target,omitempty"`
	CamoTarget    [][]float64 `json:"camo_target,omitempty"`
}

func polDocOf(steps []PolicyStep, table *polPacketTable) polDoc {
	var d polDoc
	var deaths []PolicyStep
	var hourly [polHours]hourStat
	meas := make([][]float64, len(steps))
	measured := false
	hasAux := false
	hasNet := false
	for i, s := range steps {
		gap := 0.0
		if i > 0 {
			gap = polGapFeature(s.AtMs - steps[i-1].AtMs)
		}
		f := s.Measure.features()
		measured = measured || f != [polMeasDims]float64{}
		meas[i] = f[:]
		d.Arm = append(d.Arm, s.Arm)
		d.Outcome = append(d.Outcome, int(s.Outcome))
		d.Wire = append(d.Wire, s.Wire.feature())
		d.Gap = append(d.Gap, gap)
		d.Slow = append(d.Slow, s.Slow)
		d.Packets = append(d.Packets, table.add(s.Measure.Packets))
		d.Tail = append(d.Tail, table.add(s.Measure.Tail))
		chain := s.Measure.chainFeatures()
		d.Chain = append(d.Chain, chain[:])
		if i > 0 {
			deaths = rememberDeath(deaths, steps[i-1], s.AtMs)
			updateHourStat(&hourly, steps[i-1].AtMs, steps[i-1].Outcome)
		}
		d.Recent = append(d.Recent, armHazardInputs(steps[max(0, i-(polBlock-1)):i], deaths, s.AtMs, s.Arm))
		clock := polClock(s.AtMs)
		d.Clock = append(d.Clock, clock[:])
		hf := hourFeatures(hourly, s.AtMs)
		d.Hour = append(d.Hour, hf[:])
		nf := netFeatures(s.Net)
		hasNet = hasNet || nf != [polNetDims]float64{}
		d.Net = append(d.Net, nf[:])

		diag := -1
		if s.DiagSet {
			diag = int(s.Diag)
			hasAux = true
		} else if s.Outcome == DialLiveDead && s.Measure.LiveDown > 0 {
			diag = int(CensorVolumeCap)
			hasAux = true
		}
		d.Diag = append(d.Diag, diag)

		capAct := -1.0
		capTgt := -1.0
		if s.CapActive > 0 {
			capAct = 1.0
			if s.CapBytes > 0 {
				capTgt = CapToNorm(s.CapBytes)
			}
			hasAux = true
		} else if s.CapActive < 0 {
			capAct = 0.0
			hasAux = true
		} else if s.Outcome == DialLiveDead && s.Measure.LiveDown > 0 {
			capAct = 1.0
			capTgt = CapToNorm(s.Measure.LiveDown)
			hasAux = true
		}
		d.CapActive = append(d.CapActive, capAct)
		d.CapTarget = append(d.CapTarget, capTgt)

		if s.ShapeSet {
			sh := s.Shape
			d.ShapeTarget = append(d.ShapeTarget, sh[:])
			hasAux = true
		} else {
			d.ShapeTarget = append(d.ShapeTarget, []float64{-1, -1, -1})
		}

		thrAct := -1.0
		if s.Throttle > 0 {
			thrAct = 1.0
			hasAux = true
		} else if s.Throttle < 0 {
			thrAct = 0.0
			hasAux = true
		}
		d.ThrActive = append(d.ThrActive, thrAct)

		gpTgt := -1.0
		if s.GoodputSet {
			gpTgt = s.GoodputTarget
			hasAux = true
		} else if s.Measure.GoodputBps > 0 {
			gpTgt = GoodputToNorm(s.Measure.GoodputBps)
			hasAux = true
		}
		d.GoodputTarget = append(d.GoodputTarget, gpTgt)

		mt := -1
		if s.ModeSet {
			mt = int(s.ModeTarget)
			hasAux = true
		}
		d.ModeTarget = append(d.ModeTarget, mt)

		qt := -1.0
		if s.QuicTarget > 0 {
			qt = 1.0
			hasAux = true
		} else if s.QuicTarget < 0 {
			qt = 0.0
			hasAux = true
		}
		d.QuicTarget = append(d.QuicTarget, qt)

		st := -1.0
		if s.ShiftTarget > 0 {
			st = 1.0
			hasAux = true
		} else if s.ShiftTarget < 0 {
			st = 0.0
			hasAux = true
		}
		d.ShiftTarget = append(d.ShiftTarget, st)

		if s.CamoSet {
			cm := s.CamoTarget
			d.CamoTarget = append(d.CamoTarget, cm[:])
			hasAux = true
		} else {
			d.CamoTarget = append(d.CamoTarget, []float64{-1, -1, -1})
		}
	}
	if measured {
		d.Meas = meas
	}
	if !hasNet {
		d.Net = nil
	}
	if !hasAux {
		d.Diag = nil
		d.CapActive = nil
		d.CapTarget = nil
		d.ShapeTarget = nil
		d.ThrActive = nil
		d.GoodputTarget = nil
		d.ModeTarget = nil
		d.QuicTarget = nil
		d.ShiftTarget = nil
		d.CamoTarget = nil
	}
	return d
}

type polPacketTable struct {
	index map[string]int
	rows  [][][]float64
}

func newPolPacketTable() *polPacketTable {
	return &polPacketTable{index: map[string]int{"": 0}, rows: [][][]float64{{}}}
}

func (t *polPacketTable) add(pkts []WirePacket) int {
	key := EncodeWirePackets(pkts)
	if i, ok := t.index[key]; ok {
		return i
	}
	t.index[key] = len(t.rows)
	t.rows = append(t.rows, packetFeatures(pkts))
	return len(t.rows) - 1
}

func polDocsOf(docs [][]PolicyStep, table *polPacketTable) []polDoc {
	out := make([]polDoc, 0, len(docs))
	for _, d := range docs {
		if len(d) > 0 {
			out = append(out, polDocOf(d, table))
		}
	}
	return out
}

func (p *polParams) mats() map[string][][]float64 {
	out := map[string][][]float64{}
	p.each(func(name string, m [][]float64) { out[name] = m })
	return out
}

type polTrainRequest struct {
	Op          string                 `json:"op"`
	Config      *polTrainConfig        `json:"config,omitempty"`
	Frozen      map[string][][]float64 `json:"frozen,omitempty"`
	Live        map[string][][]float64 `json:"live,omitempty"`
	Docs        []polDoc               `json:"docs,omitempty"`
	Packets     [][][]float64          `json:"packets,omitempty"`
	Fit         *polFitRequest         `json:"fit,omitempty"`
	Calibration []polDoc               `json:"calibration,omitempty"`
}

type polTrainReply struct {
	Error   string                 `json:"error,omitempty"`
	Params  map[string][][]float64 `json:"params,omitempty"`
	Probe   []float64              `json:"probe,omitempty"`
	Check   []float64              `json:"check,omitempty"`
	Diag    [][]float64            `json:"diag,omitempty"`
	Cap     [][]float64            `json:"cap,omitempty"`
	Shape   [][]float64            `json:"shape,omitempty"`
	Gene    []float64              `json:"gene,omitempty"`
	Thr     [][]float64            `json:"thr,omitempty"`
	Mode    [][]float64            `json:"mode,omitempty"`
	Shift   []float64              `json:"shift,omitempty"`
	Camo    [][]float64            `json:"camo,omitempty"`
	Fit     *polFitReply           `json:"fit,omitempty"`
	Novelty *polNovelty            `json:"novelty,omitempty"`
}

type polTrainer struct {
	mu      sync.Mutex
	python  string
	script  string
	cmd     *exec.Cmd
	stop    context.CancelFunc
	send    *json.Encoder
	replies *bufio.Reader
	ready   bool
}

func newPolTrainer(python, script string) *polTrainer {
	return &polTrainer{python: python, script: script}
}

func (t *polTrainer) start() error {
	ctx, stop := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, t.python, t.script, polServeOp)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		stop()
		return err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		stop()
		return err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		stop()
		return err
	}
	if err := cmd.Start(); err != nil {
		stop()
		return fmt.Errorf("start %s: %w", t.python, err)
	}
	go forwardTrainerLog(stderr)
	t.cmd, t.stop, t.send, t.replies = cmd, stop, json.NewEncoder(stdin), bufio.NewReader(stdout)
	return nil
}

func forwardTrainerLog(r io.Reader) {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		stdlog.Printf("[POLICY] trainer: %s", sc.Text())
	}
}

func (t *polTrainer) call(req polTrainRequest) (polTrainReply, error) {
	if t.cmd == nil {
		if err := t.start(); err != nil {
			return polTrainReply{}, err
		}
	}
	if err := t.send.Encode(req); err != nil {
		return polTrainReply{}, fmt.Errorf("trainer stopped reading: %w", err)
	}
	line, err := t.replies.ReadBytes('\n')
	if err != nil {
		return polTrainReply{}, fmt.Errorf("trainer exited: %w", err)
	}
	var reply polTrainReply
	if err := json.Unmarshal(line, &reply); err != nil {
		return polTrainReply{}, fmt.Errorf("trainer reply: %w", err)
	}
	if reply.Error != "" {
		return reply, errors.New(reply.Error)
	}
	return reply, nil
}

func (t *polTrainer) step(frozen, live *polParams, anchor float64, window []PolicyStep) (*polParams, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.ready {
		cfg := polTrainConfigFor(anchor)
		if _, err := t.call(polTrainRequest{Op: "init", Config: &cfg, Frozen: frozen.mats(), Live: live.mats()}); err != nil {
			return nil, err
		}
		t.ready = true
	}
	table := newPolPacketTable()
	doc := polDocOf(window, table)
	reply, err := t.call(polTrainRequest{Op: "step", Docs: []polDoc{doc}, Packets: table.rows})
	if err != nil {
		return nil, err
	}
	return polAccept(reply, window)
}

func (t *polTrainer) close() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.cmd != nil {
		t.stop()
		t.cmd.Wait()
	}
	t.cmd, t.stop, t.ready = nil, nil, false
}

func polAccept(reply polTrainReply, doc []PolicyStep) (*polParams, error) {
	p, ok := polParamsFrom(reply.Params)
	if !ok {
		return nil, errors.New("the trainer sent weights of another shape")
	}
	out := p.conditionalFull(doc)
	if len(out.probs) != len(reply.Probe) || len(out.trust) != len(reply.Check) {
		return nil, fmt.Errorf("the trainer scored %d dials and checked %d of %d", len(reply.Probe), len(reply.Check), len(out.probs))
	}
	for i := range out.probs {
		if math.Abs(out.probs[i]-reply.Probe[i]) > polParityTol || math.Abs(out.trust[i]-reply.Check[i]) > polParityTol {
			return nil, fmt.Errorf("the trainer and the client disagree on dial %d: %.9f/%.9f vs %.9f/%.9f", i, reply.Probe[i], reply.Check[i], out.probs[i], out.trust[i])
		}
	}
	if len(reply.Diag) > 0 {
		if len(reply.Diag) != len(out.diag) {
			return nil, fmt.Errorf("the trainer diagnosed %d of %d dials", len(reply.Diag), len(out.diag))
		}
		for i := range out.diag {
			if len(reply.Diag[i]) != int(polDiagClasses) {
				return nil, fmt.Errorf("the trainer sent %d diag classes on dial %d", len(reply.Diag[i]), i)
			}
			for c := 0; c < int(polDiagClasses); c++ {
				if math.Abs(out.diag[i][c]-reply.Diag[i][c]) > polParityTol {
					return nil, fmt.Errorf("diag parity mismatch on dial %d class %d: %.9f vs %.9f", i, c, reply.Diag[i][c], out.diag[i][c])
				}
			}
		}
	}
	if len(reply.Cap) > 0 {
		if len(reply.Cap) != len(out.cap) {
			return nil, fmt.Errorf("the trainer predicted cap on %d of %d dials", len(reply.Cap), len(out.cap))
		}
		for i := range out.cap {
			if len(reply.Cap[i]) != polCapDims {
				return nil, fmt.Errorf("the trainer sent %d cap outputs on dial %d", len(reply.Cap[i]), i)
			}
			for k := 0; k < polCapDims; k++ {
				if math.Abs(out.cap[i][k]-reply.Cap[i][k]) > polParityTol {
					return nil, fmt.Errorf("cap parity mismatch on dial %d dim %d: %.9f vs %.9f", i, k, reply.Cap[i][k], out.cap[i][k])
				}
			}
		}
	}
	if len(reply.Shape) > 0 {
		if len(reply.Shape) != len(out.shape) {
			return nil, fmt.Errorf("the trainer predicted shape on %d of %d dials", len(reply.Shape), len(out.shape))
		}
		for i := range out.shape {
			if len(reply.Shape[i]) != polShapeDims {
				return nil, fmt.Errorf("the trainer sent %d shape outputs on dial %d", len(reply.Shape[i]), i)
			}
			for k := 0; k < polShapeDims; k++ {
				if math.Abs(out.shape[i][k]-reply.Shape[i][k]) > polParityTol {
					return nil, fmt.Errorf("shape parity mismatch on dial %d dim %d: %.9f vs %.9f", i, k, reply.Shape[i][k], out.shape[i][k])
				}
			}
		}
	}
	if len(reply.Gene) > 0 {
		if len(reply.Gene) != len(out.gene) {
			return nil, fmt.Errorf("the trainer scored %d of %d genes", len(reply.Gene), len(out.gene))
		}
		for i := range out.gene {
			if math.Abs(out.gene[i]-reply.Gene[i]) > polParityTol {
				return nil, fmt.Errorf("gene parity mismatch on dial %d: %.9f vs %.9f", i, reply.Gene[i], out.gene[i])
			}
		}
	}
	if len(reply.Thr) > 0 {
		if len(reply.Thr) != len(out.thr) {
			return nil, fmt.Errorf("the trainer predicted throttle on %d of %d dials", len(reply.Thr), len(out.thr))
		}
		for i := range out.thr {
			if len(reply.Thr[i]) != polThrDims {
				return nil, fmt.Errorf("the trainer sent %d throttle outputs on dial %d", len(reply.Thr[i]), i)
			}
			for k := 0; k < polThrDims; k++ {
				if math.Abs(out.thr[i][k]-reply.Thr[i][k]) > polParityTol {
					return nil, fmt.Errorf("throttle parity mismatch on dial %d dim %d: %.9f vs %.9f", i, k, reply.Thr[i][k], out.thr[i][k])
				}
			}
		}
	}
	if len(reply.Mode) > 0 {
		if len(reply.Mode) != len(out.mode) {
			return nil, fmt.Errorf("the trainer predicted mode on %d of %d dials", len(reply.Mode), len(out.mode))
		}
		for i := range out.mode {
			if len(reply.Mode[i]) != polModeDims {
				return nil, fmt.Errorf("the trainer sent %d mode outputs on dial %d", len(reply.Mode[i]), i)
			}
			for k := 0; k < polModeDims; k++ {
				if math.Abs(out.mode[i][k]-reply.Mode[i][k]) > polParityTol {
					return nil, fmt.Errorf("mode parity mismatch on dial %d dim %d: %.9f vs %.9f", i, k, reply.Mode[i][k], out.mode[i][k])
				}
			}
		}
	}
	if len(reply.Shift) > 0 {
		if len(reply.Shift) != len(out.shift) {
			return nil, fmt.Errorf("the trainer predicted shift on %d of %d dials", len(reply.Shift), len(out.shift))
		}
		for i := range out.shift {
			if math.Abs(out.shift[i]-reply.Shift[i]) > polParityTol {
				return nil, fmt.Errorf("shift parity mismatch on dial %d: %.9f vs %.9f", i, reply.Shift[i], out.shift[i])
			}
		}
	}
	if len(reply.Camo) > 0 {
		if len(reply.Camo) != len(out.camo) {
			return nil, fmt.Errorf("the trainer predicted camo on %d of %d dials", len(reply.Camo), len(out.camo))
		}
		for i := range out.camo {
			if len(reply.Camo[i]) != polCamoDims {
				return nil, fmt.Errorf("the trainer sent %d camo outputs on dial %d", len(reply.Camo[i]), i)
			}
			for k := 0; k < polCamoDims; k++ {
				if math.Abs(out.camo[i][k]-reply.Camo[i][k]) > polParityTol {
					return nil, fmt.Errorf("camo parity mismatch on dial %d dim %d: %.9f vs %.9f", i, k, reply.Camo[i][k], out.camo[i][k])
				}
			}
		}
	}
	return p, nil
}

func chainMissing() []float64 {
	missing := chainFeatures(0, 0)
	return missing[:]
}
