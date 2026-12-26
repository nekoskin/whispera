package protocol

import (
	"fmt"
	"math"
	"strings"
	"time"
)

type BenchCheck struct {
	Name   string
	Passed bool
	Detail string
}

type PolicyBenchReport struct {
	Passed      bool
	Checks      []BenchCheck
	BinaryBytes int
	ParamCount  int
	DecideUs    int64
}

func (r PolicyBenchReport) Summary() string {
	var b strings.Builder
	status := "PASS"
	if !r.Passed {
		status = "FAIL"
	}
	fmt.Fprintf(&b, "benchmark [%s]: %d params, %d KB bin, %d us/decide\n",
		status, r.ParamCount, r.BinaryBytes>>10, r.DecideUs)
	for _, c := range r.Checks {
		mark := "OK"
		if !c.Passed {
			mark = "FAIL"
		}
		fmt.Fprintf(&b, "  [%s] %-28s %s\n", mark, c.Name, c.Detail)
	}
	return b.String()
}

// EvaluatePolicyBenchmark runs a multi-regime real-world + synthetic regression
// quality gate over a FittedPolicy before shipping weights or OTA bundles.
func EvaluatePolicyBenchmark(f FittedPolicy) PolicyBenchReport {
	var rep PolicyBenchReport
	if f.p == nil {
		rep.Checks = append(rep.Checks, BenchCheck{Name: "non_nil", Passed: false, Detail: "nil policy params"})
		return rep
	}

	f.p.each(func(_ string, m [][]float64) {
		for _, row := range m {
			rep.ParamCount += len(row)
		}
	})

	// Gate 1: Binary int8 size budget (<= 1024 KB for ~680k-param model) & lossless encode/decode.
	bin, err := f.BinaryWeights()
	rep.BinaryBytes = len(bin)
	binOK := err == nil && len(bin) > 0 && len(bin) <= 1024<<10
	binDetail := fmt.Sprintf("%d KB", len(bin)>>10)
	if err != nil {
		binDetail = err.Error()
	}
	rep.Checks = append(rep.Checks, BenchCheck{Name: "binary_int8_budget", Passed: binOK, Detail: binDetail})

	// Gate 2: Single-decision CPU latency budget (< 25 ms).
	now := time.Date(2026, time.December, 9, 15, 0, 0, 0, time.UTC)
	newEvalPolicy := func() *onlinePolicy {
		o := newOnlinePolicy()
		o.live = f.p.clone()
		o.frozen = f.p.clone()
		o.anchor = f.anchor
		o.novelty = f.novelty
		o.now = func() time.Time { return now }
		return o
	}

	// Gate 3: Clean home/office network must have ZERO false-positive DPI / cap / throttle / QUIC-OFF.
	oClean := newEvalPolicy()
	cleanCtx := "bench-clean|home|joint"
	for i := 0; i < 10; i++ {
		now = now.Add(5 * time.Second)
		id := oClean.NoteDial(cleanCtx, 17, DialNote{Alive: true, Measure: DialMeasure{Connect: 35 * time.Millisecond}})
		if i%2 == 0 {
			oClean.NoteLiveGoodput(cleanCtx, id, 750<<10, time.Second)
		}
	}
	t0 := time.Now()
	const latIters = 10
	var vClean polVerdict
	for i := 0; i < latIters; i++ {
		vClean = oClean.verdictLocked(cleanCtx, oClean.nowMs(), polArms)
	}
	rep.DecideUs = time.Since(t0).Microseconds() / latIters
	rep.Checks = append(rep.Checks, BenchCheck{
		Name:   "inference_latency",
		Passed: rep.DecideUs < 25000,
		Detail: fmt.Sprintf("%d us/call", rep.DecideUs),
	})

	cleanMode := modeAdviceFrom(vClean.modeProbs, vClean.quicProb)
	cleanOK := vClean.diag[CensorNone] >= 0.99 &&
		cleanMode.Mode != ModeCap &&
		cleanMode.QUICOK &&
		vClean.thrRisk == 0 &&
		vClean.capAct < polCapActiveThreshold
	rep.Checks = append(rep.Checks, BenchCheck{
		Name:   "clean_zero_false_positives",
		Passed: cleanOK,
		Detail: fmt.Sprintf("none=%.2f mode=%s quic=%v thr=%.2f cap=%.2f", vClean.diag[CensorNone], cleanMode.Mode, cleanMode.QUICOK, vClean.thrRisk, vClean.capAct),
	})

	// Gate 4: Handshake-only drops must NEVER hallucinate voice_timing / volume_cap / ModeCap / QUIC OFF.
	oDrop := newEvalPolicy()
	dropCtx := "bench-drop|isp|joint"
	dropPkts := []WirePacket{
		{Flags: WireSYN, TTL: 128, MSS: 1460, IPID: 1001, DF: true},
		{Inbound: true, Flags: WireSYN | WireACK, TTL: 49, Window: 65160, Gap: 70 * time.Millisecond, IPID: 2001, DF: true},
		{Size: 678, Flags: WireACK | WirePSH, TTL: 128, Record: 22, RecLen: 673, Hello: 1, Gap: time.Millisecond, IPID: 1002, DF: true},
		{Size: 678, Flags: WireACK | WirePSH, TTL: 128, Record: 22, RecLen: 673, Hello: 1, Gap: 300 * time.Millisecond, IPID: 1003, DF: true},
	}
	for i := 0; i < 8; i++ {
		now = now.Add(4 * time.Second)
		oDrop.NoteDial(dropCtx, 17, DialNote{Alive: true, Measure: DialMeasure{Connect: 70 * time.Millisecond}})
	}
	for _, arm := range []int{36, 38, 18} {
		now = now.Add(5 * time.Second)
		oDrop.NoteDial(dropCtx, arm, DialNote{Alive: false, Wire: WireHelloDropped, Slow: 0.85, Measure: DialMeasure{Connect: 70 * time.Millisecond, Retransmits: 4, Packets: dropPkts}})
	}
	vDrop := oDrop.verdictLocked(dropCtx, oDrop.nowMs(), polArms)
	dropMode := modeAdviceFrom(vDrop.modeProbs, vDrop.quicProb)
	dropOK := vDrop.diag[CensorVoiceTiming] == 0 &&
		vDrop.diag[CensorVolumeCap] == 0 &&
		dropMode.Mode != ModeCap &&
		dropMode.QUICOK &&
		vDrop.thrRisk == 0
	rep.Checks = append(rep.Checks, BenchCheck{
		Name:   "handshake_drop_honesty",
		Passed: dropOK,
		Detail: fmt.Sprintf("voice=%.2f vol=%.2f mode=%s quic=%v thr=%.2f", vDrop.diag[CensorVoiceTiming], vDrop.diag[CensorVolumeCap], dropMode.Mode, dropMode.QUICOK, vDrop.thrRisk),
	})

	// Gate 5: Forged SNI reset switches away from blocked arm and detects censorship.
	oSNI := newEvalPolicy()
	sniCtx := "bench-sni|isp|joint"
	forgedPkts := []WirePacket{
		{Flags: WireSYN, TTL: 64, Window: 64240, MSS: 1460, IPID: 500, DF: true},
		{Inbound: true, Flags: WireSYN | WireACK, TTL: 52, Window: 65160, Gap: 30 * time.Millisecond, IPID: 900, DF: true},
		{Size: 1500, Flags: WireACK | WirePSH, TTL: 64, Record: 22, RecLen: 1495, Records: 1, Hello: 1, IPID: 501, DF: true},
		{Inbound: true, Flags: WireRST | WireACK, TTL: 64, Window: 0, Gap: 3 * time.Millisecond, IPID: 0, DF: false},
	}
	for i := 0; i < 3; i++ {
		now = now.Add(2 * time.Second)
		oSNI.NoteDial(sniCtx, 0, DialNote{Alive: false, Wire: WireForgedReset, Measure: DialMeasure{Connect: 30 * time.Millisecond, Packets: forgedPkts}})
	}
	pickedSNI := oSNI.Select(sniCtx, polArms, func(int) bool { return true })
	sniOK := pickedSNI != 0
	rep.Checks = append(rep.Checks, BenchCheck{
		Name:   "forged_sni_evasion",
		Passed: sniOK,
		Detail: fmt.Sprintf("picked arm=%d (avoided blocked arm 0)", pickedSNI),
	})

	// Gate 6: Volume freeze (18 KB) raises capAct above clean baseline.
	oVol := newEvalPolicy()
	volCtx := "bench-vol|isp|joint"
	tail := []WirePacket{
		{Inbound: true, Size: 1400, Flags: WireACK, TTL: 52, Window: 501, Record: 23, RecLen: 1395, Gap: 15 * time.Millisecond},
		{Size: 120, Flags: WireACK | WirePSH, TTL: 64, Window: 501, Record: 23, RecLen: 115, Gap: time.Second, SeqGap: -120},
	}
	for i := 0; i < 3; i++ {
		now = now.Add(5 * time.Second)
		id := oVol.NoteDial(volCtx, 4, DialNote{Alive: true, Measure: DialMeasure{Connect: 30 * time.Millisecond}})
		now = now.Add(3 * time.Second)
		oVol.NoteLiveDeath(volCtx, id, 18<<10, 3*time.Second, tail)
	}
	vVol := oVol.verdictLocked(volCtx, oVol.nowMs(), polArms)
	predCap := NormToCap(vVol.capNrm)
	volOK := vVol.capAct > vClean.capAct && predCap >= polCapMinBytes && predCap <= polCapMaxBytes
	rep.Checks = append(rep.Checks, BenchCheck{
		Name:   "volume_freeze_detection",
		Passed: volOK,
		Detail: fmt.Sprintf("capAct=%.2f (clean=%.2f) predCap=%dKB", vVol.capAct, vClean.capAct, predCap>>10),
	})

	// Gate 7: Generative policy synthesis outputs valid gene & finite return in [0,1].
	vSNI := oSNI.verdictLocked(sniCtx, oSNI.nowMs(), polArms)
	synClean, retClean := SynthesizeGeneFromAction(vClean.genAction, 0)
	synSNI, retSNI := SynthesizeGeneFromAction(vSNI.genAction, 0)
	genOK := synClean.Records >= 1 && synClean.Records <= geneMaxRecords &&
		synSNI.Records >= 1 && synSNI.Records <= geneMaxRecords &&
		!math.IsNaN(retClean) && retClean >= 0 && retClean <= 1 &&
		!math.IsNaN(retSNI) && retSNI >= 0 && retSNI <= 1
	rep.Checks = append(rep.Checks, BenchCheck{
		Name:   "generative_policy_synthesis",
		Passed: genOK,
		Detail: fmt.Sprintf("clean=%s(ret=%.2f) sni=%s(ret=%.2f)", synClean.String(), retClean, synSNI.String(), retSNI),
	})

	// Gate 8: 168-hour forged-reset circadian sweep (0 stuck hours).
	stuck := f.ForgedResetStuckHours(now.Truncate(7 * 24 * time.Hour))
	rep.Checks = append(rep.Checks, BenchCheck{
		Name:   "circadian_forged_reset_168h",
		Passed: len(stuck) == 0,
		Detail: fmt.Sprintf("%d/168 stuck hours", len(stuck)),
	})

	// Gate 9: Adversarial anti-signature head elevates polymorphic countermeasures
	// under forged-reset / volume-freeze DPI relative to clean network.
	cleanSigMean := 0.0
	sniSigMean := 0.0
	volSigMean := 0.0
	for k := 0; k < polSigActionDim; k++ {
		cleanSigMean += vClean.sigAction[k]
		sniSigMean += vSNI.sigAction[k]
		volSigMean += vVol.sigAction[k]
	}
	cleanSigMean /= polSigActionDim
	sniSigMean /= polSigActionDim
	volSigMean /= polSigActionDim
	sigAdvOK := !math.IsNaN(cleanSigMean) && !math.IsNaN(sniSigMean) && !math.IsNaN(volSigMean) &&
		(sniSigMean > cleanSigMean+0.05 || volSigMean > cleanSigMean+0.05) &&
		cleanSigMean < 0.55
	rep.Checks = append(rep.Checks, BenchCheck{
		Name:   "adversarial_signature_evasion",
		Passed: sigAdvOK,
		Detail: fmt.Sprintf("clean=%.2f sni_dpi=%.2f vol_dpi=%.2f", cleanSigMean, sniSigMean, volSigMean),
	})

	rep.Passed = true
	for _, c := range rep.Checks {
		if !c.Passed {
			rep.Passed = false
			break
		}
	}
	return rep
}
