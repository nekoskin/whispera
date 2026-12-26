package protocol

import (
	"bytes"
	"io"
	"math"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/nekoskin/whispera/core/asn_bypass"
)

func TestExpandedArchitectureDimensions(t *testing.T) {
	if polEmbd != 96 || polLayer != 4 || polConvCh != 48 || polPacketHidden != 48 || polHeadHidden != 64 || polBlock != 32 || polLoRARank != 4 || polGenActionDim != 17 || polSigActionDim != 7 {
		t.Fatalf("unexpected expanded dims: embd=%d layers=%d conv=%d pktHidden=%d headHidden=%d block=%d loraRank=%d genAct=%d sigAct=%d",
			polEmbd, polLayer, polConvCh, polPacketHidden, polHeadHidden, polBlock, polLoRARank, polGenActionDim, polSigActionDim)
	}
	if polGeneFeatDim != GeneFeatureLen(polPresets()) {
		t.Fatalf("polGeneFeatDim=%d want %d", polGeneFeatDim, GeneFeatureLen(polPresets()))
	}
	if polDiagClasses != 8 || polHourDims != 3 || polCapDims != 2 || polShapeDims != 3 {
		t.Fatalf("unexpected head dims: diag=%d hour=%d cap=%d shape=%d", polDiagClasses, polHourDims, polCapDims, polShapeDims)
	}
	totalParams := 0
	ShippedPolicy().p.each(func(_ string, m [][]float64) {
		for _, row := range m {
			totalParams += len(row)
		}
	})
	if totalParams < 600000 {
		t.Fatalf("expected upgraded anti-signature neural param count >= 600k, got %d", totalParams)
	}
}

func TestGeneFeaturesAndContinuousScoring(t *testing.T) {
	presets := polPresets()
	gRecord := Gene{Ident: 0, Records: 2, PauseMs: 0, SplitMode: asn_bypass.SplitModeRecord, SplitPos: asn_bypass.SplitPosAuto}
	gTCP := Gene{Ident: 0, Records: 2, PauseMs: 10, SplitMode: asn_bypass.SplitModeTCP, SplitPos: asn_bypass.SplitPosMidSNI, DropECH: true, PadToMSS: true}

	if GeneArm(gRecord, presets) != GeneArm(gTCP, presets) {
		t.Fatalf("expected same legacy arm for both genes")
	}
	fRec := GeneFeatures(gRecord, presets)
	fTCP := GeneFeatures(gTCP, presets)
	if len(fRec) != polGeneFeatDim || len(fTCP) != polGeneFeatDim {
		t.Fatalf("unexpected feature lengths: %d %d", len(fRec), len(fTCP))
	}
	same := true
	for i := range fRec {
		if fRec[i] != fTCP[i] {
			same = false
			break
		}
	}
	if same {
		t.Fatal("GeneFeatures must distinguish SplitMode, SplitPos, PauseMs, DropECH, PadToMSS")
	}

	h := NewHandshakeStrategy()
	ctx := "gene-test|net|joint"
	scorer := h.JointGeneScorer(ctx, presets)
	sRec := scorer(gRecord)
	sTCP := scorer(gTCP)
	if sRec <= 0 || sRec >= 1 || sTCP <= 0 || sTCP >= 1 {
		t.Fatalf("gene scores out of (0,1): rec=%.6f tcp=%.6f", sRec, sTCP)
	}
	if math.Abs(sRec-sTCP) < 1e-9 {
		t.Fatalf("trained gene_in should differentiate continuous gene attributes: rec=%.6f tcp=%.6f", sRec, sTCP)
	}
}

func TestCapNormRoundTrip(t *testing.T) {
	for _, want := range []int64{8 << 10, 16 << 10, 24 << 10, 64 << 10, 128 << 10, 256 << 10} {
		n := CapToNorm(want)
		if n < 0 || n > 1 {
			t.Fatalf("CapToNorm(%d) = %.6f out of [0,1]", want, n)
		}
		got := NormToCap(n)
		if math.Abs(float64(got-want)) > 2 {
			t.Fatalf("round-trip cap mismatch: want %d got %d", want, got)
		}
	}
}

func TestCircadianHourlyMemoryPersistsAndResets(t *testing.T) {
	o := newOnlinePolicy()
	ctx := "circadian|home|joint"
	baseDay := time.Date(2026, time.June, 10, 0, 0, 0, 0, time.UTC)

	for d := 0; d < 4; d++ {
		offPeak := baseDay.AddDate(0, 0, d).Add(6 * time.Hour)
		o.now = func() time.Time { return offPeak }
		o.NoteDial(ctx, 4, DialNote{Alive: true})

		peak := baseDay.AddDate(0, 0, d).Add(20 * time.Hour)
		o.now = func() time.Time { return peak }
		o.NoteDial(ctx, 4, DialNote{Alive: false, Wire: WireForgedReset})
	}

	offFeat := o.hourOf(ctx, baseDay.Add(6*time.Hour).UnixMilli())
	peakFeat := o.hourOf(ctx, baseDay.Add(20*time.Hour).UnixMilli())
	if offFeat[0] <= peakFeat[0] {
		t.Fatalf("expected higher off-peak alive rate than peak: off=%v peak=%v", offFeat, peakFeat)
	}
	if offFeat[2] <= 0 || peakFeat[2] <= 0 {
		t.Fatalf("expected non-zero hour confidence: off=%v peak=%v", offFeat, peakFeat)
	}

	path := filepath.Join(t.TempDir(), "policy-online.json")
	if err := o.save(path); err != nil {
		t.Fatalf("save: %v", err)
	}
	reloaded := newOnlinePolicy()
	if err := reloaded.load(path); err != nil {
		t.Fatalf("load: %v", err)
	}
	gotPeak := reloaded.hourOf(ctx, baseDay.Add(20*time.Hour).UnixMilli())
	if math.Abs(gotPeak[0]-peakFeat[0]) > 1e-9 || math.Abs(gotPeak[2]-peakFeat[2]) > 1e-9 {
		t.Fatalf("hourly stats did not survive save/load: want %v got %v", peakFeat, gotPeak)
	}

	reloaded.reset()
	afterReset := reloaded.hourOf(ctx, baseDay.Add(20*time.Hour).UnixMilli())
	if afterReset != [polHourDims]float64{} {
		t.Fatalf("hourly stats were not cleared on reset: %v", afterReset)
	}
}

func TestCensorDiagnosisCapAndShapingHeads(t *testing.T) {
	o := newOnlinePolicy()
	now := time.Date(2026, time.June, 12, 12, 0, 0, 0, time.UTC)
	o.now = func() time.Time { return now }

	sniCtx := "diag-sni|net|joint"
	forgedPkts := []WirePacket{
		{Flags: WireSYN, TTL: 64, Window: 64240, MSS: 1460},
		{Inbound: true, Flags: WireSYN | WireACK, TTL: 52, Window: 65160, Gap: 30 * time.Millisecond},
		{Flags: WireACK, TTL: 64, Window: 502},
		{Size: 1500, Flags: WireACK | WirePSH, TTL: 64, Window: 502, Record: 22, RecLen: 1495, Records: 1, Hello: 1},
		{Inbound: true, Flags: WireRST | WireACK, TTL: 64, Window: 0, Gap: 3 * time.Millisecond},
	}
	for i := 0; i < 3; i++ {
		now = now.Add(2 * time.Second)
		o.NoteDial(sniCtx, 0, DialNote{Alive: false, Wire: WireForgedReset, Measure: DialMeasure{Connect: 30 * time.Millisecond, Packets: forgedPkts}})
	}
	vSNI := o.verdictLocked(sniCtx, o.nowMs(), polArms)
	sum := 0.0
	for _, p := range vSNI.diag {
		if p < 0 || p > 1 || math.IsNaN(p) {
			t.Fatalf("invalid diag prob: %v", vSNI.diag)
		}
		sum += p
	}
	if math.Abs(sum-1.0) > 1e-9 {
		t.Fatalf("diag probs do not sum to 1: %.9f", sum)
	}
	if vSNI.diag[CensorNone] > 0.5 {
		t.Fatalf("after 3 forged RSTs on unsplit SNI, CensorNone prob too high: %v", vSNI.diag)
	}

	volCtx := "diag-vol|net|joint"
	tail := []WirePacket{
		{Inbound: true, Size: 1400, Flags: WireACK, TTL: 52, Window: 501, Record: 23, RecLen: 1395, Gap: 15 * time.Millisecond},
		{Inbound: true, Size: 1400, Flags: WireACK | WirePSH, TTL: 52, Window: 501, Record: 23, RecLen: 1395, Gap: 20 * time.Millisecond},
		{Size: 120, Flags: WireACK | WirePSH, TTL: 64, Window: 501, Record: 23, RecLen: 115, Gap: time.Second},
		{Size: 120, Flags: WireACK | WirePSH, TTL: 64, Window: 501, Record: 23, RecLen: 115, Gap: 2 * time.Second, SeqGap: -120},
	}
	for i := 0; i < 3; i++ {
		now = now.Add(5 * time.Second)
		id := o.NoteDial(volCtx, 4, DialNote{Alive: true, Measure: DialMeasure{Connect: 30 * time.Millisecond}})
		now = now.Add(3 * time.Second)
		o.NoteLiveDeath(volCtx, id, 18<<10, 3*time.Second, tail)
	}
	vVol := o.verdictLocked(volCtx, o.nowMs(), polArms)
	if vVol.capAct < 0.5 {
		t.Fatalf("expected elevated capAct after 3 volume freezes at 18KB, got capAct=%.3f capNrm=%.3f diag=%v", vVol.capAct, vVol.capNrm, vVol.diag)
	}
	predCap := NormToCap(vVol.capNrm)
	if predCap < polCapMinBytes || predCap > polCapMaxBytes {
		t.Fatalf("predicted cap out of bounds: %d", predCap)
	}

	cleanCtx := "diag-clean|net|joint"
	for i := 0; i < 5; i++ {
		now = now.Add(5 * time.Second)
		o.NoteDial(cleanCtx, 4, DialNote{Alive: true, Measure: DialMeasure{Connect: 25 * time.Millisecond}})
	}
	vClean := o.verdictLocked(cleanCtx, o.nowMs(), polArms)
	if vClean.capAct >= vVol.capAct {
		t.Fatalf("clean context capAct (%.3f) should be lower than volume-freeze context (%.3f)", vClean.capAct, vVol.capAct)
	}
	if vClean.shape[0] > 0.65 {
		t.Fatalf("clean context should not trigger UDPHold: holdProb=%.3f", vClean.shape[0])
	}
}

func TestGenePoolSelectWithGuideUsesDiagnosis(t *testing.T) {
	pool := NewGenePool(polPresets())
	pool.SetWireMutations(false)
	netKey := "guide-test|net|joint"

	g := pool.SelectWithGuide(netKey, GeneGuide{
		ScoreGene: func(cand Gene) float64 {
			if cand.SplitMode == asn_bypass.SplitModeTCP && cand.SplitPos == asn_bypass.SplitPosMidSNI {
				return 0.95
			}
			return 0.20
		},
		Diag:     CensorStatelessSNI,
		DiagConf: 0.92,
		Shape:    ShapingAdvice{PauseMs: 5, PauseNorm: 0.25},
	})
	if g.SplitMode != asn_bypass.SplitModeTCP || g.SplitPos != asn_bypass.SplitPosMidSNI {
		t.Fatalf("expected guided selection to pick TCP/MidSNI, got %+v", g)
	}
}

func TestGoodputNormRoundTrip(t *testing.T) {
	for _, want := range []int64{8 << 10, 48 << 10, 256 << 10, 1 << 20, 5 << 20, 10 << 20} {
		n := GoodputToNorm(want)
		if n < 0 || n > 1 {
			t.Fatalf("GoodputToNorm(%d) = %.6f out of [0,1]", want, n)
		}
		got := NormToGoodput(n)
		if math.Abs(float64(got-want)) > 2 {
			t.Fatalf("round-trip goodput mismatch: want %d got %d", want, got)
		}
	}
}

func TestPureGoNetAdapterLearnsPersistsAndResets(t *testing.T) {
	o := newOnlinePolicy()
	ctx := "pure-go-adapt|isp|joint"
	now := time.Date(2026, time.June, 15, 14, 0, 0, 0, time.UTC)
	o.now = func() time.Time { return now }

	badArm := 0
	goodArm := 4
	for i := 0; i < 6; i++ {
		now = now.Add(time.Second)
		o.NoteDial(ctx, badArm, DialNote{Alive: false, Wire: WireHelloDropped})
		now = now.Add(time.Second)
		o.NoteDial(ctx, goodArm, DialNote{Alive: true})
	}
	ad := o.adapters[ctx]
	if ad == nil || ad.Steps < 12 {
		t.Fatalf("expected pure-Go adapter to train without Python, got %+v", ad)
	}
	if ad.ArmBias[goodArm] <= ad.ArmBias[badArm] {
		t.Fatalf("expected good arm bias > bad arm bias: good=%.4f bad=%.4f", ad.ArmBias[goodArm], ad.ArmBias[badArm])
	}

	gGood := Gene{Ident: 0, Records: 2, SplitMode: asn_bypass.SplitModeTCP, SplitPos: asn_bypass.SplitPosMidSNI}
	gBad := Gene{Ident: 0, Records: 1, SplitMode: asn_bypass.SplitModeRecord, SplitPos: asn_bypass.SplitPosAuto}
	for i := 0; i < 4; i++ {
		o.NoteGeneOutcome(ctx, gGood, polPresets(), true)
		o.NoteGeneOutcome(ctx, gBad, polPresets(), false)
	}

	path := filepath.Join(t.TempDir(), "policy-online.json")
	if err := o.save(path); err != nil {
		t.Fatalf("save: %v", err)
	}
	reloaded := newOnlinePolicy()
	if err := reloaded.load(path); err != nil {
		t.Fatalf("load: %v", err)
	}
	if reloaded.adapters[ctx] == nil || reloaded.adapters[ctx].Steps != ad.Steps {
		t.Fatalf("adapter did not survive save/load: got %+v want steps %d", reloaded.adapters[ctx], ad.Steps)
	}
	if math.Abs(reloaded.adapters[ctx].ArmBias[goodArm]-ad.ArmBias[goodArm]) > 1e-9 {
		t.Fatalf("adapter ArmBias mismatch after reload")
	}

	reloaded.reset()
	if len(reloaded.adapters) != 0 {
		t.Fatalf("adapters not cleared on reset: %d", len(reloaded.adapters))
	}
}

func TestSilentThrottleDetectionAndRotation(t *testing.T) {
	o := newOnlinePolicy()
	ctx := "throttle-test|isp|joint"
	now := time.Date(2026, time.June, 16, 15, 0, 0, 0, time.UTC)
	o.now = func() time.Time { return now }

	fastArm := 4
	idFast := o.NoteDial(ctx, fastArm, DialNote{Alive: true, Measure: DialMeasure{Connect: 30 * time.Millisecond}})
	o.NoteLiveGoodput(ctx, idFast, 4<<20, time.Second)
	if o.peakBps[ctx] < 3<<20 {
		t.Fatalf("expected peakBps >= 3MB/s, got %d", o.peakBps[ctx])
	}

	slowArm := 8
	idSlow := o.NoteDial(ctx, slowArm, DialNote{Alive: true, Slow: 0.85, Measure: DialMeasure{Connect: 30 * time.Millisecond}})
	o.NoteLiveGoodput(ctx, idSlow, 24<<10, time.Second)

	last := o.dials[ctx][len(o.dials[ctx])-1]
	if last.Measure.GoodputBps <= 0 || !o.isThrottledLocked(ctx, last.Measure.GoodputBps) {
		t.Fatalf("expected 24KB/s flow to be flagged throttled, goodput=%d", last.Measure.GoodputBps)
	}
	if isThrottledBps(5<<20, 977<<10) {
		t.Fatal("977 KB/s stream must not be flagged throttled just because peak was 5 MB/s")
	}
	if !isThrottledBps(2<<20, 180<<10) {
		t.Fatal("180 KB/s stream (<256 KB/s and <peak/5) should still be flagged throttled")
	}

	vSlow := o.verdictLocked(ctx, o.nowMs(), polArms)
	if vSlow.thrRisk < 0 || vSlow.thrRisk > 1 || math.IsNaN(vSlow.thrRisk) {
		t.Fatalf("invalid throttle risk: %.4f", vSlow.thrRisk)
	}
	if o.adapters[ctx].ArmBias[slowArm] >= o.adapters[ctx].ArmBias[fastArm] {
		t.Fatalf("expected throttled arm bias (%.4f) < fast arm bias (%.4f)", o.adapters[ctx].ArmBias[slowArm], o.adapters[ctx].ArmBias[fastArm])
	}

	picked := o.Select(ctx, polArms, func(a int) bool { return a == fastArm || a == slowArm })
	if picked == slowArm {
		t.Fatalf("selector stayed sticky on silently throttled arm %d instead of rotating to fast arm %d", slowArm, fastArm)
	}
}

func TestNetworkPassportZeroShotTransfer(t *testing.T) {
	o := newOnlinePolicy()
	now := time.Date(2026, time.June, 17, 10, 0, 0, 0, time.UTC)
	o.now = func() time.Time { return now }

	towerA := "sni|cell-a|joint"
	towerB := "sni|cell-b|joint"
	fiberV6 := "sni|fiber-v6|joint"

	passA := NetPassport{IPv6: false, Mobile: true, ServerTTL: 52, MSS: 1380, Window: 65535, BaseRTT: 75 * time.Millisecond}
	passB := NetPassport{IPv6: false, Mobile: true, ServerTTL: 53, MSS: 1380, Window: 65535, BaseRTT: 80 * time.Millisecond}
	passV6 := NetPassport{IPv6: true, Mobile: false, ServerTTL: 58, MSS: 1440, Window: 65160, BaseRTT: 15 * time.Millisecond}

	o.SetPassport(towerA, passA)
	for i := 0; i < 6; i++ {
		now = now.Add(time.Second)
		o.NoteDial(towerA, 12, DialNote{Alive: true})
		o.NoteDial(towerA, 0, DialNote{Alive: false, Wire: WireForgedReset})
	}
	if o.adapters[towerA] == nil || o.adapters[towerA].Steps < polAdapterMinCopy {
		t.Fatalf("towerA adapter not trained: %+v", o.adapters[towerA])
	}

	o.SetPassport(towerB, passB)
	if o.adapters[towerB] == nil {
		t.Fatal("expected zero-shot adapter transfer from towerA to similar towerB")
	}
	wantBias := o.adapters[towerA].ArmBias[12] * polAdapterDamp
	if math.Abs(o.adapters[towerB].ArmBias[12]-wantBias) > 1e-9 {
		t.Fatalf("transferred bias mismatch: got %.6f want %.6f", o.adapters[towerB].ArmBias[12], wantBias)
	}

	o.SetPassport(fiberV6, passV6)
	if o.adapters[fiberV6] != nil {
		t.Fatal("unrelated IPv6 fiber network must not inherit IPv4 mobile adapter")
	}
}

func TestModeShiftCamoHeadsAndNeuralSnapshot(t *testing.T) {
	o := newOnlinePolicy()
	ctx := "mode-camo-test|isp|joint"
	now := time.Date(2026, time.June, 18, 18, 0, 0, 0, time.UTC)
	o.now = func() time.Time { return now }

	o.NoteDial(ctx, 4, DialNote{Alive: true, Measure: DialMeasure{Connect: 25 * time.Millisecond}})
	v := o.verdictLocked(ctx, o.nowMs(), polArms)

	mSum := 0.0
	for _, p := range v.modeProbs {
		if p < 0 || p > 1 || math.IsNaN(p) {
			t.Fatalf("invalid mode prob: %v", v.modeProbs)
		}
		mSum += p
	}
	if math.Abs(mSum-1.0) > 1e-9 {
		t.Fatalf("modeProbs do not sum to 1: %.9f", mSum)
	}
	if v.quicProb < 0 || v.quicProb > 1 || v.shiftProb < 0 || v.shiftProb > 1 {
		t.Fatalf("invalid quic/shift probs: quic=%.4f shift=%.4f", v.quicProb, v.shiftProb)
	}
	for k, c := range v.camo {
		if c < 0 || c > 1 || math.IsNaN(c) {
			t.Fatalf("invalid camo[%d]=%.4f", k, c)
		}
	}

	if clean := camoProfileFrom([polCamoDims]float64{0.1, 0.1, 0.1}); clean.Active() {
		t.Fatalf("clean camo scores should produce zero overhead profile, got %+v", clean)
	}
	heavy := camoProfileFrom([polCamoDims]float64{0.9, 0.9, 0.9})
	if !heavy.Active() || heavy.RecordCap < polCamoCapMin || heavy.RecordCap > polCamoCapMax || heavy.PadRatio <= 0 || heavy.DecoyMs < polCamoDecoyMin {
		t.Fatalf("heavy camo scores produced invalid profile: %+v", heavy)
	}

	h := NewHandshakeStrategy()
	h.NoteJointOnline(ctx, 4, DialNote{Alive: true})
	snaps := NeuralSnapshot()
	found := false
	for _, s := range snaps {
		if s.Ctx == ctx {
			found = true
			if s.Diag == "" || s.Mode == "" || s.Dials < 1 || s.AdapterSteps < 1 {
				t.Fatalf("unexpected neural snapshot: %+v", s)
			}
		}
	}
	if !found {
		t.Fatalf("expected %s in NeuralSnapshot", ctx)
	}
}

func TestFramedConnSetCamoProfileRoundTrip(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	writer := NewFramedConn(c1, nil)
	defer writer.CloseUnderlying()
	reader := NewFramedConn(c2, nil)
	defer reader.CloseUnderlying()

	writer.SetCamoProfile(CamoProfile{RecordCap: 600, PadRatio: 0.25, DecoyMs: 500})
	payload := bytes.Repeat([]byte("whispera-camo-check!"), 120)
	errCh := make(chan error, 1)
	go func() {
		_, err := writer.Write(payload)
		if err == nil {
			err = writer.EndStream()
		}
		errCh <- err
	}()
	got, err := io.ReadAll(reader)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if werr := <-errCh; werr != nil {
		t.Fatalf("Write: %v", werr)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("camo round-trip mismatch: got %d bytes want %d", len(got), len(payload))
	}
}

func TestLivenessConnActiveBurstGoodputIgnoresIdle(t *testing.T) {
	// Case 1: Short trickle followed by long idle period must not report poisoned low goodput.
	c1, c2 := net.Pipe()
	var idleEnd LiveEnd
	lc := &livenessConn{Conn: c1, onEnd: func(e LiveEnd) { idleEnd = e }}
	lc.markEstablished()
	go func() {
		_, _ = c2.Write(bytes.Repeat([]byte("a"), 12<<10))
		time.Sleep(600 * time.Millisecond)
		_ = c2.Close()
	}()
	buf := make([]byte, 16<<10)
	for {
		if _, err := lc.Read(buf); err != nil {
			break
		}
	}
	_ = lc.Close()
	if idleEnd.Dur < 500*time.Millisecond {
		t.Fatalf("expected total wall-clock Dur >= 500ms, got %v", idleEnd.Dur)
	}
	if idleEnd.ActiveDur != 0 || idleEnd.ActiveDown != 0 {
		t.Fatalf("idle trickle must not produce active goodput: activeDown=%d activeDur=%v", idleEnd.ActiveDown, idleEnd.ActiveDur)
	}

	// Case 2: Sustained transfer (>=16KB over >=500ms) followed by idle sleep measures burst speed, not idle-diluted lifetime.
	c3, c4 := net.Pipe()
	var burstEnd LiveEnd
	lc2 := &livenessConn{Conn: c3, onEnd: func(e LiveEnd) { burstEnd = e }}
	lc2.markEstablished()
	go func() {
		chunk := bytes.Repeat([]byte("b"), 4<<10)
		for i := 0; i < 6; i++ {
			_, _ = c4.Write(chunk)
			if i < 5 {
				time.Sleep(110 * time.Millisecond)
			}
		}
		time.Sleep(650 * time.Millisecond)
		_ = c4.Close()
	}()
	for {
		if _, err := lc2.Read(buf); err != nil {
			break
		}
	}
	_ = lc2.Close()
	if burstEnd.ActiveDown < 24<<10 || burstEnd.ActiveDur < 500*time.Millisecond || burstEnd.ActiveDur > 900*time.Millisecond {
		t.Fatalf("unexpected sustained burst metrics: activeDown=%d activeDur=%v totalDur=%v", burstEnd.ActiveDown, burstEnd.ActiveDur, burstEnd.Dur)
	}
}

func TestGroundedVerdictPreventsHallucinations(t *testing.T) {
	o := newOnlinePolicy()
	ctx := "grounded-tcp|isp|joint"
	now := time.Date(2026, time.December, 8, 21, 30, 0, 0, time.UTC)
	o.now = func() time.Time { return now }

	// 15 healthy dials on working arm + ignored idle-noise goodput (<4 KB/s).
	for i := 0; i < 15; i++ {
		now = now.Add(5 * time.Second)
		id := o.NoteDial(ctx, 17, DialNote{Alive: true, Measure: DialMeasure{Connect: 75 * time.Millisecond}})
		o.NoteLiveGoodput(ctx, id, 12<<10, 120*time.Second) // 102 B/s idle noise -> must be ignored
	}
	for _, s := range o.dials[ctx] {
		if s.Measure.GoodputBps != 0 {
			t.Fatalf("sub-4KB/s idle goodput should be ignored, got %d", s.Measure.GoodputBps)
		}
	}

	// 3 handshake hello_dropped failures on other arms, zero live deaths.
	dropPkts := []WirePacket{
		{Flags: WireSYN, TTL: 128, MSS: 1460},
		{Inbound: true, Flags: WireSYN | WireACK, TTL: 49, Window: 65160, Gap: 75 * time.Millisecond},
		{Size: 678, Flags: WireACK | WirePSH, TTL: 128, Record: 22, RecLen: 673, Hello: 1, Gap: time.Millisecond},
		{Size: 678, Flags: WireACK | WirePSH, TTL: 128, Record: 22, RecLen: 673, Hello: 1, Gap: 300 * time.Millisecond},
		{Size: 678, Flags: WireACK | WirePSH, TTL: 128, Record: 22, RecLen: 673, Hello: 1, Gap: 600 * time.Millisecond},
	}
	for _, arm := range []int{36, 38, 18} {
		now = now.Add(8 * time.Second)
		o.NoteDial(ctx, arm, DialNote{
			Alive:   false,
			Wire:    WireHelloDropped,
			Slow:    0.85,
			Measure: DialMeasure{Connect: 75 * time.Millisecond, HelloBytes: 678, Retransmits: 4, Packets: dropPkts},
		})
	}

	v := o.verdictLocked(ctx, o.nowMs(), polArms)
	if v.diag[CensorVoiceTiming] != 0 || v.diag[CensorVolumeCap] != 0 {
		t.Fatalf("live-stream censors must be 0 without live deaths: voice=%.3f vol=%.3f", v.diag[CensorVoiceTiming], v.diag[CensorVolumeCap])
	}
	if v.capAct >= polCapActiveThreshold {
		t.Fatalf("capAct must stay inactive without volume freeze deaths, got %.3f", v.capAct)
	}
	if mode := modeAdviceFrom(v.modeProbs, v.quicProb); mode.Mode == ModeCap {
		t.Fatalf("ModeCap must not activate without volume freeze deaths, probs=%v", v.modeProbs)
	} else if !mode.QUICOK {
		t.Fatalf("TCP-only failures must not disable QUIC: quicProb=%.3f", v.quicProb)
	}
	if v.thrRisk != 0 || v.hasGoodput {
		t.Fatalf("unmeasured goodput must report thrRisk=0 and hasGoodput=false, got thrRisk=%.3f hasGoodput=%v", v.thrRisk, v.hasGoodput)
	}

	// Verify NeuralSnapshot hides unnegotiated grammar and unmeasured speed.
	h := NewHandshakeStrategy()
	h.NoteJointOnline(ctx, 36, DialNote{Alive: false, Wire: WireHelloDropped, Slow: 0.85, Measure: DialMeasure{Connect: 75 * time.Millisecond, Packets: dropPkts}})
	for _, snap := range NeuralSnapshot() {
		if snap.Ctx == ctx {
			if snap.WireGrammar != GrammarTLSClassic.String() {
				t.Fatalf("unnegotiated grammar must report tls_classic, got %s", snap.WireGrammar)
			}
			if snap.ExpectedKBps != 0 {
				t.Fatalf("unmeasured goodput must report ExpectedKBps=0, got %d", snap.ExpectedKBps)
			}
		}
	}
}

func TestBinaryWeightsEncodeDecodeRoundTrip(t *testing.T) {
	f := ShippedPolicy()
	bin, err := f.BinaryWeights()
	if err != nil {
		t.Fatalf("BinaryWeights: %v", err)
	}
	if len(bin) < 500<<10 || len(bin) > 1024<<10 {
		t.Fatalf("unexpected binary int8 weights size: %d bytes", len(bin))
	}
	p, nov, anchor, err := decodeBinaryWeights(bin)
	if err != nil {
		t.Fatalf("decodeBinaryWeights: %v", err)
	}
	if anchor != f.anchor {
		t.Fatalf("anchor mismatch: got %g want %g", anchor, f.anchor)
	}
	orig := f.p.mats()
	got := p.mats()
	if len(orig) != len(got) {
		t.Fatalf("matrix count mismatch: %d vs %d", len(orig), len(got))
	}
	for name, om := range orig {
		gm := got[name]
		if len(gm) != len(om) {
			t.Fatalf("matrix %s row mismatch: %d vs %d", name, len(gm), len(om))
		}
		tol := 1e-6
		if shouldQuantizeMat(name, len(om), len(om[0])) {
			tol = 0.02
		}
		for i := range om {
			for j := range om[i] {
				if math.Abs(gm[i][j]-om[i][j]) > tol {
					t.Fatalf("matrix %s[%d][%d] mismatch: %g vs %g (tol=%g)", name, i, j, gm[i][j], om[i][j], tol)
				}
			}
		}
	}
	if len(nov.Opening.Mean) != len(f.novelty.Opening.Mean) {
		t.Fatalf("novelty opening mean mismatch: %d vs %d", len(nov.Opening.Mean), len(f.novelty.Opening.Mean))
	}
}

func TestAdapterAutoRollbackProtectsFromPoisoning(t *testing.T) {
	ad := newNetAdapter()
	q := make([]float64, polEmbd)
	armVec := make([]float64, polEmbd)
	for i := 0; i < polEmbd; i++ {
		q[i] = 0.25
		armVec[i] = 0.20
	}

	// Phase 1: 8 healthy dials -> adapter learns positive bias & LoRA and saves healthy checkpoint.
	for i := 0; i < 8; i++ {
		ad.stepDial(q, armVec, 17, 1.0)
		if ad.RecordOutcome(true) {
			t.Fatalf("unexpected rollback during healthy phase at dial %d", i)
		}
	}
	if ad.Checkpoint == nil || ad.Checkpoint.Rate < 0.99 {
		t.Fatalf("expected healthy checkpoint after 8 alive dials, got %+v", ad.Checkpoint)
	}
	if !ad.hasLoRAWeight() {
		t.Fatal("expected non-zero LoRA weights after 8 steps")
	}
	healthyBias := ad.ArmBias[17]
	healthyLoRAB00 := ad.LoRAB[0][0]

	// Phase 2: poison adapter with 8 bad updates & failing outcomes -> must trigger auto-rollback.
	rolledBack := false
	for i := 0; i < 8; i++ {
		ad.stepDial(q, armVec, 17, 0.0)
		if ad.RecordOutcome(false) {
			rolledBack = true
		}
	}
	if !rolledBack || ad.Rollbacks != 1 {
		t.Fatalf("expected auto-rollback after degradation: rolledBack=%v rollbacks=%d", rolledBack, ad.Rollbacks)
	}
	if math.Abs(ad.ArmBias[17]-healthyBias) > 1e-9 || math.Abs(ad.LoRAB[0][0]-healthyLoRAB00) > 1e-9 {
		t.Fatalf("rollback did not restore checkpoint: bias=%.4f (want %.4f) loraB=%.4f (want %.4f)",
			ad.ArmBias[17], healthyBias, ad.LoRAB[0][0], healthyLoRAB00)
	}
}
