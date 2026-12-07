package protocol

import (
	"context"
	"math"
	"math/rand"
	"testing"
	"time"

	"github.com/nekoskin/whispera/core/protocol/fingerprint"
)

func TestNoSelectableArmDuplicatesAnEarlierFingerprint(t *testing.T) {
	presets := polPresets()
	fits := jointArmFits(true)
	dropPQSelectable := false
	for arm := 0; arm < polArms; arm++ {
		if !fits(arm) {
			continue
		}
		preset, _ := JointArmParts(arm, presets)
		if _, dup := fingerprint.NoPQDuplicateOf(preset); dup && JointArmDropPQ(arm, presets) {
			t.Fatalf("arm %d (preset %d, drop-PQ) is selectable but sends the same hello as an earlier preset, so the net splits credit over one wire fingerprint and pcap attribution is ambiguous", arm, preset)
		}
		if JointArmDropPQ(arm, presets) {
			dropPQSelectable = true
		}
	}
	if !dropPQSelectable {
		t.Fatal("no drop-PQ arm is selectable, but drop-PQ is the only escape from a size block")
	}
}

func testOnlinePolicy(seed int64) (*onlinePolicy, *time.Time) {
	o := newOnlinePolicy()
	o.live = testParams(rand.New(rand.NewSource(seed)))
	o.frozen = o.live.clone()
	clock := time.Unix(1_800_000_000, 0)
	o.now = func() time.Time { return clock }
	return o, &clock
}

func TestOnlineLiveDeathTurnsTheDialDead(t *testing.T) {
	o, _ := testOnlinePolicy(2)
	const down, lived = 16 << 10, 3 * time.Second
	id := o.NoteDial("c", 3, DialNote{Alive: true})
	o.NoteDial("c", 5, DialNote{Alive: true})
	o.NoteLiveDeath("c", id, down, lived, nil)
	if got := o.dials["c"][0]; got.Outcome != DialLiveDead || got.Measure.LiveDown != down || got.Measure.LiveFor != lived {
		t.Fatalf("a dial frozen after its handshake is %+v, want a live death with what got through", got)
	}
	if got := o.dials["c"][1].Outcome; got != DialAlive {
		t.Fatalf("the other dial became %v", got)
	}
	rev := o.rev
	o.NoteLiveDeath("c", id, down, lived, nil)
	if o.dials["c"][0].Outcome != DialLiveDead || o.rev != rev {
		t.Fatal("the same live death was counted twice")
	}
}

func TestOnlineReportsNoArmsUnderASilentFreeze(t *testing.T) {
	const pathRTT = 80 * time.Millisecond
	o := newOnlinePolicy()
	ctx := "sni|home|joint"
	fits := jointArmFits(true)
	start := o.aliveArms(ctx, polArms, fits)
	for i := 0; i < polBlock; i++ {
		arm := o.Select(ctx, polArms, fits)
		o.NoteDial(ctx, arm, DialNote{Alive: false, Wire: WireHelloDropped, Slow: PolicySlowness(FastRotateHandshakeTimeout, pathRTT), Measure: DialMeasure{Connect: pathRTT}})
	}
	if n := o.aliveArms(ctx, polArms, fits); n != 0 {
		t.Fatalf("after a silent freeze the policy still trusts %d of the %d arms it started with", n, start)
	}
}

func TestLiveDeathIsRememberedPastTheDialWindow(t *testing.T) {
	o := newOnlinePolicy()
	now := time.Now()
	o.now = func() time.Time { return now }
	const ctx = "c"
	plain := 0
	migrate := plain
	for a := 0; a < polArms; a++ {
		if JointArmMigrates(a, polPresets()) && !JointArmShaped(a, polPresets()) {
			migrate = a
			break
		}
	}
	id := o.NoteDial(ctx, plain, DialNote{Alive: true})
	o.NoteLiveDeath(ctx, id, 16<<10, 5*time.Second, nil)
	for i := 0; i < 2*polBlock; i++ {
		now = now.Add(time.Second)
		o.NoteDial(ctx, migrate, DialNote{Alive: true})
	}
	memory := armHazardInputs(o.dials[ctx], o.deaths[ctx], o.nowMs(), plain)[polRecentDims-liveMemoryScales:]
	if memory[0] == 0 || memory[liveMemoryScales-1] == 0 {
		t.Fatalf("a connection that froze half a minute ago is forgotten once it leaves the dial window: %v", memory)
	}
	if other := armHazardInputs(o.dials[ctx], o.deaths[ctx], o.nowMs(), migrate)[polRecentDims-liveMemoryScales:]; other[0] != 0 {
		t.Fatalf("a freeze on plain connections is held against migrating ones: %v", other)
	}
}

func TestSilentFreezeKeepsTheFingerprintForTheReportedSpan(t *testing.T) {
	const pathRTT = 80 * time.Millisecond
	o := newOnlinePolicy()
	now := time.Now()
	o.now = func() time.Time { return now }
	ctx := "sni|home|joint"
	fits := jointArmFits(true)
	for i := 0; i < polBlock; i++ {
		o.NoteDial(ctx, o.Select(ctx, polArms, fits), DialNote{Alive: false, Wire: WireHelloDropped, Slow: PolicySlowness(FastRotateHandshakeTimeout, pathRTT), Measure: DialMeasure{Connect: pathRTT}})
		now = now.Add(time.Second)
	}
	if o.anyAlive(ctx, polArms, fits) {
		t.Skip("the policy still sees a live arm, nothing to hold")
	}
	steps := o.dials[ctx]
	want, _ := JointArmParts(steps[len(steps)-1].Arm, polPresets())
	if got, _ := JointArmParts(o.Select(ctx, polArms, fits), polPresets()); got != want {
		t.Fatalf("with no live arm the policy changed the fingerprint from preset %d to %d inside the reported freeze", want, got)
	}
	if _, held := heldPreset(steps, now.Add(reportedFreezeSpan).UnixMilli()); held {
		t.Fatal("the fingerprint is still held after the reported freeze span")
	}
}

func TestNewBlockPatternIsLearnedOnce(t *testing.T) {
	o := newOnlinePolicy()
	rng := rand.New(rand.NewSource(3))
	known := testPackets(rng, false)
	injected := append(testPackets(rng, false), WirePacket{Inbound: true, Flags: WireRST | WireACK, TTL: 3, Gap: time.Millisecond})
	identity := make([][]float64, polPacketFeat)
	for i := range identity {
		identity[i] = make([]float64, polPacketFeat)
		identity[i][i] = 1
	}
	knownMean, injectedEnc := o.frozen.encodePackets(known), o.frozen.encodePackets(injected)
	g := packetGaussians{Mean: make([][]float64, polOutcomes), Precision: identity, Bar: make([]float64, polOutcomes)}
	for c := range g.Mean {
		g.Mean[c] = knownMean
	}
	g.Bar[DialHandshakeDead] = g.distance(injectedEnc, knownMean) / 2
	o.novelty.Opening = g

	if _, novel := o.NotePattern(DialHandshakeDead, WireHelloDropped, known); novel {
		t.Fatal("a block the net trained on was reported as a new pattern")
	}
	first, novel := o.NotePattern(DialHandshakeDead, WireForgedReset, injected)
	if !novel || first.Seen != 1 {
		t.Fatalf("a block unlike any trained one was not reported as new: %+v", first)
	}
	again, novel := o.NotePattern(DialHandshakeDead, WireForgedReset, injected)
	if !novel || again.ID != first.ID || again.Seen != 2 {
		t.Fatalf("the same new block came back as %+v, want pattern #%d seen twice", again, first.ID)
	}
	if _, novel := o.NotePattern(DialAlive, WireNoSignature, injected); novel {
		t.Fatal("a dial that got through was reported as a block")
	}
}

func TestOnlineProbesASmallHelloBeforeGivingUp(t *testing.T) {
	presets := polPresets()
	all := func(int) bool { return true }
	doubt := make([]float64, polArms)
	for a := range doubt {
		doubt[a] = polAliveBar / 2
	}
	bigHello := 4
	cut := []PolicyStep{{Arm: bigHello, Outcome: DialHandshakeDead}, {Arm: bigHello, Outcome: DialHandshakeDead}}
	probe := probeArm(doubt, all, cut)
	if probe < 0 || !JointArmDropPQ(probe, presets) {
		t.Fatalf("two cut big hellos and no arm above the bar: probed arm %d, want a small hello first", probe)
	}
	if again := probeArm(doubt, all, append(cut, PolicyStep{Arm: probe, Outcome: DialHandshakeDead})); again >= 0 {
		t.Fatalf("the small hello died too, yet arm %d was probed again instead of giving up", again)
	}
}

func TestOnlineTurnsALeverOnOnlyForAClearGain(t *testing.T) {
	presets := polPresets()
	plain := 4
	migrating := plain + jointBlock(presets)*armPQStates
	scores := make([]float64, polArms)
	scores[plain], scores[migrating] = 0.9, 0.9+polLeverCost/2
	if got := bestFittingArm(leverUtility(scores), func(int) bool { return true }); got != plain {
		t.Fatalf("a lever that adds less than its cost was chosen: arm %d", got)
	}
	scores[migrating] = 0.9 + 2*polLeverCost
	if got := bestFittingArm(leverUtility(scores), func(int) bool { return true }); got != migrating || !JointArmMigrates(got, presets) {
		t.Fatalf("a lever that clearly saves the dial was not chosen: arm %d", got)
	}
}

func TestOnlineCheckStopsTrustingAWrongNet(t *testing.T) {
	o, clock := testOnlinePolicy(9)
	for _, p := range []*polParams{o.live, o.frozen} {
		for k := range p.recent[0] {
			p.recent[0][k] = math.Inf(-1)
		}
	}
	const ctx = "c"
	start := o.trustOf(ctx)[expertNet]
	for i := 0; i < polBlock; i++ {
		*clock = clock.Add(time.Minute)
		o.NoteDial(ctx, 4, DialNote{Wire: WireHelloDropped})
	}
	if got := o.trustOf(ctx)[expertNet]; got >= polTrustRetrain {
		t.Fatalf("the net kept guessing ~0.5 for an arm that died %d times running, yet its trust only went %.3f -> %.3f", polBlock, start, got)
	}
	if mixed := o.verdictLocked(ctx, clock.UnixMilli(), polArms).mixed[4]; mixed >= polAliveBar {
		t.Fatalf("decisions still rate the dead arm %.3f after the check stopped trusting the net", mixed)
	}
}

func TestOnlineRecencyLeavesAForgedResetArm(t *testing.T) {
	o := newOnlinePolicy()
	fits := func(int) bool { return true }
	before := o.live.armScores(o.dials["c"], o.nowMs(), polArms)
	arm := bestFittingArm(before, fits)
	o.NoteDial("c", arm, DialNote{Wire: WireForgedReset})
	after := o.live.armScores(o.dials["c"], o.nowMs(), polArms)
	if after[arm] >= before[arm] {
		t.Fatalf("a forged reset did not lower arm %d: %.3f -> %.3f", arm, before[arm], after[arm])
	}
	if bestFittingArm(after, fits) == arm {
		t.Fatalf("the policy kept picking arm %d after the wire proved its reset forged", arm)
	}
}

func TestOnlineKeepsAWorkingArmAndLeavesItOnceItFails(t *testing.T) {
	o := newOnlinePolicy()
	fits := func(int) bool { return true }
	arm := o.Select("c", polArms, fits)
	for i := 0; i < polBlock; i++ {
		o.NoteDial("c", arm, DialNote{Alive: true})
		if got := o.Select("c", polArms, fits); got != arm {
			t.Fatalf("dial %d on arm %d worked, yet the next dial moved to arm %d", i+1, arm, got)
		}
	}
	o.NoteDial("c", arm, DialNote{Wire: WireForgedReset})
	if got := o.Select("c", polArms, fits); got == arm {
		t.Fatalf("arm %d drew a forged reset, yet the next dial stayed on it", arm)
	}
}

func TestJointArmStaysWholeWithoutFragmentation(t *testing.T) {
	h := NewHandshakeStrategy()
	presets := polPresets()
	ctx := "whole-hello"
	for i := 0; i < 300; i++ {
		arm, ok := h.SelectJointOnline(ctx, presets, false, true, false, -1)
		if !ok {
			t.Fatal("online policy refused a repertoire it was built for")
		}
		if _, budget := JointArmParts(arm, presets); budget != 1 {
			t.Fatalf("picked arm %d with a %d-record hello, but fragmentation is off", arm, budget)
		}
		h.NoteJointOnline(ctx, arm, DialNote{Alive: i%4 == 0})
	}
}

func TestOnlineSettlesOnTheFasterOfEquallySafeArms(t *testing.T) {
	o := newOnlinePolicy()
	presets := polPresets()
	arm := func(records int) int {
		a, ok := JointArmFor(0, records, false, presets)
		if !ok {
			t.Fatalf("no arm with a %d-record hello", records)
		}
		return a
	}
	whole, split, riskier := arm(1), arm(8), arm(2)
	utility := make([]float64, polArms)
	utility[whole], utility[split], utility[riskier] = 0.95, 0.95, 0.95-2*polLeverCost
	speed := make([]armSpeed, polArms)
	speed[whole], speed[split], speed[riskier] = armSpeed{N: 30, Mean: 0.2}, armSpeed{N: 30, Mean: 0.6}, armSpeed{N: 30, Mean: 0.05}
	o.speed["c"] = speed
	fits := func(a int) bool { return a == whole || a == split || a == riskier }
	if got := o.fasterLocked("c", nil, utility, fits, split); got != whole {
		t.Fatalf("two arms survive alike and one handshakes faster, yet arm %d was kept instead of %d", got, whole)
	}
}

func TestRetiredAndDuplicateHelloArmsAreNeverChosen(t *testing.T) {
	presets := polPresets()
	fits := jointArmFits(true)
	open := 0
	for arm := 0; arm < JointArmCount(presets); arm++ {
		preset, _ := JointArmParts(arm, presets)
		if fingerprint.PresetRetired(preset) {
			if fits(arm) {
				t.Fatalf("arm %d of retired preset %d is offered to the policy", arm, preset)
			}
			continue
		}
		if twin, ok := fingerprint.NoPQDuplicateOf(preset); ok && JointArmDropPQ(arm, presets) {
			if fits(arm) {
				t.Fatalf("arm %d sends the same hello as preset %d without post-quantum keys, yet is offered as a separate arm", arm, twin)
			}
			continue
		}
		if fits(arm) {
			open++
		}
	}
	if open == 0 {
		t.Fatal("retiring presets left the policy no arm at all")
	}
}

func TestMovedOffChoiceWaitsForTheConfirmedDeath(t *testing.T) {
	o := newOnlinePolicy()
	ctx := "sni|home/udp|joint"
	o.NoteDial(ctx, 4, DialNote{Alive: true})
	steps, deaths := movedOffView(o.dials[ctx], o.deaths[ctx], 4, o.nowMs())
	if steps[len(steps)-1].Outcome != DialLiveDead || len(deaths) != 1 {
		t.Fatal("a flow moved off a silent connection must be chosen for as if that dial died")
	}
	o.SelectMovedOff(ctx, polArms, func(int) bool { return true }, 4)
	if o.dials[ctx][0].Outcome != DialAlive || len(o.deaths[ctx]) != 0 {
		t.Fatal("the death must be recorded only when it is confirmed")
	}
}

func TestHeldFingerprintKeepsEveryOtherPartOfTheArm(t *testing.T) {
	presets := polPresets()
	fits := jointArmFits(true)
	for arm := range JointArmCount(presets) {
		for preset := range presets {
			for _, dropPQ := range []bool{false, true} {
				got := JointArmWithFingerprint(arm, preset, dropPQ)
				gotPreset, gotBudget := JointArmParts(got, presets)
				_, budget := JointArmParts(arm, presets)
				wantPreset := preset
				if twin, ok := fingerprint.NoPQDuplicateOf(preset); ok && dropPQ {
					wantPreset = twin
				}
				levers := JointArmMigrates(got, presets) == JointArmMigrates(arm, presets) &&
					JointArmShaped(got, presets) == JointArmShaped(arm, presets) &&
					JointArmHolds(got, presets) == JointArmHolds(arm, presets)
				if gotPreset != wantPreset || JointArmDropPQ(got, presets) != dropPQ || gotBudget != budget || !levers {
					t.Fatalf("arm %d held at preset %d drop-PQ %v became arm %d (preset %d, budget %d), changing more than the fingerprint", arm, preset, dropPQ, got, gotPreset, gotBudget)
				}
				if fits(arm) && !fingerprint.PresetRetired(preset) && !fits(got) {
					t.Fatalf("holding preset %d drop-PQ %v turned arm %d into arm %d, which the policy never offers", preset, dropPQ, arm, got)
				}
			}
		}
	}
}

func TestSearchStalledBoundsADeadSearch(t *testing.T) {
	const pathRTT = 80 * time.Millisecond
	o := newOnlinePolicy()
	now := time.Now()
	o.now = func() time.Time { return now }
	ctx := "sni|home|joint"
	fits := jointArmFits(true)
	blocked := func() {
		o.NoteDial(ctx, o.Select(ctx, polArms, fits), DialNote{Alive: false, Wire: WireHelloDropped, Slow: PolicySlowness(FastRotateHandshakeTimeout, pathRTT), Measure: DialMeasure{Connect: pathRTT}})
		now = now.Add(time.Second)
	}
	for i := 0; i < policySearchBudget-1; i++ {
		blocked()
	}
	if stalled, _ := o.SearchStalled(ctx); stalled {
		t.Fatal("search flagged stalled before the budget of consecutive blocked failures")
	}
	blocked()
	if stalled, fails := o.SearchStalled(ctx); !stalled || fails < policySearchBudget {
		t.Fatalf("after %d blocked failures the search should be stalled, got stalled=%v fails=%d", policySearchBudget, stalled, fails)
	}
	o.NoteDial(ctx, o.Select(ctx, polArms, fits), DialNote{Alive: true, Measure: DialMeasure{Connect: pathRTT}})
	if stalled, fails := o.SearchStalled(ctx); stalled || fails != 0 {
		t.Fatalf("a survivor must clear the stall, got stalled=%v fails=%d", stalled, fails)
	}
}

func TestHandshakeDropPenalizesSameHelloLevers(t *testing.T) {
	presets := polPresets()
	plain, ok := JointArmFor(0, 2, false, presets)
	if !ok {
		t.Fatal("missing 2-record arm")
	}
	shaped := plain + jointBlock(presets)*armPQStates*armMigrateStates
	steps := []PolicyStep{{Arm: plain, Outcome: DialHandshakeDead, Wire: WireHelloDropped}}
	plainHazard := armRecency(steps, plain, presets)
	shapedHazard := armRecency(steps, shaped, presets)
	for i := range plainHazard {
		if plainHazard[i] != shapedHazard[i] {
			t.Fatalf("feature %d differs for same ClientHello: plain=%.3f shaped=%.3f", i, plainHazard[i], shapedHazard[i])
		}
	}
}

func TestSmallHelloProbeStaysBlockedPastDialWindow(t *testing.T) {
	o := newOnlinePolicy()
	now := time.Unix(1_800_000_000, 0)
	o.now = func() time.Time { return now }
	presets := polPresets()
	dropArm, ok := JointArmFor(0, 1, true, presets)
	if !ok {
		t.Fatal("missing drop-PQ arm")
	}
	keepArm, ok := JointArmFor(0, 2, false, presets)
	if !ok {
		t.Fatal("missing keep-PQ arm")
	}
	const ctx = "sni|net|joint"
	o.NoteDial(ctx, dropArm, DialNote{Alive: false, Wire: WireHelloDropped})
	for range polBlock + 2 {
		now = now.Add(time.Second)
		o.NoteDial(ctx, keepArm, DialNote{Alive: true})
	}
	scores := make([]float64, polArms)
	for a := range scores {
		scores[a] = polAliveBar / 2
	}
	if got := o.probeArmLocked(ctx, scores, func(int) bool { return true }, o.dials[ctx], o.nowMs()); got >= 0 {
		t.Fatalf("drop-PQ arm %d probed again after scrolling out of dial window", got)
	}
	scores[dropArm] = polProbeFloor / 2
	now = now.Add(smallHelloCooldown)
	if got := o.probeArmLocked(ctx, scores, func(a int) bool { return a == dropArm }, o.dials[ctx], o.nowMs()); got >= 0 {
		t.Fatalf("drop-PQ arm %d probed below floor %.2f", got, polProbeFloor)
	}
}

func TestHeldFingerprintLeavesFailedRecordBudget(t *testing.T) {
	o := newOnlinePolicy()
	now := time.Unix(1_800_000_000, 0)
	o.now = func() time.Time { return now }
	presets := polPresets()
	const ctx = "sni|net|held"
	heldPreset := presets - 1
	oneRec, _ := JointArmFor(heldPreset, 1, false, presets)
	twoRec, _ := JointArmFor(heldPreset, 2, false, presets)
	o.NoteDial(ctx, twoRec, DialNote{Alive: true})
	o.NoteDial(ctx, twoRec, DialNote{Alive: false, Wire: WireHelloDropped})
	o.NoteDial(ctx, oneRec, DialNote{Alive: false, Wire: WireHelloDropped})
	o.trust[ctx] = [polExperts]float64{0.05, 0.5, 0.45}
	base := jointArmFits(true)
	fits := func(a int) bool {
		return base(a) && JointArmMatchesFingerprint(a, presets, heldPreset, false)
	}
	got := o.Select(ctx, polArms, fits)
	if got == oneRec {
		t.Fatalf("held selection stayed on dead 1-record arm %d instead of switching record budget", got)
	}
	if !JointArmMatchesFingerprint(got, presets, heldPreset, false) {
		t.Fatalf("held selection picked arm %d outside held fingerprint %d", got, heldPreset)
	}
}

func TestHandshakeContextClassifiesCallerDeadlineAsLocal(t *testing.T) {
	parent, parentCancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer parentCancel()
	hsCtx, hsCancel := context.WithTimeoutCause(parent, time.Second, errHandshakeTimeout)
	defer hsCancel()
	<-hsCtx.Done()
	if got := classifyHandshakeContext(hsCtx, hsCtx.Err(), 10*time.Millisecond); got != HandshakeLocal {
		t.Fatalf("caller deadline classified as %v, want local", got)
	}

	ownCtx, ownCancel := context.WithTimeoutCause(context.Background(), 10*time.Millisecond, errHandshakeTimeout)
	defer ownCancel()
	<-ownCtx.Done()
	if got := classifyHandshakeContext(ownCtx, ownCtx.Err(), 10*time.Millisecond); got != HandshakeIncomplete {
		t.Fatalf("handshake timeout classified as %v, want incomplete", got)
	}
}

func TestExpertScoresRankFailedArmsBelowUntriedAndShareHelloOutcome(t *testing.T) {
	presets := polPresets()
	failed, ok := JointArmFor(0, 2, false, presets)
	if !ok {
		t.Fatal("missing 2-record arm")
	}
	shapedTwin := failed + jointBlock(presets)*armPQStates*armMigrateStates
	untried, ok := JointArmFor(0, 4, false, presets)
	if !ok {
		t.Fatal("missing 4-record arm")
	}
	steps := []PolicyStep{
		{Arm: failed, Outcome: DialHandshakeDead},
		{Arm: failed, Outcome: DialHandshakeDead},
		{Arm: failed, Outcome: DialHandshakeDead},
		{Arm: failed, Outcome: DialHandshakeDead},
		{Arm: failed, Outcome: DialHandshakeDead},
	}
	rate, last := expertScores(steps, nil, polArms)
	if last[failed] >= last[untried] {
		t.Fatalf("failed arm last score %.3f >= untried %.3f", last[failed], last[untried])
	}
	if rate[failed] >= rate[untried] {
		t.Fatalf("failed arm rate score %.3f >= untried %.3f", rate[failed], rate[untried])
	}
	if last[shapedTwin] != last[failed] || rate[shapedTwin] != rate[failed] {
		t.Fatalf("same-hello shaped twin not penalized equally: failed=(%.3f,%.3f) twin=(%.3f,%.3f)", rate[failed], last[failed], rate[shapedTwin], last[shapedTwin])
	}
}

func TestLiveDeathRecordedPastDialWindowAndUpdatesTrust(t *testing.T) {
	o, clock := testOnlinePolicy(5)
	const ctx = "sni|net|joint"
	plain := 0
	other := 4
	id := o.NoteDial(ctx, plain, DialNote{Alive: true})
	for i := 0; i < polBlock+4; i++ {
		*clock = clock.Add(time.Second)
		o.NoteDial(ctx, other, DialNote{Alive: true})
	}
	*clock = clock.Add(2 * time.Second)
	o.NoteLiveDeath(ctx, id, 16<<10, 0, nil)
	if len(o.deaths[ctx]) != 1 {
		t.Fatalf("live death past dial window was dropped: deaths=%d", len(o.deaths[ctx]))
	}
	if o.deaths[ctx][0].Measure.LiveFor <= 0 {
		t.Fatalf("zero-lived reset kept LiveFor=%v, want elapsed duration", o.deaths[ctx][0].Measure.LiveFor)
	}
	if !diedAfter(o.deaths[ctx], o.dials[ctx][len(o.dials[ctx])-1]) {
		t.Fatal("live death on plain levers did not unstick latest plain dial")
	}
	rev := o.rev
	o.NoteLiveDeath(ctx, id, 16<<10, 0, nil)
	if o.rev != rev {
		t.Fatal("duplicate live death past dial window was counted twice")
	}
}

func TestMovedOffSynthesizesDeathPastDialWindow(t *testing.T) {
	o := newOnlinePolicy()
	now := time.Unix(1_800_000_000, 0)
	o.now = func() time.Time { return now }
	const ctx = "sni|net|moved"
	o.NoteDial(ctx, 4, DialNote{Alive: true})
	_, deaths := movedOffView(o.dials[ctx], o.deaths[ctx], 0, o.nowMs())
	if len(deaths) != 1 || deaths[0].Arm != 0 || deaths[0].Outcome != DialLiveDead {
		t.Fatalf("movedOffView missed out-of-window arm: %+v", deaths)
	}
}

func TestFasterLockedDoesNotEnableExtraLeversOrFailedHello(t *testing.T) {
	o := newOnlinePolicy()
	presets := polPresets()
	plain, _ := JointArmFor(0, 1, false, presets)
	failedRec, _ := JointArmFor(0, 2, false, presets)
	shaped := plain + jointBlock(presets)*armPQStates*armMigrateStates
	utility := make([]float64, polArms)
	utility[plain] = 0.90
	utility[shaped] = 0.90 - polLeverCost
	utility[failedRec] = 0.90
	speed := make([]armSpeed, polArms)
	speed[plain] = armSpeed{N: 5, Mean: 0.2}
	o.speed["c"] = speed
	steps := []PolicyStep{{Arm: failedRec, Outcome: DialHandshakeDead}}
	fits := func(a int) bool { return a == plain || a == shaped || a == failedRec }
	if got := o.fasterLocked("c", steps, utility, fits, plain); got != plain {
		t.Fatalf("fasterLocked switched from plain arm %d to %d (shaped=%d failedRec=%d)", plain, got, shaped, failedRec)
	}
}

func TestPolicyClockEncodesTimeOfDayAndDayOfWeek(t *testing.T) {
	noon := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC).UnixMilli()
	midnight := time.Date(2026, 6, 15, 0, 0, 0, 0, time.UTC).UnixMilli()
	a, b := polClock(noon), polClock(midnight)
	if a == [polClockDims]float64{} || a == b {
		t.Fatalf("polClock did not encode time of day: noon=%v midnight=%v", a, b)
	}
}

func TestSeedHelloFromBaseContextSkipsFailedHello(t *testing.T) {
	o := newOnlinePolicy()
	presets := polPresets()
	fits := jointArmFits(true)
	baseArm, _ := JointArmFor(0, 2, false, presets)
	deadUDP, _ := JointArmFor(2, 2, true, presets)

	o.NoteDial("tcp", baseArm, DialNote{Alive: true})
	o.NoteDial("udp", deadUDP, DialNote{Alive: false})

	got, ok := o.seedHelloFrom("udp", "tcp", presets, fits)
	if !ok || got != baseArm {
		t.Fatalf("seedHelloFrom got (%d, %v), want (%d, true)", got, ok, baseArm)
	}
	o.NoteDial("udp", baseArm, DialNote{Alive: false})
	if _, ok := o.seedHelloFrom("udp", "tcp", presets, fits); ok {
		t.Fatal("seedHelloFrom re-seeded an arm that already failed on udp")
	}
}
