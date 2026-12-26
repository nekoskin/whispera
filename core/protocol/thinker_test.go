package protocol

import (
	"bytes"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/nekoskin/whispera/core/asn_bypass"
	"github.com/nekoskin/whispera/core/protocol/fingerprint"
	utls "github.com/refraction-networking/utls"
)

func TestScrambleClientHelloModesShiftSNIAndStayValid(t *testing.T) {
	sni := "deep.example.test"
	buildBytes := func(mode, padTarget int) []byte {
		spec, err := fingerprint.SpecFor(utls.HelloFirefox_120)
		if err != nil {
			t.Fatalf("SpecFor: %v", err)
		}
		fingerprint.ScrambleClientHello(spec, mode, padTarget)
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()
		uConn := utls.UClient(c1, &utls.Config{ServerName: sni, InsecureSkipVerify: true}, utls.HelloCustom)
		if err := uConn.ApplyPreset(spec); err != nil {
			t.Fatalf("mode %d ApplyPreset: %v", mode, err)
		}
		if err := uConn.BuildHandshakeState(); err != nil {
			t.Fatalf("mode %d BuildHandshakeState: %v", mode, err)
		}
		return append([]byte(nil), uConn.HandshakeState.Hello.Raw...)
	}

	baseRaw := buildBytes(0, 0)
	baseIdx := bytes.Index(baseRaw, []byte(sni))
	if baseIdx <= 0 {
		t.Fatalf("SNI not found in baseline ClientHello (len=%d)", len(baseRaw))
	}

	// Mode 1: move SNI toward the end of extensions.
	m1Raw := buildBytes(1, 0)
	m1Idx := bytes.Index(m1Raw, []byte(sni))
	if m1Idx <= baseIdx {
		t.Fatalf("mode 1 did not push SNI later: base=%d mode1=%d", baseIdx, m1Idx)
	}

	// Mode 2: insert pre-SNI padding block pushing SNI past early DPI window.
	m2Raw := buildBytes(2, 1200)
	m2Idx := bytes.Index(m2Raw, []byte(sni))
	if m2Idx < baseIdx+150 {
		t.Fatalf("mode 2 did not push SNI deeper with pre-SNI padding: base=%d mode2=%d", baseIdx, m2Idx)
	}

	// Mode 3: Chrome-style permutation + padTarget.
	m3Raw := buildBytes(3, 1560)
	if bytes.Index(m3Raw, []byte(sni)) <= 0 {
		t.Fatal("mode 3 lost SNI")
	}
	if len(m3Raw) < 1500 {
		t.Fatalf("mode 3 padTarget=1560 did not pad ClientHello: len=%d", len(m3Raw))
	}
}

func TestThinkerInventsStatefulDPIBypassAndTransfersZeroShot(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "policy-thinker.json")
	cfgPath := filepath.Join(dir, "synthesized-configs.json")
	thinker := NewBypassThinker(statePath, cfgPath)

	netA := "dpi-isp-a|asn1234|joint"
	passA := NetPassport{IPv6: false, Mobile: true, ServerTTL: 52, MSS: 1380, Window: 65535, BaseRTT: 55 * time.Millisecond}

	// Forged RST from DPI box ~4 hops away (TTL=60) while server SYN-ACK has TTL=52 (~12 hops).
	forgedPkts := []WirePacket{
		{Flags: WireSYN, TTL: 64, MSS: 1380, IPID: 100, DF: true},
		{Inbound: true, Flags: WireSYN | WireACK, TTL: 52, Window: 65160, Gap: 55 * time.Millisecond, IPID: 400, DF: true},
		{Size: 1500, Flags: WireACK | WirePSH, TTL: 64, Record: 22, RecLen: 1495, Records: 1, Hello: 1, IPID: 101, DF: true},
		{Inbound: true, Flags: WireRST | WireACK, TTL: 60, Window: 0, Gap: 4 * time.Millisecond, IPID: 0, DF: false},
	}

	// Simulated Stateful DPI censor: blocks plain/simple splits, only passes deep desync
	// (RecordCascade/MultiCut/Mixed + Scramble >= 1 + pause/phantom/pad).
	statefulCensor := func(r BypassRecipe) bool {
		if r.Hello.SplitMode == asn_bypass.SplitModeVM && r.Hello.VM != nil {
			hasDesync := false
			for _, op := range r.Hello.VM.Ops {
				if op.Op == asn_bypass.OpSendOOB || op.Op == asn_bypass.OpSplitRecordTCP || op.Op == asn_bypass.OpTCPTinyHeader {
					hasDesync = true
					break
				}
			}
			return hasDesync && (r.Hello.Scramble >= 1 || r.Hello.VM.Scramble >= 1)
		}
		deep := r.Hello.SplitMode == asn_bypass.SplitModeRecordCascade ||
			r.Hello.SplitMode == asn_bypass.SplitModeMultiCut ||
			r.Hello.SplitMode == asn_bypass.SplitModeMixed ||
			r.Hello.SplitMode == asn_bypass.SplitModeTinyFirst
		layered := r.Hello.Scramble >= 1 || r.Hello.PhantomTTL >= 2 || len(r.Hello.CutPoints) >= 3
		return deep && layered
	}

	// Seed 2 initial failures of plain baseline so Thinker observes forged RST + TTL delta.
	plain := BypassRecipe{
		Origin: "baseline",
		Hello:  HelloProgramSpec{Ident: 0, SplitMode: asn_bypass.SplitModeRecord, Records: 1},
	}
	for i := 0; i < 2; i++ {
		thinker.Observe(netA, ThinkOutcome{
			Recipe:   plain,
			Alive:    false,
			Symptom:  SymptomHelloReset,
			Wire:     WireForgedReset,
			Packets:  forgedPkts,
			Passport: passA,
		})
	}

	wins := 0
	var lastTrace ThoughtTrace
	var winningRecipe BypassRecipe
	for step := 0; step < 6; step++ {
		recipe, trace := thinker.Think(ThinkEvidence{
			Context:       netA,
			Passport:      passA,
			NeuralDiag:    CensorStatelessSNI,
			NeuralConf:    0.70,
			Presets:       8,
			AllowPhantom:  true,
			RecentPackets: forgedPkts,
		})
		lastTrace = trace
		alive := statefulCensor(recipe)
		if alive {
			wins++
			winningRecipe = recipe
		}
		thinker.Observe(netA, ThinkOutcome{
			Recipe:   recipe,
			Alive:    alive,
			Latency:  48 * time.Millisecond,
			Symptom:  SymptomOK,
			Wire:     WireNoSignature,
			Packets:  forgedPkts,
			Passport: passA,
		})
	}

	if wins < 2 {
		t.Fatalf("Thinker failed to discover and exploit Stateful DPI bypass (wins=%d, lastTrace=%+v)", wins, lastTrace)
	}
	if lastTrace.DPIHops < 2 || lastTrace.DPIHops > 10 {
		t.Fatalf("expected Thinker to estimate DPIHops from TTL delta, got %d", lastTrace.DPIHops)
	}

	// Proven config must be automatically promoted and saved to disk.
	activeCfg, ok := thinker.ConfigStore().Active(netA)
	if !ok || activeCfg == nil {
		t.Fatal("expected proven bypass config to be promoted into BypassConfigStore")
	}
	if activeCfg.Recipe.Key() != winningRecipe.Key() {
		t.Fatalf("active config recipe %s != winning recipe %s", activeCfg.Recipe.ID, winningRecipe.ID)
	}

	// Reload from disk and verify episodic memory + synthesized configs survive restart.
	reloaded := NewBypassThinker(statePath, cfgPath)
	if _, ok := reloaded.ConfigStore().Active(netA); !ok {
		t.Fatal("synthesized config did not persist across reload")
	}
	if tr, ok := reloaded.LastTrace(netA); !ok || tr.Reasoning == "" {
		t.Fatal("ThoughtTrace did not persist across reload")
	}

	// Zero-shot transfer to a brand-new context with a similar NetPassport.
	netB := "dpi-isp-b|asn1234-tower2|joint"
	passB := NetPassport{IPv6: false, Mobile: true, ServerTTL: 53, MSS: 1380, Window: 65535, BaseRTT: 60 * time.Millisecond}
	reloaded.Observe(netB, ThinkOutcome{
		Recipe:   plain,
		Alive:    false,
		Symptom:  SymptomHelloReset,
		Wire:     WireForgedReset,
		Packets:  forgedPkts,
		Passport: passB,
	})
	transferred, traceB := reloaded.Think(ThinkEvidence{
		Context:       netB,
		Passport:      passB,
		NeuralDiag:    CensorStatelessSNI,
		NeuralConf:    0.70,
		Presets:       8,
		AllowPhantom:  true,
		RecentPackets: forgedPkts,
	})
	if !statefulCensor(transferred) {
		t.Fatalf("expected zero-shot/planned recipe on similar network B to pass Stateful DPI, got %s (trace=%+v)",
			transferred.Summary(), traceB)
	}
}

func TestThinkerVolumeFreezeAndConfigRollback(t *testing.T) {
	dir := t.TempDir()
	thinker := NewBypassThinker(filepath.Join(dir, "thinker.json"), filepath.Join(dir, "configs.json"))
	ctx := "vol-freeze|isp|joint"

	base := BypassRecipe{
		Origin: "thought",
		Hello:  HelloProgramSpec{Ident: 0, SplitMode: asn_bypass.SplitModeTCP, SplitPos: asn_bypass.SplitPosMidSNI, Records: 2},
	}
	// Simulate 3 consecutive 18KB volume freezes.
	for i := 0; i < 3; i++ {
		thinker.Observe(ctx, ThinkOutcome{
			Recipe:     base,
			Alive:      true,
			Symptom:    SymptomStallVolume,
			LiveDiedAt: 18 << 10,
		})
	}
	recipe, trace := thinker.Think(ThinkEvidence{
		Context:      ctx,
		NeuralDiag:   CensorVolumeCap,
		NeuralConf:   0.85,
		CapActive:    0.92,
		PredCapBytes: 18 << 10,
		Presets:      8,
	})
	if trace.TopHypothesis != HypVolumeOrThrottle.String() {
		t.Fatalf("expected top hypothesis %s, got %s (beliefs=%v)", HypVolumeOrThrottle, trace.TopHypothesis, trace.Beliefs)
	}
	if recipe.Post.Grammar == "" && recipe.Post.Mimic == "" && recipe.Post.VolumeCapBytes == 0 {
		t.Fatalf("expected Thinker to synthesize post-handshake evasion for volume freeze, got %+v", recipe.Post)
	}

	// Verify BypassConfigStore promotion + rollback on degradation.
	store := thinker.ConfigStore()
	cfg1 := ExportClientConfig(ctx, base, "stateless_dpi", 0.9, 0.95, 5, 40)
	cfg2 := ExportClientConfig(ctx, recipe, "volume_or_throttle", 0.9, 0.92, 4, 45)
	store.Promote(cfg1)
	store.Promote(cfg2)
	if cur, ok := store.Active(ctx); !ok || cur.Recipe.Key() != cfg2.Recipe.Key() {
		t.Fatalf("expected cfg2 active, got %+v", cur)
	}
	rolled, ok := store.Rollback(ctx)
	if !ok || rolled.Recipe.Key() != cfg1.Recipe.Key() {
		t.Fatalf("rollback failed: ok=%v rolled=%+v", ok, rolled)
	}
}
